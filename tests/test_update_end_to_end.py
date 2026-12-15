"""Signed releases through the actual HTTP routes and client verification.

The TestClient adapter uses in-process HTTP; it does not validate TLS, Windows
ACLs, privileged process creation or a real installed executable.
"""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import io
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import HTTPSHandler, ProxyHandler, build_opener

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
import uvicorn
from websockets.exceptions import ConnectionClosed, InvalidStatus

from agent.update_client import UpdateError, check_for_update, download_update
from agent.update_manifest import ManifestError, canonical_bytes
from agent.binary_updater import WindowsBinaryBackend
from agent.privileged_update import prepare_privileged_update
from agent.update_transaction import apply_transaction, recover_transaction
from agent.update_supervisor import arm_handoff, supervise
from agent.update_health import check_managed_channel
from agent.connection_diagnostics import ConnectionFailure
from server.config import Settings
from server.main import create_app
from server.provision_agent import provision_agent
from tests.test_binary_updater import FakeSecurity, MemoryJournal, test_output
from tests.test_managed_distribution import SID, profile


class SignedReleaseIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.release = self.root / 'repository' / 'windows-x64-client' / 'stable'
        (self.release / 'packages').mkdir(parents=True)
        self.key = Ed25519PrivateKey.generate()
        self.public_key = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.payload = b'executable fixture, never executed'
        self.digest = hashlib.sha256(self.payload).hexdigest()
        (self.release / 'packages' / self.digest).write_bytes(self.payload)
        self.publish()
        settings = Settings(database_url=f"sqlite:///{(self.root / 'test.db').as_posix()}",
                            agent_token='', dashboard_token='', update_repository=str(self.root / 'repository'))
        self.app = create_app(settings)
        self.addCleanup(self.app.state.engine.dispose)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.requested = []

    def publish(self, *, version='1.5.1', signing_key=None):
        stamp = lambda value: value.strftime('%Y-%m-%dT%H:%M:%SZ')
        signed = {'version': version, 'platform': 'windows-x64-client', 'channel': 'stable',
                  'size': len(self.payload), 'sha256': self.digest,
                  'issued_at': stamp(self.now - timedelta(minutes=1)),
                  'expires_at': stamp(self.now + timedelta(days=1))}
        signature = (signing_key or self.key).sign(canonical_bytes(signed))
        (self.release / 'manifest.json').write_text(json.dumps(
            {'signed': signed, 'signature': base64.b64encode(signature).decode('ascii')}), encoding='utf-8')

    def opener(self, request, timeout):
        self.requested.append(request.full_url)
        response = self.client.get(request.full_url)
        if response.status_code != 200:
            raise HTTPError(request.full_url, response.status_code, 'test response', {}, None)
        return io.BytesIO(response.content)

    def check(self, **changes):
        options = dict(public_key=self.public_key, platform='windows-x64-client', channel='stable',
                       installed_version='1.5.0', minimum_version='1.5.0', now=self.now, opener=self.opener)
        options.update(changes)
        return check_for_update('https://testserver', **options)

    @contextmanager
    def https_server(self):
        """Exercise real TLS on loopback; trust only this temporary test CA."""
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'vyntra-test')])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(self.now - timedelta(minutes=5))
                .not_valid_after(self.now + timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),
                               critical=False)
                .sign(key, hashes.SHA256()))
        cert_path, key_path = self.root / 'tls-cert.pem', self.root / 'tls-key.pem'
        cert_path.write_bytes(cert.public_bytes(Encoding.PEM))
        key_path.write_bytes(key.private_bytes(Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(('127.0.0.1', 0))
        listener.listen(10)
        port = listener.getsockname()[1]
        config = uvicorn.Config(self.app, log_level='critical', lifespan='off', timeout_graceful_shutdown=2,
                                ssl_certfile=str(cert_path), ssl_keyfile=str(key_path))
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, kwargs={'sockets': [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started:
                if not thread.is_alive() or time.monotonic() >= deadline:
                    raise RuntimeError('Servidor HTTPS de teste não iniciou')
                time.sleep(.02)
            opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=str(cert_path))))
            yield f'https://127.0.0.1:{port}', opener.open
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            listener.close()
            if thread.is_alive():
                raise RuntimeError('Servidor HTTPS de teste não encerrou')

    def test_https_signed_preparation_interrupted_transaction_and_supervised_recovery(self):
        # TLS, FastAPI routes, signatures, hashes, file replacement and the
        # transaction/supervisor code execute for real in a temporary folder.
        # Windows ACLs, an installed app and operational health are simulated.
        class Security(FakeSecurity):
            def context(self):
                return {'elevated': True}
            def check_directory(self, path):
                return 'user-sid'
            def prepare_source_directory(self, path):
                path.mkdir(parents=True, exist_ok=True)
            def summary(self, path):
                flags = 3 if path.is_dir() else 0
                return {'owner': 'S-1-5-32-544', 'protected': True, 'reparse': False,
                        'aces': [('S-1-5-32-544', 0x1f01ff, flags, 0),
                                 ('S-1-5-18', 0x1f01ff, flags, 0)]}

        class State:
            value = None
            def load(self):
                return dict(self.value) if self.value else None
            def save(self, value):
                self.value = dict(value)

        class PowerLoss(BaseException):
            pass

        security = Security(self.root)
        directory = self.root / 'program' / 'PrefeituraRemoteManaged'
        directory.mkdir(parents=True)
        installed = directory / 'Vyntra.exe'
        installed.write_bytes(b'last known good fixture')
        original_digest = hashlib.sha256(installed.read_bytes()).hexdigest()
        protected = self.root / 'data' / 'updates'
        protected.mkdir(parents=True)
        (protected / 'trusted-ed25519.pub').write_bytes(self.public_key)
        (protected / 'version-floor.json').write_text('{"highest_version":"1.5.0"}')
        journal, state = MemoryJournal(), State()
        read = lambda security, path: path.read_bytes()
        with self.https_server() as (server_url, opener), \
             patch('agent.privileged_update.verify_install', return_value={'server_url': server_url}), \
             patch('agent.privileged_update._read_admin_only', side_effect=read), \
             patch('agent.privileged_update._protected_output', test_output), \
             patch('agent.binary_updater._read_admin_only', side_effect=read), \
             patch('agent.binary_updater._protected_output', test_output):
            self.publish(signing_key=Ed25519PrivateKey.generate())
            with self.assertRaises(ManifestError):
                prepare_privileged_update(security=security, opener=opener, now=self.now,
                                          installed_version='1.5.0')
            self.publish()
            package_path = self.release / 'packages' / self.digest
            package_path.write_bytes(b'X' * len(self.payload))
            with self.assertRaises(UpdateError):
                prepare_privileged_update(security=security, opener=opener, now=self.now,
                                          installed_version='1.5.0')
            self.assertEqual(list(protected.glob('package-*.tmp')), [])
            package_path.write_bytes(self.payload)
            prepared = prepare_privileged_update(security=security, opener=opener, now=self.now,
                                                 installed_version='1.5.0')
            backend = WindowsBinaryBackend(security, prepared)
            original_apply = backend.apply
            def lose_power(record):
                original_apply(record)
                raise PowerLoss()
            backend.apply = lose_power
            arm_handoff(journal, state, original_digest)
            with self.assertRaises(PowerLoss):
                apply_transaction(journal, backend, from_version='1.5.0', to_version='1.5.1',
                                  sha256=self.digest, signer_key_id=prepared.signer_key_id)
            self.assertEqual(installed.read_bytes(), self.payload)
            self.assertEqual(journal.load()['phase'], 'applying')
            # Simulate a new process: construct a fresh backend, then run the
            # real supervisor/recovery coordinator against the prior state.
            recovered_backend = WindowsBinaryBackend(security)
            def restart(record, baseline, claim_restart):
                self.assertEqual(record['phase'], 'rolled_back')
                self.assertEqual(baseline, original_digest)
                self.assertEqual(hashlib.sha256(installed.read_bytes()).hexdigest(), baseline)
                claim_restart()
                return True  # Real process launch and health are not tested.
            self.assertEqual(supervise(journal, state,
                                       lambda: recover_transaction(journal, recovered_backend),
                                       restart, now=int(time.time())), 'recovered')
        self.assertEqual(installed.read_bytes(), b'last known good fixture')
        self.assertEqual(journal.load()['phase'], 'rolled_back')
        self.assertFalse(state.load()['pending'])

    def test_real_tls_websocket_health_checks_authorization_and_revocation(self):
        """Actual TLS/WebSocket and server; local profile/Windows token are simulated."""
        from websockets.sync.client import connect
        record = profile()
        with self.app.state.session_factory() as session:
            row, credential = provision_agent(session, record['agent_id'])
            row.authorization_status = 'authorized'
            session.commit()
        record['credential'] = credential
        security = SimpleNamespace(context=lambda: {'sid': SID, 'elevated': False, 'session': 1})
        with self.https_server() as (server_url, _):
            record['server_url'] = server_url
            tls = ssl.create_default_context(cafile=str(self.root / 'tls-cert.pem'))
            def connector(target, **options):
                return connect(target, ssl=tls, proxy=None, **options)
            with patch('agent.update_health.verify_install', return_value=record):
                self.assertTrue(check_managed_channel(security=security, connector=connector))
                with self.app.state.session_factory() as session:
                    from server.database.models import Computer
                    row = session.query(Computer).filter_by(agent_id=record['agent_id']).one()
                    row.agent_credential_revoked = True
                    session.commit()
                with self.assertRaises((ConnectionClosed, InvalidStatus, ConnectionFailure)):
                    check_managed_channel(security=security, connector=connector)

    def test_signed_manifest_and_exact_package_from_real_routes(self):
        manifest = self.check()
        path = download_update('https://testserver', manifest, self.root, opener=self.opener)
        self.assertEqual(path.read_bytes(), self.payload)
        self.assertEqual(manifest.version, (1, 5, 1))
        self.assertEqual(len(self.requested), 2)

    def test_bad_signature_and_downgrade_do_not_request_package(self):
        self.publish(signing_key=Ed25519PrivateKey.generate())
        with self.assertRaises(ManifestError):
            self.check()
        self.publish(version='1.4.9')
        with self.assertRaises(UpdateError):
            self.check()
        self.assertTrue(all(url.endswith('/manifest') for url in self.requested))

    def test_changed_package_is_discarded(self):
        manifest = self.check()
        (self.release / 'packages' / self.digest).write_bytes(b'X' * len(self.payload))
        with self.assertRaises(UpdateError):
            download_update('https://testserver', manifest, self.root, opener=self.opener)
        self.assertEqual(list(self.root.glob('vyntra-update-*.tmp')), [])

    def test_unavailable_repository_does_not_create_a_package(self):
        (self.release / 'manifest.json').unlink()
        with self.assertRaises(HTTPError) as raised:
            self.check()
        raised.exception.close()
        self.assertEqual(list(self.root.glob('vyntra-update-*.tmp')), [])

    def test_signed_release_flows_through_privileged_preparation_and_transaction(self):
        # Only OS security/health boundaries are simulated: the server routes,
        # Ed25519 verification, signed hash, preparation and file transaction run.
        class Security(FakeSecurity):
            def context(self):
                return {'elevated': True}
            def check_directory(self, path):
                return 'user-sid'
            def prepare_source_directory(self, path):
                path.mkdir(parents=True, exist_ok=True)
            def summary(self, path):
                flags = 3 if path.is_dir() else 0
                return {'owner': 'S-1-5-32-544', 'protected': True, 'reparse': False,
                        'aces': [('S-1-5-32-544', 0x1f01ff, flags, 0),
                                 ('S-1-5-18', 0x1f01ff, flags, 0)]}
        security = Security(self.root)
        directory = self.root / 'program' / 'PrefeituraRemoteManaged'
        directory.mkdir(parents=True)
        installed = directory / 'Vyntra.exe'
        installed.write_bytes(b'old fixture')
        protected = self.root / 'data' / 'updates'
        protected.mkdir(parents=True)
        (protected / 'trusted-ed25519.pub').write_bytes(self.public_key)
        (protected / 'version-floor.json').write_text('{"highest_version":"1.5.0"}')
        read = lambda security, path: path.read_bytes()
        with patch('agent.privileged_update.verify_install', return_value={'server_url': 'https://testserver'}), \
             patch('agent.privileged_update._read_admin_only', side_effect=read), \
             patch('agent.privileged_update._protected_output', test_output), \
             patch('agent.binary_updater._read_admin_only', side_effect=read), \
             patch('agent.binary_updater._protected_output', test_output):
            prepared = prepare_privileged_update(security=security, opener=self.opener, now=self.now,
                                                 installed_version='1.5.0')
            backend = WindowsBinaryBackend(security, prepared)
            backend.healthy = lambda record: True  # A real binary and session are not run here.
            result = apply_transaction(MemoryJournal(), backend, from_version='1.5.0',
                                       to_version='1.5.1', sha256=self.digest, signer_key_id=prepared.signer_key_id)
        self.assertEqual(result['phase'], 'complete')
        self.assertEqual(installed.read_bytes(), self.payload)
        self.assertEqual(json.loads((protected / 'version-floor.json').read_text())['highest_version'], '1.5.1')


if __name__ == '__main__':
    unittest.main()
