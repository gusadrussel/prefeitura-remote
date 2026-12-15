import tempfile
import unittest
from pathlib import Path
import base64
import json
import hashlib
import io
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tests.test_update_key_policy import public, signed_policy

from agent.update_integration import managed_update_monitor
from agent.update_manifest import canonical_bytes


class FakeSecurity:
    def __init__(self, root, value):
        self._root = Path(root)
        self.value = value
        self.expected_sid = None

    def root(self):
        return self._root

    def check_directory(self, path):
        return "authorized-sid"

    def read(self, path, *, expected_sid):
        self.expected_sid = expected_sid
        if path.name == 'update-trust-policy.json':
            return path.read_bytes()
        return self.value


class UpdateIntegrationTests(unittest.TestCase):
    def test_missing_key_disables_monitor(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertIsNone(managed_update_monitor("https://example.invalid", security=FakeSecurity(directory, b""), local_data=directory))

    def test_key_is_read_through_acl_boundary_and_invalid_key_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "update-public-key.bin").touch()
            security = FakeSecurity(directory, b"x" * 32)
            monitor = managed_update_monitor("https://example.invalid", security=security, local_data=directory)
            self.assertEqual(security.expected_sid, "authorized-sid")
            self.assertEqual(monitor.public_key, b"x" * 32)
            self.assertEqual(monitor.platform, "windows-x64-client")
            security.value = b"short"
            with self.assertRaises(ValueError):
                managed_update_monitor("https://example.invalid", security=security, local_data=directory)

    def test_monitor_uses_authenticated_public_policy_and_fails_if_it_disappears(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'update-public-key.bin').touch()
            security = FakeSecurity(directory, b'x' * 32)
            authority = Ed25519PrivateKey.generate()
            release_key = public(Ed25519PrivateKey.generate())
            signed = signed_policy(authority, release_key, 1)
            view = root / 'update-trust-policy.json'
            view.write_text(json.dumps({'schema': 1,
                                        'root': base64.b64encode(public(authority)).decode(),
                                        'policy': base64.b64encode(signed).decode()}))
            monitor = managed_update_monitor('https://example.invalid', security=security, local_data=directory)
            with patch('agent.update_monitor.check_for_update', return_value=None) as check:
                self.assertEqual(monitor.check_now()['status'], 'current')
                self.assertEqual(check.call_args.kwargs['public_key'], release_key)
                view.unlink()
                self.assertEqual(monitor.check_now()['status'], 'error')
                self.assertEqual(check.call_count, 1)

    def test_rotated_policy_authenticates_manifest_and_package_before_staging(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'update-public-key.bin').touch()
            old, active, authority = (Ed25519PrivateKey.generate() for _ in range(3))
            key = public(active)
            view = root / 'update-trust-policy.json'
            view.write_text(json.dumps({'schema': 1, 'root': base64.b64encode(public(authority)).decode(),
                                        'policy': base64.b64encode(signed_policy(authority, key, 1)).decode()}))
            monitor = managed_update_monitor('https://example.invalid', security=FakeSecurity(root, public(old)),
                                             local_data=directory)
            package = b'package signed by active release key'
            now = datetime.now(timezone.utc)
            def timestamp(value):
                return value.strftime('%Y-%m-%dT%H:%M:%SZ')
            signed = {'version': '1.5.1', 'platform': 'windows-x64-client', 'channel': 'stable',
                      'size': len(package), 'sha256': hashlib.sha256(package).hexdigest(),
                      'issued_at': timestamp(now - timedelta(minutes=1)),
                      'expires_at': timestamp(now + timedelta(days=1))}
            def response(signing_key):
                envelope = canonical_bytes({'signed': signed, 'signature': base64.b64encode(
                    signing_key.sign(canonical_bytes(signed))).decode()})
                return lambda request, timeout: io.BytesIO(envelope if request.full_url.endswith('/manifest') else package)
            with patch('agent.update_client.open_agent_request', side_effect=response(old)):
                self.assertEqual(monitor.check_now()['status'], 'error')
            with patch('agent.update_client.open_agent_request', side_effect=response(active)):
                self.assertEqual(monitor.check_now()['status'], 'staged')
            self.assertEqual((root / 'PrefeituraRemote/staged-updates/staged-package.tmp').read_bytes(), package)

