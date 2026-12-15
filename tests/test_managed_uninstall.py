import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import URLError
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from agent.uninstall import MARKER, prepare_uninstall, revoke, stop_installed_processes
from tests.test_managed_distribution import FakeSecurity, profile
from server.database.models import Computer
from server.database.session import create_database
from server.provision_agent import provision_agent
from server.routes.agent_deactivation import deactivation_router
from server.services.agent_connections import AgentConnectionRegistry
from server.services.agent_credentials import has_active_agent_credential
from server.services.rate_limits import InMemoryRateLimiter
from server.services.remote_consent import RemoteConsentRegistry
from server.services.screen_streams import ScreenStreamRegistry


class Response(io.BytesIO):
    status = 200


class UninstallTests(unittest.TestCase):
    def test_retries_lost_response_and_accepts_only_matching_confirmation(self):
        record = profile()
        reply = json.dumps({'agent_id': record['agent_id'], 'status': 'revoked'}).encode()
        with patch('agent.uninstall.open_agent_request', side_effect=[URLError('offline'), Response(reply)]) as request:
            revoke(record, sleep=lambda _: None)
        self.assertEqual(request.call_count, 2)
        self.assertEqual(request.call_args.args[0].get_header('Authorization'), 'Bearer ' + record['credential'])
        with patch('agent.uninstall.open_agent_request', return_value=Response(b'{"status":"revoked"}')):
            with self.assertRaises(RuntimeError):
                revoke(record, sleep=lambda _: None)

    def test_revocation_rejects_duplicate_confirmation_fields(self):
        record = profile()
        reply = ('{"agent_id":"' + record['agent_id'] + '","status":"denied","status":"revoked"}').encode()
        with patch('agent.uninstall.open_agent_request', return_value=Response(reply)):
            with self.assertRaises(RuntimeError):
                revoke(record, sleep=lambda _: None)

    def test_failure_preserves_profile_and_does_not_stop(self):
        with tempfile.TemporaryDirectory() as directory:
            sec = FakeSecurity(directory, elevated=True)
            sec.base.mkdir()
            (sec.base / 'config.json').write_text(json.dumps(profile()))
            calls = []
            def fail(_):
                raise RuntimeError('offline')
            with self.assertRaises(RuntimeError):
                prepare_uninstall(sec, revoke_fn=fail, stop_fn=lambda: calls.append('stop'))
            self.assertTrue((sec.base / 'config.json').exists())
            self.assertEqual(calls, [])

    def test_missing_profile_or_only_archived_profile_cannot_remove_installation(self):
        with tempfile.TemporaryDirectory() as directory:
            sec = FakeSecurity(directory, elevated=True)
            sec.base.mkdir()
            (sec.base / 'retired.json').write_text(json.dumps(profile()))
            calls = []
            with self.assertRaisesRegex(RuntimeError, 'não é possível confirmar a revogação'):
                prepare_uninstall(sec, revoke_fn=lambda _: calls.append('revoke'),
                                  stop_fn=lambda: calls.append('stop'))
            self.assertEqual(calls, [])
            self.assertTrue((sec.base / 'retired.json').exists())

    def test_archive_occurs_after_revocation_and_process_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            sec = FakeSecurity(directory, elevated=True)
            sec.base.mkdir()
            (sec.base / 'config.json').write_text(json.dumps(profile()))
            calls = []
            prepare_uninstall(sec, revoke_fn=lambda _: calls.append('revoke'),
                              stop_fn=lambda: calls.append('stop'))
            self.assertEqual(calls, ['revoke', 'stop'])
            marker = json.loads((sec.base / MARKER).read_text())
            self.assertTrue((sec.base / marker['archive']).exists())
            self.assertFalse((sec.base / 'config.json').exists())

    def test_retries_after_archive_and_rechecks_revocation(self):
        with tempfile.TemporaryDirectory() as directory:
            sec = FakeSecurity(directory, elevated=True)
            sec.base.mkdir()
            (sec.base / 'config.json').write_text(json.dumps(profile()))
            calls = []
            prepare_uninstall(sec, revoke_fn=lambda _: calls.append('revoke'),
                              stop_fn=lambda: calls.append('stop'))
            # Simulate interruption after the profile is archived, before Inno removes files.
            with self.assertRaises(RuntimeError):
                prepare_uninstall(sec, revoke_fn=lambda _: (_ for _ in ()).throw(RuntimeError('offline')),
                                  stop_fn=lambda: calls.append('unexpected stop'))
            self.assertEqual(calls, ['revoke', 'stop'])
            prepare_uninstall(sec, revoke_fn=lambda _: calls.append('recheck'),
                              stop_fn=lambda: calls.append('stop again'))
            self.assertEqual(calls, ['revoke', 'stop', 'recheck', 'stop again'])
            self.assertTrue(any(isinstance(call, tuple) and call[1].get('source') for call in sec.calls))

    def test_retry_after_interruption_between_rename_and_acl_finalization(self):
        with tempfile.TemporaryDirectory() as directory:
            sec = FakeSecurity(directory, elevated=True)
            sec.base.mkdir()
            (sec.base / 'config.json').write_text(json.dumps(profile()))
            original_retire = sec.retire_profile
            def crash_after_rename(*args, **kwargs):
                original_retire(*args, **kwargs)
                raise OSError('interrupted after rename')
            with patch.object(sec, 'retire_profile', side_effect=crash_after_rename):
                with self.assertRaises(OSError):
                    prepare_uninstall(sec, revoke_fn=lambda _: None, stop_fn=lambda: None)
            calls = []
            prepare_uninstall(sec, revoke_fn=lambda _: calls.append('rechecked'),
                              stop_fn=lambda: calls.append('stopped'))
            self.assertEqual(calls, ['rechecked', 'stopped'])
            self.assertIn('finalize_archive', sec.calls)

    def test_rejects_ambiguous_or_untrusted_archive_reference(self):
        with tempfile.TemporaryDirectory() as directory:
            sec = FakeSecurity(directory, elevated=True)
            sec.base.mkdir()
            marker = {'schema': 'vyntra-uninstall-v1', 'agent_id': profile()['agent_id'], 'archive': '../config.json'}
            (sec.base / MARKER).write_text(json.dumps(marker))
            with self.assertRaisesRegex(RuntimeError, 'Comprovante.*inválido'):
                prepare_uninstall(sec, revoke_fn=lambda _: self.fail('unexpected revocation'),
                                  stop_fn=lambda: self.fail('unexpected stop'))

    def test_stops_only_installed_binary_and_verified_pyinstaller_child(self):
        executable = str(Path(tempfile.gettempdir()) / 'protected-install' / 'Vyntra.exe')
        boot_child_path = Path(tempfile.gettempdir()) / '_MEItest' / 'Vyntra.exe'
        unrelated = MagicMock(pid=130)
        unrelated.exe.return_value = str(Path(tempfile.gettempdir()) / 'other-program.exe')
        boot_child = MagicMock(pid=120)
        boot_child.exe.return_value = str(boot_child_path)
        running = MagicMock(pid=110, info={'exe': executable})
        running.children.return_value = [unrelated, boot_child]
        current = MagicMock(pid=os.getpid())
        current.parents.return_value = []
        with patch('psutil.Process', return_value=current), \
             patch('psutil.process_iter', return_value=[running]), \
             patch('psutil.wait_procs', return_value=([], [])):
            stop_installed_processes(executable)
        running.terminate.assert_called_once()
        boot_child.terminate.assert_called_once()
        unrelated.terminate.assert_not_called()


class DeactivationEndpointTests(unittest.TestCase):
    def test_individual_revocation_is_idempotent_and_cannot_revoke_rotated_credential(self):
        with tempfile.TemporaryDirectory() as directory:
            engine, factory = create_database('sqlite:///' + (directory.replace('\\', '/') + '/db.sqlite'))
            app = FastAPI()
            app.state.settings = SimpleNamespace(auth_failures_per_window=100, rate_limit_window_seconds=60,
                                                  allow_legacy_agent_token=False, agent_token='')
            app.state.session_factory = factory
            app.state.rate_limiter = InMemoryRateLimiter()
            app.state.remote_consent = RemoteConsentRegistry()
            app.state.screen_streams = ScreenStreamRegistry(max_viewers=10)
            app.state.agent_connections = AgentConnectionRegistry()
            app.include_router(deactivation_router)
            identifier = profile()['agent_id']
            with factory() as session:
                _, credential = provision_agent(session, identifier)
            headers = {'Authorization': 'Bearer ' + credential, 'X-Prefeitura-Agent-Id': identifier}
            with TestClient(app) as client:
                response = client.post('/api/v1/agents/deactivate', headers=headers)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json(), {'agent_id': identifier, 'status': 'revoked'})
                self.assertEqual(client.post('/api/v1/agents/deactivate', headers=headers).status_code, 200)
                with factory() as session:
                    computer = session.scalar(select(Computer).where(Computer.agent_id == identifier))
                    self.assertFalse(has_active_agent_credential(computer, app.state.settings))
                    _, replacement = provision_agent(session, identifier)
                self.assertEqual(client.post('/api/v1/agents/deactivate', headers=headers).status_code, 401)
                with factory() as session:
                    computer = session.scalar(select(Computer).where(Computer.agent_id == identifier))
                    self.assertTrue(has_active_agent_credential(computer, app.state.settings))
                self.assertNotEqual(credential, replacement)
            engine.dispose()


if __name__ == '__main__':
    unittest.main()
