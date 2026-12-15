from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agent import update_helper


class UpdateHelperTests(unittest.TestCase):
    def test_restart_requires_mutex_to_remain_present(self):
        class Clock:
            now = 0.0
            def monotonic(self):
                return self.now
            def sleep(self, delay):
                self.now += delay
        clock = Clock()
        security = unittest.mock.Mock()
        # One brief acquisition followed by a crash must not count as recovery.
        security.running.side_effect = lambda: clock.now < 0.5
        with patch('agent.update_helper.time.monotonic', side_effect=clock.monotonic), \
             patch('agent.update_helper.time.sleep', side_effect=clock.sleep):
            self.assertFalse(update_helper._wait_for_agent(security, timeout=2, stable_for=1))
        clock.now = 0.0
        # An interrupted interval must be restarted rather than accumulated.
        security.running.side_effect = lambda: clock.now < 0.75 or clock.now >= 1.0
        with patch('agent.update_helper.time.monotonic', side_effect=clock.monotonic), \
             patch('agent.update_helper.time.sleep', side_effect=clock.sleep):
            self.assertTrue(update_helper._wait_for_agent(security, timeout=3, stable_for=1))
        self.assertEqual(clock.now, 2.0)

    @patch("agent.update_helper.run_binary_update")
    def test_self_check_and_arguments_never_run_updates(self, run):
        self.assertEqual(update_helper.main(["--distribution-self-check"]), 0)
        self.assertEqual(update_helper.main(["--unexpected"]), 2)
        run.assert_not_called()

    @patch("agent.update_helper.run_binary_update")
    @patch("agent.update_helper.WindowsSecurity")
    def test_unfrozen_or_wrong_security_context_never_runs_update(self, security, run):
        with patch.object(update_helper.sys, "frozen", False, create=True):
            self.assertEqual(update_helper.main([]), 2)
        for context in (
            {"elevated": False, "sid": "S-1-5-18", "session": 0},
            {"elevated": True, "sid": "S-1-5-21-1-2-3-4", "session": 0},
            {"elevated": True, "sid": "S-1-5-18", "session": 1},
        ):
            security.return_value.context.return_value = context
            with self.subTest(context=context), patch.object(update_helper.sys, "frozen", True, create=True):
                self.assertEqual(update_helper.main([]), 2)
        run.assert_not_called()

    @patch("agent.update_helper.run_binary_update")
    @patch("agent.update_helper._check_bundle")
    @patch("agent.update_helper.WindowsSecurity")
    def test_only_checked_system_bundle_invokes_backend(self, security, check, run):
        security.return_value.context.return_value = {"elevated": True, "sid": "S-1-5-18", "session": 0}
        profile = {'authorized_sid': 'S-1-5-21-1'}
        @contextmanager
        def handshake(*args):
            yield
        with patch.object(update_helper.sys, "frozen", True, create=True), \
             patch('agent.update_helper.verify_install', return_value=profile), \
             patch('agent.update_helper._ready_handshake', handshake), \
             patch('agent.update_helper._restart_is_safe', return_value=True), \
             patch('agent.update_helper._hash', return_value='a' * 64), \
             patch('agent.update_helper._supervisor_mutex', handshake), \
             patch('agent.update_helper.ProtectedJournal'), \
             patch('agent.update_helper.ProtectedRecoveryState'), \
             patch('agent.update_helper._supervise_recovery') as supervisor, \
             patch('agent.update_helper.WindowsBinaryBackend') as backend, \
             patch('agent.update_helper.InteractiveSession') as session:
            self.assertEqual(update_helper.main([]), 0)
        supervisor.assert_called_once_with(security.return_value)
        session.return_value.restart.assert_not_called()
        check.assert_called_once_with(security.return_value, update_helper.sys.executable)
        self.assertIs(run.call_args.kwargs['security'], security.return_value)
        self.assertTrue(callable(run.call_args.kwargs['health_probe']))

    @patch('agent.update_helper.run_binary_update', side_effect=OSError('network'))
    @patch('agent.update_helper._check_bundle')
    @patch('agent.update_helper.WindowsSecurity')
    def test_failed_update_restarts_only_if_profile_still_authorized(self, security, check, run):
        security.return_value.context.return_value = {'elevated': True, 'sid': 'S-1-5-18', 'session': 0}
        profile = {'authorized_sid': 'S-1-5-21-1'}
        @contextmanager
        def handshake(*args):
            yield
        with patch.object(update_helper.sys, 'frozen', True, create=True), \
             patch('agent.update_helper.verify_install', return_value=profile), \
             patch('agent.update_helper._ready_handshake', handshake), \
             patch('agent.update_helper._restart_is_safe', return_value=True), \
             patch('agent.update_helper._hash', return_value='a' * 64), \
             patch('agent.update_helper._supervisor_mutex', handshake), \
             patch('agent.update_helper.ProtectedJournal'), \
             patch('agent.update_helper.ProtectedRecoveryState'), \
             patch('agent.update_helper._supervise_recovery') as supervisor, \
             patch('agent.update_helper.WindowsBinaryBackend'), \
             patch('agent.update_helper.InteractiveSession') as session:
            with self.assertRaises(OSError):
                update_helper.main([])
        supervisor.assert_called_once_with(security.return_value)
        session.return_value.restart.assert_not_called()

    @patch('agent.update_helper.run_binary_update')
    @patch('agent.update_helper._check_bundle')
    @patch('agent.update_helper.WindowsSecurity')
    def test_boot_recovery_needs_no_interactive_session(self, security, check, run):
        security.return_value.context.return_value = {'elevated': True, 'sid': 'S-1-5-18', 'session': 0}
        with patch.object(update_helper.sys, 'frozen', True, create=True), \
             patch('agent.update_helper._supervise_recovery') as supervisor, \
             patch('agent.update_helper.InteractiveSession') as session:
            self.assertEqual(update_helper.main(['--recover']), 0)
        supervisor.assert_called_once_with(security.return_value)
        session.assert_not_called()

    def test_handoff_runs_supervisor_after_releasing_recovery_lock(self):
        state = {'held': False, 'calls': 0}
        @contextmanager
        def lock(_security):
            self.assertFalse(state['held'])
            state['held'] = True
            try:
                yield
            finally:
                state['held'] = False
        @contextmanager
        def handshake(*args):
            self.assertTrue(state['held'])
            yield
        def finish(_security):
            self.assertFalse(state['held'])
            state['calls'] += 1
        def update(**kwargs):
            self.assertTrue(state['held'])
        with patch.object(update_helper.sys, 'frozen', True, create=True), \
             patch('agent.update_helper.WindowsSecurity') as security, \
             patch('agent.update_helper._check_bundle'), \
             patch('agent.update_helper.verify_install', return_value={'authorized_sid': 'sid'}), \
             patch('agent.update_helper._hash', return_value='a' * 64), \
             patch('agent.update_helper._supervisor_mutex', lock), \
             patch('agent.update_helper._ready_handshake', handshake), \
             patch('agent.update_helper._supervise_recovery', finish), \
             patch('agent.update_helper.run_binary_update', update), \
             patch('agent.update_helper.ProtectedJournal'), \
             patch('agent.update_helper.ProtectedRecoveryState'), \
             patch('agent.update_helper.WindowsBinaryBackend'), \
             patch('agent.update_helper.InteractiveSession'):
            security.return_value.context.return_value = {'elevated': True, 'sid': 'S-1-5-18', 'session': 0}
            self.assertEqual(update_helper.main([]), 0)
        self.assertEqual(state['calls'], 1)

    def test_failed_rollback_blocks_restart_until_journal_is_terminal(self):
        security, backend = unittest.mock.Mock(), unittest.mock.Mock()
        security.root.return_value = Path('C:/protected')
        profile = {'authorized_sid': 'S-1-5-21-1'}
        with patch('agent.update_helper.verify_install', return_value=profile), \
             patch('agent.update_helper._hash', return_value='a' * 64), \
             patch('agent.update_policy_store.load_policy', return_value=None), \
             patch('agent.update_helper.ProtectedJournal') as journal:
            for phase in ('applying', 'rolling_back', 'validating', 'committing'):
                with self.subTest(phase=phase):
                    journal.return_value.load.return_value = {'phase': phase}
                    self.assertFalse(update_helper._restart_is_safe(security, profile, backend))
            backend._check_install.assert_not_called()
            for phase in ('complete', 'rolled_back', 'aborted'):
                journal.return_value.load.return_value = {'phase': phase, 'sha256': 'a' * 64}
                self.assertTrue(update_helper._restart_is_safe(security, profile, backend, 'a' * 64))

    def test_changed_binary_cannot_restart_even_with_terminal_journal(self):
        security, backend = unittest.mock.Mock(), unittest.mock.Mock()
        security.root.return_value = Path('C:/protected')
        profile = {'authorized_sid': 'user'}
        with patch('agent.update_helper.verify_install', return_value=profile), \
             patch('agent.update_helper._hash', return_value='b' * 64), \
             patch('agent.update_policy_store.load_policy', return_value=None), \
             patch('agent.update_helper.ProtectedJournal') as journal:
            journal.return_value.load.return_value = {'phase': 'complete', 'sha256': 'a' * 64}
            self.assertFalse(update_helper._restart_is_safe(security, profile, backend, 'a' * 64))

    def test_revoked_binary_never_restarts_even_when_hash_matches(self):
        security, backend = unittest.mock.Mock(), unittest.mock.Mock()
        security.root.return_value = Path('C:/protected')
        backend.installed_version.return_value = '1.5.0'
        profile = {'authorized_sid': 'user'}
        policy = SimpleNamespace(revoked_versions={'1.5.0'})
        with patch('agent.update_helper.verify_install', return_value=profile), \
             patch('agent.update_helper._hash', return_value='a' * 64), \
             patch('agent.update_policy_store.load_policy', return_value=policy), \
             patch('agent.update_helper.ProtectedJournal') as journal:
            for record in (None, {'phase': 'aborted', 'from_version': '1.5.0'},
                           {'phase': 'rolled_back', 'from_version': '1.5.0'},
                           {'phase': 'complete', 'to_version': '1.5.0', 'sha256': 'a' * 64}):
                journal.return_value.load.return_value = record
                self.assertFalse(update_helper._restart_is_safe(security, profile, backend, 'a' * 64))

    def test_unreadable_required_policy_does_not_allow_restart(self):
        security, backend = unittest.mock.Mock(), unittest.mock.Mock()
        security.root.return_value = Path('C:/protected')
        profile = {'authorized_sid': 'user'}
        with patch('agent.update_helper.verify_install', return_value=profile), \
             patch('agent.update_helper._hash', return_value='a' * 64), \
             patch('agent.update_helper.ProtectedJournal') as journal, \
             patch('agent.update_policy_store.load_policy', side_effect=ValueError('invalid policy')):
            journal.return_value.load.return_value = None
            with self.assertRaises(ValueError):
                update_helper._restart_is_safe(security, profile, backend, 'a' * 64)

    def test_policy_requires_version_matching_the_completed_journal(self):
        security, backend = unittest.mock.Mock(), unittest.mock.Mock()
        security.root.return_value = Path('C:/protected')
        backend.installed_version.return_value = '1.5.0'
        profile = {'authorized_sid': 'user'}
        policy = SimpleNamespace(revoked_versions=set(), revoked_keys=set())
        with patch('agent.update_helper.verify_install', return_value=profile), \
             patch('agent.update_helper._hash', return_value='a' * 64), \
             patch('agent.update_policy_store.load_policy', return_value=policy), \
             patch('agent.update_helper.ProtectedJournal') as journal:
            journal.return_value.load.return_value = {'phase': 'complete', 'to_version': '1.5.1', 'sha256': 'a' * 64}
            self.assertFalse(update_helper._restart_is_safe(security, profile, backend, 'a' * 64))
            backend.installed_version.return_value = '1.5.1'
            self.assertTrue(update_helper._restart_is_safe(security, profile, backend, 'a' * 64))

    def test_completed_update_signed_by_revoked_key_never_restarts(self):
        security, backend = unittest.mock.Mock(), unittest.mock.Mock()
        security.root.return_value = Path('C:/protected')
        backend.installed_version.return_value = '1.5.1'
        profile = {'authorized_sid': 'user'}
        policy = SimpleNamespace(revoked_versions=set(), revoked_keys={'b' * 64})
        record = {'phase': 'complete', 'to_version': '1.5.1', 'sha256': 'a' * 64,
                  'signer_key_id': 'b' * 64}
        with patch('agent.update_helper.verify_install', return_value=profile), \
             patch('agent.update_helper._hash', return_value='a' * 64), \
             patch('agent.update_policy_store.load_policy', return_value=policy), \
             patch('agent.update_helper.ProtectedJournal') as journal:
            journal.return_value.load.return_value = record
            self.assertFalse(update_helper._restart_is_safe(security, profile, backend, 'a' * 64))
            del record['signer_key_id']
            self.assertFalse(update_helper._restart_is_safe(security, profile, backend, 'a' * 64))

    def test_restored_or_existing_binary_must_have_authorized_provenance(self):
        security, backend = unittest.mock.Mock(), unittest.mock.Mock()
        security.root.return_value = Path('C:/protected')
        backend.installed_version.return_value = '1.5.0'
        profile = {'authorized_sid': 'user'}
        policy = SimpleNamespace(revoked_versions=set(), revoked_keys={'b' * 64})
        provenance = {'schema': 1, 'version': '1.5.0', 'sha256': 'a' * 64,
                      'signer_key_id': 'b' * 64}
        backend._read_provenance.return_value = provenance
        with patch('agent.update_helper.verify_install', return_value=profile), \
             patch('agent.update_helper._hash', return_value='a' * 64), \
             patch('agent.update_policy_store.load_policy', return_value=policy), \
             patch('agent.update_helper.ProtectedJournal') as journal:
            for record in (None, {'phase': 'rolled_back', 'from_version': '1.5.0'},
                           {'phase': 'aborted', 'from_version': '1.5.0'}):
                journal.return_value.load.return_value = record
                self.assertFalse(update_helper._restart_is_safe(security, profile, backend, 'a' * 64))
                backend._read_provenance.return_value = None
                self.assertFalse(update_helper._restart_is_safe(security, profile, backend, 'a' * 64))
                backend._read_provenance.return_value = dict(provenance, signer_key_id='c' * 64)
                self.assertTrue(update_helper._restart_is_safe(security, profile, backend, 'a' * 64))
                backend._read_provenance.return_value = provenance

    def test_supervisor_checks_policy_before_restart_even_without_journal(self):
        security = unittest.mock.Mock()
        profile = {'authorized_sid': 'user'}
        @contextmanager
        def mutex(*args):
            yield
        def supervise(journal, state, recover, restart):
            self.assertFalse(restart(None, 'a' * 64, lambda: None))
        with patch('agent.update_helper._supervisor_mutex', mutex), \
             patch('agent.update_helper.verify_install', return_value=profile), \
             patch('agent.update_helper.ProtectedJournal'), \
             patch('agent.update_helper.ProtectedRecoveryState'), \
             patch('agent.update_helper.WindowsBinaryBackend'), \
             patch('agent.update_helper._restart_is_safe', return_value=False) as check, \
             patch('agent.update_helper.InteractiveSession') as session, \
             patch('agent.update_helper.supervise', side_effect=supervise):
            update_helper._supervise_recovery(security)
        check.assert_called_once()
        session.assert_not_called()

    def test_revoked_profile_blocks_restart(self):
        with patch('agent.update_helper.verify_install', return_value={'authorized_sid': 'other'}), \
             patch('agent.update_helper.ProtectedJournal') as journal:
            self.assertFalse(update_helper._restart_is_safe(object(), {'authorized_sid': 'user'}, object()))
        journal.assert_not_called()

    @patch("agent.update_helper.run_binary_update")
    @patch("agent.update_helper._check_bundle", side_effect=PermissionError("untrusted bundle"))
    @patch("agent.update_helper.WindowsSecurity")
    def test_untrusted_bundle_cannot_invoke_backend(self, security, check, run):
        security.return_value.context.return_value = {"elevated": True, "sid": "S-1-5-18", "session": 0}
        with patch.object(update_helper.sys, "frozen", True, create=True):
            with self.assertRaises(PermissionError):
                update_helper.main([])
        run.assert_not_called()
