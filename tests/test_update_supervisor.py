"""Recovery policy tests: filesystem/Windows calls are simulated."""
import unittest
from unittest.mock import Mock

from agent.update_supervisor import supervise, _validate, arm_handoff


class Store:
    def __init__(self, value=None): self.value = value
    def load(self): return dict(self.value) if self.value else None
    def save(self, value): self.value = _validate(value)


class Journal:
    def __init__(self, phase='applying'):
        self.record = {'id': 'a' * 32, 'phase': phase}
    def load(self): return dict(self.record)


class SupervisorTests(unittest.TestCase):
    def test_interrupted_update_recovers_and_restarts_once(self):
        journal, state, restart = Journal(), Store(), Mock(return_value=True)
        def recover(): journal.record['phase'] = 'rolled_back'
        self.assertEqual(supervise(journal, state, recover, restart, now=100), 'recovered')
        self.assertEqual(supervise(journal, state, recover, restart, now=200), 'idle')
        restart.assert_called_once()

    def test_crash_is_persisted_before_mutation_and_backoff_survives_reboot(self):
        journal, state = Journal(), Store()
        def crash():
            self.assertEqual(state.value['attempts'], 1)
            raise OSError('simulated power loss')
        with self.assertRaises(OSError):
            supervise(journal, state, crash, Mock(), now=100)
        self.assertEqual(supervise(journal, state, crash, Mock(), now=129), 'deferred')
        with self.assertRaises(OSError):
            supervise(journal, state, lambda: (_ for _ in ()).throw(OSError()), Mock(), now=130)
        self.assertEqual(state.value['attempts'], 2)
        self.assertEqual(state.value['next_attempt'], 190)

    def test_clock_reset_bounds_future_retry_and_persists_new_deadline(self):
        journal, state = Journal(), Store()
        def crash(): raise OSError('failed')
        with self.assertRaises(OSError):
            supervise(journal, state, crash, Mock(), now=10000)
        # A reboot with a clock far in the past must not defer for years.
        self.assertEqual(supervise(journal, state, crash, Mock(), now=100), 'deferred')
        self.assertEqual(state.value['next_attempt'], 3700)
        def recover(): journal.record['phase'] = 'rolled_back'
        self.assertEqual(supervise(journal, state, recover, Mock(return_value=True), now=3700), 'recovered')

    def test_restart_failure_is_retried_without_reapplying(self):
        journal, state = Journal(), Store()
        recover = Mock(side_effect=lambda: journal.record.update(phase='rolled_back'))
        with self.assertRaises(RuntimeError):
            supervise(journal, state, recover, Mock(return_value=False), now=100)
        self.assertEqual(supervise(journal, state, recover, Mock(return_value=True), now=130), 'recovered')
        recover.assert_called_once()

    def test_new_transaction_does_not_inherit_old_cooldown(self):
        journal = Journal()
        state = Store({'schema': 1, 'id': 'b' * 32, 'previous_id': None, 'baseline': None,
                       'pending': False, 'attempts': 50, 'launch_attempts': 0, 'next_attempt': 2000})
        def recover(): journal.record['phase'] = 'rolled_back'
        self.assertEqual(supervise(journal, state, recover, Mock(return_value=True), now=100), 'recovered')

    def test_nonterminal_recovery_never_starts_binary(self):
        journal, state, restart = Journal(), Store(), Mock()
        with self.assertRaises(RuntimeError):
            supervise(journal, state, lambda: None, restart, now=100)
        restart.assert_not_called()

    def test_malformed_state_rejected(self):
        for value in ({'schema': 1, 'id': 'x', 'attempts': 0, 'next_attempt': 0},
                      {'schema': 1, 'id': 'a' * 32, 'attempts': True, 'next_attempt': 0},
                      {'schema': 1, 'id': 'a' * 32, 'attempts': 1, 'next_attempt': -1}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                _validate(value)

    def test_boolean_schema_is_not_a_valid_version(self):
        value = {'schema': True, 'id': None, 'previous_id': None, 'baseline': None,
                 'pending': True, 'attempts': 0, 'launch_attempts': 0, 'next_attempt': 0}
        with self.assertRaises(ValueError):
            _validate(value)

    def test_power_loss_after_handoff_before_journal_uses_baseline(self):
        journal, state = Journal('complete'), Store()
        arm_handoff(journal, state, 'b' * 64)
        restart, recover = Mock(return_value=True), Mock()
        self.assertEqual(supervise(journal, state, recover, restart, now=100), 'recovered')
        self.assertEqual(restart.call_args.args[:2], (None, 'b' * 64))
        self.assertTrue(callable(restart.call_args.args[2]))
        recover.assert_not_called()

    def test_new_handoff_cannot_discard_pending_recovery_or_retry_limit(self):
        journal, state = Journal('complete'), Store()
        arm_handoff(journal, state, 'b' * 64)
        state.value.update(attempts=7, launch_attempts=8, next_attempt=2000)
        previous = dict(state.value)
        with self.assertRaisesRegex(RuntimeError, 'Recuperacao'):
            arm_handoff(journal, state, 'c' * 64)
        self.assertEqual(state.value, previous)

    def test_failed_launches_are_limited_but_missing_sessions_do_not_consume_limit(self):
        journal, state = Journal('complete'), Store()
        arm_handoff(journal, state, 'b' * 64)
        def no_session(*args): raise RuntimeError('offline')
        with self.assertRaises(RuntimeError):
            supervise(journal, state, Mock(), no_session, now=100)
        self.assertEqual(state.value['launch_attempts'], 0)
        def fail_after_launch(record, baseline, claim):
            claim()
            return False
        for index in range(8):
            with self.assertRaises(RuntimeError):
                supervise(journal, state, Mock(), fail_after_launch, now=10000 * (index + 1))
        self.assertEqual(state.value['launch_attempts'], 8)
        with self.assertRaisesRegex(RuntimeError, 'Limite seguro'):
            supervise(journal, state, Mock(), fail_after_launch, now=100000)
        self.assertEqual(state.value['launch_attempts'], 8)


if __name__ == '__main__': unittest.main()
