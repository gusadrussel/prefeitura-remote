import unittest
from unittest.mock import MagicMock, patch

from agent.update_handoff import ADMIN, MODIFY, READ_WAIT, SYSTEM, UpdateHandoff, validate_event_acl


SID = 'S-1-5-21-1-2-3-1001'


def summary(user_mask=READ_WAIT):
    return {'owner': SYSTEM, 'protected': True,
            'aces': [(SYSTEM, 0x10000000, 0, 0), (ADMIN, 0x001f0003, 0, 0),
                     (SID, user_mask, 0, 0)]}


class HandoffAclTests(unittest.TestCase):
    def test_only_explicit_expected_permissions_are_accepted(self):
        validate_event_acl(summary(), SID)
        validate_event_acl(summary(READ_WAIT | MODIFY), SID, modifiable=True)
        for value in (
            {**summary(), 'owner': SID},
            {**summary(), 'protected': False},
            summary(READ_WAIT | MODIFY),
            {**summary(), 'aces': summary()['aces'] + [('S-1-1-0', READ_WAIT, 0, 0)]},
            {**summary(), 'aces': summary()['aces'][:-1]},
            {**summary(), 'aces': summary()['aces'] + [summary()['aces'][-1]]},
            {**summary(), 'aces': [(SYSTEM, 0x10000000, 0, 0),
                                   (ADMIN, 0x001f0003, 0, 0), (SID, READ_WAIT, 0, 1)]},
        ):
            with self.subTest(value=value), self.assertRaises(PermissionError):
                validate_event_acl(value, SID)


class HandoffStateTests(unittest.TestCase):
    def test_disabled_or_unstaged_update_never_launches(self):
        monitor, boundary = MagicMock(), MagicMock()
        monitor.handoff_ready.side_effect = lambda: (monitor.snapshot.return_value.get('automatic')
                                                       and monitor.snapshot.return_value.get('status') == 'staged')
        handoff = UpdateHandoff(monitor, boundary)
        for state in ({'automatic': False, 'status': 'staged'},
                      {'automatic': True, 'status': 'current'}):
            monitor.snapshot.return_value = state
            self.assertFalse(handoff.poll())
        boundary.accept_if_ready.assert_not_called()
        boundary.launch.assert_not_called()

    def test_requires_committed_acknowledgement_and_retries_launch(self):
        monitor, boundary = MagicMock(), MagicMock()
        monitor.snapshot.return_value = {'automatic': True, 'status': 'staged'}
        monitor.handoff_ready.return_value = True
        boundary.accept_if_ready.side_effect = [False, False, True]
        handoff = UpdateHandoff(monitor, boundary)
        with patch('agent.update_handoff.time.monotonic', side_effect=[100, 101]):
            self.assertFalse(handoff.poll())
            handoff._worker.join(timeout=2)
            self.assertFalse(handoff.poll())
            self.assertTrue(handoff.poll())
        boundary.launch.assert_called_once()
        self.assertTrue(handoff.committed.is_set())

    def test_untrusted_or_unavailable_event_never_commits(self):
        monitor, boundary = MagicMock(), MagicMock()
        monitor.snapshot.return_value = {'automatic': True, 'status': 'staged'}
        monitor.handoff_ready.return_value = True
        boundary.accept_if_ready.side_effect = PermissionError('bad acl')
        handoff = UpdateHandoff(monitor, boundary)
        self.assertFalse(handoff.poll())
        handoff._worker.join(timeout=2)
        self.assertFalse(handoff.committed.is_set())


if __name__ == '__main__':
    unittest.main()
