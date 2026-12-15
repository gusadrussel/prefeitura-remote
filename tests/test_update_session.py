"""Simulation of the Win32 boundary; these tests do not validate real UAC."""
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from agent.update_session import InteractiveSession, _Process, _Session


class UpdateSessionTests(unittest.TestCase):
    def setUp(self):
        self.wts, self.env = MagicMock(), MagicMock()
        self.security = SimpleNamespace(a=MagicMock(), k=MagicMock())
        self.security.checked = lambda value: value if value else self.fail('Win32 call failed')
        with patch('agent.update_session.C.WinDLL', side_effect=[self.wts, self.env]):
            self.session = InteractiveSession(self.security, 'user-sid', Path('C:/Program Files/Vyntra.exe'))

    def _sessions(self, entries, details):
        array = (_Session * len(entries))(*[_Session(number, None, state) for number, state in entries])
        def enumerate_sessions(server, reserved, version, output, count):
            ctypes.cast(output, ctypes.POINTER(ctypes.POINTER(_Session)))[0] = ctypes.cast(array, ctypes.POINTER(_Session))
            ctypes.cast(count, ctypes.POINTER(wintypes.DWORD))[0] = len(entries)
            return True
        self.wts.WTSEnumerateSessionsW.side_effect = enumerate_sessions
        def query(number, token):
            ctypes.cast(token, ctypes.POINTER(wintypes.HANDLE))[0] = number + 100
            return True
        self.wts.WTSQueryUserToken.side_effect = query
        self.security.token_sid = lambda token: details[token.value]['sid']
        def info(token, kind, result, length, used):
            item = details[token.value]
            value = item[{8: 'type', 12: 'session', 20: 'elevated', 19: 'linked'}[kind]]
            target = wintypes.HANDLE if kind == 19 else wintypes.DWORD
            ctypes.cast(result, ctypes.POINTER(target))[0] = value
            return True
        self.security.a.GetTokenInformation.side_effect = info
        return array  # keep native backing storage alive

    def test_selects_only_authorized_active_session(self):
        array = self._sessions([(1, 0), (2, 0), (3, 1)], {
            101: {'sid': 'other'},
            102: {'sid': 'user-sid', 'type': 1, 'session': 2, 'elevated': 0},
        })
        with self.session._user_token() as token:
            self.assertEqual(token.value, 102)
        self.assertEqual(self.security.k.CloseHandle.call_count, 2)

    def test_rejects_multiple_sessions_of_same_user(self):
        array = self._sessions([(1, 0), (2, 0)], {
            101: {'sid': 'user-sid', 'type': 1, 'session': 1, 'elevated': 0},
            102: {'sid': 'user-sid', 'type': 1, 'session': 2, 'elevated': 0},
        })
        with self.assertRaises(RuntimeError), self.session._user_token():
            self.fail('ambiguous session accepted')

    def test_uac_linked_impersonation_token_is_duplicated_and_rechecked(self):
        array = self._sessions([(1, 0)], {
            101: {'sid': 'user-sid', 'session': 1, 'elevated': 1, 'linked': 201},
            201: {'sid': 'user-sid', 'type': 2},
            202: {'sid': 'user-sid', 'type': 1, 'session': 1, 'elevated': 0},
        })
        def duplicate(token, rights, attrs, level, kind, result):
            ctypes.cast(result, ctypes.POINTER(wintypes.HANDLE))[0] = 202
            return True
        self.security.a.DuplicateTokenEx.side_effect = duplicate
        with self.session._user_token() as token:
            self.assertEqual(token.value, 202)
        self.security.a.DuplicateTokenEx.assert_called_once()

    def test_launch_uses_fixed_executable_and_limits_probe_time(self):
        @contextmanager
        def token():
            yield wintypes.HANDLE(102)
        self.session._user_token = token
        def create(user, exe, command, *args):
            self.assertEqual(exe, str(self.session.executable))
            self.assertIn('--update-health-probe', command.value)
            result = ctypes.cast(args[-1], ctypes.POINTER(_Process)).contents
            result.process, result.thread = 10, 11
            return True
        self.security.a.CreateProcessAsUserW.side_effect = create
        self.security.k.WaitForSingleObject.return_value = 258
        self.assertFalse(self.session.probe())
        self.security.k.TerminateProcess.assert_called_once()
        with self.assertRaises(ValueError):
            self.session._launch('--arbitrary-argument', wait=False)


if __name__ == '__main__':
    unittest.main()
