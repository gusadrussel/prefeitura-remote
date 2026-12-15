"""Session identity contracts; these tests simulate Windows/UAC boundaries."""
import json
import ctypes
from ctypes import wintypes
from contextlib import contextmanager
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from agent.activation import activate_install
from agent.windows_security import WindowsSecurity


USER = 'S-1-5-21-1-2-3-1001'
OTHER_ADMIN = 'S-1-5-21-1-2-3-1002'


class ActivationUacTests(unittest.TestCase):
    def test_other_administrator_credentials_do_not_change_managed_user(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'profile'
            security = Mock()
            security.context.return_value = {'sid': OTHER_ADMIN, 'elevated': True, 'session': 4}
            security.running.return_value = False
            security.root.return_value = root
            security.interactive_user_sid.return_value = USER
            with patch('agent.activation.redeem_code', return_value='x' * 40), \
                    patch('agent.activation.verify_install'):
                self.assertTrue(activate_install('https://example.invalid', lambda: 'a' * 32, security))
            security.interactive_user_sid.assert_called_once_with(4)
            security.require_user_sid.assert_called_once_with(USER)
            security.create_directory.assert_called_once_with(root, USER)
            args = security.write_profile.call_args.args
            self.assertEqual(json.loads(args[1])['authorized_sid'], USER)
            self.assertEqual(args[2], USER)
            self.assertNotEqual(json.loads(args[1])['authorized_sid'], OTHER_ADMIN)

    def test_failed_session_identity_does_not_redeem_or_write(self):
        with tempfile.TemporaryDirectory() as temporary:
            security = Mock()
            security.context.return_value = {'sid': OTHER_ADMIN, 'elevated': True, 'session': 4}
            security.running.return_value = False
            security.root.return_value = Path(temporary) / 'profile'
            security.interactive_user_sid.side_effect = PermissionError('sessão diferente')
            ask_code = Mock(return_value='a' * 32)
            with patch('agent.activation.redeem_code') as redeem:
                with self.assertRaises(PermissionError):
                    activate_install('https://example.invalid', ask_code, security)
            ask_code.assert_not_called()
            redeem.assert_not_called()
            security.write_profile.assert_not_called()

    def test_native_boundary_rejects_shell_in_another_session(self):
        security = object.__new__(WindowsSecurity)
        security.user, security.k = Mock(), Mock()
        security.checked = lambda value: value
        security.user.GetShellWindow.return_value = 10
        security.k.OpenProcess.return_value = 20

        def shell_pid(window, pointer):
            ctypes.cast(pointer, ctypes.POINTER(wintypes.DWORD))[0] = 123
            return 1

        def shell_session(pid, pointer):
            ctypes.cast(pointer, ctypes.POINTER(wintypes.DWORD))[0] = 7
            return 1

        security.user.GetWindowThreadProcessId.side_effect = shell_pid
        security.k.ProcessIdToSessionId.side_effect = shell_session
        security.process_token = Mock()
        with self.assertRaises(PermissionError):
            security.interactive_user_sid(4)
        security.process_token.assert_not_called()
        security.k.CloseHandle.assert_called_once_with(20)

    def test_native_boundary_reads_shell_identity_in_original_session(self):
        security = object.__new__(WindowsSecurity)
        security.user, security.k = Mock(), Mock()
        security.checked = lambda value: value
        security.user.GetShellWindow.return_value = 10
        security.k.OpenProcess.return_value = 20

        def shell_pid(window, pointer):
            ctypes.cast(pointer, ctypes.POINTER(wintypes.DWORD))[0] = 123
            return 1

        def shell_session(pid, pointer):
            ctypes.cast(pointer, ctypes.POINTER(wintypes.DWORD))[0] = 4
            return 1

        @contextmanager
        def token(process):
            self.assertEqual(process, 20)
            yield 30

        security.user.GetWindowThreadProcessId.side_effect = shell_pid
        security.k.ProcessIdToSessionId.side_effect = shell_session
        security.process_token = token
        security.token_sid = Mock(return_value=USER)
        self.assertEqual(security.interactive_user_sid(4), USER)
        security.token_sid.assert_called_once_with(30)
        security.k.CloseHandle.assert_called_once_with(20)


if __name__ == '__main__':
    unittest.main()
