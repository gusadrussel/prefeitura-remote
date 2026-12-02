import logging
import unittest
from unittest.mock import Mock, patch

from agent.client_app import ClientApp, _report_callback_exception, _session_label


class ClientDiagnosticsTests(unittest.TestCase):
    def test_unconfirmed_stop_warning_takes_precedence_over_pending_request(self):
        self.assertEqual(_session_label("Compartilhamento inativo", True, True),
                         "Encerramento do controle não confirmado")
        self.assertEqual(_session_label("Compartilhamento inativo", True, False),
                         "Solicitação de acesso pendente")

    def test_callback_log_excludes_exception_and_cause_messages(self):
        try:
            try:
                raise ValueError("sensitive-cause")
            except ValueError as cause:
                raise RuntimeError("sensitive-callback") from cause
        except RuntimeError as error:
            with self.assertLogs("prefeitura_remote.diagnostics", level="ERROR") as logs:
                _report_callback_exception(type(error), error, error.__traceback__)
        output = "\n".join(logs.output)
        self.assertIn("RuntimeError", output)
        self.assertIn("ValueError", output)
        self.assertNotIn("sensitive-callback", output)
        self.assertNotIn("sensitive-cause", output)

    def test_failed_window_marks_closed_without_logging_exception_message(self):
        app = ClientApp()
        with patch.object(app, "_run_window", side_effect=RuntimeError("sensitive-window")):
            with self.assertLogs("prefeitura_remote.diagnostics", level="ERROR") as logs:
                app._run({})
        self.assertTrue(app.closed.is_set())
        self.assertTrue(app._started.is_set())
        self.assertNotIn("sensitive-window", "\n".join(logs.output))

    def test_tray_falls_back_to_original_proc_without_logging_exception_message(self):
        from agent.windows_tray import WindowsTray, _NotifyIcon

        tray = WindowsTray.__new__(WindowsTray)
        tray.logger = logging.getLogger("prefeitura_remote.diagnostics")
        tray.taskbar_created = 123
        tray.data = _NotifyIcon()
        tray.notify = Mock(side_effect=OSError("sensitive-tray"))
        tray.original_proc = 42
        tray.call_proc = Mock(return_value=99)
        with self.assertLogs("prefeitura_remote.diagnostics", level="ERROR") as logs:
            self.assertEqual(tray._window_message(1, 123, 0, 0), 99)
        self.assertNotIn("sensitive-tray", "\n".join(logs.output))
        tray.call_proc.assert_called_once_with(42, 1, 123, 0, 0)
