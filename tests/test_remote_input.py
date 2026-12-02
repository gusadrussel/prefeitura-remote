import unittest
import time
from threading import Event
from unittest.mock import Mock, patch

from agent.remote_input import RemoteInputController, valid_control_input


class RemoteInputControllerTests(unittest.TestCase):
    def test_stuck_native_call_does_not_block_stop_or_allow_second_controller(self):
        entered, release = Event(), Event()
        backend = Mock()

        def stuck_move(*args):
            entered.set()
            release.wait()

        backend.moveTo.side_effect = stuck_move
        first = RemoteInputController(backend=backend)
        second = RemoteInputController(backend=Mock())
        first.start(100, 100)
        try:
            first.apply({"type": "control.input", "action": "pointer.down", "x": 0.5, "y": 0.5, "button": "left"})
            self.assertTrue(entered.wait(1))
            with patch("agent.remote_input.STOP_WAIT_SECONDS", 0.05):
                started = time.monotonic()
                with self.assertLogs("prefeitura_remote.agent.control", level="ERROR") as logs:
                    first.stop()
                self.assertLess(time.monotonic() - started, 0.5)
            self.assertIn("remote_input_worker_stop_timeout", "\n".join(logs.output))
            with self.assertRaises(RuntimeError):
                second.start(100, 100)
            with self.assertRaises(ValueError):
                first.apply({"type": "control.input", "action": "key.down", "key": "a"})
        finally:
            release.set()
            first.stop()
        backend.mouseDown.assert_not_called()
        second.start(100, 100)
        second.stop()

    def test_backend_failure_does_not_log_exception_message(self):
        backend = Mock()
        backend.moveTo.side_effect = RuntimeError("sensitive-input")
        controller = RemoteInputController(backend=backend)
        controller.start(100, 100)
        with self.assertLogs("prefeitura_remote.agent.control", level="ERROR") as logs:
            controller.apply({"type": "control.input", "action": "pointer.move", "x": 0.5, "y": 0.5})
            controller._worker.join(timeout=2)
        self.assertTrue(controller.failed)
        self.assertEqual(controller.failure_reason, "RuntimeError")
        self.assertNotIn("sensitive-input", "\n".join(logs.output))
        controller.stop()

    def test_revocation_discards_inputs_already_queued_before_execution(self):
        entered, release = Event(), Event()
        authorized = Event()
        authorized.set()
        backend = Mock()
        def key_down(key):
            entered.set()
            release.wait(2)
        backend.keyDown.side_effect = key_down
        controller = RemoteInputController(backend=backend)
        controller.set_authorization_check(authorized.is_set)
        controller.start(100, 100)
        try:
            controller.apply({"type":"control.input","action":"key.down","key":"a"})
            self.assertTrue(entered.wait(1))
            controller.apply({"type":"control.input","action":"key.down","key":"b"})
            authorized.clear()
            release.set()
        finally:
            release.set()
            controller.stop()
        backend.keyDown.assert_called_once_with("a")
        backend.keyUp.assert_called_once_with("a")

    def test_control_input_requires_allowlisted_shape_and_values(self):
        valid = {"type": "control.input", "action": "key.down", "key": "a"}
        self.assertTrue(valid_control_input(valid))
        self.assertFalse(valid_control_input({**valid, "command": "anything"}))
        self.assertFalse(valid_control_input({**valid, "key": "f13"}))
        self.assertFalse(valid_control_input({**valid, "action": []}))
        self.assertFalse(
            valid_control_input(
                {"type": "control.input", "action": "pointer.move", "x": 1.1, "y": 0.5}
            )
        )

    def test_coordinates_map_to_real_screen_edges_and_stop_releases_inputs(self):
        processed = Event()
        backend = Mock()
        backend.keyDown.side_effect = lambda key: processed.set()
        controller = RemoteInputController(backend=backend)
        controller.start(1920, 1080)
        controller.apply(
            {"type": "control.input", "action": "pointer.move", "x": 1, "y": 1}
        )
        controller.apply(
            {
                "type": "control.input",
                "action": "pointer.down",
                "x": 0.5,
                "y": 0.5,
                "button": "right",
            }
        )
        controller.apply({"type": "control.input", "action": "key.down", "key": "ctrl"})
        self.assertTrue(processed.wait(1))
        controller.stop()

        backend.moveTo.assert_any_call(1919, 1079)
        backend.mouseDown.assert_called_once_with(button="right")
        backend.mouseUp.assert_called_once_with(button="right")
        backend.keyUp.assert_called_once_with("ctrl")
        with self.assertRaises(ValueError):
            controller.apply({"type": "control.input", "action": "key.down", "key": "a"})

    def test_real_backend_is_limited_to_windows(self):
        with self.assertRaisesRegex(RuntimeError, "somente no agente Windows"):
            RemoteInputController(platform_name="linux")

    def test_slow_platform_input_does_not_block_caller(self):
        entered = Event()
        release = Event()

        class SlowBackend:
            def moveTo(self, x, y):
                entered.set()
                release.wait(2)

        controller = RemoteInputController(backend=SlowBackend())
        controller.start(1920, 1080)
        started_at = time.monotonic()
        controller.apply(
            {"type": "control.input", "action": "pointer.move", "x": 0.5, "y": 0.5}
        )
        returned_quickly = time.monotonic() - started_at < 0.1
        self.assertTrue(entered.wait(1))
        self.assertFalse(release.is_set())
        release.set()
        controller.stop()
        self.assertTrue(returned_quickly)


if __name__ == "__main__":
    unittest.main()
