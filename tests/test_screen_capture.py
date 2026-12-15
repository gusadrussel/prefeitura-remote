import json
import time
import unittest
from io import BytesIO
from threading import Event
from unittest.mock import MagicMock, patch

from PIL import Image

from agent.connection import run_websocket_session
from agent.consent import ConsentController
from agent.remote_input import RemoteInputController
from agent.screen_capture import encode_rgb_frame


class ScreenFrameEncodingTests(unittest.TestCase):
    def test_rgb_frame_is_jpeg_downscaled_and_bounded(self):
        image = Image.new("RGB", (640, 360), color=(80, 120, 160))
        rgb = image.tobytes()
        frame, width, height = encode_rgb_frame(
            rgb, 640, 360, max_width=320, max_height=180, max_bytes=100_000
        )
        decoded = Image.open(BytesIO(frame))
        self.assertEqual(frame[:2], b"\xff\xd8")
        self.assertLessEqual(len(frame), 100_000)
        self.assertEqual((width, height), (320, 180))
        self.assertEqual(decoded.size, (320, 180))

    def test_rejects_inconsistent_raw_frame_dimensions(self):
        with self.assertRaises(ValueError):
            encode_rgb_frame(b"rgb", 10, 10)


class FakeScreenCapture:
    def __init__(self, **options):
        self.options = options
        self.close_count = 0
        self.capture_count = 0
        self.screen_size = (1920, 1080)

    def capture_jpeg(self):
        self.capture_count += 1
        return b"\xff\xd8fake-jpeg\xff\xd9", 2, 2

    def close(self):
        self.close_count += 1


class ScreenCaptureLifecycleTests(unittest.TestCase):
    def _fake_websocket(self, messages, on_send=None):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.recv.side_effect = [json_message for json_message in messages]

        def send(message):
            if on_send:
                on_send(json_message(message))

        connection.send.side_effect = send
        return connection

    def _run_session(self, connection, capture_factory, stop_event, remote_input=None, update_handoff=None):
        # Simulate explicit local acceptance, with real consent state validation.
        # Only UI rendering and the transport are replaced; no capture/input backend
        # can be reached before request -> local accept -> server result.
        original_recv = connection.recv
        original_request = ConsentController.request
        def accept_request(controller, request_id, *args):
            with patch("agent.consent.threading.Thread") as thread:
                thread.return_value.is_alive.return_value = False
                result = original_request(controller, request_id, *args)
            controller._emit("accept", request_id)
            return result
        pending = []
        def receive(*args, **kwargs):
            if pending:
                return pending.pop(0)
            raw = original_recv(*args, **kwargs)
            message = json.loads(raw)
            if message["type"] in {"screen.start", "control.start"}:
                mode = "view" if message["type"] == "screen.start" else "control"
                request_id = f"accepted-{mode}-{original_recv.call_count}"
                pending.extend([json.dumps({"type":"session.consent_result", "request_id":request_id,
                                            "approved":True,"reason":"user_accepted"}), raw])
                return json.dumps({"type":"session.consent_request", "request_id":request_id,
                    "technician_name":"Test", "mode":mode,"hostname":"TEST","expires_in":60})
            return raw
        with patch("agent.connection.connect", return_value=connection), \
             patch.object(connection, "recv", side_effect=receive), \
             patch.object(ConsentController, "request", accept_request):
            return run_websocket_session(
                "http://127.0.0.1:8000",
                "agent-1",
                "agent-token",
                300,
                lambda: None,
                stop_event=stop_event,
                screen_capture_factory=capture_factory,
                remote_input_factory=(
                    remote_input if callable(remote_input) else lambda: remote_input
                ) if remote_input is not None else None,
                update_handoff=update_handoff,
            )

    def test_update_waits_for_active_screen_to_stop(self):
        stop_event = Event()
        capture = FakeScreenCapture()
        requested = Event()
        messages = [
            '{"type":"hello_ack","agent_id":"agent-1","heartbeat_interval":1}',
            '{"type":"screen.start","max_fps":2}',
            '{"type":"heartbeat_ack"}',
            '{"type":"screen.stop"}',
            '{"type":"disconnect_ack"}',
        ]
        def on_send(message):
            if message['type'] == 'screen.start_ack' and message['accepted']:
                requested.set()
        connection = self._fake_websocket(messages, on_send)
        def handoff():
            if requested.is_set():
                self.assertEqual(capture.close_count, 1)
                return True
            return False
        result = self._run_session(connection, lambda **kwargs: capture, stop_event,
                                   update_handoff=handoff)
        self.assertTrue(result)
        self.assertTrue(requested.is_set())
        self.assertEqual(capture.close_count, 1)

    def test_capture_starts_only_on_request_and_stop_closes_it(self):
        stop_event = Event()
        capture = FakeScreenCapture()
        messages = [
            '{"type":"hello_ack","agent_id":"agent-1","heartbeat_interval":1}',
            '{"type":"heartbeat_ack"}',
            '{"type":"screen.start","max_fps":2}',
            '{"type":"heartbeat_ack"}',
            '{"type":"screen.stop"}',
            '{"type":"disconnect_ack"}',
        ]

        def on_send(message):
            if message["type"] == "screen.stop_ack":
                stop_event.set()

        connection = self._fake_websocket(messages, on_send)
        factory = MagicMock(return_value=capture)
        self._run_session(connection, factory, stop_event)

        sent = [json.loads(call.args[0]) for call in connection.send.call_args_list]
        self.assertEqual(factory.call_count, 1)
        self.assertGreaterEqual(capture.capture_count, 1)
        self.assertEqual(capture.close_count, 1)
        self.assertIn("screen.frame", [message["type"] for message in sent])
        self.assertEqual(sent[-2]["type"], "screen.stop_ack")
        self.assertEqual(sent[-1]["type"], "disconnect")

    def test_connected_agent_does_not_capture_until_screen_start(self):
        stop_event = Event()
        messages = [
            '{"type":"hello_ack","agent_id":"agent-1","heartbeat_interval":1}',
            '{"type":"heartbeat_ack"}',
            '{"type":"disconnect_ack"}',
        ]
        connection = self._fake_websocket(
            messages,
            lambda message: stop_event.set() if message["type"] == "heartbeat" else None,
        )
        factory = MagicMock()
        self._run_session(connection, factory, stop_event)
        factory.assert_not_called()

    def test_websocket_failure_releases_control_and_closes_capture(self):
        class FakeRemoteInput:
            def __init__(self):
                self.stop_count = 0

            def start(self, width, height):
                pass

            def apply(self, message):
                pass

            def stop(self):
                self.stop_count += 1

        capture = FakeScreenCapture()
        remote_input = FakeRemoteInput()
        messages = [
            '{"type":"hello_ack","agent_id":"agent-1","heartbeat_interval":1}',
            '{"type":"heartbeat_ack"}',
            '{"type":"screen.start","max_fps":1}',
            '{"type":"control.start"}',
            OSError("connection lost"),
        ]
        connection = self._fake_websocket(messages)
        def assert_stopped_before_transport_close(*args):
            self.assertEqual(capture.close_count, 1)
            self.assertEqual(remote_input.stop_count, 1)
            return False
        connection.__exit__.side_effect = assert_stopped_before_transport_close
        with self.assertRaises(RuntimeError):
            self._run_session(connection, MagicMock(return_value=capture), Event(), remote_input)
        self.assertEqual(capture.close_count, 1)
        self.assertEqual(remote_input.stop_count, 1)

    def test_authorization_revocation_command_releases_control_and_capture(self):
        class FakeRemoteInput:
            def __init__(self):
                self.stop_count = 0

            def start(self, width, height):
                pass

            def apply(self, message):
                pass

            def stop(self):
                self.stop_count += 1

        stop_event = Event()
        capture = FakeScreenCapture()
        remote_input = FakeRemoteInput()
        messages = [
            '{"type":"hello_ack","agent_id":"agent-1","heartbeat_interval":1}',
            '{"type":"heartbeat_ack"}',
            '{"type":"screen.start","max_fps":1}',
            '{"type":"control.start"}',
            '{"type":"session.stop","reason":"authorization_revoked"}',
            '{"type":"disconnect_ack"}',
        ]
        connection = self._fake_websocket(messages)
        self._run_session(connection, MagicMock(return_value=capture), stop_event, remote_input)

        sent = [json.loads(call.args[0]) for call in connection.send.call_args_list]
        self.assertEqual(remote_input.stop_count, 1)
        self.assertEqual(capture.close_count, 1)
        self.assertIn("control.stop_ack", [message["type"] for message in sent])
        self.assertEqual(sent[-1]["type"], "disconnect")

    def test_control_stop_does_not_acknowledge_stuck_native_input(self):
        from threading import Event
        from agent.connection_diagnostics import ConnectionFailure

        entered, release = Event(), Event()
        backend = MagicMock()
        backend.moveTo.side_effect = lambda *_: (entered.set(), release.wait())
        controller = RemoteInputController(backend=backend)
        capture = FakeScreenCapture()
        messages = [
            '{"type":"hello_ack","agent_id":"agent-1","heartbeat_interval":1}',
            '{"type":"screen.start","max_fps":1}',
            '{"type":"control.start"}',
            '{"type":"control.stop"}',
        ]
        def on_send(message):
            if message["type"] == "control.start_ack":
                controller.apply({"type":"control.input", "action":"pointer.move", "x":0.5, "y":0.5})
                self.assertTrue(entered.wait(1))
        connection = self._fake_websocket(messages, on_send)
        try:
            with patch("agent.remote_input.STOP_WAIT_SECONDS", 0.05):
                with self.assertRaises(ConnectionFailure):
                    self._run_session(connection, MagicMock(return_value=capture), Event(), controller)
            sent = [json.loads(call.args[0])["type"] for call in connection.send.call_args_list]
            self.assertNotIn("control.stop_ack", sent)
            self.assertNotIn("screen.stop_ack", sent)
            self.assertEqual(capture.close_count, 1)
        finally:
            release.set()
            controller.stop()

    def test_control_runs_alongside_capture_and_stop_releases_backend(self):
        class FakeRemoteInput:
            def __init__(self):
                self.started_with = None
                self.messages = []
                self.stop_count = 0

            def start(self, width, height):
                self.started_with = (width, height)

            def apply(self, message):
                self.messages.append(message)
                time.sleep(0.55)

            def stop(self):
                self.stop_count += 1

        stop_event = Event()
        capture = FakeScreenCapture()
        remote_input = FakeRemoteInput()
        messages = [
            '{"type":"hello_ack","agent_id":"agent-1","heartbeat_interval":1}',
            '{"type":"heartbeat_ack"}',
            '{"type":"screen.start","max_fps":2}',
            '{"type":"heartbeat_ack"}',
            '{"type":"control.start"}',
            '{"type":"control.input","action":"key.down","key":"ctrl"}',
            '{"type":"control.stop"}',
            '{"type":"screen.stop"}',
            '{"type":"disconnect_ack"}',
        ]

        def on_send(message):
            if message["type"] == "screen.stop_ack":
                stop_event.set()

        connection = self._fake_websocket(messages, on_send)
        self._run_session(
            connection,
            MagicMock(return_value=capture),
            stop_event,
            remote_input,
        )

        sent = [json.loads(call.args[0]) for call in connection.send.call_args_list]
        self.assertEqual(remote_input.started_with, (1920, 1080))
        self.assertEqual(remote_input.messages[0]["action"], "key.down")
        self.assertEqual(remote_input.stop_count, 1)
        self.assertGreater(capture.capture_count, 1)
        self.assertEqual(capture.close_count, 1)
        self.assertIn("screen.frame", [message["type"] for message in sent])
        self.assertIn("control.stop_ack", [message["type"] for message in sent])

    def test_missing_platform_input_dependency_is_reported_as_input_unavailable(self):
        stop_event = Event()
        capture = FakeScreenCapture()
        messages = [
            '{"type":"hello_ack","agent_id":"agent-1","heartbeat_interval":1}',
            '{"type":"heartbeat_ack"}',
            '{"type":"screen.start","max_fps":2}',
            '{"type":"control.start"}',
            '{"type":"disconnect_ack"}',
        ]

        def unavailable_input_factory():
            raise ModuleNotFoundError("No module named 'pyautogui'")

        def on_send(message):
            if message["type"] == "control.start_ack":
                stop_event.set()

        connection = self._fake_websocket(messages, on_send)
        with self.assertLogs("prefeitura_remote.agent.control", level="ERROR") as captured_logs:
            self._run_session(
                connection,
                MagicMock(return_value=capture),
                stop_event,
                remote_input=unavailable_input_factory,
            )

        sent = [json.loads(call.args[0]) for call in connection.send.call_args_list]
        start_ack = next(item for item in sent if item["type"] == "control.start_ack")
        self.assertEqual(start_ack, {
            "type": "control.start_ack",
            "accepted": False,
            "reason": "input_unavailable",
        })
        self.assertIn("ModuleNotFoundError", "\n".join(captured_logs.output))
        self.assertNotIn("No module named 'pyautogui'", "\n".join(captured_logs.output))

    def test_slow_os_input_does_not_pause_screen_capture(self):
        input_started = Event()
        input_finished = Event()

        class SlowBackend:
            def keyDown(self, key):
                input_started.set()
                time.sleep(1.5)
                input_finished.set()

            def keyUp(self, key):
                pass

        class TrackingCapture(FakeScreenCapture):
            captures_while_input_busy = 0

            def capture_jpeg(self):
                frame = super().capture_jpeg()
                if input_started.is_set() and not input_finished.is_set():
                    self.captures_while_input_busy += 1
                return frame

        capture = TrackingCapture()
        remote_input = RemoteInputController(backend=SlowBackend())
        connection = self._fake_websocket([])
        responses = iter(
            [
                '{"type":"hello_ack","agent_id":"agent-1","heartbeat_interval":1}',
                '{"type":"heartbeat_ack"}',
                '{"type":"screen.start","max_fps":2}',
                '{"type":"heartbeat_ack"}',
                '{"type":"control.start"}',
                '{"type":"control.input","action":"key.down","key":"ctrl"}',
                None,
                '{"type":"control.stop"}',
                '{"type":"screen.stop"}',
                '{"type":"disconnect_ack"}',
            ]
        )

        def receive(*, timeout=None):
            response = next(responses)
            if response is None:
                time.sleep(0.55)
                raise TimeoutError()
            return response

        connection.recv.side_effect = receive
        stop_event = Event()

        def on_send(message):
            if message["type"] == "screen.stop_ack":
                stop_event.set()

        connection.send.side_effect = lambda message: on_send(json_message(message))
        self._run_session(connection, MagicMock(return_value=capture), stop_event, remote_input)

        sent = [json.loads(call.args[0]) for call in connection.send.call_args_list]
        self.assertGreaterEqual(capture.captures_while_input_busy, 1)
        self.assertGreaterEqual(
            sum(message["type"] == "screen.frame" for message in sent), 2
        )
        self.assertTrue(input_finished.is_set())

    def test_capture_failure_ends_control_and_releases_held_keys(self):
        class FailingCapture(FakeScreenCapture):
            def capture_jpeg(self):
                self.capture_count += 1
                if self.capture_count > 1:
                    raise RuntimeError("capture failed")
                return b"\xff\xd8fake-jpeg\xff\xd9", 2, 2

        class FakeRemoteInput:
            def __init__(self):
                self.stop_count = 0

            def start(self, width, height):
                time.sleep(0.55)

            def apply(self, message):
                pass

            def stop(self):
                self.stop_count += 1

        stop_event = Event()
        capture = FailingCapture()
        remote_input = FakeRemoteInput()
        messages = [
            '{"type":"hello_ack","agent_id":"agent-1","heartbeat_interval":1}',
            '{"type":"heartbeat_ack"}',
            '{"type":"screen.start","max_fps":2}',
            '{"type":"control.start"}',
            TimeoutError(),
            '{"type":"disconnect_ack"}',
        ]

        def on_send(message):
            if message["type"] == "screen.stop_ack":
                stop_event.set()

        connection = self._fake_websocket(messages, on_send)
        self._run_session(
            connection,
            MagicMock(return_value=capture),
            stop_event,
            remote_input,
        )

        sent = [json.loads(call.args[0]) for call in connection.send.call_args_list]
        control_ack = next(item for item in sent if item["type"] == "control.stop_ack")
        self.assertEqual(control_ack["reason"], "capture_failed")
        self.assertEqual(remote_input.stop_count, 1)
        self.assertEqual(capture.close_count, 1)

    def test_capture_initialization_failure_allows_new_explicit_consent_and_retry(self):
        stop = Event()
        controllers = [ConsentController(), ConsentController()]
        capture = FakeScreenCapture()
        factory = MagicMock(side_effect=[RuntimeError("simulated unavailable display"), capture])
        def sent(message):
            if message["type"] == "screen.start_ack":
                if not message["accepted"]:
                    self.assertFalse(controllers[0].is_active("view"))
                else:
                    stop.set()
        connection = self._fake_websocket([
            '{"type":"hello_ack","agent_id":"agent-1","heartbeat_interval":1}',
            '{"type":"screen.start","max_fps":1}',
            '{"type":"screen.start","max_fps":1}',
            '{"type":"disconnect_ack"}',
        ], sent)
        with patch("agent.connection.ConsentController", side_effect=controllers):
            self._run_session(connection, factory, stop)
        self.assertEqual(factory.call_count, 2)
        self.assertEqual(capture.close_count, 1)


def json_message(message):
    return json.loads(message)


if __name__ == "__main__":
    unittest.main()
