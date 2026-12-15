import json
import threading
import unittest
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

from agent.connection import (
    derive_channel_credential,
    run_websocket_session,
    validate_heartbeat_ack,
    validate_hello_ack,
    websocket_url,
)
from server.routes.websocket import (
    derive_agent_channel_credential,
    heartbeat_ack_message,
    hello_ack_message,
)


class AgentWebSocketClientTests(unittest.TestCase):
    def test_update_handoff_waits_until_consent_is_no_longer_active_or_pending(self):
        for busy_controller, busy_method in ((0, "is_pending"), (1, "is_pending"),
                                               (0, "is_active"), (1, "is_active")):
            with self.subTest(controller=busy_controller, state=busy_method):
                fake = MagicMock()
                fake.__enter__.return_value = fake
                fake.recv.side_effect = [
                    json.dumps({"type": "hello_ack", "agent_id": "agent-1", "heartbeat_interval": 30}),
                    TimeoutError(), json.dumps({"type": "disconnect_ack"}),
                ]
                controllers = [MagicMock(), MagicMock()]
                for controller in controllers:
                    controller.is_pending.return_value = False
                    controller.is_active.return_value = False
                    controller.poll.return_value = None
                getattr(controllers[busy_controller], busy_method).side_effect = [True, False]
                handoff = MagicMock(return_value=True)
                with patch("agent.connection.connect", return_value=fake), \
                     patch("agent.connection.ConsentController", side_effect=controllers):
                    result = run_websocket_session("https://central.example.gov", "agent-1", "test", 300,
                                                   lambda: None, update_handoff=handoff)
                self.assertTrue(result)
                handoff.assert_called_once_with()
                # The first receive after hello was reached before the handoff.
                self.assertEqual(fake.recv.call_count, 3)

    def test_declined_update_handoff_keeps_agent_online(self):
        fake = MagicMock()
        fake.__enter__.return_value = fake
        stop = threading.Event()
        def receive(*args, **kwargs):
            if fake.recv.call_count == 1:
                return json.dumps({"type": "hello_ack", "agent_id": "agent-1", "heartbeat_interval": 30})
            if fake.recv.call_count == 2:
                stop.set()
                raise TimeoutError()
            return json.dumps({"type": "disconnect_ack"})
        fake.recv.side_effect = receive
        handoff = MagicMock(return_value=False)
        with patch("agent.connection.connect", return_value=fake):
            result = run_websocket_session("https://central.example.gov", "agent-1", "test", 300,
                                           lambda: None, stop_event=stop, update_handoff=handoff)
        self.assertFalse(result)
        handoff.assert_called_once_with()

    def test_committed_handoff_survives_network_failure_during_disconnect(self):
        fake = MagicMock()
        fake.__enter__.return_value = fake
        fake.recv.return_value = json.dumps(
            {"type": "hello_ack", "agent_id": "agent-1", "heartbeat_interval": 30}
        )

        def send(message):
            if json.loads(message)["type"] == "disconnect":
                raise OSError("connection lost after handoff")

        fake.send.side_effect = send
        with patch("agent.connection.connect", return_value=fake):
            result = run_websocket_session(
                "https://central.example.gov", "agent-1", "test", 300,
                lambda: None, update_handoff=lambda: True,
            )
        self.assertTrue(result)
        fake.__exit__.assert_called_once()

    def test_chat_round_trip_keeps_websocket_open_for_consent(self):
        stop = threading.Event()
        client = MagicMock()
        client.end_session = threading.Event()
        client.next_chat.side_effect = ["Resposta do cliente", None, None, None]
        fake = MagicMock()
        fake.__enter__.return_value = fake
        request = {"type": "session.consent_request", "request_id": "request-1",
                   "technician_name": "TI", "mode": "view", "hostname": "TEST", "expires_in": 30}
        fake.recv.side_effect = list(map(json.dumps, [
            hello_ack_message("agent-1", datetime.now(UTC), 30),
            {"type": "chat.message", "message_id": 1, "sender": "technician", "message": "Mensagem da TI"},
            request, {"type": "disconnect_ack"},
        ]))
        with patch("agent.connection.connect", return_value=fake), patch("agent.connection.ConsentController") as controller:
            consent = controller.return_value
            consent.poll.return_value = None
            consent.request.side_effect = lambda *args: stop.set() or True
            run_websocket_session("https://central.example.gov", "agent-1", "test", 300,
                                  lambda: None, stop_event=stop, client_app=client)
        client.receive_chat.assert_called_once_with("Mensagem da TI")
        consent.request.assert_called_once_with("request-1", "TI", "view", "TEST", 30)
        sent = [json.loads(call.args[0]) for call in fake.send.call_args_list]
        self.assertIn({"type": "chat.message", "message_id": 0, "sender": "client",
                       "message": "Resposta do cliente"}, sent)
        self.assertEqual(sent[-1]["type"], "disconnect")

    def test_channel_credential_is_agent_specific_and_matches_server(self):
        first = derive_channel_credential("agent-1", "shared-agent-secret")
        second = derive_channel_credential("agent-2", "shared-agent-secret")
        self.assertEqual(first, derive_agent_channel_credential("agent-1", "shared-agent-secret"))
        self.assertNotEqual(first, second)

    def test_server_hello_and_heartbeat_ack_payloads_pass_client_validation(self):
        hello_ack = hello_ack_message("agent-1", datetime.now(UTC), 30)
        heartbeat_ack = heartbeat_ack_message()
        self.assertEqual(hello_ack["type"], "hello_ack")
        self.assertEqual(heartbeat_ack["type"], "heartbeat_ack")
        validate_hello_ack(hello_ack, "agent-1")
        validate_heartbeat_ack(heartbeat_ack)
        self.assertIn("timestamp", heartbeat_ack)

    def test_agent_rejects_non_heartbeat_message_as_ack(self):
        with self.assertRaisesRegex(RuntimeError, "Resposta heartbeat_ack inválida"):
            validate_heartbeat_ack({"type": "screen.start"})

    def test_http_loopback_and_https_map_to_ws_and_wss(self):
        self.assertEqual(
            websocket_url("http://127.0.0.1:8000", "agent-1"),
            "ws://127.0.0.1:8000/ws/agents/agent-1",
        )
        self.assertEqual(
            websocket_url("https://central.example.gov/base", "agent-1"),
            "wss://central.example.gov/base/ws/agents/agent-1",
        )
        self.assertEqual(
            websocket_url("http://127.0.0.2:8000", "agent-1"),
            "ws://127.0.0.2:8000/ws/agents/agent-1",
        )
        with self.assertRaises(ValueError):
            websocket_url("http://central.example.gov", "agent-1")

    def test_client_authenticates_sends_hello_heartbeat_and_disconnect(self):
        stop_event = threading.Event()
        fake_connection = MagicMock()
        fake_connection.__enter__.return_value = fake_connection
        fake_connection.recv.side_effect = [
            json.dumps({"type": "hello_ack", "agent_id": "agent-1", "heartbeat_interval": 1}),
            json.dumps(heartbeat_ack_message()),
            json.dumps({"type": "disconnect_ack"}),
        ]

        def record_message(message):
            parsed = json.loads(message)
            if parsed["type"] == "heartbeat":
                stop_event.set()

        fake_connection.send.side_effect = record_message
        with patch("agent.connection.connect", return_value=fake_connection) as connect:
            run_websocket_session(
                "http://localhost:8000",
                "agent-1",
                "agent-token",
                300,
                lambda: None,
                stop_event=stop_event,
            )

        self.assertEqual(connect.call_args.args[0], "ws://localhost:8000/ws/agents/agent-1")
        self.assertEqual(
            connect.call_args.kwargs["additional_headers"],
            {
                "Authorization": "Bearer "
                + derive_channel_credential("agent-1", "agent-token")
            },
        )
        sent_messages = [json.loads(call.args[0])["type"] for call in fake_connection.send.call_args_list]
        self.assertEqual(sent_messages, ["hello", "heartbeat", "disconnect"])

    def test_client_sends_individual_credential_without_global_hmac_derivation(self):
        stop_event = threading.Event()
        fake_connection = MagicMock()
        fake_connection.__enter__.return_value = fake_connection
        fake_connection.recv.side_effect = [
            json.dumps({"type": "hello_ack", "agent_id": "agent-1", "heartbeat_interval": 1}),
            json.dumps({"type": "heartbeat_ack"}),
            json.dumps({"type": "disconnect_ack"}),
        ]

        def record_message(message):
            if json.loads(message)["type"] == "heartbeat":
                stop_event.set()

        fake_connection.send.side_effect = record_message
        individual_credential = "per-agent-random-secret-value"
        with patch("agent.connection.connect", return_value=fake_connection) as connect:
            run_websocket_session(
                "https://central.example.gov",
                "agent-1",
                individual_credential,
                300,
                lambda: None,
                stop_event=stop_event,
                individual_credential=True,
            )

        self.assertEqual(
            connect.call_args.kwargs["additional_headers"]["Authorization"],
            f"Bearer {individual_credential}",
        )


if __name__ == "__main__":
    unittest.main()
