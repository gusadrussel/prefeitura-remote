import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import select
from starlette.websockets import WebSocketDisconnect

from agent.connection_diagnostics import ConnectionFailure
from agent.update_health import check_managed_channel
from server.config import Settings
from server.database.models import Computer
from server.main import create_app
from server.provision_agent import provision_agent
from tests.test_managed_distribution import SID, profile


class FakeSocket:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.sent = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def send(self, raw):
        self.sent.append(json.loads(raw))

    def recv(self, timeout):
        return json.dumps(next(self.replies))


class UpdateHealthTests(unittest.TestCase):
    def setUp(self):
        self.record = profile()
        self.security = SimpleNamespace(context=lambda: {'sid': SID, 'elevated': False, 'session': 1})

    def test_success_requires_hello_heartbeat_and_disconnect_ack(self):
        socket = FakeSocket([{'type': 'hello_ack', 'agent_id': self.record['agent_id']},
                             {'type': 'heartbeat_ack'}, {'type': 'disconnect_ack'}])
        calls = []
        def connector(url, **kwargs):
            calls.append((url, kwargs))
            return socket
        with patch('agent.update_health.verify_install', return_value=self.record):
            self.assertTrue(check_managed_channel(security=self.security, connector=connector))
        self.assertEqual([message['type'] for message in socket.sent], ['hello', 'heartbeat', 'disconnect'])
        self.assertTrue(calls[0][0].startswith('wss://'))
        self.assertEqual(calls[0][1]['additional_headers']['Authorization'], 'Bearer ' + self.record['credential'])

    def test_unexpected_commands_are_never_accepted_or_acknowledged(self):
        for replies in ([{'type': 'hello_ack', 'agent_id': self.record['agent_id']},
                         {'type': 'session.consent_request'}],
                        [{'type': 'hello_ack', 'agent_id': self.record['agent_id']},
                         {'type': 'heartbeat_ack'}, {'type': 'session.stop'}]):
            socket = FakeSocket(replies)
            with self.subTest(replies=replies), patch('agent.update_health.verify_install', return_value=self.record):
                with self.assertRaises(ConnectionFailure):
                    check_managed_channel(security=self.security, connector=lambda *a, **k: socket)
            self.assertTrue(all(message['type'] not in {'session.consent_response', 'screen.start_ack'}
                                for message in socket.sent))

    def test_requires_correct_interactive_user_and_https_before_connecting(self):
        for context, changes in (({'sid': SID, 'elevated': True, 'session': 1}, {}),
                                 ({'sid': SID, 'elevated': False, 'session': 0}, {}),
                                 ({'sid': 'another', 'elevated': False, 'session': 1}, {}),
                                 ({'sid': SID, 'elevated': False, 'session': 1}, {'server_url': 'http://localhost'})):
            with self.subTest(context=context, changes=changes), \
                 patch('agent.update_health.verify_install', return_value=dict(self.record, **changes)):
                security = SimpleNamespace(context=lambda: context)
                with self.assertRaises((PermissionError, ValueError)):
                    check_managed_channel(security=security,
                                          connector=lambda *a, **k: self.fail('unexpected connection'))


class TestClientSocket:
    def __init__(self, client, target, headers):
        self.context = client.websocket_connect(target, headers=headers)

    def __enter__(self):
        self.socket = self.context.__enter__()
        return self

    def __exit__(self, *args):
        return self.context.__exit__(*args)

    def send(self, raw):
        self.socket.send_text(raw)

    def recv(self, timeout):
        return self.socket.receive_text()


class UpdateHealthServerIntegrationTests(unittest.TestCase):
    def test_probe_talks_to_actual_server_and_requires_authorization(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path = (Path(temporary.name) / 'test.db').as_posix()
        app = create_app(Settings(database_url=f'sqlite:///{path}', agent_token='', dashboard_token=''))
        self.addCleanup(app.state.engine.dispose)
        record = profile()
        with app.state.session_factory() as session:
            row, credential = provision_agent(session, record['agent_id'])
            row.authorization_status = 'authorized'
            session.commit()
        record['credential'] = credential
        security = SimpleNamespace(context=lambda: {'sid': SID, 'elevated': False, 'session': 1})
        with TestClient(app, client=('127.0.0.1', 50000)) as client, \
             patch('agent.update_health.verify_install', return_value=record):
            connector = lambda target, **options: TestClientSocket(client, target, options['additional_headers'])
            self.assertTrue(check_managed_channel(security=security, connector=connector))
            with app.state.session_factory() as session:
                row = session.scalar(select(Computer).where(Computer.agent_id == record['agent_id']))
                row.agent_credential_revoked = True
                session.commit()
            with self.assertRaises(WebSocketDisconnect):
                check_managed_channel(security=security, connector=connector)


if __name__ == '__main__':
    unittest.main()
