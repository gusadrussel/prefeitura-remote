import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from server.config import Settings
from server.main import create_app
from server.provision_agent import provision_agent


class DeactivationRateLimitTests(unittest.TestCase):
    def test_failures_are_limited_but_valid_shared_peer_requests_remain_available(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        db = (Path(temporary.name) / 'database.sqlite').as_posix()
        settings = Settings(database_url=f'sqlite:///{db}', agent_token='', dashboard_token='',
                            auth_failures_per_window=1, rate_limit_window_seconds=60)
        app = create_app(settings)
        self.addCleanup(app.state.engine.dispose)
        agents = []
        with app.state.session_factory() as session:
            for identifier in ('41345678-1234-4234-8234-123456789abc',
                               '51345678-1234-4234-8234-123456789abc'):
                _, credential = provision_agent(session, identifier)
                agents.append({'Authorization': 'Bearer ' + credential,
                               'X-Prefeitura-Agent-Id': identifier})
        with TestClient(app) as client:
            self.assertEqual(client.post('/api/v1/agents/deactivate').status_code, 401)
            limited = client.post('/api/v1/agents/deactivate')
            self.assertEqual(limited.status_code, 429)
            self.assertEqual(limited.headers['retry-after'], '60')
            for headers in agents:
                self.assertEqual(client.post('/api/v1/agents/deactivate', headers=headers).status_code, 200)
            self.assertEqual(client.post('/api/v1/agents/deactivate').status_code, 401)


if __name__ == '__main__':
    unittest.main()
