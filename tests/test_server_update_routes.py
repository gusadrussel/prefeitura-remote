"""Exercise the new routes through the real FastAPI application factory."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select

from server.config import Settings
from server.database.models import Computer
from server.main import create_app
from server.provision_agent import provision_agent


class ServerUpdateRoutesTests(unittest.TestCase):
    def test_published_artifacts_and_agent_revocation_on_real_app(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        release = root / 'updates' / 'windows-x64' / 'stable'
        (release / 'packages').mkdir(parents=True)
        payload = b'staged update bytes'
        digest = hashlib.sha256(payload).hexdigest()
        manifest = b'{"signed":{},"signature":"not-validated-by-server"}'
        (release / 'manifest.json').write_bytes(manifest)
        (release / 'packages' / digest).write_bytes(payload)
        settings = Settings(database_url=f"sqlite:///{(root / 'test.db').as_posix()}",
                            agent_token='', dashboard_token='', update_repository=str(root / 'updates'))
        app = create_app(settings)
        self.addCleanup(app.state.engine.dispose)
        identifier = '31345678-1234-4234-8234-123456789abc'
        with app.state.session_factory() as session:
            _, credential = provision_agent(session, identifier)
        with TestClient(app) as client:
            response = client.get('/api/v1/updates/windows-x64/stable/manifest')
            self.assertEqual((response.status_code, response.content), (200, manifest))
            response = client.get('/api/v1/updates/windows-x64/stable/package/' + digest)
            self.assertEqual((response.status_code, response.content), (200, payload))
            self.assertEqual(client.post('/api/v1/agents/deactivate').status_code, 401)
            headers = {'Authorization': 'Bearer ' + credential, 'X-Prefeitura-Agent-Id': identifier}
            response = client.post('/api/v1/agents/deactivate', headers=headers)
            self.assertEqual(response.json(), {'agent_id': identifier, 'status': 'revoked'})
            self.assertEqual(response.status_code, 200)
            with app.state.session_factory() as session:
                row = session.scalar(select(Computer).where(Computer.agent_id == identifier))
                self.assertTrue(row.agent_credential_revoked)


if __name__ == '__main__':
    unittest.main()
