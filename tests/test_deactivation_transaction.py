import tempfile
import threading
import unittest
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from server.database.models import Computer
from server.database.session import create_database
from server.provision_agent import provision_agent
from server.routes.agent_deactivation import deactivation_router
from server.services.agent_credentials import hash_agent_credential
from server.services.rate_limits import InMemoryRateLimiter


class DeactivationTransactionTests(unittest.TestCase):
    def test_cleanup_failure_does_not_commit_credential_revocation(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        engine, factory = create_database('sqlite:///' + temporary.name.replace('\\', '/') + '/db.sqlite')
        self.addCleanup(engine.dispose)
        agent_id = '21345678-1234-4234-8234-123456789abc'
        with factory() as session:
            _, credential = provision_agent(session, agent_id)
        def fail(*args):
            raise RuntimeError('Falha simulada de limpeza')
        app = FastAPI()
        app.state.settings = SimpleNamespace(auth_failures_per_window=10, rate_limit_window_seconds=60)
        app.state.session_factory = factory
        app.state.rate_limiter = InMemoryRateLimiter()
        app.state.remote_consent = SimpleNamespace(cancel_for_computer=fail)
        app.include_router(deactivation_router)
        with TestClient(app, raise_server_exceptions=False) as client:
            response = client.post('/api/v1/agents/deactivate', headers={
                'Authorization': 'Bearer ' + credential, 'X-Prefeitura-Agent-Id': agent_id})
        self.assertEqual(response.status_code, 500)
        with factory() as session:
            row = session.scalar(select(Computer).where(Computer.agent_id == agent_id))
            self.assertFalse(row.agent_credential_revoked)

    def test_rotation_waits_until_cleanup_then_commits_new_credential(self):
        with tempfile.TemporaryDirectory() as directory:
            engine, factory = create_database('sqlite:///' + directory.replace('\\', '/') + '/db.sqlite')
            self.addCleanup(engine.dispose)
            agent_id = '11345678-1234-4234-8234-123456789abc'
            with factory() as session:
                _, old = provision_agent(session, agent_id)
            replacement = 'r' * 40
            entered, finished = threading.Event(), threading.Event()
            failures = []
            worker_holder = []

            def rotate():
                try:
                    with factory() as session:
                        entered.set()
                        session.execute(update(Computer).where(Computer.agent_id == agent_id).values(
                            agent_credential_hash=hash_agent_credential(replacement),
                            agent_credential_revoked=False))
                        session.commit()
                except Exception as error:
                    failures.append(error)
                finally:
                    finished.set()

            def cleanup(*args):
                worker = threading.Thread(target=rotate)
                worker_holder.append(worker)
                worker.start()
                self.assertTrue(entered.wait(2), 'Rotação não iniciou')
                self.assertFalse(finished.wait(0.25), 'Rotação avançou antes do término da limpeza')

            app = FastAPI()
            app.state.settings = SimpleNamespace(auth_failures_per_window=10, rate_limit_window_seconds=60)
            app.state.session_factory = factory
            app.state.rate_limiter = InMemoryRateLimiter()
            app.state.remote_consent = SimpleNamespace(cancel_for_computer=cleanup)
            app.state.screen_streams = SimpleNamespace(agent_disconnected=lambda *_: None)
            app.state.agent_connections = SimpleNamespace(send_urgent=lambda *_: None)
            app.include_router(deactivation_router)
            with TestClient(app) as client:
                response = client.post('/api/v1/agents/deactivate', headers={
                    'Authorization': 'Bearer ' + old, 'X-Prefeitura-Agent-Id': agent_id})
            self.assertEqual(response.status_code, 200)
            self.assertTrue(finished.wait(5), 'Rotação não concluiu após commit')
            worker_holder[0].join()
            self.assertFalse(failures)
            with factory() as session:
                row = session.scalar(select(Computer).where(Computer.agent_id == agent_id))
                self.assertFalse(row.agent_credential_revoked)
                self.assertEqual(row.agent_credential_hash, hash_agent_credential(replacement))
            engine.dispose()


if __name__ == '__main__':
    unittest.main()
