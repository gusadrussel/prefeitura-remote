"""Optional PostgreSQL migration test; requires a disposable localhost database."""

import os
import unittest
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError

from server.config import Settings
from server.database.models import Computer
from server.database.session import create_database
from server.main import create_app
from server.provision_agent import issue_activation_code


class PostgresSingleWorkspaceTests(unittest.TestCase):
    @unittest.skipUnless(os.getenv("VYNTRA_TEST_WORKSPACE_PG_URL"), "PostgreSQL isolado não configurado")
    def test_legacy_migration_activation_and_single_workspace_constraint(self):
        url = os.environ["VYNTRA_TEST_WORKSPACE_PG_URL"]
        parsed = make_url(url)
        if parsed.drivername != "postgresql+psycopg" or parsed.host != "127.0.0.1" or parsed.database != "vyntra_workspace_test":
            self.fail("O ensaio exige banco descartável vyntra_workspace_test no localhost")
        engine = create_engine(url, hide_parameters=True)
        try:
            with engine.begin() as connection:
                if inspect(connection).get_table_names():
                    self.fail("O banco de teste precisa estar vazio")
                connection.execute(text("""CREATE TABLE computers (
                    id SERIAL PRIMARY KEY, agent_id VARCHAR(36) NOT NULL UNIQUE,
                    hostname VARCHAR(255) NOT NULL, logged_user VARCHAR(255),
                    os_name VARCHAR(100), os_version TEXT, agent_version VARCHAR(50),
                    last_seen TIMESTAMPTZ NOT NULL, inventory JSON NOT NULL
                )"""))
                connection.execute(text("""INSERT INTO computers
                    (agent_id, hostname, last_seen, inventory)
                    VALUES (:id, 'SYNTHETIC', now(), '{}')"""), {"id": str(uuid4())})
                connection.execute(text("CREATE TABLE activation_codes (digest VARCHAR(64) PRIMARY KEY, expires_at TIMESTAMPTZ NOT NULL)"))
        finally:
            engine.dispose()
        engine, sessions = create_database(url)
        try:
            with sessions() as session:
                legacy = session.scalar(select(Computer))
                self.assertEqual((legacy.workspace_id, legacy.authorization_status), ("default", "pending"))
                legacy.workspace_id = "beta"
                with self.assertRaises(IntegrityError):
                    session.commit()
                session.rollback()
                code = issue_activation_code(session)
        finally:
            engine.dispose()
        app = create_app(Settings(database_url=url, agent_token="", dashboard_token="synthetic"))
        try:
            with TestClient(app, client=("127.0.0.1", 50000)) as client:
                agent_id = str(uuid4())
                headers = {"X-Prefeitura-Activation": code, "X-Prefeitura-Agent-Id": agent_id,
                           "X-Workspace-Id": "beta"}
                self.assertEqual(client.post("/api/v1/agents/activate", headers=headers).status_code, 201)
                with app.state.session_factory() as session:
                    activated = session.scalar(select(Computer).where(Computer.agent_id == agent_id))
                    self.assertEqual((activated.workspace_id, activated.authorization_status), ("default", "pending"))
                headers["X-Prefeitura-Agent-Id"] = str(uuid4())
                self.assertEqual(client.post("/api/v1/agents/activate", headers=headers).status_code, 401)
        finally:
            app.state.engine.dispose()
