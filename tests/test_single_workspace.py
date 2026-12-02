import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from server.config import Settings
from server.database.models import ActivationCode, Computer
from server.database.session import create_database
from server.main import create_app
from server.provision_agent import issue_activation_code


class SingleWorkspaceTests(unittest.TestCase):
    def test_existing_database_migrates_and_rejects_second_workspace(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.db"
            with closing(sqlite3.connect(path)) as connection, connection:
                connection.execute("""CREATE TABLE computers (
                    id INTEGER PRIMARY KEY, agent_id VARCHAR(36) NOT NULL,
                    hostname VARCHAR(255) NOT NULL, logged_user VARCHAR(255),
                    os_name VARCHAR(100), os_version TEXT, agent_version VARCHAR(50),
                    last_seen DATETIME NOT NULL, inventory JSON NOT NULL
                )""")
                connection.execute(
                    "INSERT INTO computers (agent_id, hostname, last_seen, inventory) VALUES (?, ?, ?, ?)",
                    (str(uuid4()), "SYNTHETIC", "2026-01-01", "{}"),
                )
                connection.execute("CREATE TABLE activation_codes (digest VARCHAR(64) PRIMARY KEY, expires_at DATETIME NOT NULL)")
                connection.execute("INSERT INTO activation_codes VALUES (?, ?)", ("synthetic", "2099-01-01"))
            url = f"sqlite:///{path.as_posix()}"
            for _ in range(2):
                engine, sessions = create_database(url)
                try:
                    with sessions() as session:
                        self.assertEqual(session.scalar(select(Computer.workspace_id)), "default")
                        self.assertEqual(session.scalar(select(ActivationCode.workspace_id)), "default")
                        self.assertEqual(session.scalar(select(Computer.authorization_status)), "pending")
                        session.add(ActivationCode(digest="bad", workspace_id="beta", expires_at=datetime.now(UTC)))
                        with self.assertRaises(IntegrityError):
                            session.commit()
                        session.rollback()
                        computer = session.scalar(select(Computer))
                        computer.workspace_id = "beta"
                        with self.assertRaises(IntegrityError):
                            session.commit()
                finally:
                    engine.dispose()

    def test_activation_assigns_server_owned_workspace_once(self):
        with tempfile.TemporaryDirectory() as directory:
            url = f"sqlite:///{Path(directory, 'test.db').as_posix()}"
            app = create_app(Settings(database_url=url, agent_token="", dashboard_token="synthetic"))
            try:
                with TestClient(app, client=("127.0.0.1", 50000)) as client:
                    with app.state.session_factory() as session:
                        code = issue_activation_code(session)
                    agent_id = str(uuid4())
                    headers = {"X-Prefeitura-Activation": code, "X-Prefeitura-Agent-Id": agent_id,
                               "X-Workspace-Id": "beta"}
                    self.assertEqual(client.post("/api/v1/agents/activate", headers=headers).status_code, 201)
                    with app.state.session_factory() as session:
                        self.assertEqual(session.scalar(select(Computer.workspace_id)), "default")
                        self.assertIsNone(session.scalar(select(ActivationCode)))
                    headers["X-Prefeitura-Agent-Id"] = str(uuid4())
                    self.assertEqual(client.post("/api/v1/agents/activate", headers=headers).status_code, 401)
            finally:
                app.state.engine.dispose()
