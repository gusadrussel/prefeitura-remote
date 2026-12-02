import unittest
from unittest.mock import patch

from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from server.config import Settings
from server.database.session import initialize_schema
from server.main import create_app


class ServerLifespanTests(unittest.IsolatedAsyncioTestCase):
    async def test_restarting_app_discards_ephemeral_sessions_and_connections(self):
        app = create_app(
            Settings(database_url="sqlite://", agent_token="", dashboard_token=""),
            initialize_database=False,
        )
        async with app.router.lifespan_context(app):
            token = app.state.technician_sessions.issue(1)
            ticket, _ = app.state.screen_streams.issue_ticket("test-agent", 1)
            consent = app.state.remote_consent.create("test-agent", 1, "Test technician")
            app.state.agent_connections.connect("test-agent", 1)
            viewer = app.state.screen_streams.attach("test-agent", 1)
            self.assertIsNotNone(viewer)

        async with app.router.lifespan_context(app):
            self.assertIsNone(app.state.technician_sessions.get(token))
            self.assertIsNone(app.state.screen_streams.consume_ticket(ticket, 1))
            self.assertIsNone(app.state.remote_consent.get(consent.request_id))
            self.assertIsNone(app.state.agent_connections.get("test-agent"))
            self.assertIsNone(app.state.screen_streams.get("test-agent"))

    async def test_restarting_app_reinitializes_disposed_in_memory_database(self):
        def create_memory_database(*args, **kwargs):
            engine = create_engine(
                "sqlite://",
                poolclass=StaticPool,
                connect_args={"check_same_thread": False},
            )
            initialize_schema(engine)
            return engine, sessionmaker(bind=engine)

        app = create_app(
            Settings(database_url="sqlite://", agent_token="", dashboard_token=""),
            initialize_database=False,
        )
        with patch("server.main.create_database", side_effect=create_memory_database) as create:
            async with app.router.lifespan_context(app):
                first_engine = app.state.engine
                self.assertTrue(inspect(first_engine).has_table("computers"))
                # Keep the disposal spy active while the lifespan exits.
                dispose_spy = patch.object(first_engine, "dispose", wraps=first_engine.dispose)
                dispose = dispose_spy.start()
                self.addCleanup(dispose_spy.stop)
            try:
                dispose.assert_called_once_with()
            finally:
                dispose_spy.stop()

            async with app.router.lifespan_context(app):
                self.assertIsNot(app.state.engine, first_engine)
                self.assertTrue(inspect(app.state.engine).has_table("computers"))
            self.assertEqual(create.call_count, 2)


if __name__ == "__main__":
    unittest.main()
