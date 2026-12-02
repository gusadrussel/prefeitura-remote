import unittest

from fastapi.testclient import TestClient
from sqlalchemy.exc import StatementError

from server.config import Settings
from server.main import create_app


class DatabaseErrorHandlingTests(unittest.TestCase):
    def test_database_error_does_not_log_statement_or_parameters(self):
        app = create_app(Settings(database_url="sqlite://", agent_token="", dashboard_token=""),
                         initialize_database=False)

        @app.get("/test/database-error")
        def database_error():
            raise StatementError(
                "database error with secret-message",
                "SELECT secret-statement",
                {"password": "secret-parameter"},
                ValueError("secret-cause"),
            )

        with self.assertLogs("prefeitura_remote.server", level="ERROR") as logs, TestClient(app) as client:
            response = client.get("/test/database-error")

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"detail": "Banco de dados indisponível"})
        self.assertIn("StatementError", "\n".join(logs.output))
        self.assertNotIn("secret-", "\n".join(logs.output))


if __name__ == "__main__":
    unittest.main()
