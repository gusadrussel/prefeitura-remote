import unittest
from pathlib import Path
from fastapi.testclient import TestClient
from server.config import Settings
from server.main import create_app


DASHBOARD_SCRIPT = Path(__file__).resolve().parents[1] / "dashboard" / "js" / "dashboard.js"


class DashboardFullscreenTests(unittest.TestCase):
    def test_dashboard_assets_are_not_cached_and_script_is_versioned(self):
        app = create_app(Settings(database_url="sqlite://", agent_token="", dashboard_token=""),
                         initialize_database=False)
        with TestClient(app) as client:
            page = client.get("/")
            self.assertEqual(page.status_code, 200)
            self.assertEqual(page.headers.get("cache-control"), "no-store")
            self.assertIn('/dashboard/js/dashboard.js?v=viewer-protocol-1', page.text)
            for path in ("/dashboard/index.html", "/dashboard/js/dashboard.js?v=viewer-protocol-1"):
                response = client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers.get("cache-control"), "no-store")

    def test_fullscreen_state_is_independent_from_remote_control(self):
        source = DASHBOARD_SCRIPT.read_text(encoding="utf-8")
        handler_start = source.index("async function toggleScreenFullscreen()")
        handler_end = source.index("async function requestControlConsent(computer)", handler_start)
        fullscreen_handler = source[handler_start:handler_end]

        self.assertNotIn("controlState", fullscreen_handler)
        self.assertIn("viewer.requestFullscreen()", fullscreen_handler)
        self.assertIn("document.exitFullscreen()", fullscreen_handler)
        self.assertIn("data-screen-action=\"fullscreen\"", source)
        self.assertIn('addEventListener("click", toggleScreenFullscreen)', source)
        self.assertNotIn("console.", fullscreen_handler)
        self.assertIn("document.fullscreenEnabled", fullscreen_handler)
        self.assertNotIn("console.", source)
        self.assertLess(
            fullscreen_handler.index("viewer.requestFullscreen()"),
            fullscreen_handler.index("catch (reason)"),
        )
        self.assertIn('fullscreenStatus.textContent = isFullscreen ? "Tela cheia ativa" : "Janela"', source)
        self.assertIn('idle: "Controle desligado"', source)
        self.assertIn('button.disabled = screenState !== "streaming" && !isFullscreen', source)

    def test_control_start_rejection_remains_visible_and_retryable(self):
        source = DASHBOARD_SCRIPT.read_text(encoding="utf-8")
        self.assertIn('controlErrorMessage = message.reason || "screen_resolution_mismatch"', source)
        self.assertIn('data-control-error role="status"', source)
        self.assertIn('["idle", "error"].includes(controlState)', source)


if __name__ == "__main__":
    unittest.main()
