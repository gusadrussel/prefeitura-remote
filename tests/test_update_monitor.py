from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from agent.update_manifest import UpdateManifest
from agent.update_monitor import UpdateMonitor


class UpdateMonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "update-state.json"

    def monitor(self):
        return UpdateMonitor("https://example.com", b"x" * 32, "windows-x64", "stable",
                             "1.5.0", self.path)

    def test_preferences_persist_without_overwriting_trust(self):
        monitor = self.monitor()
        monitor.set_automatic(False)
        reloaded = self.monitor()
        self.assertFalse(reloaded.snapshot()["automatic"])
        self.assertEqual(reloaded.public_key, b"x" * 32)
        self.assertNotIn("public_key", self.path.read_text())

    @patch("agent.update_monitor.check_for_update", return_value=None)
    def test_manual_current_check_is_recorded(self, check):
        monitor = self.monitor()
        result = monitor.check_now()
        self.assertEqual(result["status"], "current")
        self.assertEqual(result["latest_version"], "1.5.0")
        self.assertEqual(self.monitor().snapshot()["history"][-1]["status"], "current")
        check.assert_called_once()

    @patch("agent.update_monitor.download_update")
    @patch("agent.update_monitor.check_for_update")
    def test_valid_release_is_staged_and_described(self, check, download):
        now = datetime.now(timezone.utc)
        check.return_value = UpdateManifest((1, 5, 1), "windows-x64", "stable", 3, "a" * 64,
                                            now, now + timedelta(days=1))
        def prepare(url, manifest, directory):
            path = directory / "tmp"
            path.write_bytes(b"abc")
            return path
        download.side_effect = prepare
        result = self.monitor().check_now()
        self.assertEqual((result["status"], result["latest_version"]), ("staged", "1.5.1"))
        self.assertEqual((self.root / "staged-updates" / "staged-package.tmp").read_bytes(), b"abc")

    @patch("agent.update_monitor.check_for_update", side_effect=OSError("secret server details"))
    def test_errors_do_not_disclose_transport_details(self, check):
        result = self.monitor().check_now()
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["history"][-1]["error"], "OSError")
        self.assertNotIn("secret", self.path.read_text())

    @patch("agent.update_monitor.download_update")
    @patch("agent.update_monitor.check_for_update")
    def test_rotated_key_and_revoked_version_are_checked_each_time(self, check, download):
        now = datetime.now(timezone.utc)
        check.return_value = UpdateManifest((1, 5, 1), "windows-x64", "stable", 3, "a" * 64,
                                            now, now + timedelta(days=1))
        policies = iter([SimpleNamespace(active_key=b"y" * 32, revoked_versions={"1.5.1"}),
                         SimpleNamespace(active_key=b"z" * 32, revoked_versions={"1.5.1"})])
        monitor = UpdateMonitor("https://example.com", b"x" * 32, "windows-x64", "stable",
                                "1.5.0", self.path, trust_provider=lambda: next(policies))
        self.assertEqual(monitor.check_now()["status"], "error")
        self.assertEqual(check.call_args.kwargs["public_key"], b"y" * 32)
        self.assertEqual(monitor.check_now()["status"], "error")
        self.assertEqual(check.call_args.kwargs["public_key"], b"z" * 32)
        download.assert_not_called()

    @patch("agent.update_monitor.download_update")
    @patch("agent.update_monitor.check_for_update")
    def test_policy_rotation_during_download_does_not_stage_obsolete_release(self, check, download):
        now = datetime.now(timezone.utc)
        check.return_value = UpdateManifest((1, 5, 1), "windows-x64", "stable", 3, "a" * 64,
                                            now, now + timedelta(days=1))
        original = SimpleNamespace(generation=1, active_key=b"x" * 32,
                                   revoked_keys=set(), revoked_versions=set())
        rotated = SimpleNamespace(generation=2, active_key=b"y" * 32,
                                  revoked_keys={"b" * 64}, revoked_versions=set())
        policies = iter([original, rotated])
        monitor = UpdateMonitor("https://example.com", b"x" * 32, "windows-x64", "stable",
                                "1.5.0", self.path, trust_provider=lambda: next(policies))
        def prepare(url, manifest, directory):
            path = directory / "download.tmp"
            path.write_bytes(b"abc")
            return path
        download.side_effect = prepare
        self.assertEqual(monitor.check_now()["status"], "error")
        self.assertEqual(list((self.root / 'staged-updates').iterdir()), [])

    @patch("agent.update_monitor.download_update")
    @patch("agent.update_monitor.check_for_update")
    def test_policy_rotation_after_staging_blocks_handoff(self, check, download):
        now = datetime.now(timezone.utc)
        check.return_value = UpdateManifest((1, 5, 1), "windows-x64", "stable", 3, "a" * 64,
                                            now, now + timedelta(days=1))
        original = SimpleNamespace(generation=1, active_key=b"x" * 32,
                                   revoked_keys=set(), revoked_versions=set())
        rotated = SimpleNamespace(generation=2, active_key=b"y" * 32,
                                  revoked_keys={"b" * 64}, revoked_versions=set())
        policy = [original]
        monitor = UpdateMonitor("https://example.com", b"x" * 32, "windows-x64", "stable",
                                "1.5.0", self.path, trust_provider=lambda: policy[0])
        def prepare(url, manifest, directory):
            path = directory / "download.tmp"
            path.write_bytes(b"abc")
            return path
        download.side_effect = prepare
        self.assertEqual(monitor.check_now()["status"], "staged")
        self.assertTrue(monitor.handoff_ready())
        policy[0] = rotated
        self.assertFalse(monitor.handoff_ready())
        self.assertTrue(monitor._wake.is_set())


if __name__ == "__main__":
    unittest.main()
