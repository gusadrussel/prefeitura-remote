import hashlib
import io
import tempfile
from datetime import datetime, timezone
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from agent.update_client import UpdateError, check_for_update, download_update
from tests.test_update_manifest import KEY, envelope, fields, verify_fake


NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)


class UpdateClientTests(unittest.TestCase):
    def setUp(self):
        verifier = patch("agent.update_manifest._verify_signature", side_effect=verify_fake)
        verifier.start()
        self.addCleanup(verifier.stop)
        self.package = b"verified package contents"
        self.metadata = fields(size=len(self.package), sha256=hashlib.sha256(self.package).hexdigest())
        self.requests = []

    def opener(self, request, timeout):
        self.requests.append((request.full_url, timeout, dict(request.header_items())))
        return io.BytesIO(envelope(self.metadata) if request.full_url.endswith("/manifest") else self.package)

    def check(self, **options):
        params = dict(public_key=KEY, platform="windows-x64", channel="stable",
                      installed_version="1.5.0", now=NOW, opener=self.opener)
        params.update(options)
        return check_for_update("https://example.com", **params)

    def test_authenticated_metadata_and_verified_download(self):
        manifest = self.check()
        with tempfile.TemporaryDirectory() as directory:
            path = download_update("https://example.com", manifest, Path(directory), opener=self.opener)
            self.assertEqual(path.read_bytes(), self.package)
        self.assertEqual(self.requests[0][0], "https://example.com/api/v1/updates/windows-x64/stable/manifest")
        self.assertTrue(self.requests[1][0].endswith("/package/" + self.metadata["sha256"]))
        self.assertNotIn("Authorization", self.requests[0][2])

    def test_versions_and_protected_floor(self):
        self.assertIsNone(self.check(installed_version="1.5.1"))
        self.assertEqual(self.check(installed_version="1.5.0", minimum_version="1.5.1").version,
                         (1, 5, 1))
        for changes in ({"installed_version": "1.5.2"}, {"minimum_version": "1.5.2"},
                        {"installed_version": "01.5.0"}):
            with self.subTest(changes=changes), self.assertRaises(UpdateError):
                self.check(**changes)

    def test_server_url_and_labels_are_constrained(self):
        for url in ("http://localhost", "https://user:pass@example.com", "https://example.com/?x=1",
                    "https://example.com/#frag", "https://example.com:bad"):
            with self.subTest(url=url), self.assertRaises(UpdateError):
                check_for_update(url, public_key=KEY, platform="windows-x64", channel="stable",
                                 installed_version="1.5.0", opener=self.opener)
        with self.assertRaises(UpdateError):
            self.check(channel="../stable")

    def test_invalid_metadata_never_downloads(self):
        self.metadata["expires_at"] = "2026-12-01T12:00:00Z"
        with self.assertRaises(ValueError):
            self.check()
        self.assertEqual(len(self.requests), 1)

    def test_truncated_tampered_and_oversized_packages_are_deleted(self):
        manifest = self.check()
        for package in (self.package[:-1], b"x" * len(self.package), self.package + b"x"):
            with self.subTest(package=package), tempfile.TemporaryDirectory() as directory:
                with self.assertRaises(UpdateError):
                    download_update("https://example.com", manifest, Path(directory),
                                    opener=lambda request, timeout: io.BytesIO(package))
                self.assertEqual(list(Path(directory).iterdir()), [])

    def test_redirect_is_not_followed(self):
        from agent.http_transport import RejectRedirect
        self.assertIsNone(RejectRedirect().redirect_request(None, None, 302, "Found", {}, "https://evil.example"))

    def test_transport_failure_propagates(self):
        def fail(request, timeout):
            raise HTTPError(request.full_url, 503, "unavailable", {}, None)
        with self.assertRaises(HTTPError):
            self.check(opener=fail)


if __name__ == "__main__":
    unittest.main()
