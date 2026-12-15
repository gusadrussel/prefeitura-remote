import hashlib
import importlib.util
import io
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

from fastapi import FastAPI
from fastapi.testclient import TestClient

from agent.update_manifest import MAX_MANIFEST_BYTES
from server.config import load_settings
from server.routes.updates import updates_router


class UpdateRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.release = self.root / "windows-x64" / "stable"
        (self.release / "packages").mkdir(parents=True)
        self.payload = b"package bytes"
        self.digest = hashlib.sha256(self.payload).hexdigest()
        (self.release / "packages" / self.digest).write_bytes(self.payload)
        (self.release / "manifest.json").write_bytes(b'{"signed":{},"signature":"example"}')
        app = FastAPI()
        app.state.settings = SimpleNamespace(update_repository=str(self.root))
        app.include_router(updates_router)
        self.app = app
        self.client = TestClient(app)

    def test_manifest_and_content_addressed_package(self):
        manifest = self.client.get("/api/v1/updates/windows-x64/stable/manifest")
        self.assertEqual(manifest.status_code, 200)
        self.assertEqual(manifest.json(), {"signed": {}, "signature": "example"})
        self.assertEqual(manifest.headers["cache-control"], "no-store")
        package = self.client.get(f"/api/v1/updates/windows-x64/stable/package/{self.digest}")
        self.assertEqual(package.status_code, 200)
        self.assertEqual(package.content, self.payload)
        self.assertEqual(package.headers["cache-control"], "no-store")

    def test_disabled_unpublished_and_invalid_paths_are_unavailable(self):
        self.app.state.settings.update_repository = ""
        unavailable = self.client.get("/api/v1/updates/windows-x64/stable/manifest")
        self.assertEqual(unavailable.status_code, 404)
        self.assertEqual(unavailable.headers["cache-control"], "no-store")
        self.app.state.settings.update_repository = str(self.root)
        for path in ("/api/v1/updates/windows-x64/beta/manifest",
                     "/api/v1/updates/WINDOWS/stable/manifest",
                     "/api/v1/updates/windows-x64/stable/package/not-a-hash",
                     "/api/v1/updates/windows-x64/stable/package/" + "A" * 64):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 404)

    def test_manifest_size_limit(self):
        (self.release / "manifest.json").write_bytes(b"x" * (MAX_MANIFEST_BYTES + 1))
        unavailable = self.client.get("/api/v1/updates/windows-x64/stable/manifest")
        self.assertEqual(unavailable.status_code, 503)
        self.assertEqual(unavailable.headers["cache-control"], "no-store")

    def test_rejects_symlinked_manifest_and_package(self):
        outside = self.root / "outside"
        outside.write_bytes(b"private")
        manifest = self.release / "manifest.json"
        manifest.unlink()
        try:
            manifest.symlink_to(outside)
        except OSError:
            self.skipTest("Criação de links indisponível")
        self.assertEqual(self.client.get("/api/v1/updates/windows-x64/stable/manifest").status_code, 404)
        package = self.release / "packages" / self.digest
        package.unlink()
        package.symlink_to(outside)
        self.assertEqual(self.client.get(f"/api/v1/updates/windows-x64/stable/package/{self.digest}").status_code, 404)

    def test_settings_reads_repository_environment(self):
        from unittest.mock import patch
        with patch.dict("os.environ", {"PREFEITURA_UPDATE_REPOSITORY": str(self.root)}, clear=True):
            self.assertEqual(load_settings().update_repository, str(self.root))

    @unittest.skipUnless(importlib.util.find_spec("cryptography"), "cryptography não instalado")
    def test_client_verifies_real_signed_manifest_and_download_from_routes(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
        from agent.update_client import check_for_update, download_update
        from tools.sign_update_manifest import sign_manifest

        now = datetime.now(timezone.utc).replace(microsecond=0)
        timestamp = lambda value: value.strftime("%Y-%m-%dT%H:%M:%SZ")
        key = Ed25519PrivateKey.generate()
        metadata = {"version": "1.5.1", "platform": "windows-x64", "channel": "stable",
                    "size": len(self.payload), "sha256": self.digest,
                    "issued_at": timestamp(now - timedelta(minutes=1)),
                    "expires_at": timestamp(now + timedelta(hours=1))}
        private = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        (self.release / "manifest.json").write_bytes(sign_manifest(metadata, private, now=now))
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

        def open_local(request, timeout):
            response = self.client.get(urlsplit(request.full_url).path)
            self.assertEqual(response.status_code, 200)
            return io.BytesIO(response.content)

        manifest = check_for_update("https://example.test", public_key=public, platform="windows-x64",
                                    channel="stable", installed_version="1.5.0", now=now,
                                    opener=open_local)
        staged = download_update("https://example.test", manifest, self.root, opener=open_local)
        self.assertEqual(staged.read_bytes(), self.payload)


if __name__ == "__main__":
    unittest.main()
