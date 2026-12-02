import base64
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


@unittest.skipUnless(importlib.util.find_spec("cryptography"), "cryptography não instalado")
class SignUpdateManifestTests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.private = Ed25519PrivateKey.generate()
        self.public = self.private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.key_path = self.folder / "temporary-key.pem"
        self.key_path.write_bytes(self.private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        self.package = self.folder / "package.bin"
        self.package.write_bytes(b"synthetic package contents")
        self.output = self.folder / "release.json"
        now = datetime.now(timezone.utc)
        self.issued = (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.expires = (now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def arguments(self, *, version="1.2.3"):
        return ["--private-key", str(self.key_path), "--package", str(self.package),
                "--output", str(self.output), "--version", version, "--platform", "windows-x64",
                "--channel", "stable", "--issued-at", self.issued, "--expires-at", self.expires]

    def run_command(self, args):
        from tools.sign_update_manifest import main
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            result = main(args)
        return result, stdout.getvalue(), stderr.getvalue()

    def test_signed_file_authenticates_computed_package_metadata(self):
        from agent.update_manifest import ManifestError, canonical_bytes, verify_manifest

        result, _, _ = self.run_command(self.arguments())
        self.assertEqual(result, 0)
        raw = self.output.read_bytes()
        manifest = verify_manifest(raw, public_key=self.public, expected_platform="windows-x64",
                                   expected_channel="stable")
        self.assertEqual(manifest.size, len(self.package.read_bytes()))
        self.assertEqual(manifest.sha256, hashlib.sha256(self.package.read_bytes()).hexdigest())
        envelope = json.loads(raw)
        self.assertEqual(base64.b64decode(envelope["signature"]),
                         self.private.sign(canonical_bytes(envelope["signed"])))
        envelope["signed"]["size"] += 1
        with self.assertRaises(ManifestError):
            verify_manifest(canonical_bytes(envelope), public_key=self.public,
                            expected_platform="windows-x64", expected_channel="stable")
        self.assertNotIn(self.key_path.read_bytes(), raw)

    def test_existing_output_is_not_overwritten(self):
        self.output.write_bytes(b"keep existing output")
        with self.assertRaises(SystemExit):
            self.run_command(self.arguments())
        self.assertEqual(self.output.read_bytes(), b"keep existing output")

    def test_invalid_metadata_or_empty_package_writes_no_output(self):
        with self.assertRaises(SystemExit):
            self.run_command(self.arguments(version="invalid"))
        self.assertFalse(self.output.exists())
        self.package.write_bytes(b"")
        with self.assertRaises(SystemExit):
            self.run_command(self.arguments())
        self.assertFalse(self.output.exists())

    def test_encrypted_key_prompts_and_incorrect_password_does_not_write(self):
        from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, Encoding, PrivateFormat

        self.key_path.write_bytes(self.private.private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(b"temporary-secret")))
        with patch("tools.sign_update_manifest.getpass", return_value="wrong-secret"):
            stderr = io.StringIO()
            with redirect_stderr(stderr), self.assertRaises(SystemExit):
                from tools.sign_update_manifest import main
                main(self.arguments() + ["--encrypted-key"])
            self.assertNotIn("wrong-secret", stderr.getvalue())
            self.assertFalse(self.output.exists())
        with patch("tools.sign_update_manifest.getpass", return_value="temporary-secret"):
            self.assertEqual(self.run_command(self.arguments() + ["--encrypted-key"])[0], 0)

    def test_package_over_limit_and_invalid_key_do_not_write_output(self):
        with patch("tools.sign_update_manifest.MAX_PACKAGE_BYTES", 4):
            with self.assertRaises(SystemExit):
                self.run_command(self.arguments())
        self.assertFalse(self.output.exists())
        self.key_path.write_bytes(b"not a private key")
        with self.assertRaises(SystemExit):
            self.run_command(self.arguments())
        self.assertFalse(self.output.exists())

    def test_non_ed25519_key_and_expired_metadata_are_rejected(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

        ed25519_pem = self.key_path.read_bytes()
        self.key_path.write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        with self.assertRaises(SystemExit):
            self.run_command(self.arguments())
        self.assertFalse(self.output.exists())
        self.key_path.write_bytes(ed25519_pem)
        self.expires = (datetime.now(timezone.utc) - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.assertRaises(SystemExit):
            self.run_command(self.arguments())
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
