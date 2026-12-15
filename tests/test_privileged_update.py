from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import io
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agent.privileged_update import _protected_floor, prepare_privileged_update
from agent.update_client import UpdateError
from agent.update_manifest import UpdateManifest


class FakeSecurity:
    def __init__(self, root, elevated=True):
        self.path = root
        self.elevated = elevated
        self.reads = []
        self.floor_raw = b'{"highest_version":"1.5.0"}'

    def context(self):
        return {"elevated": self.elevated, "sid": "admin"}

    def root(self):
        return self.path

    def check_directory(self, path):
        self.checked = path

    def prepare_source_directory(self, path):
        path.mkdir(exist_ok=True)

    @contextmanager
    def opened(self, path, directory=False):
        yield path

    def summary(self, handle):
        return {}

    def read(self, path, source=False):
        self.reads.append((path.name, source))
        if path.name == "trust-policy.json":
            raise FileNotFoundError(path)
        return b"k" * 32 if path.name == "trusted-ed25519.pub" else self.floor_raw


@contextmanager
def ordinary_test_output(security, path):
    # Unit tests do not exercise Windows ACLs; production uses _protected_output.
    with path.open("xb") as output:
        yield output


class PrivilegedUpdateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.security = FakeSecurity(self.root)
        self.package = b"signed update"
        now = datetime.now(timezone.utc)
        self.manifest = UpdateManifest((1, 5, 1), "windows-x64-client", "stable", len(self.package),
                                       hashlib.sha256(self.package).hexdigest(), now, now + timedelta(days=1))

    @patch("agent.privileged_update._protected_output", ordinary_test_output)
    @patch("agent.privileged_update._read_admin_only", side_effect=lambda security, path: security.read(path, source=True))
    @patch("agent.privileged_update.validate_acl")
    @patch("agent.privileged_update.verify_install", return_value={"server_url": "https://example.com"})
    @patch("agent.privileged_update.check_for_update")
    def test_downloads_again_into_protected_root(self, check, verify, acl, read):
        check.return_value = self.manifest
        result = prepare_privileged_update(security=self.security,
                                          opener=lambda request, timeout: io.BytesIO(self.package))
        self.assertEqual(result.path.parent, self.root / "updates")
        self.assertEqual(result.path.read_bytes(), self.package)
        self.assertEqual(check.call_args.kwargs["minimum_version"], "1.5.0")
        self.assertEqual(check.call_args.kwargs["public_key"], b"k" * 32)
        self.assertEqual(check.call_args.kwargs["platform"], "windows-x64-client")
        self.assertTrue(all(source for _, source in self.security.reads))
        acl.assert_called_with({}, directory=True, source=True, caller_sid=None)

    @patch("agent.privileged_update._protected_output", ordinary_test_output)
    @patch("agent.privileged_update._read_admin_only", side_effect=lambda security, path: security.read(path, source=True))
    @patch("agent.privileged_update.validate_acl")
    @patch("agent.privileged_update.verify_install", return_value={"server_url": "https://example.com"})
    @patch("agent.privileged_update.check_for_update")
    def test_modified_download_is_removed(self, check, verify, acl, read):
        check.return_value = self.manifest
        with self.assertRaises(UpdateError):
            prepare_privileged_update(security=self.security,
                                      opener=lambda request, timeout: io.BytesIO(b"bad package"))
        self.assertEqual(list((self.root / "updates").iterdir()), [])

    @patch("agent.privileged_update._protected_output", ordinary_test_output)
    @patch("agent.privileged_update._read_admin_only", side_effect=lambda security, path: security.read(path, source=True))
    @patch("agent.privileged_update.validate_acl")
    @patch("agent.privileged_update.verify_install", return_value={"server_url": "https://example.com"})
    @patch("agent.privileged_update.check_for_update")
    def test_existing_staged_file_is_not_deleted_on_network_or_creation_failure(self, check, verify, acl, read):
        check.return_value = self.manifest
        directory = self.root / 'updates'
        directory.mkdir()
        previous = directory / ('package-' + 'a' * 32 + '.tmp')
        previous.write_bytes(b'previous protected package')
        def offline(*args, **kwargs):
            raise OSError('simulated network failure')
        with patch('agent.privileged_update.uuid.uuid4', return_value=SimpleNamespace(hex='a' * 32)):
            with self.assertRaises(OSError):
                prepare_privileged_update(security=self.security, opener=offline)
            self.assertEqual(previous.read_bytes(), b'previous protected package')
            with self.assertRaises(FileExistsError):
                prepare_privileged_update(security=self.security,
                                          opener=lambda request, timeout: io.BytesIO(self.package))
            self.assertEqual(previous.read_bytes(), b'previous protected package')

    def test_non_elevated_is_rejected_before_any_reads(self):
        self.security.elevated = False
        with self.assertRaises(PermissionError):
            prepare_privileged_update(security=self.security)
        self.assertEqual(self.security.reads, [])

    @patch("agent.privileged_update._protected_output", ordinary_test_output)
    @patch("agent.privileged_update._read_admin_only", side_effect=lambda security, path: security.read(path, source=True))
    @patch("agent.privileged_update.validate_acl")
    @patch("agent.privileged_update.verify_install", return_value={"server_url": "https://example.com"})
    @patch("agent.privileged_update.check_for_update")
    def test_recovery_at_floor_requires_exact_previously_committed_hash(self, check, verify, acl, read):
        check.return_value = self.manifest
        self.security.floor_raw = b'{"highest_version":"1.5.1","sha256":"' + b'0' * 64 + b'"}'
        with self.assertRaises(UpdateError):
            prepare_privileged_update(security=self.security, installed_version="1.5.0",
                                      opener=lambda request, timeout: io.BytesIO(self.package))
        self.assertEqual(list((self.root / "updates").iterdir()), [])
        self.security.floor_raw = ('{"highest_version":"1.5.1","sha256":"' + self.manifest.sha256 + '"}').encode()
        result = prepare_privileged_update(security=self.security, installed_version="1.5.0",
                                            opener=lambda request, timeout: io.BytesIO(self.package))
        self.assertEqual(result.path.read_bytes(), self.package)

    @patch("agent.privileged_update._read_admin_only", side_effect=lambda security, path: security.read(path, source=True))
    @patch("agent.privileged_update.validate_acl")
    @patch("agent.privileged_update.verify_install", return_value={"server_url": "https://example.com"})
    @patch("agent.privileged_update.check_for_update")
    def test_legacy_floor_without_hash_cannot_authorize_same_version_recovery(self, check, verify, acl, read):
        self.security.floor_raw = b'{"highest_version":"1.5.1"}'
        check.return_value = self.manifest
        with self.assertRaises(UpdateError):
            prepare_privileged_update(security=self.security, installed_version="1.5.0",
                                      opener=lambda request, timeout: self.fail("download inesperado"))

    def test_protected_floor_is_strict(self):
        self.assertEqual(_protected_floor(b'{"highest_version":"1.5.0"}'), "1.5.0")
        for value in (b'{}', b'{"highest_version":"01.5.0"}',
                      b'{"highest_version":"1.5.0","highest_version":"0.0.1"}',
                      b'{"highest_version":"1.5.0","other":true}',
                      b'{"highest_version":"1.5.0","sha256":null}',
                      b'{"highest_version":"1.5.0","sha256":"INVALID"}'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                _protected_floor(value)


if __name__ == "__main__":
    unittest.main()
