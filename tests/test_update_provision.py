import json
import ctypes
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agent.update_provision import _candidate, provision_update_key


PROFILE = {"authorized_sid": "S-1-5-21-1-2-3-1000"}
KEY = b"k" * 32
ADMIN_ONLY = {
    "owner": "S-1-5-32-544", "protected": True, "reparse": False,
    "aces": [("S-1-5-18", 0x1f01ff, 3, 0), ("S-1-5-32-544", 0x1f01ff, 3, 0)],
}


class FakeSecurity:
    def __init__(self, root):
        self.path = Path(root)
        self.elevated = True
        self.acl = ADMIN_ONLY
        self.writes = []
        self.write_sids = {}

    def root(self):
        return self.path

    def context(self):
        return {"elevated": self.elevated, "sid": "S-1-5-21-9-8-7-1001"}

    @contextmanager
    def mutex(self, sid):
        if sid != PROFILE["authorized_sid"]:
            raise AssertionError("wrong SID")
        yield

    def prepare_source_directory(self, path):
        path.mkdir(exist_ok=True)

    @contextmanager
    def opened(self, path, directory=False):
        yield path

    def summary(self, handle):
        return self.acl

    def write_profile(self, path, data, sid, **kwargs):
        self.writes.append(path.name)
        self.write_sids[path.name] = sid
        with path.open("xb") as output:
            output.write(data)

    def read(self, path, expected_sid=None):
        if expected_sid != PROFILE["authorized_sid"]:
            raise AssertionError("missing profile SID")
        return path.read_bytes()


class Backend:
    def installed_version(self):
        return "1.5.0"


class CandidateTests(unittest.TestCase):
    def test_fixed_path_is_checked_before_key_is_read(self):
        class CandidateSecurity:
            def __init__(self):
                self.paths = []
                self.bad = False
                self.k = self

            @contextmanager
            def opened(self, path, directory=False):
                self.paths.append((path, directory))
                yield path

            def summary(self, handle):
                return {"owner": "S-1-5-32-544", "reparse": self.bad, "aces": []}

            def ReadFile(self, handle, buffer, length, count, unused):
                ctypes.memmove(buffer, KEY, len(KEY))
                ctypes.cast(count, ctypes.POINTER(wintypes.DWORD))[0] = len(KEY)
                return True

            def checked(self, result):
                if not result:
                    raise OSError()
        class CandidateBackend:
            directory = Path("protected-install")
            def _check_install(self):
                self.checked = True
        security = CandidateSecurity()
        backend = CandidateBackend()
        self.assertEqual(_candidate(security, backend), KEY)
        self.assertTrue(backend.checked)
        self.assertEqual(security.paths, [(backend.directory / "VyntraUpdater", True),
                                          (backend.directory / "VyntraUpdater/update-public-key.bin", False)])
        security.paths.clear()
        security.bad = True
        with self.assertRaises(PermissionError):
            _candidate(security, backend)
        self.assertEqual(len(security.paths), 1)


class ProvisionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.security = FakeSecurity(self.temp.name)
        self.profile = patch("agent.update_provision.verify_install", return_value=PROFILE)
        self.profile.start()
        self.addCleanup(self.profile.stop)
        self.key = patch("agent.update_provision._candidate", return_value=KEY)
        self.key.start()
        self.addCleanup(self.key.stop)
        self.read = patch("agent.update_provision._read_admin_only", side_effect=lambda sec, path: path.read_bytes())
        self.read.start()
        self.addCleanup(self.read.stop)

    def provision(self):
        return provision_update_key(security=self.security, backend=Backend())

    def test_provisions_and_retries_without_replacing_state(self):
        self.provision()
        root = self.security.root()
        self.assertEqual((root / "updates/trusted-ed25519.pub").read_bytes(), KEY)
        self.assertEqual(json.loads((root / "updates/version-floor.json").read_bytes()), {"highest_version": "1.5.0"})
        self.assertEqual((root / "update-public-key.bin").read_bytes(), KEY)
        self.assertEqual(self.security.write_sids["update-public-key.bin"], PROFILE["authorized_sid"])
        self.assertNotEqual(self.security.context()["sid"], PROFILE["authorized_sid"])
        self.assertEqual(self.security.writes[-1], "update-public-key.bin")
        self.security.writes.clear()
        self.provision()
        self.assertEqual(self.security.writes, [])

    def test_refuses_replacing_existing_key(self):
        self.provision()
        protected = self.security.root() / "updates/trusted-ed25519.pub"
        self.key.stop()
        self.key = patch("agent.update_provision._candidate", return_value=b"z" * 32)
        self.key.start()
        with self.assertRaises(PermissionError):
            self.provision()
        self.assertEqual(protected.read_bytes(), KEY)

    def test_retries_preserve_higher_floor(self):
        self.provision()
        floor = self.security.root() / "updates/version-floor.json"
        floor.write_text('{"highest_version":"8.0.0"}', encoding="ascii")
        self.provision()
        self.assertEqual(json.loads(floor.read_bytes())["highest_version"], "8.0.0")

    def test_invalid_existing_floor_causes_no_new_key_write(self):
        protected = self.security.root() / "updates"
        protected.mkdir()
        (protected / "version-floor.json").write_text('{"highest_version":"bad"}', encoding="ascii")
        with self.assertRaises(ValueError):
            self.provision()
        self.assertEqual(self.security.writes, [])

    def test_interruption_recovers_without_resetting_key(self):
        original = self.security.write_profile
        def fail_on_floor(path, data, sid, **kwargs):
            if path.name == "version-floor.json":
                raise OSError("simulated interruption")
            return original(path, data, sid, **kwargs)
        self.security.write_profile = fail_on_floor
        with self.assertRaises(OSError):
            self.provision()
        self.assertFalse((self.security.root() / "update-public-key.bin").exists())
        self.security.write_profile = original
        self.provision()
        self.assertEqual((self.security.root() / "update-public-key.bin").read_bytes(), KEY)

    def test_interruption_after_floor_preserves_it_on_retry(self):
        original = self.security.write_profile
        def fail_on_key(path, data, sid, **kwargs):
            if path.name == "trusted-ed25519.pub":
                raise OSError("simulated interruption")
            return original(path, data, sid, **kwargs)
        self.security.write_profile = fail_on_key
        with self.assertRaises(OSError):
            self.provision()
        floor = self.security.root() / "updates/version-floor.json"
        floor.write_text('{"highest_version":"8.0.0"}', encoding="ascii")
        self.security.write_profile = original
        self.provision()
        self.assertEqual(json.loads(floor.read_bytes())["highest_version"], "8.0.0")

    def test_missing_floor_after_provision_is_not_recreated(self):
        self.provision()
        floor = self.security.root() / "updates/version-floor.json"
        floor.unlink()
        self.security.writes.clear()
        with self.assertRaises(PermissionError):
            self.provision()
        self.assertFalse(floor.exists())
        self.assertEqual(self.security.writes, [])

    def test_rejects_unprotected_directory_and_non_admin(self):
        self.security.elevated = False
        with self.assertRaises(PermissionError):
            self.provision()
        self.security.elevated = True
        self.security.acl = dict(ADMIN_ONLY, protected=False)
        with self.assertRaises(PermissionError):
            self.provision()
        self.assertEqual(self.security.writes, [])


if __name__ == "__main__":
    unittest.main()
