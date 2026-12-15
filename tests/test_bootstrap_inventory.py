import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path
import tempfile
import unittest

from agent.bootstrap_inventory import _parse, guard_bundle, make_inventory


class FakeSecurity:
    """Exercises control flow only; it does not implement Windows ACLs."""
    def __init__(self):
        self.handles = []
        self.bad = set()

    @contextmanager
    def opened(self, path, directory=False):
        path = Path(path)
        self.handles.append(path)
        try:
            yield path
        finally:
            self.handles.remove(path)

    def summary(self, handle):
        return {"reparse": handle in self.bad, "owner": "S-1-5-18", "aces": []}


class BootstrapInventoryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.program = Path(self.temporary.name) / "Program Files"
        self.bundle = self.program / "PrefeituraRemoteManaged" / "VyntraUpdater"
        (self.bundle / "_internal").mkdir(parents=True)
        (self.bundle / "VyntraUpdater.exe").write_bytes(b"exe")
        (self.bundle / "_internal" / "library.dll").write_bytes(b"dll")
        self.raw = make_inventory(self.bundle)
        self.digest = hashlib.sha256(self.raw).hexdigest()
        self.security = FakeSecurity()

    def test_inventory_is_deterministic_and_guard_keeps_all_handles(self):
        self.assertEqual(self.raw, make_inventory(self.bundle))
        with guard_bundle(self.security, self.program, self.raw, self.digest) as executable:
            self.assertEqual(executable, self.bundle / "VyntraUpdater.exe")
            self.assertIn(executable, self.security.handles)
            self.assertIn(self.bundle / "_internal" / "library.dll", self.security.handles)
        self.assertFalse(self.security.handles)

    def test_tampering_extra_or_missing_file_fails_closed(self):
        library = self.bundle / "_internal" / "library.dll"
        for mode in ("tampered", "missing", "extra"):
            with self.subTest(mode=mode):
                library.write_bytes(b"dll")
                extra = self.bundle / "_internal" / "extra.dll"
                extra.unlink(missing_ok=True)
                if mode == "tampered": library.write_bytes(b"bad")
                if mode == "missing": library.unlink()
                if mode == "extra": extra.write_bytes(b"bad")
                with self.assertRaises(PermissionError):
                    with guard_bundle(self.security, self.program, self.raw, self.digest):
                        self.fail("Tampered bundle was accepted")
                self.assertFalse(self.security.handles)

    def test_reparse_or_changed_inventory_is_rejected(self):
        self.security.bad.add(self.bundle / "_internal")
        with self.assertRaises(PermissionError):
            with guard_bundle(self.security, self.program, self.raw, self.digest): pass
        with self.assertRaises(ValueError):
            _parse(self.raw, "0" * 64)
        self.assertFalse(self.security.handles)

    def test_invalid_paths_duplicate_keys_and_case_collisions_rejected(self):
        for raw in (
            b'{"schema":1,"files":{"VyntraUpdater.exe":"' + b'a'*64 + b'","../bad":"' + b'a'*64 + b'"}}',
            b'{"schema":1,"schema":1,"files":{}}',
            json.dumps({"schema": 1, "files": {"VyntraUpdater.exe": "a"*64,
                        "vyntraupdater.exe": "a"*64}}).encode(),
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                _parse(raw, hashlib.sha256(raw).hexdigest())

    def test_rejects_windows_reserved_names_and_ambiguous_directories(self):
        examples = (
            {"VyntraUpdater.exe": "a" * 64, "folder/NUL.txt": "b" * 64},
            {"VyntraUpdater.exe": "a" * 64, "folder/CONIN$": "b" * 64},
            {"VyntraUpdater.exe": "a" * 64, "folder/CONOUT$.txt": "b" * 64},
            {"VyntraUpdater.exe": "a" * 64, "folder/NUL .txt": "b" * 64},
            {"VyntraUpdater.exe": "a" * 64, "folder/COM¹.log": "b" * 64},
            {"VyntraUpdater.exe": "a" * 64, "folder/a?.dll": "b" * 64},
            {"VyntraUpdater.exe": "a" * 64, "FOO/a.dll": "b" * 64, "foo/b.dll": "c" * 64},
            {"VyntraUpdater.exe": "a" * 64, "foo": "b" * 64, "foo/bar.dll": "c" * 64},
            {"VyntraUpdater.exe": "a" * 64, "/".join(["dir"] * 32 + ["f"]): "b" * 64},
        )
        for files in examples:
            raw = json.dumps({"schema": 1, "files": files}).encode()
            with self.subTest(files=files), self.assertRaises(ValueError):
                _parse(raw, hashlib.sha256(raw).hexdigest())

    def test_unexpected_empty_directory_is_rejected(self):
        (self.bundle / "untrusted").mkdir()
        with self.assertRaises(ValueError):
            make_inventory(self.bundle)
        with self.assertRaises(PermissionError):
            with guard_bundle(self.security, self.program, self.raw, self.digest):
                self.fail("Unexpected directory was accepted")
        self.assertFalse(self.security.handles)


@unittest.skipUnless(os.name == "nt", "Requer o compartilhamento de arquivos do Windows")
class WindowsFileSharingTests(unittest.TestCase):
    def test_pinned_file_blocks_write_and_rename_until_handle_closes(self):
        # Real Win32 file-sharing behavior under the current unprivileged user;
        # this does not exercise ACL provisioning, UAC, SYSTEM or Task Scheduler.
        from agent.windows_security import WindowsSecurity
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "example.bin"
            renamed = Path(directory) / "renamed.bin"
            target.write_bytes(b"test")
            with WindowsSecurity().opened(target):
                with self.assertRaises(OSError):
                    with target.open("r+b"):
                        pass
                with self.assertRaises(OSError):
                    target.rename(renamed)
            target.rename(renamed)
            self.assertEqual(renamed.read_bytes(), b"test")


if __name__ == "__main__":
    unittest.main()
