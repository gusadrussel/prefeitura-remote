from contextlib import contextmanager
import hashlib
import base64
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent.update_key_policy import key_id
from agent.update_manifest import UpdateManifest, canonical_bytes, ManifestError
from agent.update_policy_store import load_policy, provision_policy
from tests.test_update_key_policy import public, signed_policy
from tests.test_privileged_update import ordinary_test_output


class Security:
    def __init__(self, root):
        self.base = root

    def context(self):
        return {"elevated": True}

    def root(self):
        return self.base

    def check_directory(self, path):
        pass

    def prepare_source_directory(self, path):
        path.mkdir(exist_ok=True)

    @contextmanager
    def opened(self, path, directory=False):
        yield path

    @contextmanager
    def mutex(self, sid):
        yield

    def summary(self, handle):
        return {}

    def write_profile(self, path, data, sid, replace=False, source=False):
        if not replace and path.exists():
            raise FileExistsError(path)
        path.write_bytes(data)

    def read(self, path, *, expected_sid):
        return path.read_bytes()


class PolicyStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.directory = self.root / "updates"
        self.directory.mkdir()
        self.security = Security(self.root)
        self.authority = Ed25519PrivateKey.generate()
        self.root_key = public(self.authority)
        self.first_private = Ed25519PrivateKey.generate()
        self.second_private = Ed25519PrivateKey.generate()
        self.first = public(self.first_private)
        self.second = public(self.second_private)
        (self.directory / "trusted-ed25519.pub").write_bytes(self.first)
        (self.directory / "version-floor.json").write_text('{"highest_version":"1.5.0"}')
        self.initial = signed_policy(self.authority, self.first, 1)
        self.profile = {"authorized_sid": "test", "server_url": "https://example.test"}
        for target, kwargs in (
            ("agent.privileged_update._read_admin_only", {"side_effect": lambda security, path: path.read_bytes()}),
            ("agent.update_policy_store.verify_install", {"return_value": self.profile}),
            ("agent.update_policy_store.validate_acl", {}),
            ("agent.update_helper._supervisor_mutex", {"side_effect": lambda security: security.mutex("supervisor")}),
        ):
            mock = patch(target, **kwargs)
            mock.start()
            self.addCleanup(mock.stop)

    def test_provision_rotate_replay_and_missing_policy(self):
        self.assertIsNone(load_policy(self.security, self.directory))
        provision_policy(self.root_key, self.initial, security=self.security)
        self.assertTrue(json.loads((self.directory / "version-floor.json").read_text())["policy_required"])
        update = signed_policy(self.authority, self.second, 2, revoked_keys=[key_id(self.first)],
                               revoked_versions=["1.4.0"])
        provision_policy(self.root_key, update, security=self.security)
        self.assertEqual(load_policy(self.security, self.directory).active_key, self.second)
        from agent.update_policy_store import decode_policy_state
        self.assertEqual(decode_policy_state((self.root / 'update-trust-policy.json').read_bytes())[2].active_key,
                         self.second)
        with self.assertRaises(ValueError):
            provision_policy(self.root_key, self.initial, security=self.security)
        with self.assertRaises(PermissionError):
            provision_policy(public(Ed25519PrivateKey.generate()), update, security=self.security)
        (self.directory / "trust-policy.json").unlink()
        with self.assertRaises(PermissionError):
            load_policy(self.security, self.directory)
        with self.assertRaises(PermissionError):
            provision_policy(self.root_key, self.initial, security=self.security)

    def test_interruption_after_first_write_is_fail_closed_and_retryable(self):
        original = self.security.write_profile
        def interrupted(path, data, sid, **kwargs):
            if path.name == "version-floor.json":
                raise OSError("interrupted")
            return original(path, data, sid, **kwargs)
        with patch.object(self.security, "write_profile", side_effect=interrupted):
            with self.assertRaises(OSError):
                provision_policy(self.root_key, self.initial, security=self.security)
        with self.assertRaises(PermissionError):
            load_policy(self.security, self.directory)
        provision_policy(self.root_key, self.initial, security=self.security)
        self.assertEqual(load_policy(self.security, self.directory).active_key, self.first)

    def test_existing_policy_can_repair_missing_public_view_idempotently(self):
        provision_policy(self.root_key, self.initial, security=self.security)
        view = self.root / 'update-trust-policy.json'
        view.unlink()  # Simulate an R8 installation predating the public view.
        provision_policy(self.root_key, self.initial, security=self.security)
        from agent.update_policy_store import decode_policy_state
        self.assertEqual(decode_policy_state(view.read_bytes())[2].active_key, self.first)

    def test_interrupted_rotation_keeps_advanced_public_view_and_retries_exact_policy(self):
        provision_policy(self.root_key, self.initial, security=self.security)
        new = signed_policy(self.authority, self.second, 2, revoked_keys=[key_id(self.first)])
        original = self.security.write_profile
        def fail_before_protected_write(path, data, sid, **kwargs):
            if path.name == 'trust-policy.json':
                raise OSError('interrupted')
            return original(path, data, sid, **kwargs)
        with patch.object(self.security, 'write_profile', side_effect=fail_before_protected_write):
            with self.assertRaises(OSError):
                provision_policy(self.root_key, new, security=self.security)
        from agent.update_policy_store import decode_policy_state
        self.assertEqual(load_policy(self.security, self.directory).active_key, self.first)
        self.assertEqual(decode_policy_state((self.root / 'update-trust-policy.json').read_bytes())[2].active_key,
                         self.second)
        other = public(Ed25519PrivateKey.generate())
        conflicting = signed_policy(self.authority, other, 2, revoked_keys=[key_id(self.first)])
        with self.assertRaises(PermissionError):
            provision_policy(self.root_key, conflicting, security=self.security)
        provision_policy(self.root_key, new, security=self.security)
        self.assertEqual(load_policy(self.security, self.directory).active_key, self.second)

    def test_revoked_release_is_rejected_before_download(self):
        from agent.privileged_update import prepare_privileged_update
        from agent.update_client import UpdateError
        provision_policy(self.root_key, self.initial, security=self.security)
        update = signed_policy(self.authority, self.second, 2, revoked_keys=[key_id(self.first)],
                               revoked_versions=["1.5.1"])
        provision_policy(self.root_key, update, security=self.security)
        now = datetime.now(timezone.utc)
        release = UpdateManifest((1, 5, 1), "windows-x64-client", "stable", 2,
                                 hashlib.sha256(b"ok").hexdigest(), now, now + timedelta(days=1))
        with patch("agent.privileged_update.verify_install", return_value=self.profile), \
             patch("agent.privileged_update.validate_acl"), \
             patch("agent.privileged_update.check_for_update", return_value=release) as check:
            with self.assertRaises(UpdateError):
                prepare_privileged_update(security=self.security, installed_version="1.5.0",
                                          opener=lambda *a, **k: self.fail("download inesperado"))
        self.assertEqual(check.call_args.kwargs["public_key"], self.second)

    def test_revoked_version_is_not_restored_by_rollback(self):
        from agent.binary_updater import WindowsBinaryBackend
        provision_policy(self.root_key, self.initial, security=self.security)
        update = signed_policy(self.authority, self.second, 2, revoked_keys=[key_id(self.first)],
                               revoked_versions=["1.4.0"])
        provision_policy(self.root_key, update, security=self.security)
        backend = WindowsBinaryBackend.__new__(WindowsBinaryBackend)
        backend.security = self.security
        backend.protected = self.directory
        with self.assertRaises(PermissionError):
            backend.rollback({"id": "a" * 32, "from_version": "1.4.0"})

    def test_revoked_version_is_neither_health_checked_nor_committed_after_interruption(self):
        from agent.binary_updater import WindowsBinaryBackend
        provision_policy(self.root_key, self.initial, security=self.security)
        update = signed_policy(self.authority, self.second, 2, revoked_keys=[key_id(self.first)],
                               revoked_versions=["1.5.1"])
        provision_policy(self.root_key, update, security=self.security)
        backend = WindowsBinaryBackend.__new__(WindowsBinaryBackend)
        backend.security = self.security
        backend.protected = self.directory
        backend.installed = self.root / "Vyntra.exe"
        backend.installed.write_bytes(b"revoked binary")
        backend.health_probe = lambda path: True
        record = {"id": "a" * 32, "from_version": "1.5.0", "to_version": "1.5.1",
                  "sha256": hashlib.sha256(b"revoked binary").hexdigest()}
        floor = (self.directory / "version-floor.json").read_bytes()
        with patch.object(backend, "_check_install"), \
             patch.object(backend, "installed_version", return_value="1.5.1"), \
             patch("agent.binary_updater.subprocess.run") as run, \
             patch("agent.binary_updater._read_admin_only", side_effect=lambda security, path: path.read_bytes()):
            self.assertFalse(backend.healthy(record))
            run.assert_not_called()
            with self.assertRaises(PermissionError):
                backend.commit(record)
        self.assertEqual((self.directory / "version-floor.json").read_bytes(), floor)

    def test_revoked_signer_blocks_health_and_commit_after_policy_rotation(self):
        from agent.binary_updater import WindowsBinaryBackend, _policy_allows_target
        provision_policy(self.root_key, self.initial, security=self.security)
        update = signed_policy(self.authority, self.second, 2, revoked_keys=[key_id(self.first)])
        provision_policy(self.root_key, update, security=self.security)
        backend = WindowsBinaryBackend.__new__(WindowsBinaryBackend)
        backend.security, backend.protected = self.security, self.directory
        backend.installed = self.root / "Vyntra.exe"
        backend.installed.write_bytes(b"old signed binary")
        backend.health_probe = lambda path: True
        record = {"id": "a" * 32, "from_version": "1.5.0", "to_version": "1.5.1",
                  "sha256": hashlib.sha256(b"old signed binary").hexdigest(),
                  "signer_key_id": key_id(self.first)}
        policy = load_policy(self.security, self.directory)
        self.assertFalse(_policy_allows_target(policy, record))
        self.assertFalse(_policy_allows_target(policy, {k: v for k, v in record.items() if k != "signer_key_id"}))
        self.assertTrue(_policy_allows_target(policy, dict(record, signer_key_id=key_id(self.second))))
        with patch.object(backend, "_check_install"), patch.object(backend, "installed_version", return_value="1.5.1"), \
             patch("agent.binary_updater.subprocess.run") as run:
            self.assertFalse(backend.healthy(record))
            run.assert_not_called()
            with self.assertRaises(PermissionError):
                backend.commit(record)

    def test_rotated_key_authenticates_real_manifest_and_old_key_is_rejected(self):
        from agent.privileged_update import prepare_privileged_update
        provision_policy(self.root_key, self.initial, security=self.security)
        update = signed_policy(self.authority, self.second, 2, revoked_keys=[key_id(self.first)])
        provision_policy(self.root_key, update, security=self.security)
        payload = b"test update"
        now = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
        signed = {"version": "1.5.1", "platform": "windows-x64-client", "channel": "stable",
                  "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest(),
                  "issued_at": "2026-12-01T11:00:00Z", "expires_at": "2026-12-02T11:00:00Z"}
        def opener_for(key):
            envelope = json.dumps({"signed": signed,
                                   "signature": base64.b64encode(key.sign(canonical_bytes(signed))).decode()}).encode()
            return lambda request, timeout: io.BytesIO(envelope if request.full_url.endswith("/manifest") else payload)
        with patch("agent.privileged_update.verify_install", return_value=self.profile), \
             patch("agent.privileged_update.validate_acl"), \
             patch("agent.privileged_update._protected_output", ordinary_test_output):
            with self.assertRaises(ManifestError):
                prepare_privileged_update(security=self.security, installed_version="1.5.0", now=now,
                                          opener=opener_for(self.first_private))
            prepared = prepare_privileged_update(security=self.security, installed_version="1.5.0", now=now,
                                                 opener=opener_for(self.second_private))
            self.assertEqual(prepared.path.read_bytes(), payload)
            self.assertEqual(prepared.signer_key_id, key_id(self.second))

    def test_untrusted_initial_key_rejected(self):
        with self.assertRaises(PermissionError):
            provision_policy(self.root_key, signed_policy(self.authority, self.second, 1), security=self.security)
        self.assertFalse((self.directory / "trust-policy.json").exists())


if __name__ == "__main__":
    unittest.main()
