from contextlib import contextmanager
import base64
from datetime import datetime, timedelta, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tests.test_update_key_policy import public, signed_policy

from agent.binary_updater import WindowsBinaryBackend, _check_ancestor_acl, _check_install_acl
from agent.privileged_update import PreparedUpdate
from agent.update_manifest import UpdateManifest
from agent.update_transaction import apply_transaction, recover_transaction


class MemoryJournal:
    def __init__(self):
        self.record = None

    def load(self):
        return dict(self.record) if self.record else None

    def save(self, record):
        self.record = dict(record)


class FakeSecurity:
    def __init__(self, root):
        self.base = root
        self.k = self
        self.shell = self

    def root(self):
        return self.base / "data"

    def SHGetFolderPathW(self, window, folder, token, flags, buffer):
        buffer.value = str(self.base / "program")
        return 0

    @contextmanager
    def opened(self, path, directory=False):
        yield path

    def summary(self, handle):
        return {"owner": "S-1-5-32-544", "protected": True, "reparse": False,
                "aces": [("S-1-5-32-544", 0x1f01ff, 0, 0), ("S-1-5-18", 0x1f01ff, 0, 0)]}

    def MoveFileExW(self, source, target, flags):
        os.replace(source, target)
        return True

    def checked(self, result):
        if not result:
            raise OSError("failed")
        return result

    def write_profile(self, path, data, sid, replace=False, source=False):
        path.write_bytes(data)


@contextmanager
def test_output(security, path):
    with path.open("xb") as output:
        yield output


class SimulatedPowerLoss(BaseException):
    pass


class BinaryUpdateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.directory = self.root / "program" / "PrefeituraRemoteManaged"
        self.directory.mkdir(parents=True)
        self.installed = self.directory / "Vyntra.exe"
        self.installed.write_bytes(b"old binary")
        self.protected = self.root / "data" / "updates"
        self.protected.mkdir(parents=True)
        (self.protected / "version-floor.json").write_text('{"highest_version":"1.5.0"}')
        path = self.protected / ("package-" + "a" * 32 + ".tmp")
        path.write_bytes(b"new binary")
        now = datetime.now(timezone.utc)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest = UpdateManifest((1, 5, 1), "windows-x64-client", "stable", len(path.read_bytes()),
                                  digest, now, now + timedelta(days=1))
        self.backend = WindowsBinaryBackend(FakeSecurity(self.root), PreparedUpdate(path, manifest))
        self.journal = MemoryJournal()
        self.output = patch("agent.binary_updater._protected_output", test_output)
        self.read = patch("agent.binary_updater._read_admin_only", side_effect=lambda security, path: path.read_bytes())
        self.policy_read = patch("agent.privileged_update._read_admin_only", side_effect=lambda security, path: path.read_bytes())
        self.output.start()
        self.read.start()
        self.policy_read.start()
        self.addCleanup(self.output.stop)
        self.addCleanup(self.read.stop)
        self.addCleanup(self.policy_read.stop)

    def run_update(self):
        return apply_transaction(self.journal, self.backend, from_version="1.5.0", to_version="1.5.1",
                                 sha256=self.backend.prepared.manifest.sha256)

    def test_success_replaces_binary_and_advances_floor(self):
        self.backend.healthy = lambda record: True
        result = self.run_update()
        self.assertEqual(result["phase"], "complete")
        self.assertEqual(self.installed.read_bytes(), b"new binary")
        self.assertEqual(json.loads((self.protected / "version-floor.json").read_text())["highest_version"], "1.5.1")
        self.assertEqual(json.loads((self.protected / "version-floor.json").read_text())["sha256"],
                         self.backend.prepared.manifest.sha256)

    def test_commit_rejects_different_payload_at_protected_floor(self):
        path = self.protected / "version-floor.json"
        original = json.dumps({"highest_version": "1.5.1", "sha256": "0" * 64})
        path.write_text(original)
        with self.assertRaises(ValueError):
            self.backend.commit({"to_version": "1.5.1", "sha256": self.backend.prepared.manifest.sha256})
        self.assertEqual(path.read_text(), original)

    def test_apply_rechecks_policy_before_replacing_files(self):
        signer = 'c' * 64
        self.backend.prepared = PreparedUpdate(self.backend.prepared.path, self.backend.prepared.manifest, signer)
        record = {'id': 'a' * 32, 'to_version': '1.5.1',
                  'sha256': self.backend.prepared.manifest.sha256, 'signer_key_id': signer}
        for policy in (SimpleNamespace(revoked_keys={signer}, revoked_versions=set()),
                       SimpleNamespace(revoked_keys=set(), revoked_versions={'1.5.1'})):
            with self.subTest(policy=policy), \
                 patch('agent.update_policy_store.load_policy', return_value=policy), \
                 patch.object(self.backend, '_replace') as replace:
                with self.assertRaises(PermissionError):
                    self.backend.apply(record)
                replace.assert_not_called()

    def test_unknown_backup_signer_with_revoked_keys_blocks_before_replacement(self):
        policy = SimpleNamespace(revoked_keys={'a' * 64}, revoked_versions=set())
        with patch('agent.update_policy_store.load_policy', return_value=policy):
            with self.assertRaises(PermissionError):
                self.run_update()
        self.assertEqual(self.installed.read_bytes(), b'old binary')
        self.assertEqual(self.journal.record['phase'], 'aborted')

    def test_unknown_backup_signer_with_revoked_keys_blocks_rollback(self):
        policy = SimpleNamespace(revoked_keys={'a' * 64}, revoked_versions=set())
        with patch('agent.update_policy_store.load_policy', return_value=policy):
            with self.assertRaises(PermissionError):
                self.backend.rollback({'id': 'a' * 32, 'from_version': '1.5.0'})

    def test_authorized_backup_signer_allows_rollback_after_rotation(self):
        old_signer, target_signer = 'b' * 64, 'c' * 64
        previous = {'schema': 1, 'version': '1.5.0', 'sha256': hashlib.sha256(b'old binary').hexdigest(),
                    'signer_key_id': old_signer}
        (self.protected / 'installed-provenance.json').write_text(json.dumps(previous))
        self.backend.prepared = PreparedUpdate(self.backend.prepared.path, self.backend.prepared.manifest, target_signer)
        self.backend.healthy = lambda record: False
        policy = SimpleNamespace(revoked_keys={'a' * 64}, revoked_versions=set())
        with patch('agent.update_policy_store.load_policy', return_value=policy):
            with self.assertRaises(RuntimeError):
                apply_transaction(self.journal, self.backend, from_version='1.5.0', to_version='1.5.1',
                                  sha256=self.backend.prepared.manifest.sha256, signer_key_id=target_signer)
        self.assertEqual(self.journal.record['phase'], 'rolled_back')
        self.assertEqual(self.installed.read_bytes(), b'old binary')
        self.assertEqual(json.loads((self.protected / 'installed-provenance.json').read_text()), previous)

    def test_revoked_or_tampered_backup_provenance_blocks_before_mutation(self):
        previous = {'schema': 1, 'version': '1.5.0', 'sha256': hashlib.sha256(b'old binary').hexdigest(),
                    'signer_key_id': 'a' * 64}
        path = self.protected / 'installed-provenance.json'
        policy = SimpleNamespace(revoked_keys={'a' * 64}, revoked_versions=set())
        for changed in (previous, dict(previous, signer_key_id='b' * 64, sha256='0' * 64)):
            path.write_text(json.dumps(changed))
            with self.subTest(changed=changed), patch('agent.update_policy_store.load_policy', return_value=policy):
                with self.assertRaises((PermissionError, ValueError)):
                    self.run_update()
            self.assertEqual(self.installed.read_bytes(), b'old binary')

    def test_provenance_of_confirmed_update_is_retained_for_next_backup(self):
        signer = 'c' * 64
        self.backend.prepared = PreparedUpdate(self.backend.prepared.path, self.backend.prepared.manifest, signer)
        self.backend.healthy = lambda record: True
        record = apply_transaction(self.journal, self.backend, from_version='1.5.0', to_version='1.5.1',
                                   sha256=self.backend.prepared.manifest.sha256, signer_key_id=signer)
        value = json.loads((self.protected / 'installed-provenance.json').read_text())
        self.assertEqual(value, {'schema': 1, 'version': '1.5.1', 'sha256': record['sha256'],
                                 'signer_key_id': signer})
        # A different key was revoked: this attested signer remains valid.
        policy = SimpleNamespace(revoked_keys={'d' * 64}, revoked_versions=set())
        with patch('agent.update_policy_store.load_policy', return_value=policy):
            self.backend.backup({'id': 'e' * 32, 'from_version': '1.5.1'})
        copied = json.loads((self.protected / ('backup-' + 'e' * 32 + '.provenance.json')).read_text())
        self.assertEqual(copied, value)

    def test_revocation_after_interruption_prevents_restoring_that_backup(self):
        old_signer = 'b' * 64
        previous = {'schema': 1, 'version': '1.5.0', 'sha256': hashlib.sha256(b'old binary').hexdigest(),
                    'signer_key_id': old_signer}
        (self.protected / 'installed-provenance.json').write_text(json.dumps(previous))
        original_apply = self.backend.apply
        def interrupted(record):
            original_apply(record)
            raise SimulatedPowerLoss()
        self.backend.apply = interrupted
        with self.assertRaises(SimulatedPowerLoss):
            self.run_update()
        policy = SimpleNamespace(revoked_keys={old_signer}, revoked_versions=set())
        with patch('agent.update_policy_store.load_policy', return_value=policy):
            with self.assertRaises(PermissionError):
                recover_transaction(self.journal, self.backend)
        self.assertEqual(self.journal.record['phase'], 'rolling_back')
        self.assertEqual(self.installed.read_bytes(), b'new binary')

    def test_commit_retains_policy_requirement(self):
        path = self.protected / "version-floor.json"
        path.write_text('{"highest_version":"1.5.0","policy_required":true}')
        root = Ed25519PrivateKey.generate()
        active = public(Ed25519PrivateKey.generate())
        policy = signed_policy(root, active, 1)
        state = {"schema": 1, "root": base64.b64encode(public(root)).decode("ascii"),
                 "policy": base64.b64encode(policy).decode("ascii")}
        (self.protected / "trust-policy.json").write_text(json.dumps(state))
        self.backend.commit({"to_version": "1.5.1", "sha256": self.backend.prepared.manifest.sha256})
        self.assertIs(json.loads(path.read_text())["policy_required"], True)

    def test_failed_health_restores_binary_and_keeps_floor(self):
        self.backend.healthy = lambda record: False
        with self.assertRaises(RuntimeError):
            self.run_update()
        self.assertEqual(self.installed.read_bytes(), b"old binary")
        self.assertEqual(self.journal.record["phase"], "rolled_back")
        self.assertEqual(json.loads((self.protected / "version-floor.json").read_text())["highest_version"], "1.5.0")

    def test_power_loss_after_replacement_is_recovered(self):
        original_apply = self.backend.apply
        def interrupted(record):
            original_apply(record)
            raise SimulatedPowerLoss()
        self.backend.apply = interrupted
        with self.assertRaises(SimulatedPowerLoss):
            self.run_update()
        self.assertEqual(self.installed.read_bytes(), b"new binary")
        self.assertEqual(self.journal.record["phase"], "applying")
        result = recover_transaction(self.journal, self.backend)
        self.assertEqual(result["phase"], "rolled_back")
        self.assertEqual(self.installed.read_bytes(), b"old binary")
        self.assertEqual(recover_transaction(self.journal, self.backend)["phase"], "rolled_back")

    def test_tampered_package_is_not_installed(self):
        self.backend.prepared.path.write_bytes(b"modified")
        with self.assertRaises(ValueError):
            self.run_update()
        self.assertEqual(self.installed.read_bytes(), b"old binary")
        self.assertEqual(self.journal.record["phase"], "rolled_back")

    def test_replacement_failure_keeps_old_binary_and_records_rollback(self):
        self.backend.healthy = lambda record: True
        with patch.object(self.backend.security.k, "MoveFileExW", return_value=False):
            with self.assertRaises(OSError):
                self.run_update()
        self.assertEqual(self.installed.read_bytes(), b"old binary")
        self.assertEqual(self.journal.record["phase"], "rolled_back")
        self.assertEqual(list(self.directory.glob(".vyntra-update-*.tmp")), [])

    def test_disk_full_while_creating_backup_keeps_original_and_removes_partial_backup(self):
        @contextmanager
        def full_disk(security, path):
            with path.open("xb"):
                class BrokenFile:
                    def write(self, data):
                        raise OSError(errno.ENOSPC, "simulated disk full")
                yield BrokenFile()
        with patch("agent.binary_updater._protected_output", full_disk):
            with self.assertRaises(OSError):
                self.run_update()
        self.assertEqual(self.installed.read_bytes(), b"old binary")
        self.assertEqual(self.journal.record["phase"], "aborted")
        self.assertEqual(list(self.protected.glob("backup-*.exe")), [])

    def test_existing_backup_is_never_removed_when_exclusive_creation_fails(self):
        record = {"id": "a" * 32, "from_version": "1.5.0"}
        existing = self.protected / ("backup-" + record["id"] + ".exe")
        existing.write_bytes(b"preserve this backup")
        with self.assertRaises(FileExistsError):
            self.backend.backup(record)
        self.assertEqual(existing.read_bytes(), b"preserve this backup")
        self.assertEqual(self.installed.read_bytes(), b"old binary")

    def test_rollback_failure_leaves_recovery_pending_until_storage_recovers(self):
        self.backend.healthy = lambda record: False
        original_replace = self.backend._replace
        calls = 0
        def interrupted_replace(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError(errno.ENOSPC, "simulated disk full during rollback")
            return original_replace(*args, **kwargs)
        self.backend._replace = interrupted_replace
        with self.assertRaises(OSError):
            self.run_update()
        self.assertEqual(self.journal.record["phase"], "rolling_back")
        self.assertEqual(self.installed.read_bytes(), b"new binary")
        self.backend._replace = original_replace
        self.assertEqual(recover_transaction(self.journal, self.backend)["phase"], "rolled_back")
        self.assertEqual(self.installed.read_bytes(), b"old binary")

    def test_untrusted_write_acl_is_rejected(self):
        summary = self.backend.security.summary(None)
        summary["aces"].append(("S-1-5-32-545", 0x2, 0, 0))
        with self.assertRaises(PermissionError):
            _check_install_acl(summary)

    def test_ancestor_allows_unrelated_creation_but_rejects_child_deletion(self):
        summary = self.backend.security.summary(None)
        summary["aces"].append(("S-1-5-11", 0x4, 0, 0))
        _check_ancestor_acl(summary)
        summary["aces"].append(("S-1-5-11", 0x40, 0, 0))
        with self.assertRaises(PermissionError):
            _check_ancestor_acl(summary)

    def test_two_sequential_binary_updates_advance_the_same_floor(self):
        self.backend.healthy = lambda record: True
        self.run_update()
        path = self.protected / ("package-" + "b" * 32 + ".tmp")
        path.write_bytes(b"third binary")
        now = datetime.now(timezone.utc)
        manifest = UpdateManifest((1, 5, 2), "windows-x64-client", "stable", len(path.read_bytes()),
                                  hashlib.sha256(path.read_bytes()).hexdigest(), now, now + timedelta(days=1))
        self.backend.prepared = PreparedUpdate(path, manifest)
        result = apply_transaction(self.journal, self.backend, from_version="1.5.1", to_version="1.5.2",
                                   sha256=manifest.sha256)
        self.assertEqual(result["phase"], "complete")
        self.assertEqual(self.installed.read_bytes(), b"third binary")
        self.assertEqual(json.loads((self.protected / "version-floor.json").read_text())["highest_version"], "1.5.2")

    def test_power_loss_after_floor_commit_is_recoverable(self):
        self.backend.healthy = lambda record: True
        commit = self.backend.commit
        def interrupted(record):
            commit(record)
            raise SimulatedPowerLoss()
        self.backend.commit = interrupted
        with self.assertRaises(SimulatedPowerLoss):
            self.run_update()
        self.assertEqual(self.journal.record["phase"], "committing")
        self.backend.commit = commit
        self.assertEqual(recover_transaction(self.journal, self.backend)["phase"], "complete")
        self.assertEqual(json.loads((self.protected / "version-floor.json").read_text())["highest_version"], "1.5.1")

    def test_interrupted_commit_with_failed_health_rolls_back_without_lowering_floor(self):
        self.backend.healthy = lambda record: True
        commit = self.backend.commit
        def interrupted(record):
            commit(record)
            raise SimulatedPowerLoss()
        self.backend.commit = interrupted
        with self.assertRaises(SimulatedPowerLoss):
            self.run_update()
        self.backend.commit = commit
        self.backend.healthy = lambda record: False
        self.assertEqual(recover_transaction(self.journal, self.backend)["phase"], "rolled_back")
        self.assertEqual(self.installed.read_bytes(), b"old binary")
        self.assertEqual(json.loads((self.protected / "version-floor.json").read_text())["highest_version"], "1.5.1")

    def test_health_rejects_a_mismatching_executable_version(self):
        self.backend.installed_version = lambda: "1.5.0"
        record = {"id": "1" * 32, "to_version": "1.5.1", "sha256": hashlib.sha256(b"old binary").hexdigest()}
        with patch("agent.binary_updater.subprocess.run") as run:
            self.assertFalse(self.backend.healthy(record))
            run.assert_not_called()

    def test_corrupt_backup_prevents_application(self):
        with patch("agent.binary_updater._hash", return_value="0" * 64):
            with self.assertRaises(OSError):
                self.run_update()
        self.assertEqual(self.installed.read_bytes(), b"old binary")
        self.assertEqual(self.journal.record["phase"], "aborted")

    def test_health_rejects_self_check_version_mismatch(self):
        self.backend.installed_version = lambda: "1.5.1"
        record = {"id": "2" * 32, "to_version": "1.5.1", "sha256": hashlib.sha256(b"old binary").hexdigest()}
        def self_check(args, **kwargs):
            Path(args[-1]).write_text(json.dumps({"managed_schema": "prefeitura-managed-v1", "tray_module": "WindowsTray",
                                                "icon_packaged": True, "version": "1.5.0"}))
            return SimpleNamespace(returncode=0)
        with patch("agent.binary_updater.subprocess.run", side_effect=self_check):
            self.assertFalse(self.backend.healthy(record))

    def test_health_probe_exception_is_a_failure_not_a_stalled_recovery(self):
        self.backend.installed_version = lambda: "1.5.1"
        record = {"id": "3" * 32, "to_version": "1.5.1", "sha256": hashlib.sha256(b"old binary").hexdigest()}
        def self_check(args, **kwargs):
            Path(args[-1]).write_text(json.dumps({"managed_schema": "prefeitura-managed-v1", "tray_module": "WindowsTray",
                                                "icon_packaged": True, "version": "1.5.1"}))
            return SimpleNamespace(returncode=0)
        def failed_probe(path):
            raise RuntimeError("interactive session was closed")
        self.backend.health_probe = failed_probe
        with patch("agent.binary_updater.subprocess.run", side_effect=self_check):
            self.assertFalse(self.backend.healthy(record))

    def test_recovery_can_restore_missing_executable(self):
        original_apply = self.backend.apply
        def interrupted(record):
            original_apply(record)
            raise SimulatedPowerLoss()
        self.backend.apply = interrupted
        with self.assertRaises(SimulatedPowerLoss):
            self.run_update()
        self.installed.unlink()
        self.assertEqual(recover_transaction(self.journal, self.backend)["phase"], "rolled_back")
        self.assertEqual(self.installed.read_bytes(), b"old binary")


if __name__ == "__main__":
    unittest.main()
