import unittest

from agent.update_transaction import _validate, apply_transaction, recover_transaction


class Journal:
    def __init__(self, record=None):
        self.record = record

    def load(self):
        return dict(self.record) if self.record else None

    def save(self, value):
        self.record = _validate(value)


class Backend:
    def __init__(self):
        self.actions = []

    def backup(self, record): self.actions.append("backup")
    def apply(self, record): self.actions.append("apply")
    def healthy(self, record): self.actions.append("healthy"); return True
    def rollback(self, record): self.actions.append("rollback")
    def commit(self, record): self.actions.append("commit")


class TransactionTests(unittest.TestCase):
    def test_forward_transaction_and_pending_refusal(self):
        journal, backend = Journal(), Backend()
        result = apply_transaction(journal, backend, from_version="1.5.0", to_version="1.5.1", sha256="a" * 64)
        self.assertEqual(result["phase"], "complete")
        self.assertEqual(backend.actions, ["backup", "apply", "healthy", "commit"])
        journal.record["phase"] = "applying"
        with self.assertRaises(RuntimeError):
            apply_transaction(journal, backend, from_version="1.5.0", to_version="1.5.1", sha256="a" * 64)

    def test_incomplete_backup_aborts_without_mutating_installation(self):
        journal, backend = Journal(), Backend()
        record = {"schema": 1, "id": "a" * 32, "from_version": "1.5.0", "to_version": "1.5.1",
                  "sha256": "b" * 64, "phase": "backing_up"}
        journal.save(record)
        self.assertEqual(recover_transaction(journal, backend)["phase"], "aborted")
        self.assertEqual(backend.actions, [])

    def test_rejects_downgrade_and_invalid_state(self):
        journal, backend = Journal(), Backend()
        for old, new, digest in (("1.5.1", "1.5.0", "a" * 64), ("1.5.0", "1.5.1", "garbage")):
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                apply_transaction(journal, backend, from_version=old, to_version=new, sha256=digest)
        self.assertEqual(backend.actions, [])

    def test_rejects_boolean_schema(self):
        record = {"schema": True, "id": "a" * 32, "from_version": "1.5.0",
                  "to_version": "1.5.1", "sha256": "b" * 64, "phase": "prepared"}
        with self.assertRaises(ValueError):
            _validate(record)

    def test_v2_journal_requires_well_formed_signer(self):
        record = {"schema": 2, "id": "a" * 32, "from_version": "1.5.0", "to_version": "1.5.1",
                  "sha256": "b" * 64, "phase": "prepared", "signer_key_id": "c" * 64}
        self.assertEqual(_validate(record)["signer_key_id"], "c" * 64)
        for invalid in (None, "wrong", "F" * 64):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                _validate(dict(record, signer_key_id=invalid))


if __name__ == "__main__":
    unittest.main()
