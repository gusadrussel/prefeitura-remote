"""Protected journal and recovery coordinator for a future update applicator.

There is intentionally no production installation backend here. A backend must
first be implemented and validated for the precise signed package format and
all of the installation state it mutates. The caller must hold an exclusive
cross-process update lock throughout every operation.
"""
from __future__ import annotations

import json
import re
import uuid

from agent.managed import validate_acl
from agent.privileged_update import _read_admin_only
from agent.update_client import parse_version


_PHASES = {"backing_up", "prepared", "applying", "validating", "rolling_back",
           "committing", "rolled_back", "aborted", "complete"}
_TERMINAL = {"rolled_back", "aborted", "complete"}
_HASH = re.compile(r"[0-9a-f]{64}\Z")


def _validate(record):
    fields = {"schema", "id", "from_version", "to_version", "sha256", "phase"}
    if not isinstance(record, dict) or type(record.get("schema")) is not int:
        raise ValueError("Registro de atualização inválido")
    if record["schema"] == 2:
        fields.add("signer_key_id")
    elif record["schema"] != 1:
        raise ValueError("Registro de atualização inválido")
    if set(record) != fields:
        raise ValueError("Registro de atualização inválido")
    if not isinstance(record["id"], str) or not re.fullmatch(r"[0-9a-f]{32}", record["id"]):
        raise ValueError("Identificador de atualização inválido")
    if parse_version(record["to_version"]) <= parse_version(record["from_version"]):
        raise ValueError("Atualização não avança a versão")
    if not isinstance(record["sha256"], str) or not _HASH.fullmatch(record["sha256"]):
        raise ValueError("Hash de atualização inválido")
    if record["schema"] == 2 and (not isinstance(record["signer_key_id"], str)
                                   or not _HASH.fullmatch(record["signer_key_id"])):
        raise ValueError("Identidade do assinante inválida")
    if record["phase"] not in _PHASES:
        raise ValueError("Fase de atualização inválida")
    return dict(record)


class ProtectedJournal:
    """Administrator-only atomic journal using the managed Windows boundary."""
    def __init__(self, security):
        if not security.context()["elevated"]:
            raise PermissionError("Diário de atualização exige elevação")
        self.security = security
        root = security.root()
        security.check_directory(root)
        self.directory = root / "updates"
        security.prepare_source_directory(self.directory)
        with security.opened(self.directory, directory=True) as handle:
            validate_acl(security.summary(handle), directory=True, source=True, caller_sid=None)
        self.path = self.directory / "transaction.json"

    def load(self):
        try:
            raw = _read_admin_only(self.security, self.path)
        except FileNotFoundError:
            return None
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("Registro contém chave duplicada")
                result[key] = value
            return result
        try:
            return _validate(json.loads(raw.decode("utf-8"), object_pairs_hook=unique))
        except (UnicodeError, ValueError, TypeError, RecursionError):
            raise ValueError("Registro de atualização inválido") from None

    def save(self, record):
        value = _validate(record)
        raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
        self.security.write_profile(self.path, raw, None, replace=True, source=True)
        if _read_admin_only(self.security, self.path) != raw:
            raise OSError("Diário de atualização não foi confirmado")


def _phase(journal, record, phase):
    result = dict(record, phase=phase)
    journal.save(result)
    return result


def recover_transaction(journal, backend):
    """Recover a pending transaction; backend operations must be idempotent.

    ``backup`` must never modify the installation. ``rollback`` must restore
    every changed component even after partial application, and ``commit``
    must atomically advance protected version state only after health succeeds.
    """
    record = journal.load()
    if record is None or record["phase"] in _TERMINAL:
        return record
    if record["phase"] in {"backing_up", "prepared"}:
        return _phase(journal, record, "aborted")
    if record["phase"] == "committing":
        if backend.healthy(record):
            backend.commit(record)
            return _phase(journal, record, "complete")
        # The floor may already have advanced; rollback is explicitly authorized
        # recovery and must never silently lower the protected high-water mark.
    record = _phase(journal, record, "rolling_back")
    backend.rollback(record)
    return _phase(journal, record, "rolled_back")


def apply_transaction(journal, backend, *, from_version, to_version, sha256, signer_key_id=None):
    """Apply using an explicitly supplied backend; no production backend exists.

    A real backend must authenticate the signed manifest and bytes again, use
    only fixed trusted paths, hold the exclusive lock, refuse running processes,
    and provide durable backups and health validation. Do not pass a backend
    that runs an installer without covering its complete side effects.
    """
    previous = journal.load()
    if previous is not None and previous["phase"] not in _TERMINAL:
        raise RuntimeError("Recuperação de atualização pendente")
    record = {"schema": 1 if signer_key_id is None else 2, "id": uuid.uuid4().hex,
              "from_version": from_version, "to_version": to_version, "sha256": sha256,
              "phase": "backing_up"}
    if signer_key_id is not None:
        record["signer_key_id"] = signer_key_id
    record = _validate(record)
    journal.save(record)
    try:
        backend.backup(record)
        record = _phase(journal, record, "prepared")
        record = _phase(journal, record, "applying")
        backend.apply(record)
        record = _phase(journal, record, "validating")
        if not backend.healthy(record):
            raise RuntimeError("Nova versão não passou na verificação")
        record = _phase(journal, record, "committing")
        backend.commit(record)
        return _phase(journal, record, "complete")
    except Exception:
        # A failed commit may already have advanced the protected version;
        # leave it for idempotent recovery rather than guessing what happened.
        if journal.load()["phase"] != "committing":
            recover_transaction(journal, backend)
        raise
