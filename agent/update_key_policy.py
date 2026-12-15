"""Verification of offline-root signed update-key policies.

This module does not activate policies or provide durable anti-rollback storage.
The caller must persist each accepted policy atomically under an administrator-
only ACL, reject rollback of that state, and use its active key at every trust
boundary. In particular, a compromised release key must not be used as root.
"""
from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hashlib
import json
import re

from agent.update_client import parse_version
from agent.update_manifest import canonical_bytes, _verify_signature

_DOMAIN = b"Vyntra update key policy v1\x00"
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_FIELDS = {"generation", "active_key", "revoked_keys", "revoked_versions"}
_MAX_BYTES = 65536


@dataclass(frozen=True)
class KeyPolicy:
    generation: int
    active_key: bytes
    revoked_keys: frozenset[str]
    revoked_versions: frozenset[str]


def key_id(public_key: bytes) -> str:
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise ValueError("Chave pública Ed25519 inválida")
    return hashlib.sha256(public_key).hexdigest()


def _unique(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Chave JSON duplicada")
        result[name] = value
    return result


def _decode(value, length):
    if not isinstance(value, str):
        raise ValueError("Base64 inválido")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("Base64 inválido") from None
    if len(decoded) != length or base64.b64encode(decoded).decode("ascii") != value:
        raise ValueError("Base64 inválido")
    return decoded


def verify_policy(raw: bytes, *, root_key: bytes) -> KeyPolicy:
    """Authenticate policy bytes against an independently provisioned root key."""
    key_id(root_key)
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= _MAX_BYTES:
        raise ValueError("Tamanho de política inválido")
    try:
        envelope = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                              parse_constant=lambda value: (_ for _ in ()).throw(ValueError("JSON inválido")))
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError("Política JSON inválida") from None
    if not isinstance(envelope, dict) or set(envelope) != {"signed", "signature"}:
        raise ValueError("Envelope de política inválido")
    signed = envelope["signed"]
    if not isinstance(signed, dict) or set(signed) != _FIELDS:
        raise ValueError("Campos de política inválidos")
    generation = signed["generation"]
    if type(generation) is not int or not 1 <= generation <= 2**63 - 1:
        raise ValueError("Geração de política inválida")
    active = _decode(signed["active_key"], 32)
    if active == root_key:
        raise ValueError("A chave raiz offline não pode assinar pacotes")
    keys = signed["revoked_keys"]
    versions = signed["revoked_versions"]
    if not isinstance(keys, list) or len(keys) > 512 or any(not isinstance(k, str) or not _HASH.fullmatch(k) for k in keys):
        raise ValueError("Lista de chaves revogadas inválida")
    if not isinstance(versions, list) or len(versions) > 512 or any(not isinstance(v, str) for v in versions):
        raise ValueError("Lista de versões revogadas inválida")
    for version in versions:
        parse_version(version)
    if len(set(keys)) != len(keys) or len(set(versions)) != len(versions):
        raise ValueError("Revogação duplicada")
    if key_id(active) in keys:
        raise ValueError("Chave ativa foi revogada")
    _verify_signature(root_key, _decode(envelope["signature"], 64), _DOMAIN + canonical_bytes(signed))
    return KeyPolicy(generation, active, frozenset(keys), frozenset(versions))


def verify_transition(raw: bytes, *, root_key: bytes, previous: KeyPolicy | None) -> KeyPolicy:
    """Validate exactly one sequential policy transition, failing closed."""
    candidate = verify_policy(raw, root_key=root_key)
    expected = 1 if previous is None else previous.generation + 1
    if candidate.generation != expected:
        raise ValueError("Geração de política repetida ou fora de sequência")
    if previous is not None:
        if not previous.revoked_keys <= candidate.revoked_keys or not previous.revoked_versions <= candidate.revoked_versions:
            raise ValueError("Revogações anteriores não podem ser removidas")
        if previous.active_key != candidate.active_key and key_id(previous.active_key) not in candidate.revoked_keys:
            raise ValueError("A chave substituída deve ser revogada")
    return candidate
