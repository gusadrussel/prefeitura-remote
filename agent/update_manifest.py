"""Strict authentication of release metadata; does not download or install updates.

The caller supplies the trusted Ed25519 public key and expected platform/channel.
The signature covers the UTF-8 canonical JSON bytes of the ``signed`` object:
sorted keys, no whitespace and ASCII escaping, as produced by ``canonical_bytes``.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import re


MAX_MANIFEST_BYTES = 16 * 1024
MAX_PACKAGE_BYTES = 512 * 1024 * 1024
_VERSION = re.compile(r"(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\Z")
_LABEL = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
_FIELDS = {"version", "platform", "channel", "size", "sha256", "issued_at", "expires_at"}


class ManifestError(ValueError):
    """Untrusted manifest is invalid or cannot be authenticated."""


@dataclass(frozen=True)
class UpdateManifest:
    version: tuple[int, int, int]
    platform: str
    channel: str
    size: int
    sha256: str
    issued_at: datetime
    expires_at: datetime


def canonical_bytes(signed: dict) -> bytes:
    """Encode the signed object deterministically, independently of envelope formatting."""
    return json.dumps(signed, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError("Manifesto contém chave duplicada")
        result[key] = value
    return result


def _timestamp(value):
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        raise ManifestError("Data do manifesto inválida")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise ManifestError("Data do manifesto inválida") from None


def _verify_signature(public_key: bytes, signature: bytes, data: bytes) -> None:
    # Import on use: an unavailable cryptographic backend must never mean acceptance.
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        raise ManifestError("Verificador Ed25519 indisponível") from None
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, data)
    except (InvalidSignature, ValueError):
        raise ManifestError("Assinatura do manifesto inválida") from None


def verify_manifest(raw: bytes, *, public_key: bytes, expected_platform: str,
                    expected_channel: str, now: datetime | None = None) -> UpdateManifest:
    """Authenticate release metadata with a caller-selected trust anchor.

    Supplying a key here does not establish its provenance. Callers must separately
    define trusted key distribution, key rotation, rollback policy and artifact checks.
    """
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= MAX_MANIFEST_BYTES:
        raise ManifestError("Tamanho de manifesto inválido")
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise ManifestError("Chave pública Ed25519 inválida")
    if any(not isinstance(v, str) or len(v) > 64 or not _LABEL.fullmatch(v)
           for v in (expected_platform, expected_channel)):
        raise ManifestError("Plataforma ou canal esperado inválido")
    try:
        envelope = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                              parse_constant=lambda value: (_ for _ in ()).throw(ManifestError("JSON inválido")))
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ManifestError("JSON do manifesto inválido") from None
    if not isinstance(envelope, dict) or set(envelope) != {"signed", "signature"}:
        raise ManifestError("Envelope de manifesto inválido")
    signed = envelope["signed"]
    if not isinstance(signed, dict) or set(signed) != _FIELDS:
        raise ManifestError("Campos do manifesto inválidos")
    version = signed["version"]
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise ManifestError("Versão do manifesto inválida")
    if signed["platform"] != expected_platform or signed["channel"] != expected_channel:
        raise ManifestError("Plataforma ou canal do manifesto incompatível")
    size = signed["size"]
    if type(size) is not int or not 1 <= size <= MAX_PACKAGE_BYTES:
        raise ManifestError("Tamanho do pacote inválido")
    digest = signed["sha256"]
    if not isinstance(digest, str) or not _HASH.fullmatch(digest):
        raise ManifestError("SHA-256 do pacote inválido")
    issued_at, expires_at = _timestamp(signed["issued_at"]), _timestamp(signed["expires_at"])
    current = now if now is not None else datetime.now(timezone.utc)
    if not isinstance(current, datetime) or current.utcoffset() is None:
        raise ValueError("Relógio deve incluir fuso horário")
    if not issued_at <= current < expires_at or expires_at <= issued_at:
        raise ManifestError("Manifesto fora do período de validade")
    encoded = envelope["signature"]
    if not isinstance(encoded, str):
        raise ManifestError("Assinatura do manifesto inválida")
    try:
        signature = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise ManifestError("Assinatura do manifesto inválida") from None
    if len(signature) != 64 or base64.b64encode(signature).decode("ascii") != encoded:
        raise ManifestError("Assinatura do manifesto inválida")
    _verify_signature(public_key, signature, canonical_bytes(signed))
    return UpdateManifest(tuple(map(int, version.split("."))), expected_platform, expected_channel,
                          size, digest, issued_at, expires_at)
