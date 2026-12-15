"""Fetch authenticated update metadata and stage matching package bytes.

The caller supplies a locally trusted Ed25519 key. This module does not run a
package: an elevated installer must independently re-verify it in a protected
directory before execution and must provide recovery and health checking.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import quote, urlsplit
from urllib.request import Request

from agent.http_transport import open_agent_request
from agent.update_manifest import MAX_MANIFEST_BYTES, ManifestError, UpdateManifest, verify_manifest


_LABEL = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
_VERSION = re.compile(r"(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\Z")


class UpdateError(ValueError):
    """A release could not be safely retrieved or staged."""


def parse_version(value: str) -> tuple[int, int, int]:
    if not isinstance(value, str) or not _VERSION.fullmatch(value):
        raise UpdateError("Versão instalada inválida")
    return tuple(map(int, value.split(".")))


def _base_url(server_url: str) -> str:
    if (not isinstance(server_url, str) or not server_url or len(server_url) > 2048
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in server_url)):
        raise UpdateError("URL de atualização inválida")
    try:
        parsed = urlsplit(server_url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or parsed.query or parsed.fragment):
            raise ValueError()
        _ = parsed.port
    except ValueError:
        raise UpdateError("Atualizações exigem uma URL HTTPS válida") from None
    return server_url.rstrip("/")


def _label(value: str) -> str:
    if not isinstance(value, str) or len(value) > 64 or not _LABEL.fullmatch(value):
        raise UpdateError("Plataforma ou canal inválido")
    return quote(value, safe="")


def _read_bounded(response, maximum: int) -> bytes:
    data = bytearray()
    while len(data) <= maximum:
        part = response.read(min(64 * 1024, maximum + 1 - len(data)))
        if not part:
            break
        data.extend(part)
    if len(data) > maximum:
        raise UpdateError("Resposta excede o tamanho permitido")
    return bytes(data)


def check_for_update(server_url: str, *, public_key: bytes, platform: str, channel: str,
                     installed_version: str, minimum_version: str | None = None,
                     now=None, opener=None) -> UpdateManifest | None:
    """Return newer authenticated metadata, or None when already up to date.

    ``minimum_version`` is a protected, persisted high-water mark supplied by
    the application. A server may never lower it. No remote key is trusted.
    """
    installed = parse_version(installed_version)
    floor = installed
    if minimum_version is not None:
        floor = max(floor, parse_version(minimum_version))
    url = f"{_base_url(server_url)}/api/v1/updates/{_label(platform)}/{_label(channel)}/manifest"
    request = Request(url, headers={"Accept": "application/json"})
    open_request = opener or open_agent_request
    with open_request(request, timeout=20) as response:
        raw = _read_bounded(response, MAX_MANIFEST_BYTES)
    manifest = verify_manifest(raw, public_key=public_key, expected_platform=platform,
                               expected_channel=channel, now=now)
    if manifest.version < floor:
        raise UpdateError("Manifesto oferece versão anterior à versão protegida")
    # After an authorized rollback, the installed binary may be older than the
    # protected high-water mark. Reinstalling that exact signed version is not
    # a downgrade and permits recovery without waiting for a newer release.
    return manifest if manifest.version > installed else None


def download_update(server_url: str, manifest: UpdateManifest, directory: Path, *, opener=None) -> Path:
    """Download and verify the exact signed package into a caller-owned directory.

    The directory's access control is the caller's responsibility. Never trust
    the returned path for elevated execution without a fresh verification in an
    administrator-protected location.
    """
    if not isinstance(manifest, UpdateManifest):
        raise UpdateError("Manifesto autenticado obrigatório")
    url = (f"{_base_url(server_url)}/api/v1/updates/{_label(manifest.platform)}/"
           f"{_label(manifest.channel)}/package/{manifest.sha256}")
    request = Request(url, headers={"Accept": "application/octet-stream", "Accept-Encoding": "identity"})
    open_request = opener or open_agent_request
    path = None
    try:
        with open_request(request, timeout=30) as response:
            fd, name = tempfile.mkstemp(prefix="vyntra-update-", suffix=".tmp", dir=directory)
            path = Path(name)
            with os.fdopen(fd, "wb") as output:
                copy_verified(response, output, manifest)
                output.flush()
                os.fsync(output.fileno())
        return path
    except BaseException:
        if path is not None:
            path.unlink(missing_ok=True)
        raise


def copy_verified(source, target, manifest: UpdateManifest) -> None:
    """Copy the signed number of bytes and fail closed on any mismatch."""
    if not isinstance(manifest, UpdateManifest):
        raise UpdateError("Manifesto autenticado obrigatório")
    digest = hashlib.sha256()
    size = 0
    while True:
        chunk = source.read(min(1024 * 1024, manifest.size + 1 - size))
        if not chunk:
            break
        size += len(chunk)
        if size > manifest.size:
            raise UpdateError("Pacote excede o tamanho assinado")
        digest.update(chunk)
        if target.write(chunk) != len(chunk):
            raise OSError("Gravação incompleta do pacote")
    if size != manifest.size or not hmac.compare_digest(digest.hexdigest(), manifest.sha256):
        raise UpdateError("Pacote não corresponde ao manifesto assinado")
