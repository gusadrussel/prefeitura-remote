"""Publish immutable update artifacts and separately signed release metadata.

The release signing key never belongs on the server. Clients must independently
authenticate the manifest and verify the downloaded bytes against its hash.
"""

import re
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, Response

from agent.update_manifest import MAX_MANIFEST_BYTES, MAX_PACKAGE_BYTES


updates_router = APIRouter(prefix="/api/v1/updates", tags=["updates"])
_LABEL = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_HEADERS = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}


def _artifact(request: Request, platform: str, channel: str, *parts: str) -> Path:
    """Resolve only repository-controlled paths; reject links and path escapes."""
    root_setting = request.app.state.settings.update_repository
    if not root_setting or any(len(s) > 64 or not _LABEL.fullmatch(s) for s in (platform, channel)):
        raise HTTPException(status_code=404, detail="Atualização não disponível", headers=_HEADERS)
    try:
        root = Path(root_setting).resolve(strict=True)
        if not root.is_dir():
            raise OSError("Repositório inválido")
        current = root
        for part in (platform, channel, *parts):
            current = current / part
            if current.is_symlink():
                raise OSError("Links não são permitidos")
        resolved = current.resolve(strict=True)
        if not resolved.is_relative_to(root) or not resolved.is_file():
            raise OSError("Arquivo inválido")
        return resolved
    except (OSError, RuntimeError, ValueError):
        raise HTTPException(status_code=404, detail="Atualização não disponível", headers=_HEADERS) from None


@updates_router.get("/{platform}/{channel}/manifest")
def update_manifest(request: Request, platform: str, channel: str):
    path = _artifact(request, platform, channel, "manifest.json")
    try:
        with path.open("rb") as source:
            raw = source.read(MAX_MANIFEST_BYTES + 1)
    except OSError:
        raise HTTPException(status_code=503, detail="Manifesto indisponível", headers=_HEADERS) from None
    if not 1 <= len(raw) <= MAX_MANIFEST_BYTES:
        raise HTTPException(status_code=503, detail="Manifesto indisponível", headers=_HEADERS)
    return Response(raw, media_type="application/json", headers=_HEADERS)


@updates_router.get("/{platform}/{channel}/package/{sha256}")
def update_package(request: Request, platform: str, channel: str, sha256: str):
    if not _SHA256.fullmatch(sha256):
        raise HTTPException(status_code=404, detail="Atualização não disponível", headers=_HEADERS)
    path = _artifact(request, platform, channel, "packages", sha256)
    try:
        size = path.stat().st_size
    except OSError:
        raise HTTPException(status_code=503, detail="Pacote indisponível", headers=_HEADERS) from None
    if not 1 <= size <= MAX_PACKAGE_BYTES:
        raise HTTPException(status_code=503, detail="Pacote indisponível", headers=_HEADERS)
    return FileResponse(path, media_type="application/octet-stream", headers=_HEADERS)
