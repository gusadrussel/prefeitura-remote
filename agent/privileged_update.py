"""Privileged update *preparation*, deliberately without package execution.

An update package received in a user's cache is not a trusted input. This
boundary instead obtains fresh signed metadata and bytes over HTTPS and writes
them into a directory accessible only to administrators and SYSTEM. The
installed client needs a separate, independently verified applicator before a
prepared package can be executed; this module does not implement an applicator.
"""
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import uuid
from urllib.request import Request

from agent import __version__
from agent.http_transport import open_agent_request
from agent.managed import validate_acl, verify_install
from agent.update_client import UpdateError, _base_url, check_for_update, copy_verified, parse_version
from agent.update_manifest import UpdateManifest


@dataclass(frozen=True)
class PreparedUpdate:
    path: Path
    manifest: UpdateManifest
    signer_key_id: str | None = None


def _protected_floor_state(raw):
    """Parse an administrator-maintained high-water mark, rejecting ambiguity."""
    def unique(pairs):
        data = {}
        for key, value in pairs:
            if key in data:
                raise ValueError("Estado de versão contém chave duplicada")
            data[key] = value
        return data
    try:
        state = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError("Estado protegido de versão inválido") from None
    if (not isinstance(state, dict) or not {"highest_version"} <= set(state)
            or set(state) - {"highest_version", "sha256", "policy_required"}
            or ("policy_required" in state and state["policy_required"] is not True)):
        raise ValueError("Estado protegido de versão inválido")
    parse_version(state["highest_version"])
    digest = state.get("sha256")
    if "sha256" in state and (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
        raise ValueError("Hash protegido de versão inválido")
    return state["highest_version"], digest


def _protected_floor(raw):
    return _protected_floor_state(raw)[0]


@contextmanager
def _protected_output(security, path):
    """Create an exclusive admin-only, non-inherited file using the Win32 API."""
    import msvcrt
    with security.attributes("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)") as attrs:
        handle = security.k.CreateFileW(str(path), 0xc0000000, 0, ctypes.byref(attrs), 1, 0x80, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        validate_acl(security.summary(handle), source=True, caller_sid=None)
        descriptor = msvcrt.open_osfhandle(handle, os.O_BINARY | os.O_WRONLY)
    except BaseException:
        security.k.CloseHandle(handle)
        # CreateFileW succeeded with CREATE_NEW: this path was created by us.
        # Cleanup must never remove an object when creation itself failed.
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    try:
        output = os.fdopen(descriptor, "wb")
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    with output:
        yield output
        output.flush()
        os.fsync(output.fileno())


def _read_admin_only(security, path):
    # Keep the checked handle open while reading, and reject even an ACE for
    # the elevated user's own SID: the same SID may run unelevated.
    with security.opened(path) as handle:
        validate_acl(security.summary(handle), source=True, caller_sid=None)
        buffer = ctypes.create_string_buffer(65537)
        count = wintypes.DWORD()
        security.checked(security.k.ReadFile(handle, buffer, len(buffer), ctypes.byref(count), None))
        if count.value > 65536:
            raise ValueError("Arquivo protegido excede o limite")
        return buffer.raw[:count.value]


def prepare_privileged_update(*, security=None, opener=None, now=None, installed_version=None):
    """Authenticate and stage an update in admin-only storage, or return None.

    Provisioning must install trusted-ed25519.pub (32 raw bytes) and
    version-floor.json under the protected updates directory. The high-water
    mark must be updated transactionally only after a verified successful
    install. This preparation never changes the mark and never runs a package.
    """
    if security is None:
        from agent.windows_security import WindowsSecurity
        security = WindowsSecurity()
    if not security.context()["elevated"]:
        raise PermissionError("Preparação protegida exige administrador elevado")
    root = security.root()
    security.check_directory(root)
    profile = verify_install(security)
    protected = root / "updates"
    security.prepare_source_directory(protected)
    with security.opened(protected, directory=True) as directory:
        validate_acl(security.summary(directory), directory=True, source=True, caller_sid=None)
    from agent.update_policy_store import load_policy
    policy = load_policy(security, protected)
    key = policy.active_key if policy is not None else _read_admin_only(security, protected / "trusted-ed25519.pub")
    if len(key) != 32:
        raise ValueError("Chave pública protegida inválida")
    floor, floor_hash = _protected_floor_state(_read_admin_only(security, protected / "version-floor.json"))
    network = opener or open_agent_request
    release = check_for_update(profile["server_url"], public_key=key, platform="windows-x64-client",
                               channel="stable", installed_version=installed_version or __version__,
                               minimum_version=floor, now=now, opener=network)
    if release is None:
        return None
    if policy is not None and ".".join(map(str, release.version)) in policy.revoked_versions:
        raise UpdateError("Versão de atualização revogada pela política protegida")
    if release.version == parse_version(floor) and (floor_hash is None or not hmac.compare_digest(floor_hash, release.sha256)):
        raise UpdateError("Recuperação da versão protegida exige o mesmo pacote confirmado")
    target = protected / ("package-" + uuid.uuid4().hex + ".tmp")
    url = (f"{_base_url(profile['server_url'])}/api/v1/updates/windows-x64-client/"
           f"stable/package/{release.sha256}")
    created = False
    try:
        request = Request(url, headers={"Accept": "application/octet-stream", "Accept-Encoding": "identity"})
        with network(request, timeout=30) as response, _protected_output(security, target) as output:
            created = True
            copy_verified(response, output, release)
        # Record the identity of the exact key supplied to the verifier, not
        # any signer identifier provided by the server or by the package.
        return PreparedUpdate(target, release, hashlib.sha256(key).hexdigest())
    except BaseException:
        if created:
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass
        raise
