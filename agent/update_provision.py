"""Provision the update trust anchor from the installed, protected bundle.

Only an elevated installer may call this operation.  Paths are fixed; the
candidate is never obtained from a user profile or a command-line argument.
Existing trust and version state are immutable here, including after retries.
"""
import ctypes
from ctypes import wintypes
import json

from agent.binary_updater import WindowsBinaryBackend, _check_install_acl
from agent.managed import validate_acl, verify_install
from agent.privileged_update import _protected_floor, _read_admin_only
from agent.update_client import parse_version


def _candidate(security, backend):
    backend._check_install()
    bundle = backend.directory / "VyntraUpdater"
    with security.opened(bundle, directory=True) as handle:
        _check_install_acl(security.summary(handle))
    with security.opened(bundle / "update-public-key.bin") as handle:
        _check_install_acl(security.summary(handle))
        buffer = ctypes.create_string_buffer(33)
        count = wintypes.DWORD()
        security.checked(security.k.ReadFile(handle, buffer, len(buffer), ctypes.byref(count), None))
        if count.value != 32:
            raise ValueError("Chave pública de atualização inválida")
        return buffer.raw[:32]


def _bundle_bytes(security, backend, name, *, maximum):
    """Read a trust artifact only from the administrator-protected bundle."""
    backend._check_install()
    bundle = backend.directory / "VyntraUpdater"
    with security.opened(bundle, directory=True) as handle:
        _check_install_acl(security.summary(handle))
    path = bundle / name
    with security.opened(path) as handle:
        _check_install_acl(security.summary(handle))
        buffer = ctypes.create_string_buffer(maximum + 1)
        count = wintypes.DWORD()
        security.checked(security.k.ReadFile(handle, buffer, maximum + 1,
                                             ctypes.byref(count), None))
        if count.value > maximum:
            raise ValueError(f"Artefato de confianÃ§a excede o limite: {name}")
        return buffer.raw[:count.value]


def provision_update_policy(*, security=None, backend=None):
    """Install the externally supplied root-signed release-key policy."""
    if security is None:
        from agent.windows_security import WindowsSecurity
        security = WindowsSecurity()
    if not security.context()["elevated"]:
        raise PermissionError("Provisionamento da polÃ­tica exige administrador elevado")
    backend = backend or WindowsBinaryBackend(security)
    root_key = _bundle_bytes(security, backend, "update-root-key.bin", maximum=32)
    policy = _bundle_bytes(security, backend, "update-trust-policy.json", maximum=65536)
    if len(root_key) != 32:
        raise ValueError("Raiz pÃºblica de atualizaÃ§Ã£o invÃ¡lida")
    from agent.update_policy_store import provision_policy
    return provision_policy(root_key, policy, security=security)


def provision_update_key(*, security=None, backend=None):
    if security is None:
        from agent.windows_security import WindowsSecurity
        security = WindowsSecurity()
    if not security.context()["elevated"]:
        raise PermissionError("Provisionamento exige administrador elevado")
    profile = verify_install(security)
    sid = profile["authorized_sid"]
    backend = backend or WindowsBinaryBackend(security)
    with security.mutex(sid):
        if verify_install(security) != profile:
            raise PermissionError("Perfil mudou durante provisionamento")
        key = _candidate(security, backend)
        if len(key) != 32:
            raise ValueError("Chave pública de atualização inválida")
        root = security.root()
        protected = root / "updates"
        security.prepare_source_directory(protected)
        with security.opened(protected, directory=True) as handle:
            validate_acl(security.summary(handle), directory=True, source=True, caller_sid=None)
        trusted = protected / "trusted-ed25519.pub"
        floor = protected / "version-floor.json"
        readable = root / "update-public-key.bin"

        # Refuse key rotation and preserve a higher existing floor. The writes
        # use exclusive creation and protected temporary files; repeating after
        # an interrupted installation resumes without weakening existing state.
        has_trusted = trusted.exists() or trusted.is_symlink()
        has_floor = floor.exists() or floor.is_symlink()
        has_readable = readable.exists() or readable.is_symlink()
        # Check every existing object before writing any new state.
        if has_trusted and not has_floor:
            raise PermissionError("Piso de versão ausente para chave já provisionada")
        if has_trusted and _read_admin_only(security, trusted) != key:
            raise PermissionError("Chave existente é diferente; rotação requer procedimento administrativo")
        if has_floor:
            _protected_floor(_read_admin_only(security, floor))
        else:
            version = backend.installed_version()
            parse_version(version)
        if has_readable and security.read(readable, expected_sid=sid) != key:
            raise PermissionError("Chave legível existente diverge da chave protegida")

        # Create the floor first. An existing key with no floor is corruption,
        # never an invitation to recreate the high-water mark.
        if not has_floor:
            raw = json.dumps({"highest_version": version}, separators=(",", ":")).encode("ascii")
            security.write_profile(floor, raw, None, source=True)
            if _protected_floor(_read_admin_only(security, floor)) != version:
                raise OSError("Piso de versão não confirmado")
        if not has_trusted:
            security.write_profile(trusted, key, None, source=True)
            if _read_admin_only(security, trusted) != key:
                raise OSError("Chave protegida não confirmada")
        if not has_readable:
            security.write_profile(readable, key, sid)
            if security.read(readable, expected_sid=sid) != key:
                raise OSError("Chave legível não confirmada")
