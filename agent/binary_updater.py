"""Windows-only single-client-binary update backend, not an Inno updater.

Only releases signed for ``windows-x64-client`` are accepted. The runner must
execute from a separate protected helper process, elevated, after the interactive
agent has closed. It is intentionally not connected to the GUI or installer.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import subprocess

from agent.managed import verify_install
from agent.privileged_update import (_protected_floor_state, _protected_output, _read_admin_only,
                                     prepare_privileged_update)
from agent.update_client import parse_version
from agent.update_transaction import ProtectedJournal, apply_transaction, recover_transaction


_TRUSTED = {"S-1-5-18", "S-1-5-32-544",
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}
_WRITE = 0x10000000 | 0x40000000 | 0x000d0156
_RENAME_PARENT = 0x10000000 | 0x40000000 | 0x000d0140
_LOG = logging.getLogger(__name__)


def _policy_allows_target(policy, record):
    if policy is None:
        return True
    if record["to_version"] in policy.revoked_versions:
        return False
    signer = record.get("signer_key_id")
    # Legacy journals cannot identify the signer. After any key revocation,
    # refuse to execute/confirm such a transaction rather than guessing.
    return not policy.revoked_keys if signer is None else signer not in policy.revoked_keys


def _provenance(raw):
    """Parse metadata derived from a protected, authenticated transaction."""
    def unique(pairs):
        data = {}
        for key, value in pairs:
            if key in data:
                raise ValueError('Proveniência contém campo duplicado')
            data[key] = value
        return data
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
        if (not isinstance(value, dict) or set(value) != {'schema', 'version', 'sha256', 'signer_key_id'}
                or type(value['schema']) is not int or value['schema'] != 1):
            raise ValueError()
        parse_version(value['version'])
        if not isinstance(value['sha256'], str) or not re.fullmatch(r'[0-9a-f]{64}', value['sha256']):
            raise ValueError()
        signer = value['signer_key_id']
        if signer is not None and (not isinstance(signer, str) or not re.fullmatch(r'[0-9a-f]{64}', signer)):
            raise ValueError()
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ValueError('Proveniência protegida inválida') from None


def _safe_previous(policy, value):
    if policy is None:
        return True
    if value['version'] in policy.revoked_versions:
        return False
    signer = value['signer_key_id']
    return not policy.revoked_keys if signer is None else signer not in policy.revoked_keys


def _check_install_acl(summary):
    """Allow inherited read/execute grants but no untrusted principal write."""
    if summary["reparse"] or summary["owner"] not in _TRUSTED:
        raise PermissionError("Arquivo de instalação sem proprietário confiável")
    for sid, mask, flags, kind in summary["aces"]:
        if kind != 0:
            raise PermissionError("ACE não permitida na instalação")
        if sid not in _TRUSTED and not (flags & 0x08) and mask & _WRITE:
            raise PermissionError("Instalação permite alteração por usuário não confiável")


def _check_ancestor_acl(summary):
    """Ancestors may allow creating unrelated files, but not replacing a child."""
    if summary["reparse"] or summary["owner"] not in _TRUSTED:
        raise PermissionError("Diretório ancestral da instalação não é confiável")
    for sid, mask, flags, kind in summary["aces"]:
        if kind != 0 or (sid not in _TRUSTED and not (flags & 0x08) and mask & _RENAME_PARENT):
            raise PermissionError("Diretório ancestral permite substituir a instalação")


def _hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


class WindowsBinaryBackend:
    def __init__(self, security, prepared=None, *, health_probe=None):
        self.security = security
        self.prepared = prepared
        self.health_probe = health_probe
        self.protected = security.root() / "updates"
        buffer = ctypes.create_unicode_buffer(260)
        if security.shell.SHGetFolderPathW(None, 0x26, None, 0, buffer) != 0:
            raise OSError("Diretório Program Files indisponível")
        self.program_root = Path(buffer.value)
        self.directory = self.program_root / "PrefeituraRemoteManaged"
        self.installed = self.directory / "Vyntra.exe"

    def _check_install(self, *, allow_missing=False):
        for ancestor in self.program_root.parents:
            with self.security.opened(ancestor, directory=True) as handle:
                _check_ancestor_acl(self.security.summary(handle))
        for path, directory in ((self.program_root, True), (self.directory, True)):
            with self.security.opened(path, directory=directory) as handle:
                _check_install_acl(self.security.summary(handle))
        if allow_missing and not self.installed.exists() and not self.installed.is_symlink():
            return False
        with self.security.opened(self.installed) as handle:
            _check_install_acl(self.security.summary(handle))
        return True

    def installed_version(self):
        """Read the installed executable's fixed version, not the helper's."""
        from ctypes import wintypes
        self._check_install()
        library = ctypes.WinDLL("version.dll", use_last_error=True, winmode=0x800)
        library.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
        library.GetFileVersionInfoSizeW.restype = wintypes.DWORD
        library.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
        library.GetFileVersionInfoW.restype = wintypes.BOOL
        library.VerQueryValueW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR,
                                            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT)]
        library.VerQueryValueW.restype = wintypes.BOOL
        with self.security.opened(self.installed) as handle:
            _check_install_acl(self.security.summary(handle))
            size = library.GetFileVersionInfoSizeW(str(self.installed), None)
            if not size or size > 1024 * 1024:
                raise ValueError("Versão do executável instalado indisponível")
            buffer = ctypes.create_string_buffer(size)
            if not library.GetFileVersionInfoW(str(self.installed), 0, size, buffer):
                raise ValueError("Versão do executável instalado indisponível")
            pointer, length = ctypes.c_void_p(), wintypes.UINT()
            if not library.VerQueryValueW(buffer, "\\", ctypes.byref(pointer), ctypes.byref(length)) or length.value < 52:
                raise ValueError("Versão do executável instalado inválida")
            fields = ctypes.cast(pointer, ctypes.POINTER(wintypes.DWORD * 13)).contents
            if fields[0] != 0xFEEF04BD or fields[3] & 0xffff:
                raise ValueError("Versão do executável instalado inválida")
            return f"{fields[2] >> 16}.{fields[2] & 0xffff}.{fields[3] >> 16}"

    def _backup_path(self, record):
        return self.protected / ("backup-" + record["id"] + ".exe")

    def _digest_path(self, record):
        return self.protected / ("backup-" + record["id"] + ".sha256")

    def _backup_provenance_path(self, record):
        return self.protected / ('backup-' + record['id'] + '.provenance.json')

    def _read_provenance(self, path):
        try:
            return _provenance(_read_admin_only(self.security, path))
        except FileNotFoundError:
            return None

    def _write_provenance(self, path, value, *, replace):
        raw = json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')
        _provenance(raw)
        self.security.write_profile(path, raw, None, replace=replace, source=True)
        if _read_admin_only(self.security, path) != raw:
            raise OSError('Proveniência protegida não confirmada')

    def _check_protected(self, path):
        from agent.managed import validate_acl
        with self.security.opened(path) as handle:
            validate_acl(self.security.summary(handle), source=True, caller_sid=None)

    def backup(self, record):
        from agent.update_policy_store import load_policy
        policy = load_policy(self.security, self.protected)
        self._check_install()
        installed_provenance = self._read_provenance(self.protected / 'installed-provenance.json')
        if installed_provenance is not None:
            if installed_provenance['version'] != record['from_version'] or installed_provenance['sha256'] != _hash(self.installed):
                raise ValueError('Proveniência não corresponde ao executável instalado')
        else:
            installed_provenance = {'schema': 1, 'version': record['from_version'],
                                    'sha256': _hash(self.installed), 'signer_key_id': None}
        if not _safe_previous(policy, installed_provenance):
            raise PermissionError('Não é possível confirmar a autorização da versão anterior para rollback')
        backup = self._backup_path(record)
        digest = hashlib.sha256()
        created = False
        try:
            with self.installed.open("rb") as source, _protected_output(self.security, backup) as output:
                created = True
                while chunk := source.read(1024 * 1024):
                    digest.update(chunk)
                    output.write(chunk)
            self._check_protected(backup)
            if _hash(backup) != digest.hexdigest():
                raise OSError("Backup gravado não corresponde ao original")
            if digest.hexdigest() != installed_provenance['sha256']:
                raise OSError('Executável instalado mudou durante backup')
            raw = digest.hexdigest().encode("ascii")
            self.security.write_profile(self._digest_path(record), raw, None, source=True)
            if _read_admin_only(self.security, self._digest_path(record)) != raw:
                raise OSError("Backup não confirmado")
            self._write_provenance(self._backup_provenance_path(record), installed_provenance, replace=False)
        except Exception:
            # Application has not started yet. Do not fill the protected volume
            # with failed backups, and never remove a file we did not create.
            if created:
                try:
                    backup.unlink(missing_ok=True)
                except OSError:
                    pass
            raise

    def _replace(self, source, record, expected_hash, expected_size=None, *, allow_missing=False):
        # Program Files is checked first. The temporary inherits its read/execute
        # ACL and lives on the same volume, allowing an atomic rename.
        self._check_install(allow_missing=allow_missing)
        temporary = self.directory / (".vyntra-update-" + record["id"] + ".tmp")
        try:
            if temporary.exists():
                # A power loss can leave this transaction's previous staging file.
                with self.security.opened(temporary) as handle:
                    _check_install_acl(self.security.summary(handle))
                temporary.unlink()
            with source.open("rb") as incoming, temporary.open("xb") as outgoing:
                digest = hashlib.sha256()
                size = 0
                while chunk := incoming.read(1024 * 1024):
                    size += len(chunk)
                    if expected_size is not None and size > expected_size:
                        raise ValueError("Pacote excede o tamanho assinado")
                    digest.update(chunk)
                    outgoing.write(chunk)
                outgoing.flush()
                os.fsync(outgoing.fileno())
            if digest.hexdigest() != expected_hash or (expected_size is not None and size != expected_size):
                raise ValueError("Hash do arquivo de atualização não confere")
            with self.security.opened(temporary) as handle:
                _check_install_acl(self.security.summary(handle))
            # MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
            self.security.checked(self.security.k.MoveFileExW(str(temporary), str(self.installed), 9))
        finally:
            temporary.unlink(missing_ok=True)

    def apply(self, record):
        if self.prepared is None or self.prepared.manifest.platform != "windows-x64-client":
            raise ValueError("Pacote não é do canal de cliente binário")
        manifest = self.prepared.manifest
        if (manifest.sha256 != record["sha256"]
                or ".".join(map(str, manifest.version)) != record["to_version"]
                or record.get("signer_key_id") != self.prepared.signer_key_id):
            raise ValueError("Pacote não corresponde à transação")
        if (self.prepared.path.parent != self.protected
                or not re.fullmatch(r"package-[0-9a-f]{32}\.tmp", self.prepared.path.name)):
            raise ValueError("Pacote não está no diretório administrativo esperado")
        # The protected policy may have changed since preparation (especially
        # when a transaction resumes). Recheck immediately before any mutation;
        # a missing mandatory policy also fails closed in load_policy.
        from agent.update_policy_store import load_policy
        if not _policy_allows_target(load_policy(self.security, self.protected), record):
            raise PermissionError("Aplicação de versão ou assinante revogado foi bloqueada")
        self._check_protected(self.prepared.path)
        self._replace(self.prepared.path, record, manifest.sha256, manifest.size)

    def healthy(self, record):
        result_path = self.protected / ("health-" + record["id"] + ".json")
        try:
            # A policy may have advanced while this transaction was interrupted.
            # Do not execute even the self-check of a now-revoked version.
            from agent.update_policy_store import load_policy
            policy = load_policy(self.security, self.protected)
            if not _policy_allows_target(policy, record):
                return False
            self._check_install()
            if self.installed_version() != record["to_version"] or _hash(self.installed) != record["sha256"]:
                return False
            completed = subprocess.run([str(self.installed), "--distribution-self-check", str(result_path)],
                                       timeout=60, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=False)
            if completed.returncode != 0 or result_path.stat().st_size > 65536:
                return False
            result = json.loads(result_path.read_text(encoding="utf-8"))
            valid = (isinstance(result, dict) and result.get("managed_schema") == "prefeitura-managed-v1"
                    and result.get("tray_module") == "WindowsTray" and result.get("icon_packaged") is True
                    and result.get("version") == record["to_version"])
            if not valid or self.health_probe is None:
                return False
            try:
                return bool(self.health_probe(self.installed))
            except Exception:
                # A disconnected session or failed network probe is a failed
                # health check. In particular, recovery in the committing
                # phase must be able to roll back instead of getting stuck.
                return False
        except (OSError, ValueError, subprocess.SubprocessError):
            return False
        finally:
            result_path.unlink(missing_ok=True)

    def rollback(self, record):
        from agent.update_policy_store import load_policy
        policy = load_policy(self.security, self.protected)
        if policy is not None and record['from_version'] in policy.revoked_versions:
            raise PermissionError('Rollback para versão revogada foi bloqueado')
        previous = self._read_provenance(self._backup_provenance_path(record))
        if previous is None:
            # R8 and earlier journals have no authenticated signer metadata.
            if policy is not None and policy.revoked_keys:
                raise PermissionError('Assinante do backup legado não pode ser confirmado')
        elif previous['version'] != record['from_version']:
            raise ValueError('Versão do backup protegido não corresponde ao diário')
        backup = self._backup_path(record)
        self._check_protected(backup)
        digest = _read_admin_only(self.security, self._digest_path(record)).decode("ascii")
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or _hash(backup) != digest:
            raise ValueError("Backup protegido inválido")
        if previous is None:
            previous = {'schema': 1, 'version': record['from_version'], 'sha256': digest, 'signer_key_id': None}
        if previous['sha256'] != digest:
            raise ValueError('Hash do backup não corresponde à proveniência protegida')
        if not _safe_previous(policy, previous):
            raise PermissionError('Não é possível confirmar a autorização da versão anterior para rollback')
        exists = self._check_install(allow_missing=True)
        if not exists or _hash(self.installed) != digest:
            self._replace(backup, record, digest, allow_missing=True)
        self._write_provenance(self.protected / 'installed-provenance.json', previous, replace=True)

    def commit(self, record):
        # Recheck at the durability boundary as well: recovery may resume long
        # after the package was originally prepared and authenticated.
        from agent.update_policy_store import load_policy
        policy = load_policy(self.security, self.protected)
        if not _policy_allows_target(policy, record):
            raise PermissionError("Confirmação de versão ou assinante revogado foi bloqueada")
        path = self.protected / "version-floor.json"
        prior_raw = _read_admin_only(self.security, path)
        current, current_hash = _protected_floor_state(prior_raw)
        if parse_version(current) > parse_version(record["to_version"]):
            raise ValueError("Piso protegido é superior à atualização")
        if parse_version(current) == parse_version(record["to_version"]) and current_hash is not None and current_hash != record["sha256"]:
            raise ValueError("Hash da versão protegida não corresponde à atualização")
        provenance = {'schema': 1, 'version': record['to_version'], 'sha256': record['sha256'],
                      'signer_key_id': record.get('signer_key_id')}
        self._write_provenance(self.protected / 'installed-provenance.json', provenance, replace=True)
        prior = json.loads(prior_raw.decode("utf-8"))
        next_state = {"highest_version": record["to_version"], "sha256": record["sha256"]}
        if prior.get("policy_required") is True:
            next_state["policy_required"] = True
        value = json.dumps(next_state, separators=(",", ":")).encode("ascii")
        self.security.write_profile(path, value, None, replace=True, source=True)
        if _read_admin_only(self.security, path) != value:
            raise OSError("Piso de versão não confirmado")


def run_binary_update(*, security=None, allow_updates=True, health_probe=None, lock=None):
    """Recover, then apply a signed client EXE. Requires a separate elevated helper."""
    if security is None:
        from agent.windows_security import WindowsSecurity
        security = WindowsSecurity()
    if not security.context()["elevated"]:
        raise PermissionError("Aplicação de atualização exige elevação")
    profile = verify_install(security)
    with (lock(profile["authorized_sid"]) if lock is not None else security.mutex(profile["authorized_sid"])):
        # The uninstaller also holds this mutex; its revocation may have
        # completed while this worker waited for the previous agent to exit.
        if verify_install(security) != profile:
            raise PermissionError("Perfil mudou enquanto aguardava o bloqueio")
        journal = ProtectedJournal(security)
        backend = WindowsBinaryBackend(security, health_probe=health_probe)
        recovered = recover_transaction(journal, backend)
        if not allow_updates:
            return {"status": "disabled", "recovery": recovered}
        if health_probe is None:
            raise RuntimeError("Verificação operacional de atualização indisponível")
        installed = backend.installed_version()
        # The preparer separately enforces the protected floor. Keep the actual
        # installed version here so an authorized rollback can be repaired by
        # reinstalling the signed version at that floor.
        prepared = prepare_privileged_update(security=security, installed_version=installed)
        if prepared is None:
            return {"status": "current", "recovery": recovered}
        try:
            backend = WindowsBinaryBackend(security, prepared, health_probe=health_probe)
            return apply_transaction(journal, backend, from_version=installed,
                                     to_version=".".join(map(str, prepared.manifest.version)),
                                     sha256=prepared.manifest.sha256, signer_key_id=prepared.signer_key_id)
        finally:
            # Recovery uses its protected backup and journal, not this copy.
            # A cleanup failure must not hide the transaction's actual result.
            try:
                prepared.path.unlink(missing_ok=True)
            except OSError:
                _LOG.warning("Não foi possível remover pacote temporário de atualização")
