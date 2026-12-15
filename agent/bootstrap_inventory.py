"""Experimental pinned inventory for a future trusted updater launcher.

This module is NOT a trusted launcher. Importing it in the updater happens
after the Windows loader has already loaded Python and its dependencies. A
future independently trusted launcher must authenticate the inventory digest
and call equivalent checks before executing any file from the bundle.
"""
from contextlib import ExitStack, contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re

from agent.binary_updater import _check_ancestor_acl, _check_install_acl


_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_MAX_INVENTORY = 1024 * 1024
_MAX_FILES = 4096
_MAX_DEPTH = 32
_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", *(f"COM{i}" for i in range(1, 10)),
             *(f"LPT{i}" for i in range(1, 10)),
             *(f"{prefix}{digit}" for prefix in ("COM", "LPT") for digit in "¹²³")}


def _name(value):
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise ValueError("Nome de arquivo invalido no inventario")
    path = PurePosixPath(value)
    if path.is_absolute() or path.as_posix() != value:
        raise ValueError("Caminho invalido no inventario")
    if len(path.parts) > _MAX_DEPTH or any(
        part in {".", ".."} or part.endswith((".", " "))
        or any(ord(char) < 32 or char in '<>:"|?*' for char in part)
        or part.split(".", 1)[0].rstrip(" ").upper() in _RESERVED
        for part in path.parts
    ):
        raise ValueError("Caminho invalido no inventario")
    return value


def _parse(raw, expected_digest):
    if not isinstance(raw, bytes) or len(raw) > _MAX_INVENTORY:
        raise ValueError("Inventario invalido")
    if not isinstance(expected_digest, str) or not _DIGEST.fullmatch(expected_digest):
        raise ValueError("Hash de confianca invalido")
    if hashlib.sha256(raw).hexdigest() != expected_digest:
        raise ValueError("Inventario nao corresponde ao hash confiavel")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Chave duplicada no inventario")
            result[key] = value
        return result
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("Inventario invalido") from None
    if (not isinstance(data, dict) or set(data) != {"schema", "files"}
            or type(data["schema"]) is not int or data["schema"] != 1
            or not isinstance(data["files"], dict)
            or not 1 <= len(data["files"]) <= _MAX_FILES):
        raise ValueError("Inventario invalido")
    files, names, directory_names = {}, set(), {}
    for name, digest in data["files"].items():
        name = _name(name)
        if name.casefold() in names or not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            raise ValueError("Entrada invalida no inventario")
        names.add(name.casefold())
        files[name] = digest
        parts = name.split("/")
        for index in range(1, len(parts)):
            directory = "/".join(parts[:index])
            previous = directory_names.setdefault(directory.casefold(), directory)
            if previous != directory:
                raise ValueError("Diretorio ambiguo no inventario")
    if names.intersection(directory_names):
        raise ValueError("Arquivo e diretorio conflitam no inventario")
    if "VyntraUpdater.exe" not in files:
        raise ValueError("Auxiliar ausente do inventario")
    return files


def make_inventory(bundle):
    """Create canonical bytes from an isolated, already trusted build tree.

    This is build metadata, not an authorization or an installation check.
    """
    bundle = Path(bundle)
    if bundle.is_symlink() or not bundle.is_dir():
        raise ValueError("Diretorio de build invalido")
    entries = {}
    for directory, directories, files in os.walk(bundle, followlinks=False):
        if not directories and not files:
            raise ValueError("Diretorio vazio nao representado no inventario")
        for name in directories + files:
            path = Path(directory) / name
            _name(path.relative_to(bundle).as_posix())
            info = path.stat(follow_symlinks=False)
            if path.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
                raise ValueError("Reparse point no diretorio de build")
        for name in files:
            path = Path(directory) / name
            if not path.is_file():
                raise ValueError("Arquivo de build invalido")
            relative = _name(path.relative_to(bundle).as_posix())
            digest = hashlib.sha256()
            with path.open("rb") as source:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(chunk)
            entries[relative] = digest.hexdigest()
    raw = json.dumps({"schema": 1, "files": entries}, sort_keys=True,
                     ensure_ascii=True, separators=(",", ":")).encode("ascii")
    _parse(raw, hashlib.sha256(raw).hexdigest())
    return raw


@contextmanager
def guard_bundle(security, program_files, raw, expected_digest):
    """Pin/check a fixed bundle while the caller holds this context open.

    The caller MUST obtain program_files from Windows, authenticate the digest
    outside the bundle and itself be loaded from a trusted location. All open
    handles deny write/delete sharing. This function does not establish those
    preconditions and must never be used alone to justify enabling an updater.
    """
    expected = _parse(raw, expected_digest)
    expected_directories = {"/".join(name.split("/")[:index]) for name in expected
                            for index in range(1, len(name.split("/")))}
    program_files = Path(program_files)
    if not program_files.is_absolute():
        raise ValueError("Program Files deve ser absoluto")
    install = program_files / "PrefeituraRemoteManaged"
    bundle = install / "VyntraUpdater"
    with ExitStack() as stack:
        for path in reversed(program_files.parents):
            handle = stack.enter_context(security.opened(path, directory=True))
            _check_ancestor_acl(security.summary(handle))
        for path in (program_files, install, bundle):
            handle = stack.enter_context(security.opened(path, directory=True))
            _check_install_acl(security.summary(handle))
        pending, found = [bundle], set()
        while pending:
            directory = pending.pop()
            with os.scandir(directory) as iterator:
                children = sorted(list(iterator), key=lambda child: child.name.casefold())
            for child in children:
                path = Path(child.path)
                relative = _name(path.relative_to(bundle).as_posix())
                is_dir = child.is_dir(follow_symlinks=False)
                if child.is_symlink() or (not is_dir and not child.is_file(follow_symlinks=False)):
                    raise PermissionError("Entrada inesperada no auxiliar")
                handle = stack.enter_context(security.opened(path, directory=is_dir))
                _check_install_acl(security.summary(handle))
                if is_dir:
                    if relative not in expected_directories:
                        raise PermissionError("Diretorio nao autorizado no auxiliar")
                    pending.append(path)
                    continue
                if relative not in expected or relative in found:
                    raise PermissionError("Arquivo nao autorizado no auxiliar")
                digest = hashlib.sha256()
                with path.open("rb") as source:
                    for chunk in iter(lambda: source.read(1024 * 1024), b""):
                        digest.update(chunk)
                if digest.hexdigest() != expected[relative]:
                    raise PermissionError("Arquivo do auxiliar adulterado")
                found.add(relative)
        if found != set(expected):
            raise PermissionError("Arquivos do auxiliar ausentes")
        yield bundle / "VyntraUpdater.exe"


def windows_program_files(security):
    buffer = ctypes.create_unicode_buffer(260)
    if security.shell.SHGetFolderPathW(None, 0x26, None, 0, buffer) != 0:
        raise OSError("Program Files indisponivel")
    return Path(buffer.value)
