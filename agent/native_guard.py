"""Fail-closed ctypes boundary for the compiled Windows bundle verifier."""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
import sys


class NativeGuardUnavailable(RuntimeError):
    """The signed native verifier is not available or rejected its image."""


def _path() -> Path:
    if os.name != "nt" or not getattr(sys, "frozen", False):
        raise NativeGuardUnavailable("Verificador nativo exige o bundle Windows compilado")
    executable = Path(sys.executable).resolve()
    expected = executable.parent.parent / "VyntraNativeGuard.dll"
    if expected.name != "VyntraNativeGuard.dll":
        raise NativeGuardUnavailable("Caminho do verificador nativo invÃ¡lido")
    return expected


def verify_installed_bundle() -> None:
    """Verify the fixed helper bundle and the verifier image before use."""
    path = _path()
    if path.is_symlink() or not path.is_file():
        raise NativeGuardUnavailable("Verificador nativo ausente")
    try:
        library = ctypes.WinDLL(str(path), use_last_error=True, winmode=0x800)
        image = library.vyntra_verify_guard_image
        bundle = library.vyntra_verify_update_bundle
        image.argtypes = []
        image.restype = ctypes.c_int
        bundle.argtypes = []
        bundle.restype = ctypes.c_int
        if image() != 1 or bundle() != 1:
            raise NativeGuardUnavailable("Verificador nativo rejeitou a instalaÃ§Ã£o")
    except (AttributeError, OSError) as error:
        raise NativeGuardUnavailable("NÃ£o foi possÃ­vel carregar o verificador nativo") from error
