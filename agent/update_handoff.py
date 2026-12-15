"""Fail-closed, fixed-name handoff to the privileged updater.

The task and all three kernel events must be provisioned by an administrator.
The unprivileged client's state file is never an installation authority.
"""
from contextlib import contextmanager
import ctypes as C
from ctypes import wintypes as W
import os
from pathlib import Path
import subprocess
import threading
import time

from agent.windows_security import AclHeader, WindowsSecurity

TASK = "VyntraUpdate"
EVENTS = (r"Global\PrefeituraRemoteUpdateReady-v1",
          r"Global\PrefeituraRemoteUpdateAccepted-v1",
          r"Global\PrefeituraRemoteUpdateCommitted-v1")
SYSTEM = "S-1-5-18"
ADMIN = "S-1-5-32-544"
READ_WAIT = 0x00120000
MODIFY = 0x00000002


def validate_event_acl(summary, sid, *, modifiable=False):
    if summary['owner'] != SYSTEM or not summary['protected']:
        raise PermissionError("Proprietário ou DACL do evento inválido")
    allowed = {SYSTEM: {0x10000000, 0x001f0003}, ADMIN: {0x10000000, 0x001f0003},
               sid: {READ_WAIT | (MODIFY if modifiable else 0)}}
    seen = set()
    for trustee, mask, flags, kind in summary['aces']:
        if trustee in seen or trustee not in allowed or mask not in allowed[trustee] or flags or kind:
            raise PermissionError("Permissões do evento inválidas")
        seen.add(trustee)
    if seen != set(allowed):
        raise PermissionError("DACL do evento incompleta")


class WindowsHandoff:
    def __init__(self, security=None):
        self.security = security or WindowsSecurity()
        self.k, self.a = self.security.k, self.security.a
        self.k.OpenEventW.argtypes = [W.DWORD, W.BOOL, W.LPCWSTR]
        self.k.OpenEventW.restype = W.HANDLE
        self.k.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
        self.k.WaitForSingleObject.restype = W.DWORD
        self.k.SetEvent.argtypes = [W.HANDLE]
        self.k.SetEvent.restype = W.BOOL
        self.k.GetSystemDirectoryW.argtypes = [W.LPWSTR, W.UINT]
        self.k.GetSystemDirectoryW.restype = W.UINT

    def launch(self):
        buffer = C.create_unicode_buffer(32768)
        length = self.k.GetSystemDirectoryW(buffer, len(buffer))
        if not length or length >= len(buffer):
            raise OSError("Diretório do Windows indisponível")
        command = str(Path(buffer.value) / "schtasks.exe")
        options = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == 'nt' else {}
        result = subprocess.run([command, "/Run", "/TN", TASK], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=8, check=False, **options)
        return result.returncode == 0

    def _summary(self, handle):
        owner, dacl, descriptor = C.c_void_p(), C.c_void_p(), C.c_void_p()
        code = self.a.GetSecurityInfo(handle, 6, 5, C.byref(owner), None,
                                      C.byref(dacl), None, C.byref(descriptor))
        if code:
            raise C.WinError(code)
        try:
            control, revision = W.WORD(), W.DWORD()
            self.security.checked(self.a.GetSecurityDescriptorControl(descriptor, C.byref(control), C.byref(revision)))
            if not dacl.value:
                raise PermissionError("DACL ausente")
            entries = []
            count = C.cast(dacl, C.POINTER(AclHeader)).contents.count
            for index in range(count):
                ace = C.c_void_p()
                self.security.checked(self.a.GetAce(dacl, index, C.byref(ace)))
                head = (W.BYTE * 4).from_address(ace.value)
                if head[0] != 0:
                    raise PermissionError("ACE inesperada")
                entries.append((self.security.sid_string(ace.value + 8),
                                W.DWORD.from_address(ace.value + 4).value, head[1], head[0]))
            return {'owner': self.security.sid_string(owner), 'protected': bool(control.value & 0x1000),
                    'aces': entries}
        finally:
            self.k.LocalFree(descriptor)

    @contextmanager
    def _event(self, name, sid, modifiable=False):
        handle = self.security.checked(self.k.OpenEventW(READ_WAIT | (MODIFY if modifiable else 0), False, name))
        try:
            validate_event_acl(self._summary(handle), sid, modifiable=modifiable)
            yield handle
        finally:
            self.k.CloseHandle(handle)

    def accept_if_ready(self):
        sid = self.security.context()['sid']
        with self._event(EVENTS[0], sid) as ready, \
             self._event(EVENTS[1], sid, True) as accepted, \
             self._event(EVENTS[2], sid) as committed:
            if self.k.WaitForSingleObject(ready, 0) != 0:
                return False
            self.security.checked(self.k.SetEvent(accepted))
            return self.k.WaitForSingleObject(committed, 2000) == 0


class UpdateHandoff:
    """Poll from the connection loop, which alone knows whether access is idle."""
    def __init__(self, monitor, boundary=None):
        self.monitor = monitor
        self.boundary = boundary or WindowsHandoff()
        self.committed = threading.Event()
        self._attempted_at = float('-inf')
        self._worker = None

    def _launch(self):
        try:
            self.boundary.launch()
        except (OSError, RuntimeError, subprocess.SubprocessError):
            pass

    def poll(self):
        if self.committed.is_set():
            return True
        if not self.monitor.handoff_ready():
            return False
        try:
            if self.boundary.accept_if_ready():
                self.committed.set()
                return True
        except (OSError, RuntimeError, ValueError):
            pass
        now = time.monotonic()
        if now - self._attempted_at >= 60 and (self._worker is None or not self._worker.is_alive()):
            self._attempted_at = now
            self._worker = threading.Thread(target=self._launch, name='vyntra-update-task', daemon=True)
            self._worker.start()
        return False
