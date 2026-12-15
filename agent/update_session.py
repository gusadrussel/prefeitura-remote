"""Narrow SYSTEM-to-interactive-user boundary for the updater (Windows only)."""
from contextlib import contextmanager
import ctypes as C
from ctypes import wintypes as W
from pathlib import Path
import subprocess


class _Session(C.Structure):
    _fields_ = [('id', W.DWORD), ('station', W.LPWSTR), ('state', W.DWORD)]


class _Startup(C.Structure):
    _fields_ = [('cb', W.DWORD), ('reserved', W.LPWSTR), ('desktop', W.LPWSTR),
                ('title', W.LPWSTR), ('x', W.DWORD), ('y', W.DWORD),
                ('xsize', W.DWORD), ('ysize', W.DWORD), ('xchars', W.DWORD),
                ('ychars', W.DWORD), ('fill', W.DWORD), ('flags', W.DWORD),
                ('show', W.WORD), ('reserved2size', W.WORD), ('reserved2', C.c_void_p),
                ('stdin', W.HANDLE), ('stdout', W.HANDLE), ('stderr', W.HANDLE)]


class _Process(C.Structure):
    _fields_ = [('process', W.HANDLE), ('thread', W.HANDLE),
                ('pid', W.DWORD), ('tid', W.DWORD)]


class InteractiveSession:
    """Launch only the fixed installed EXE, with a non-elevated user's token.

    The caller must validate the executable and its directory ACL before each
    invocation. The agent itself checks profile and identity at startup.
    """
    def __init__(self, security, authorized_sid, executable):
        self.security = security
        self.sid = authorized_sid
        self.executable = Path(executable)
        self.wts = C.WinDLL('wtsapi32.dll', use_last_error=True, winmode=0x800)
        self.env = C.WinDLL('userenv.dll', use_last_error=True, winmode=0x800)
        self.wts.WTSEnumerateSessionsW.argtypes = [W.HANDLE, W.DWORD, W.DWORD,
                                                  C.POINTER(C.POINTER(_Session)), C.POINTER(W.DWORD)]
        self.wts.WTSEnumerateSessionsW.restype = W.BOOL
        self.wts.WTSFreeMemory.argtypes = [C.c_void_p]
        self.wts.WTSQueryUserToken.argtypes = [W.DWORD, C.POINTER(W.HANDLE)]
        self.wts.WTSQueryUserToken.restype = W.BOOL
        self.env.CreateEnvironmentBlock.argtypes = [C.POINTER(C.c_void_p), W.HANDLE, W.BOOL]
        self.env.CreateEnvironmentBlock.restype = W.BOOL
        self.env.DestroyEnvironmentBlock.argtypes = [C.c_void_p]
        self.security.a.CreateProcessAsUserW.argtypes = [W.HANDLE, W.LPCWSTR, W.LPWSTR,
            C.c_void_p, C.c_void_p, W.BOOL, W.DWORD, C.c_void_p, W.LPCWSTR,
            C.POINTER(_Startup), C.POINTER(_Process)]
        self.security.a.CreateProcessAsUserW.restype = W.BOOL
        self.security.a.DuplicateTokenEx.argtypes = [W.HANDLE, W.DWORD, C.c_void_p, W.DWORD,
                                                    W.DWORD, C.POINTER(W.HANDLE)]
        self.security.a.DuplicateTokenEx.restype = W.BOOL
        self.security.k.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
        self.security.k.WaitForSingleObject.restype = W.DWORD
        self.security.k.GetExitCodeProcess.argtypes = [W.HANDLE, C.POINTER(W.DWORD)]
        self.security.k.GetExitCodeProcess.restype = W.BOOL
        self.security.k.TerminateProcess.argtypes = [W.HANDLE, W.UINT]
        self.security.k.TerminateProcess.restype = W.BOOL

    def _token_dword(self, token, kind):
        value, size = W.DWORD(), W.DWORD()
        self.security.checked(self.security.a.GetTokenInformation(token, kind, C.byref(value),
                                                                   C.sizeof(value), C.byref(size)))
        return value.value

    @contextmanager
    def _user_token(self):
        sessions, count = C.POINTER(_Session)(), W.DWORD()
        self.security.checked(self.wts.WTSEnumerateSessionsW(None, 0, 1, C.byref(sessions), C.byref(count)))
        matches = []
        try:
            for index in range(count.value):
                item = sessions[index]
                if item.state != 0 or item.id == 0:  # WTSActive
                    continue
                token = W.HANDLE()
                self.security.checked(self.wts.WTSQueryUserToken(item.id, C.byref(token)))
                try:
                    if self.security.token_sid(token) != self.sid:
                        continue
                    if self._token_dword(token, 12) != item.id:  # TokenSessionId
                        raise PermissionError('Token pertence a outra sessao')
                    if self._token_dword(token, 20):  # TokenElevation
                        linked, size = W.HANDLE(), W.DWORD()
                        self.security.checked(self.security.a.GetTokenInformation(token, 19, C.byref(linked),
                                                                                   C.sizeof(linked), C.byref(size)))
                        self.security.k.CloseHandle(token)
                        token = linked
                    if self._token_dword(token, 8) == 2:  # TokenImpersonation
                        primary = W.HANDLE()
                        self.security.checked(self.security.a.DuplicateTokenEx(
                            token, 0x018b, None, 2, 1, C.byref(primary)))
                        self.security.k.CloseHandle(token)
                        token = primary
                    if (self.security.token_sid(token) != self.sid or self._token_dword(token, 20)
                            or self._token_dword(token, 12) != item.id or self._token_dword(token, 8) != 1):
                        raise PermissionError('Token interativo nao e primario ou nao e limitado')
                    matches.append(token)
                    token = None
                finally:
                    if token:
                        self.security.k.CloseHandle(token)
            if len(matches) != 1:
                raise RuntimeError('Necessaria exatamente uma sessao ativa da conta autorizada')
            yield matches[0]
        finally:
            for token in matches:
                self.security.k.CloseHandle(token)
            self.wts.WTSFreeMemory(sessions)

    def _launch(self, mode, *, wait, before_launch=None):
        if mode not in ('--managed', '--update-health-probe'):
            raise ValueError('Modo de inicializacao nao permitido')
        with self._user_token() as token:
            environment = C.c_void_p()
            self.security.checked(self.env.CreateEnvironmentBlock(C.byref(environment), token, False))
            try:
                startup, process = _Startup(), _Process()
                startup.cb = C.sizeof(startup)
                startup.desktop = 'winsta0\\default'
                command = C.create_unicode_buffer(subprocess.list2cmdline([str(self.executable), mode]))
                if before_launch is not None:
                    if mode != '--managed':
                        raise ValueError('Marcador de reinicio nao permitido para sonda')
                    before_launch()
                self.security.checked(self.security.a.CreateProcessAsUserW(
                    token, str(self.executable), command, None, None, False, 0x400,
                    environment, str(self.executable.parent), C.byref(startup), C.byref(process)))
                try:
                    if not wait:
                        return True
                    result = self.security.k.WaitForSingleObject(process.process, 60000)
                    if result != 0:
                        self.security.k.TerminateProcess(process.process, 1)
                        self.security.k.WaitForSingleObject(process.process, 5000)
                        return False
                    code = W.DWORD()
                    self.security.checked(self.security.k.GetExitCodeProcess(process.process, C.byref(code)))
                    return code.value == 0
                finally:
                    self.security.k.CloseHandle(process.thread)
                    self.security.k.CloseHandle(process.process)
            finally:
                self.env.DestroyEnvironmentBlock(environment)

    def probe(self):
        return self._launch('--update-health-probe', wait=True)

    def restart(self, *, before_launch=None):
        return self._launch('--managed', wait=False, before_launch=before_launch)
