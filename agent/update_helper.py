"""Entry point for the separately packaged Windows update worker."""
from contextlib import ExitStack, contextmanager
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import sys
import time

from agent.binary_updater import (WindowsBinaryBackend, _hash, _check_ancestor_acl,
                                  _check_install_acl, _policy_allows_target, _safe_previous, run_binary_update)
from agent.managed import verify_install
from agent.update_session import InteractiveSession
from agent.update_transaction import ProtectedJournal
from agent.update_supervisor import ProtectedRecoveryState, arm_handoff, supervise
from agent.privileged_update import _read_admin_only
from agent.windows_security import WindowsSecurity

_READY = 'Global\\PrefeituraRemoteUpdateReady-v1'
_ACCEPTED = 'Global\\PrefeituraRemoteUpdateAccepted-v1'
_COMMITTED = 'Global\\PrefeituraRemoteUpdateCommitted-v1'


@contextmanager
def _ready_handshake(security, sid, before_commit=lambda: None):
    """Acknowledge readiness before the managed agent releases its mutex."""
    create = security.k.CreateEventExW
    create.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    create.restype = wintypes.HANDLE
    wait = security.k.WaitForSingleObject
    wait.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    wait.restype = wintypes.DWORD
    handles = []
    try:
        # Reset-event creation is deliberately exclusive: a pre-created name
        # must never be mistaken for a signal from the SYSTEM worker.
        for name, rights in ((_ACCEPTED, '0x00120002'), (_READY, '0x00120000'),
                             (_COMMITTED, '0x00120000')):
            descriptor = f'O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;{rights};;;{sid})'
            with security.attributes(descriptor) as attributes:
                ctypes.set_last_error(0)
                handle = security.checked(create(ctypes.byref(attributes), name, 1, 0x1f0003))
                exists = ctypes.get_last_error() == 183
            handles.append(handle)
            if exists:
                raise PermissionError('Evento de atualizacao ja existe')
        accepted, ready, committed = handles
        security.k.SetEvent.argtypes = [wintypes.HANDLE]
        security.k.SetEvent.restype = wintypes.BOOL
        security.checked(security.k.SetEvent(ready))
        if wait(accepted, 60000) != 0:
            raise TimeoutError('Cliente nao confirmou a atualizacao')
        before_commit()
        security.checked(security.k.SetEvent(committed))
        yield
    finally:
        for handle in handles:
            security.k.CloseHandle(handle)


@contextmanager
def _wait_mutex(security, sid):
    """Wait for the cooperative agent to release its exclusive mutex."""
    deadline = time.monotonic() + 60
    with ExitStack() as stack:
        while True:
            try:
                stack.enter_context(security.mutex(sid))
                break
            except RuntimeError:
                if time.monotonic() >= deadline:
                    raise TimeoutError('Agente nao liberou o bloqueio de atualizacao') from None
                time.sleep(.25)
        yield


def _restart_is_safe(security, profile, backend, baseline=None):
    """A failed rollback must never start the potentially damaged binary."""
    if verify_install(security) != profile:
        return False
    record = ProtectedJournal(security).load()
    if record is not None and record['phase'] not in {'complete', 'rolled_back', 'aborted'}:
        return False
    backend._check_install()
    digest = _hash(backend.installed)
    # The protected policy also governs restarts after a failed handoff and
    # interrupted rollback, including when there is no transaction journal.
    # A missing/invalid required policy propagates an error and fails closed.
    from agent.update_policy_store import load_policy
    policy = load_policy(security, security.root() / 'updates')
    if policy is not None:
        installed_version = backend.installed_version()
        if installed_version in policy.revoked_versions:
            return False
        if record is not None:
            expected_version = record['to_version'] if record['phase'] == 'complete' else record['from_version']
            if installed_version != expected_version:
                return False
            if record['phase'] == 'complete' and not _policy_allows_target(policy, record):
                return False
        if policy.revoked_keys and (record is None or record['phase'] != 'complete'):
            previous = backend._read_provenance(security.root() / 'updates' / 'installed-provenance.json')
            if (previous is None or previous['version'] != installed_version
                    or previous['sha256'] != digest or not _safe_previous(policy, previous)):
                return False
    if record is None:
        return baseline is not None and digest == baseline
    if record['phase'] == 'complete':
        return digest == record['sha256']
    if baseline is not None and digest == baseline:
        return True
    try:
        backup = backend._backup_path(record)
        backend._check_protected(backup)
        expected = _read_admin_only(security, backend._digest_path(record)).decode('ascii')
        return len(expected) == 64 and digest == expected and _hash(backup) == expected
    except (OSError, ValueError, UnicodeError):
        return False


@contextmanager
def _supervisor_mutex(security):
    """Only one SYSTEM recovery coordinator can update its protected state."""
    with security.attributes('O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)') as attrs:
        ctypes.set_last_error(0)
        handle = security.checked(security.k.CreateMutexExW(
            ctypes.byref(attrs), 'Global\\PrefeituraRemoteRecovery-v1', 0, 0x100001))
        exists = ctypes.get_last_error() == 183
    try:
        if exists:
            raise RuntimeError('Recuperacao ja esta em andamento')
        yield
    finally:
        security.k.CloseHandle(handle)


def _supervise_recovery(security):
    with _supervisor_mutex(security):
        profile = verify_install(security)
        journal = ProtectedJournal(security)
        state = ProtectedRecoveryState(security, journal.directory)
        backend = WindowsBinaryBackend(security)

        def recover():
            run_binary_update(security=security, allow_updates=False,
                              lock=lambda sid: _wait_mutex(security, sid))

        def restart(record, baseline, claim_restart):
            if not _restart_is_safe(security, profile, backend, baseline):
                return False
            if security.running():
                # A process may acquire its mutex and then fail during startup.
                # Do not clear durable recovery state for a transient process.
                return _wait_for_agent(security)
            if not InteractiveSession(security, profile['authorized_sid'], backend.installed).restart(before_launch=claim_restart):
                return False
            return _wait_for_agent(security)

        return supervise(journal, state, recover, restart)


def _wait_for_agent(security, timeout=20, stable_for=3):
    """Require the managed mutex to remain present during a stability window.

    This is a liveness indication, not an operational channel health check.
    Recovery remains pending if startup fails immediately after taking the lock.
    """
    deadline = time.monotonic() + timeout
    running_since = None
    while True:
        now = time.monotonic()
        if security.running():
            if running_since is None:
                running_since = now
            if now - running_since >= stable_for:
                return True
        else:
            running_since = None
        if now >= deadline:
            return False
        time.sleep(.25)

def _check_bundle(security, executable):
    """Reject a misplaced bundle, reparse points, or writable bundle entries.

    This is defense in depth; it runs after the loader has started, so the
    administrator must also validate the bundle before scheduling it.
    """
    buffer = ctypes.create_unicode_buffer(260)
    if security.shell.SHGetFolderPathW(None, 0x26, None, 0, buffer) != 0:
        raise OSError("Diretório Program Files indisponível")
    program_files = Path(buffer.value)
    install = program_files / "PrefeituraRemoteManaged"
    bundle = install / "VyntraUpdater"
    expected = bundle / "VyntraUpdater.exe"
    if os.path.normcase(os.path.abspath(executable)) != os.path.normcase(str(expected)):
        raise PermissionError("Auxiliar fora do diretório de instalação esperado")
    for ancestor in program_files.parents:
        with security.opened(ancestor, directory=True) as handle:
            _check_ancestor_acl(security.summary(handle))
    for path in (program_files, install, bundle):
        with security.opened(path, directory=True) as handle:
            _check_install_acl(security.summary(handle))
    def fail_walk(error):
        raise error

    for directory, directories, files in os.walk(bundle, followlinks=False, onerror=fail_walk):
        for name in directories + files:
            path = Path(directory) / name
            with security.opened(path, directory=name in directories) as handle:
                _check_install_acl(security.summary(handle))
    # Python-side checks establish the expected fixed paths and ACLs. The
    # independently compiled verifier repeats the complete bundle inventory,
    # SHA-256 pins and Authenticode signer check before any privileged work.
    from agent.native_guard import verify_installed_bundle
    verify_installed_bundle()


def main(argv=None):
    args = sys.argv[1:] if argv is None else list(argv)
    if args == ["--distribution-self-check"]:
        print(json.dumps({"worker": "vyntra-update", "packaging": "onedir"}))
        return 0
    if args not in ([], ["--recover"]) or not getattr(sys, "frozen", False):
        return 2
    security = WindowsSecurity()
    context = security.context()
    if not context["elevated"] or context["sid"] != "S-1-5-18" or context["session"] != 0:
        return 2
    _check_bundle(security, sys.executable)
    if args == ["--recover"]:
        _supervise_recovery(security)
        return 0
    profile = verify_install(security)
    backend = WindowsBinaryBackend(security)
    backend._check_install()
    baseline = _hash(backend.installed)
    session = InteractiveSession(security, profile['authorized_sid'], backend.installed)
    accepted = False
    try:
        with _supervisor_mutex(security):
            journal = ProtectedJournal(security)
            state = ProtectedRecoveryState(security, journal.directory)
            with _ready_handshake(security, profile['authorized_sid'],
                                  lambda: arm_handoff(journal, state, baseline)):
                accepted = True
                run_binary_update(security=security, health_probe=lambda path: session.probe(),
                                  lock=lambda sid: _wait_mutex(security, sid))
    finally:
        if accepted:
            # Re-enter under the supervisor's own lock. It revalidates the
            # profile, recovers incomplete journals, counts launches and only
            # clears durable state after its restart checks succeed.
            _supervise_recovery(security)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
