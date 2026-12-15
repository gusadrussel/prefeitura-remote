"""Prepare a managed installation for removal without losing the profile."""
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request

from agent.http_transport import open_agent_request
from agent.managed import _decode, deactivate, verify_install

MARKER = 'uninstall-pending.json'


def read_marker(security):
    """Accept only a protected marker with one unambiguous archive name."""
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Comprovante de desinstalação contém campos duplicados.')
            result[key] = value
        return result
    try:
        marker = json.loads(security.read(security.root() / MARKER, source=True), object_pairs_hook=unique)
        if (not isinstance(marker, dict) or set(marker) != {'schema', 'agent_id', 'archive'}
                or marker['schema'] != 'vyntra-uninstall-v1'
                or not isinstance(marker['archive'], str)
                or not re.fullmatch(r'retired-profile-[0-9a-f]{32}\.json', marker['archive'])
                or not isinstance(marker['agent_id'], str)
                or str(uuid.UUID(marker['agent_id'])) != marker['agent_id']):
            raise ValueError()
        return marker
    except (ValueError, TypeError, UnicodeError):
        raise RuntimeError('Comprovante de desinstalação inválido; a instalação foi preservada.') from None


def archived_profile(security, marker):
    root = security.root()
    sid = security.check_directory(root)
    security.finalize_retired_profile(root / marker['archive'], sid)
    profile = _decode(security.read(root / marker['archive'], source=True))
    if profile['agent_id'] != marker['agent_id'] or profile['authorized_sid'] != sid:
        raise RuntimeError('O perfil arquivado não corresponde ao comprovante protegido.')
    security.require_user_sid(sid)
    return profile


def revoke(profile, *, attempts=3, sleep=time.sleep):
    server = profile['server_url']
    if urlsplit(server).scheme != 'https':
        raise RuntimeError('A revogação exige conexão HTTPS com o servidor.')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Confirmação contém campos duplicados')
            result[key] = value
        return result
    for attempt in range(attempts):
        request = Request(server.rstrip('/') + '/api/v1/agents/deactivate', method='POST', data=b'',
                          headers={'Authorization': 'Bearer ' + profile['credential'],
                                   'X-Prefeitura-Agent-Id': profile['agent_id']})
        try:
            with open_agent_request(request, timeout=15) as response:
                raw = response.read(4097)
                if len(raw) > 4096 or response.status != 200:
                    raise ValueError('Resposta inválida')
                result = json.loads(raw, object_pairs_hook=unique)
                if result != {'agent_id': profile['agent_id'], 'status': 'revoked'}:
                    raise ValueError('Confirmação inválida')
                return
        except HTTPError as error:
            code = error.code
            error.close()
            if code < 500 and code != 429:
                raise RuntimeError('O servidor não confirmou a revogação. Consulte a TI.') from None
        except (URLError, OSError, TimeoutError):
            pass
        except (ValueError, UnicodeError):
            raise RuntimeError('A confirmação de revogação recebida do servidor é inválida.') from None
        if attempt + 1 < attempts:
            sleep(2 ** attempt)
    raise RuntimeError('Não foi possível confirmar a revogação no servidor. Verifique a conexão e tente desinstalar novamente.')


def stop_installed_processes(executable=None):
    """Stop only processes running this installation, including its bootloader child."""
    import psutil
    executable = os.path.normcase(os.path.realpath(executable or sys.executable))
    own_pid = os.getpid()
    # A one-file PyInstaller process has a bootloader parent using the same
    # executable. Killing that parent would also kill this uninstall helper.
    protected = {own_pid, *(parent.pid for parent in psutil.Process(own_pid).parents())}
    processes = []
    temporary_root = Path(tempfile.gettempdir()).resolve()
    for process in psutil.process_iter(['pid', 'exe', 'name']):
        try:
            if (process.pid not in protected and not process.info['exe']
                    and (process.info.get('name') or '').casefold() == Path(executable).name.casefold()):
                raise RuntimeError('Não foi possível identificar um processo Vyntra; a instalação foi preservada.')
            if process.pid not in protected and process.info['exe'] and os.path.normcase(os.path.realpath(process.info['exe'])) == executable:
                processes.append(process)
                for child in process.children(recursive=True):
                    child_exe = child.exe()
                    # PyInstaller's one-file child runs from its _MEI extraction
                    # directory. Do not terminate unrelated child applications.
                    path = Path(child_exe).resolve()
                    if (path.parent.parent == temporary_root and path.parent.name.startswith('_MEI')
                            and path.name.casefold() == Path(executable).name.casefold()):
                        processes.insert(0, child)
        except psutil.NoSuchProcess:
            continue
        except psutil.AccessDenied as error:
            raise RuntimeError('Não foi possível verificar todos os processos do Vyntra.') from error
    processes = list({process.pid: process for process in processes if process.pid not in protected}.values())
    for process in processes:
        try:
            process.terminate()
        except psutil.NoSuchProcess:
            pass
        except psutil.AccessDenied as error:
            raise RuntimeError('Não foi possível encerrar um processo do Vyntra.') from error
    _, alive = psutil.wait_procs(processes, timeout=15)
    if alive:
        raise RuntimeError('Não foi possível encerrar o Vyntra. Tente desinstalar novamente.')


def prepare_uninstall(security, *, revoke_fn=revoke, stop_fn=stop_installed_processes):
    if not security.context()['elevated']:
        raise PermissionError('A desinstalação precisa de permissão de administrador.')
    root = security.root()
    active = (root / 'config.json').exists()
    marker_path = root / MARKER
    marker = read_marker(security) if marker_path.exists() else None
    if active:
        profile = verify_install(security)
        if marker and marker['agent_id'] != profile['agent_id']:
            raise RuntimeError('O comprovante pertence a outro perfil; a instalação foi preservada.')
        if marker and (root / marker['archive']).exists():
            raise RuntimeError('Há dois perfis para a mesma operação; a instalação foi preservada.')
    elif marker:
        profile = archived_profile(security, marker)
    else:
        raise RuntimeError('O perfil ativo não foi encontrado e não é possível confirmar a revogação. '
                           'A instalação foi preservada; consulte a TI.')
    revoke_fn(profile)
    stop_fn()
    if security.running():
        raise RuntimeError('Ainda existe um agente Vyntra ativo. Tente novamente.')
    with security.mutex(profile['authorized_sid']):
        if active:
            if verify_install(security) != profile:
                raise RuntimeError('O perfil foi alterado durante a desinstalação; tente novamente.')
            if marker is None:
                marker = {'schema': 'vyntra-uninstall-v1', 'agent_id': profile['agent_id'],
                          'archive': 'retired-profile-' + uuid.uuid4().hex + '.json'}
                security.write_profile(marker_path, json.dumps(marker).encode('utf-8'), None, source=True)
            deactivate(security, archive_name=marker['archive'], lock_held=True)


def run_uninstall():
    import tkinter as tk
    from tkinter import messagebox
    from agent.windows_security import WindowsSecurity

    window = tk.Tk()
    window.withdraw()
    try:
        prepare_uninstall(WindowsSecurity())
        return 0
    except (OSError, RuntimeError, ValueError) as error:
        messagebox.showerror('Desinstalação do Vyntra', str(error), parent=window)
        return 1
    finally:
        window.destroy()
