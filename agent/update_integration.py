"""Connect update checking to a managed installation with a local trust anchor."""

import os
from pathlib import Path

from agent import __version__
from agent.update_monitor import UpdateMonitor
from agent.update_policy_store import PUBLIC_STATE, decode_policy_state


def managed_update_monitor(server_url, *, security=None, local_data=None):
    """Load an administrator-protected key; return None until provisioned.

    The managed directory and key use the same strict ACL and reparse-point
    checks as the provisioned profile. The server cannot choose its own key.
    The per-user state and download cache are never an installation authority.
    """
    if security is None:
        from agent.windows_security import WindowsSecurity
        security = WindowsSecurity()
    root = security.root()
    sid = security.check_directory(root)
    key_path = root / "update-public-key.bin"
    if not key_path.exists():
        return None
    key = security.read(key_path, expected_sid=sid)
    if len(key) != 32:
        raise ValueError("Chave pública de atualização inválida")
    local_data = local_data or os.environ.get("LOCALAPPDATA")
    if not local_data:
        raise OSError("Diretório de dados do usuário indisponível")
    policy_seen = False
    def trust_provider():
        nonlocal policy_seen
        # Recheck the directory and use a validated open handle for each read.
        if security.check_directory(root) != sid:
            raise PermissionError("Identidade da política de atualização mudou")
        try:
            raw = security.read(root / PUBLIC_STATE, expected_sid=sid)
        except FileNotFoundError:
            if policy_seen:
                raise PermissionError("Política pública de atualização desapareceu") from None
            return None
        _, _, policy = decode_policy_state(raw)
        policy_seen = True
        return policy

    return UpdateMonitor(server_url, key, "windows-x64-client", "stable", __version__,
                         Path(local_data) / "PrefeituraRemote" / "update-state.json",
                         trust_provider=trust_provider)
