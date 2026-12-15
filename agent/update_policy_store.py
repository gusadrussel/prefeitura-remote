"""Protected update-key policy state for the experimental privileged runner.

The trust root must be supplied through an independently authenticated local
administrative process. Nothing in this module establishes bootstrap trust or
enables the updater. Windows ACL and mutex guarantees require real validation.
"""
import base64
import binascii
import hmac
import json

from agent.managed import validate_acl, verify_install
from agent.update_key_policy import verify_policy, verify_transition

_STATE = "trust-policy.json"
PUBLIC_STATE = "update-trust-policy.json"


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("Estado de política contém chave duplicada")
        value[key] = item
    return value


def _floor(security, directory):
    from agent.privileged_update import _protected_floor_state, _read_admin_only
    raw = _read_admin_only(security, directory / "version-floor.json")
    _protected_floor_state(raw)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)


def decode_policy_state(raw):
    """Authenticate a policy envelope, after the caller verifies its ACL."""
    try:
        state = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        if not isinstance(state, dict) or set(state) != {"schema", "root", "policy"} or type(state["schema"]) is not int or state["schema"] != 1:
            raise ValueError()
        root = base64.b64decode(state["root"], validate=True)
        policy_raw = base64.b64decode(state["policy"], validate=True)
        if (len(root) != 32 or base64.b64encode(root).decode("ascii") != state["root"]
                or base64.b64encode(policy_raw).decode("ascii") != state["policy"]):
            raise ValueError()
        return root, policy_raw, verify_policy(policy_raw, root_key=root)
    except (ValueError, TypeError, KeyError, UnicodeError, binascii.Error, RecursionError):
        raise ValueError("Estado protegido de política inválido") from None


def _state(security, directory):
    from agent.privileged_update import _read_admin_only
    try:
        raw = _read_admin_only(security, directory / _STATE)
    except FileNotFoundError:
        return None
    return decode_policy_state(raw)


def load_policy(security, directory):
    """Read protected state; a missing required policy is never a legacy fallback."""
    floor = _floor(security, directory)
    state = _state(security, directory)
    if state is None and floor.get("policy_required") is True:
        raise PermissionError("Política protegida obrigatória está ausente")
    if state is not None and floor.get("policy_required") is not True:
        raise PermissionError("Provisionamento da política está incompleto")
    return None if state is None else state[2]


def provision_policy(root_key, policy_raw, *, security=None):
    """Provision/rotate under the managed mutex; input root requires out-of-band trust.

    Existing state cannot change its root. First provisioning must match the
    already trusted legacy release key. No network-fetched root is accepted by
    any existing caller. Returns only after protected writes are confirmed.
    """
    from agent.privileged_update import _read_admin_only
    from agent.update_helper import _supervisor_mutex
    if security is None:
        from agent.windows_security import WindowsSecurity
        security = WindowsSecurity()
    if not security.context()["elevated"]:
        raise PermissionError("Política protegida exige administrador elevado")
    profile = verify_install(security)
    # The supervisor uses the same lock before the profile mutex; holding it
    # prevents a restart from racing a revocation that changes the policy.
    with _supervisor_mutex(security), security.mutex(profile["authorized_sid"]):
        if verify_install(security) != profile:
            raise PermissionError("Perfil mudou durante provisionamento")
        directory = security.root() / "updates"
        security.prepare_source_directory(directory)
        with security.opened(directory, directory=True) as handle:
            validate_acl(security.summary(handle), directory=True, source=True, caller_sid=None)
        floor = _floor(security, directory)
        previous = _state(security, directory)
        if previous is None:
            if floor.get("policy_required") is True:
                raise PermissionError("Política obrigatória ausente; não é possível recriá-la")
            candidate = verify_transition(policy_raw, root_key=root_key, previous=None)
            legacy = _read_admin_only(security, directory / "trusted-ed25519.pub")
            if not hmac.compare_digest(candidate.active_key, legacy):
                raise PermissionError("Primeira política diverge da chave anteriormente confiável")
        else:
            old_root, old_raw, old = previous
            if not hmac.compare_digest(old_root, root_key):
                raise PermissionError("Raiz de política não pode ser substituída")
            if floor.get("policy_required") is not True:
                # Resume only the exact first write after interruption.
                if old.generation != 1 or not hmac.compare_digest(old_raw, policy_raw):
                    raise PermissionError("Provisionamento anterior precisa ser concluído")
                candidate = old
            else:
                # A previously provisioned R8 policy can be published to the
                # interactive user's read-only view, or an interrupted publish
                # retried, without advancing or weakening the protected state.
                candidate = old if hmac.compare_digest(old_raw, policy_raw) else verify_transition(
                    policy_raw, root_key=root_key, previous=old)
        state = {"schema": 1, "root": base64.b64encode(root_key).decode("ascii"),
                 "policy": base64.b64encode(policy_raw).decode("ascii")}
        raw = json.dumps(state, separators=(",", ":"), sort_keys=True).encode("ascii")
        if len(raw) > 65536:
            raise ValueError("Estado de política excede o limite protegido")
        # Publish the authenticated policy to the original user before the
        # protected authority advances. The interactive monitor treats this
        # file as advisory only: the worker re-authenticates protected state.
        # Publishing first makes a crash fail in availability, not authorization.
        view = security.root() / PUBLIC_STATE
        try:
            current_view = security.read(view, expected_sid=profile["authorized_sid"])
        except FileNotFoundError:
            current_view = None
        if current_view is not None:
            view_root, _, view_policy = decode_policy_state(current_view)
            if not hmac.compare_digest(view_root, root_key):
                raise PermissionError("Raiz pública existente é diferente")
            if view_policy.generation >= candidate.generation and not hmac.compare_digest(current_view, raw):
                raise PermissionError("Política pública avançada diverge da atualização")
        if current_view != raw:
            security.write_profile(view, raw, profile["authorized_sid"], replace=current_view is not None)
            if security.read(view, expected_sid=profile["authorized_sid"]) != raw:
                raise OSError("Política pública não confirmada")
        if previous is None or floor.get("policy_required") is True:
            security.write_profile(directory / _STATE, raw, None, replace=previous is not None, source=True)
            if _read_admin_only(security, directory / _STATE) != raw:
                raise OSError("Política protegida não confirmada")
        if floor.get("policy_required") is not True:
            floor["policy_required"] = True
            floor_raw = json.dumps(floor, separators=(",", ":"), sort_keys=True).encode("ascii")
            security.write_profile(directory / "version-floor.json", floor_raw, None, replace=True, source=True)
            if _read_admin_only(security, directory / "version-floor.json") != floor_raw:
                raise OSError("Obrigatoriedade da política não confirmada")
        return candidate
