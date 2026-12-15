"""Bounded, durable recovery of an interrupted privileged update.

The caller must serialize invocations with a SYSTEM-only lock.  No paths,
commands, credentials, or executable names are accepted from the state file.
"""
from __future__ import annotations

import json
import logging
import re
import time

from agent.privileged_update import _read_admin_only

LOG = logging.getLogger(__name__)
_TERMINAL = {"complete", "rolled_back", "aborted"}


def _validate(value):
    if (not isinstance(value, dict) or set(value) != {"schema", "id", "previous_id", "baseline", "pending", "attempts", "launch_attempts", "next_attempt"}
            or type(value["schema"]) is not int or value["schema"] != 1
            or any(v is not None and (not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{32}", v)) for v in (value["id"], value["previous_id"]))
            or (value["baseline"] is not None and (not isinstance(value["baseline"], str) or not re.fullmatch(r"[0-9a-f]{64}", value["baseline"])))
            or type(value["pending"]) is not bool
            or type(value["launch_attempts"]) is not int or not 0 <= value["launch_attempts"] <= 8
            or type(value["attempts"]) is not int or not 0 <= value["attempts"] <= 1000000
            or type(value["next_attempt"]) is not int or not 0 <= value["next_attempt"] <= 4102444800):
        raise ValueError("Estado do supervisor invalido")
    return dict(value)


class ProtectedRecoveryState:
    def __init__(self, security, directory):
        self.security, self.path = security, directory / "recovery-state.json"

    def load(self):
        try:
            raw = _read_admin_only(self.security, self.path)
        except FileNotFoundError:
            return None
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("Chave duplicada no estado do supervisor")
                result[key] = value
            return result
        try:
            return _validate(json.loads(raw.decode("ascii"), object_pairs_hook=unique))
        except (ValueError, TypeError, UnicodeError, RecursionError):
            raise ValueError("Estado do supervisor invalido") from None

    def save(self, value):
        raw = json.dumps(_validate(value), sort_keys=True, separators=(",", ":")).encode("ascii")
        self.security.write_profile(self.path, raw, None, replace=True, source=True)
        if _read_admin_only(self.security, self.path) != raw:
            raise OSError("Estado do supervisor nao confirmado")

    def event(self, name, timestamp):
        """A bounded protected diagnostic log, containing no exception text."""
        if name not in {'armed', 'attempt', 'failure', 'recovered', 'launch_limit'}:
            raise ValueError('Evento de recuperacao invalido')
        path = self.path.with_name('recovery-events.json')
        try:
            entries = json.loads(_read_admin_only(self.security, path).decode('ascii'))
        except FileNotFoundError:
            entries = []
        if (not isinstance(entries, list) or len(entries) > 64
                or any(not isinstance(e, dict) or set(e) != {'event', 'time'}
                       or e['event'] not in {'armed', 'attempt', 'failure', 'recovered', 'launch_limit'}
                       or type(e['time']) is not int for e in entries)):
            raise ValueError('Log de recuperacao invalido')
        entries = (entries + [{'event': name, 'time': timestamp}])[-64:]
        raw = json.dumps(entries, separators=(',', ':')).encode('ascii')
        self.security.write_profile(path, raw, None, replace=True, source=True)
        if _read_admin_only(self.security, path) != raw:
            raise OSError('Log de recuperacao nao confirmado')


def _event(state, name, now):
    if hasattr(state, 'event'):
        state.event(name, now)


def arm_handoff(journal, state, baseline):
    """Persist the agent's restart requirement before acknowledging handoff."""
    existing = state.load()
    if existing is not None and existing['pending']:
        raise RuntimeError('Recuperacao pendente deve terminar antes de nova transferencia')
    old = journal.load()
    if old is not None and old['phase'] not in _TERMINAL:
        raise RuntimeError('Transacao anterior ainda exige recuperacao')
    state.save({'schema': 1, 'id': None, 'previous_id': old['id'] if old else None,
                'baseline': baseline, 'pending': True, 'attempts': 0, 'launch_attempts': 0, 'next_attempt': 0})
    _event(state, 'armed', int(time.time()))


def supervise(journal, state, recover, restart, *, now=None):
    """Make one recovery attempt, then return; the Windows scheduler retries.

    The next attempt is durably recorded *before* touching the installation,
    so termination or power loss is counted. A completed journal alone does
    not initiate a restart: an existing supervisor state is also required.
    Restart must independently validate profile, executable, and journal.
    """
    current = int(time.time() if now is None else now)
    if current < 0 or current > 4102441200:
        raise ValueError("Relogio do supervisor invalido")
    record = journal.load()
    saved = state.load()
    if saved is None or not saved['pending']:
        if record is None or record['phase'] in _TERMINAL:
            return "idle"
        saved = {"schema": 1, "id": record['id'], "previous_id": None,
                 "baseline": None, "pending": True, "attempts": 0, "launch_attempts": 0, "next_attempt": 0}
    current_record = record
    if saved['id'] is None:
        # A previous terminal journal predates this handoff and is not its result.
        if record is None or record['id'] == saved['previous_id']:
            current_record = None
        else:
            saved['id'] = record['id']
    elif record is None or saved['id'] != record['id']:
        raise RuntimeError('Diario de recuperacao mudou inesperadamente')
    # A clock reset after reboot can put an existing deadline years ahead.
    # Persist a bounded deadline once, so future polls can eventually retry
    # while still honoring the maximum normal recovery backoff.
    if saved["next_attempt"] > current + 3600:
        saved = dict(saved, next_attempt=current + 3600)
        state.save(saved)
    if saved["next_attempt"] > current:
        return "deferred"
    attempts = min(saved["attempts"] + 1, 1000000)
    delay = min(3600, 30 * (2 ** min(attempts - 1, 7)))
    saved = dict(saved, attempts=attempts, next_attempt=current + delay)
    state.save(saved)
    _event(state, 'attempt', current)
    def claim_restart():
        nonlocal saved
        if saved['launch_attempts'] >= 8:
            _event(state, 'launch_limit', current)
            raise RuntimeError('Limite seguro de reinicios atingido')
        saved = dict(saved, launch_attempts=saved['launch_attempts'] + 1)
        state.save(saved)
    LOG.warning("Iniciando recuperacao protegida; tentativa %d", attempts)
    try:
        if current_record is not None and current_record["phase"] not in _TERMINAL:
            recover()
            record = journal.load()
            if record is None or record["id"] != saved["id"] or record["phase"] not in _TERMINAL:
                raise RuntimeError("Recuperacao nao confirmou estado terminal")
            current_record = record
        if not restart(current_record, saved['baseline'], claim_restart):
            raise RuntimeError("Reinicio seguro ainda nao confirmado")
    except Exception:
        _event(state, 'failure', current)
        raise
    state.save(dict(saved, pending=False, attempts=0, next_attempt=0))
    _event(state, 'recovered', current)
    LOG.info("Recuperacao e reinicio seguro concluidos")
    return "recovered"
