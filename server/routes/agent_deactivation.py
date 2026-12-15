"""Authenticated, idempotent deactivation of one agent credential."""
import re
import uuid

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select, update

from server.database.models import Computer
from server.services.agent_credentials import hash_agent_credential, verify_agent_credential
from server.services.audit import audit_event
from server.services.rate_limits import peer_address

deactivation_router = APIRouter()


@deactivation_router.post('/api/v1/agents/deactivate')
def deactivate_agent(request: Request):
    settings = request.app.state.settings
    peer = peer_address(request.client)
    key = f'agent-deactivation:{peer}'

    def authentication_failed():
        if not request.app.state.rate_limiter.allow(key, limit=settings.auth_failures_per_window,
                                                     window_seconds=settings.rate_limit_window_seconds):
            raise HTTPException(429, 'Muitas tentativas; tente novamente mais tarde',
                                headers={'Retry-After': str(settings.rate_limit_window_seconds)})
        raise HTTPException(401, 'Credencial inválida')

    authorization = request.headers.get('authorization', '')
    scheme, _, credential = authorization.partition(' ')
    if scheme.lower() != 'bearer' or not re.fullmatch(r'[A-Za-z0-9_-]{32,512}', credential):
        authentication_failed()
    try:
        agent_id = str(uuid.UUID(request.headers.get('X-Prefeitura-Agent-Id', '')))
    except ValueError:
        authentication_failed()
    with request.app.state.session_factory() as session:
        computer = session.scalar(select(Computer).where(Computer.agent_id == agent_id))
        if not computer or not verify_agent_credential(credential, computer.agent_credential_hash):
            authentication_failed()
        request.app.state.rate_limiter.reset(key)
        # The credential may already be revoked: a response may have been lost.
        # The hash predicate prevents an in-flight request from revoking a rotated key.
        changed = session.execute(update(Computer).where(
            Computer.id == computer.id,
            Computer.agent_credential_hash == hash_agent_credential(credential),
        ).values(agent_credential_revoked=True))
        if changed.rowcount != 1:
            session.rollback()
            raise HTTPException(409, 'Credencial alterada durante a operação')
        computer_id = computer.id
        # Keep the conditional UPDATE's database write lock until the in-memory
        # cleanup finishes. A concurrent credential rotation cannot commit and
        # connect a new generation in between revocation and these effects.
        # These systems are not one transaction: if commit fails, stopping an
        # already running session is safe, but the client receives no success.
        request.app.state.remote_consent.cancel_for_computer(computer_id, 'authorization_revoked')
        request.app.state.screen_streams.agent_disconnected(agent_id)
        request.app.state.agent_connections.send_urgent(agent_id, {'type': 'session.stop', 'reason': 'authorization_revoked'})
        session.commit()
    audit_event('agent_self_deactivated', agent_id=agent_id, outcome='revoked', peer=peer)
    return JSONResponse({'agent_id': agent_id, 'status': 'revoked'}, headers={'Cache-Control': 'no-store'})
