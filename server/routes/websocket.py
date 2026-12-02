"""Authenticated persistent agent channel using a deliberately small protocol."""

import asyncio
import hashlib
import hmac
import ipaddress
import logging
from datetime import UTC, datetime
from urllib.parse import urlsplit

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from server.database.models import Computer
from server.services.remote_control import (
    valid_control_start_ack,
    valid_control_stop_ack,
    valid_screen_start_ack,
    valid_screen_stop_ack,
)
from server.services.agent_credentials import has_active_agent_credential
from server.services.rate_limits import peer_address
from server.services.agent_credentials import verify_agent_credential, token_matches
from server.services.task_cleanup import cancel_tasks
from server.services.remote_consent import technician_session_valid
from server.services.audit import audit_event

LOGGER = logging.getLogger("prefeitura_remote.websocket")
websocket_router = APIRouter()
CHANNEL_CREDENTIAL_CONTEXT = b"prefeitura-remote:agent-channel:v1:"


def derive_agent_channel_credential(agent_id: str, agent_secret: str) -> str:
    message = CHANNEL_CREDENTIAL_CONTEXT + agent_id.encode("utf-8")
    return hmac.new(agent_secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def hello_ack_message(agent_id: str, connected_at: datetime, heartbeat_interval: float) -> dict:
    return {
        "type": "hello_ack",
        "agent_id": agent_id,
        "connected_at": connected_at.isoformat(),
        "heartbeat_interval": heartbeat_interval,
    }


def heartbeat_ack_message() -> dict:
    return {"type": "heartbeat_ack", "timestamp": datetime.now(UTC).isoformat()}


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    normalized = host.strip().strip("[]").lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _is_secure_or_loopback(websocket: WebSocket) -> bool:
    scheme = str(websocket.scope.get("scheme", "")).lower()
    client = websocket.client
    return scheme == "wss" or (
        scheme == "ws"
        and _is_loopback_host(websocket.url.hostname)
        and client is not None
        and _is_loopback_host(client.host)
    )


def _credential_is_valid(websocket: WebSocket, agent_id: str) -> bool:
    settings = websocket.app.state.settings
    authorization = websocket.headers.get("authorization", "")
    scheme, _, credential = authorization.partition(" ")
    provided = credential.strip() if scheme.lower() == "bearer" else ""
    session: Session = websocket.app.state.session_factory()
    try:
        computer = session.scalar(select(Computer).where(Computer.agent_id == agent_id))
        has_individual_credential = bool(
            computer
            and (computer.agent_credential_hash is not None or computer.agent_credential_revoked)
        )
        if computer and computer.agent_credential_hash is not None:
            return (
                has_active_agent_credential(computer, settings)
                and verify_agent_credential(provided, computer.agent_credential_hash)
            )
        if has_individual_credential or not settings.allow_legacy_agent_token:
            return False
        legacy_secret = settings.agent_token
        if not legacy_secret:
            return False
        expected = derive_agent_channel_credential(agent_id, legacy_secret)
        return bool(provided and token_matches(provided, expected))
    finally:
        session.close()


def _websocket_rate_key(websocket: WebSocket, kind: str, resource_id: str) -> str:
    return f"websocket:{kind}:{peer_address(websocket.client)}:{resource_id}"


def _websocket_connection_allowed(websocket: WebSocket, kind: str, resource_id: str) -> bool:
    settings = websocket.app.state.settings
    return websocket.app.state.rate_limiter.allow(
        _websocket_rate_key(websocket, kind, resource_id),
        limit=settings.websocket_connections_per_window,
        window_seconds=settings.rate_limit_window_seconds,
    )

import base64
import binascii

def _find_authorized_computer(websocket: WebSocket, agent_id: str) -> Computer | None:
    session: Session = websocket.app.state.session_factory()
    try:
        computer = session.scalar(select(Computer).where(Computer.agent_id == agent_id))
        if (
            computer is None
            or computer.authorization_status != "authorized"
            or not has_active_agent_credential(computer, websocket.app.state.settings)
        ):
            return None
        return computer
    finally:
        session.close()


def _valid_screen_frame(message: dict, settings) -> bool:
    data = message.get("data")
    width = message.get("width")
    height = message.get("height")
    sequence = message.get("sequence")
    if (
        set(message) != {"type", "format", "data", "width", "height", "sequence"}
        or message.get("type") != "screen.frame"
        or message.get("format") != "jpeg"
        or not isinstance(data, str)
        or not isinstance(width, int)
        or isinstance(width, bool)
        or not isinstance(height, int)
        or isinstance(height, bool)
        or not isinstance(sequence, int)
        or isinstance(sequence, bool)
        or sequence < 0
        or width < 1
        or height < 1
        or width > min(settings.screen_max_width, 1280)
        or height > min(settings.screen_max_height, 720)
        or len(data) > (settings.screen_max_frame_bytes + 2) // 3 * 4
    ):
        return False
    try:
        frame = base64.b64decode(data, validate=True)
    except (ValueError, binascii.Error):
        return False
    return (
        len(frame) <= settings.screen_max_frame_bytes
        and frame.startswith(b"\xff\xd8")
        and frame.endswith(b"\xff\xd9")
    )


async def _close_policy(websocket: WebSocket, reason: str) -> None:
    LOGGER.info("Canal do agente encerrado por política: %s", reason)
    await websocket.close(code=1008, reason=reason)


def _save_chat(websocket, computer_id, message):
    from server.database.models import ComputerMessage
    with websocket.app.state.session_factory() as session:
        session.add(ComputerMessage(computer_id=computer_id, technician_id=None, sender='client',
                                    message=message, created_at=datetime.now(UTC)))
        session.commit()


@websocket_router.websocket("/ws/agents/{agent_id}")
async def agent_channel(websocket: WebSocket, agent_id: str) -> None:
    if not _is_secure_or_loopback(websocket):
        await _close_policy(websocket, "WSS obrigatório fora de localhost")
        return
    settings = websocket.app.state.settings
    peer = peer_address(websocket.client)
    if not _websocket_connection_allowed(websocket, "agent", agent_id):
        await websocket.close(code=1013, reason="Limite de conexões atingido")
        return
    auth_key = f"websocket-auth-failure:{peer}"
    if not await run_in_threadpool(_credential_is_valid, websocket, agent_id):
        if not websocket.app.state.rate_limiter.allow(
            auth_key,
            limit=settings.auth_failures_per_window,
            window_seconds=settings.rate_limit_window_seconds,
        ):
            await websocket.close(code=1013, reason="Limite de autenticação atingido")
            return
        await _close_policy(websocket, "Credencial do agente inválida")
        return 
    websocket.app.state.rate_limiter.reset(auth_key)
    computer = await run_in_threadpool(_find_authorized_computer, websocket, agent_id)
    if computer is None:
        await _close_policy(websocket, "Agente inexistente ou não autorizado")
        return

    await websocket.accept()
    registry = websocket.app.state.agent_connections
    screen_streams = websocket.app.state.screen_streams
    connection = None
    receive_task = None
    command_task = None
    try:
        try:
            hello = await asyncio.wait_for(
                websocket.receive_json(), timeout=settings.agent_hello_timeout_seconds
            )
        except TimeoutError:
            await _close_policy(websocket, "Mensagem hello não recebida")
            return
        if (
            not isinstance(hello, dict)
            or hello.get("type") != "hello"
            or hello.get("agent_id") != agent_id
        ):
            await _close_policy(websocket, "Handshake hello inválido")
            return

        # Both the credential and authorization can change while awaiting hello.
        if not await run_in_threadpool(_credential_is_valid, websocket, agent_id):
            await _close_policy(websocket, "Credencial do agente inválida")
            return
        computer = await run_in_threadpool(_find_authorized_computer, websocket, agent_id)
        if computer is None:
            await _close_policy(websocket, "Agente não autorizado")
            return
        existing = registry.get(agent_id)
        if existing and existing.connected:
            await _close_policy(websocket, "Já existe uma sessão ativa para este agente")
            return

        connection = registry.connect(agent_id, computer.id)
        await websocket.send_json(
            hello_ack_message(
                agent_id,
                connection.connected_at,
                settings.agent_heartbeat_interval_seconds,
            )
        )
        loop = asyncio.get_running_loop()
        last_heartbeat = loop.time()
        receive_task = asyncio.create_task(websocket.receive_json())
        command_task = asyncio.create_task(connection.outbound.get())
        while True:
            remaining = settings.agent_heartbeat_timeout_seconds - (loop.time() - last_heartbeat)
            if remaining <= 0:
                await websocket.close(code=1001, reason="Heartbeat timeout")
                break
            done, _ = await asyncio.wait(
                {receive_task, command_task},
                timeout=remaining,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not done:
                await websocket.close(code=1001, reason="Heartbeat timeout")
                break

            if command_task in done:
                command = command_task.result()
                # A rotated credential must not receive later commands while the
                # old socket waits for its next heartbeat. Stop local access first.
                if (not await run_in_threadpool(_credential_is_valid, websocket, agent_id)
                        or await run_in_threadpool(_find_authorized_computer, websocket, agent_id) is None):
                    stop = command if command.get("type") == "session.stop" else {
                        "type": "session.stop", "reason": "authorization_revoked"
                    }
                    await websocket.send_json(stop)
                    await _close_policy(websocket, "Credencial ou autorização do agente inválida")
                    break
                await websocket.send_json(command)
                command_task = asyncio.create_task(connection.outbound.get())

            if receive_task not in done:
                continue
            message = receive_task.result()
            receive_task = asyncio.create_task(websocket.receive_json())
            if not isinstance(message, dict):
                await websocket.close(code=1003, reason="Mensagem JSON inválida")
                break

            message_type = message.get("type")
            if message_type == "chat.message":
                if (not await run_in_threadpool(_credential_is_valid, websocket, agent_id)
                        or await run_in_threadpool(_find_authorized_computer, websocket, agent_id) is None):
                    await _close_policy(websocket, "Credencial ou autorização do agente inválida")
                    break
                if (set(message) != {"type", "message_id", "sender", "message"}
                    or message.get("sender") != "client"
                    or not isinstance(message.get("message"), str)
                    or not 1 <= len(message["message"]) <= 2000
                    or "\x00" in message["message"]):
                    await websocket.close(code=1003, reason="Mensagem de chat inválida")
                    break
                await run_in_threadpool(_save_chat, websocket, computer.id, message['message'])
            elif message_type == "session.consent_response":
                # Offline credential rotation does not enqueue an urgent stop.
                # Never accept consent from a socket authenticated by the old key.
                if (not await run_in_threadpool(_credential_is_valid, websocket, agent_id)
                        or await run_in_threadpool(_find_authorized_computer, websocket, agent_id) is None):
                    await _close_policy(websocket, "Credencial ou autorização do agente inválida")
                    break
                if (
                    set(message) != {"type", "request_id", "accepted"}
                    or not isinstance(message["request_id"], str)
                    or not isinstance(message["accepted"], bool)
                ):
                    await websocket.close(code=1003, reason="Resposta de consentimento inválida")
                    break
                consent = websocket.app.state.remote_consent.respond(
                    message["request_id"], agent_id, computer.id, message["accepted"]
                )
                if consent is None:
                    continue
                if consent.status == "approved":
                    current = await run_in_threadpool(_find_authorized_computer, websocket, agent_id)
                    if current is None:
                        websocket.app.state.remote_consent.end(consent.request_id, "authorization_revoked")
                        registry.send(agent_id, {
                            "type": "session.consent_result",
                            "request_id": consent.request_id,
                            "approved": False,
                            "reason": consent.reason,
                        })
                    else:
                        registry.send(agent_id, {
                            "type": "session.consent_result",
                            "request_id": consent.request_id,
                            "approved": True,
                            "reason": "user_accepted",
                        })
                        LOGGER.info(
                            "remote_access_consent_response technician=%s computer_id=%s agent_id=%s request_id=%s approved=true",
                            consent.technician_name, computer.id, agent_id, consent.request_id,
                        )
                else:
                    registry.send(agent_id, {
                        "type": "session.consent_result",
                        "request_id": consent.request_id,
                        "approved": False,
                        "reason": consent.reason or "user_rejected",
                    })
                    LOGGER.info(
                        "remote_access_consent_response technician=%s computer_id=%s agent_id=%s request_id=%s approved=false reason=%s",
                        consent.technician_name, computer.id, agent_id, consent.request_id, consent.reason,
                    )
                audit_event("remote_consent_response",principal=consent.principal,
                    principal_type="bootstrap" if consent.bootstrap else "technician",
                    computer_id=computer.id,agent_id=agent_id,request_id=consent.request_id,
                    mode=consent.mode,outcome=consent.status,reason=consent.reason)
            elif message_type == "session.user_stop":
                if set(message) != {"type", "request_id"} or not isinstance(message["request_id"], str):
                    await websocket.close(code=1003, reason="Parada de sessão inválida")
                    break
                consent = websocket.app.state.remote_consent.get(message["request_id"])
                if consent is not None and consent.agent_id == agent_id and consent.computer_id == computer.id:
                    websocket.app.state.remote_consent.cancel_for_computer(computer.id, "user_stopped")
                screen_streams.agent_disconnected(agent_id)
                registry.send(agent_id, {"type": "session.remote_stop", "reason": "user_stopped"})
                audit_event("remote_user_stop_received",agent_id=agent_id,computer_id=computer.id,request_id=message["request_id"])
                LOGGER.info(
                    "remote_access_ended_by_user computer_id=%s agent_id=%s request_id=%s",
                    computer.id, agent_id, message["request_id"],
                )
            elif message_type == "heartbeat":
                if not await run_in_threadpool(_credential_is_valid, websocket, agent_id):
                    await _close_policy(websocket, "Credencial do agente revogada ou inválida")
                    break
                if await run_in_threadpool(_find_authorized_computer, websocket, agent_id) is None:
                    await _close_policy(websocket, "Autorização revogada")
                    break
                connection = registry.heartbeat(agent_id, connection.connection_id)
                if connection is None:
                    await _close_policy(websocket, "Sessão substituída")
                    break
                last_heartbeat = loop.time()
                await websocket.send_json(heartbeat_ack_message())
            elif message_type == "disconnect":
                await websocket.send_json({"type": "disconnect_ack"})
                break
            elif message_type == "screen.start_ack":
                if not valid_screen_start_ack(message, settings):
                    await websocket.close(code=1003, reason="screen.start_ack inválido")
                    break
                if not screen_streams.agent_started(agent_id, message) and message["accepted"]:
                    registry.send(agent_id, {"type": "screen.stop"})
                if not message["accepted"]:
                    viewer = screen_streams.get(agent_id)
                    if viewer is not None:
                        websocket.app.state.remote_consent.end(viewer.view_request_id, "capture_unavailable")
            elif message_type == "screen.frame":
                if not _valid_screen_frame(message, settings):
                    await websocket.close(code=1003, reason="screen.frame inválido")
                    break
                if (
                    not await run_in_threadpool(_credential_is_valid, websocket, agent_id)
                    or await run_in_threadpool(_find_authorized_computer, websocket, agent_id) is None
                ):
                    registry.send(agent_id, {"type": "screen.stop"})
                    screen_streams.agent_disconnected(agent_id)
                    await _close_policy(websocket, "Autorização revogada")
                    break
                viewer = screen_streams.get(agent_id)
                if viewer is not None and viewer.state == "streaming":
                    if (websocket.app.state.remote_consent.active(viewer.view_request_id, "view")
                            and technician_session_valid(websocket.app, websocket.app.state.remote_consent.get(viewer.view_request_id))):
                        screen_streams.publish_frame(agent_id, message)
                    else:
                        registry.send_urgent(agent_id, {"type":"screen.stop"})

                        screen_streams.agent_disconnected(agent_id)
                elif viewer is None or viewer.state == "idle":
                    registry.send(agent_id, {"type": "screen.stop"})
                    await _close_policy(websocket, "Frame sem screen.start ativo")
                    break
            elif message_type == "screen.stop_ack":
                if not valid_screen_stop_ack(message):
                    await websocket.close(code=1003, reason="screen.stop_ack inválido")
                    break
                viewer = screen_streams.get(agent_id)
                if viewer is not None:
                    websocket.app.state.remote_consent.end(viewer.view_request_id, "screen_stopped")
                screen_streams.agent_stopped(agent_id, message)
            elif message_type == "control.start_ack":
                if not valid_control_start_ack(message):
                    LOGGER.warning("remote_control_ack_rejected reason=invalid_message agent_id=%s", agent_id)
                    await websocket.close(code=1003, reason="control.start_ack inválido")
                    break
                if not message["accepted"]:
                    viewer = screen_streams.get(agent_id)
                    if viewer is not None:
                        websocket.app.state.remote_consent.end(viewer.control_request_id, "start_rejected")
                LOGGER.info(
                    "remote_control_start_ack accepted=%s reason=%s agent_id=%s",
                    message["accepted"],
                    message.get("reason", "accepted"),
                    agent_id,
                )
                if not screen_streams.agent_control_started(agent_id, message) and message["accepted"]:
                    registry.send(agent_id, {"type": "control.stop"})
            elif message_type == "control.stop_ack":
                if not valid_control_stop_ack(message):
                    LOGGER.warning("remote_control_stop_ack_rejected reason=invalid_message agent_id=%s", agent_id)
                    await websocket.close(code=1003, reason="control.stop_ack inválido")
                    break
                LOGGER.info(
                    "remote_control_stop_ack reason=%s agent_id=%s",
                    message.get("reason", "operator_request"),
                    agent_id,
                )
                viewer = screen_streams.get(agent_id)
                if viewer is not None:
                    websocket.app.state.remote_consent.end(viewer.control_request_id, "control_stopped")
                screen_streams.agent_control_stopped(agent_id, message)
            else:
                await websocket.close(code=1003, reason="Tipo de mensagem não suportado")
                break
    except asyncio.CancelledError:
        LOGGER.debug("Canal do agente cancelado: %s", agent_id)
        raise
    except WebSocketDisconnect:
        pass
    except (RuntimeError, ValueError):
        LOGGER.exception("Erro no canal do agente %s", agent_id)
    finally:
        # Only the owning connection may invalidate this agent's viewer. A
        # rejected duplicate handshake must leave the existing session intact.
        if connection is not None and registry.disconnect(agent_id, connection.connection_id) is not None:
            screen_streams.agent_disconnected(agent_id)
            websocket.app.state.remote_consent.cancel_for_computer(computer.id, "agent_disconnected")
        await cancel_tasks(receive_task, command_task)
