"""Ephemeral technician viewer for explicitly requested screen frames."""

import asyncio
import base64
import binascii
import logging
import re

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from server.database.models import Computer
from server.routes.websocket import _is_secure_or_loopback, _websocket_connection_allowed
from server.services.agent_credentials import has_active_agent_credential
from server.services.remote_control import valid_viewer_message
from server.services.task_cleanup import cancel_tasks
from server.services.remote_consent import technician_session_valid
from server.services.audit import audit_available

LOGGER = logging.getLogger("prefeitura_remote.screen")
screen_router = APIRouter()
SCREEN_PROTOCOL = "vyntra-screen-v1"
TICKET_PROTOCOL_PREFIX = "ticket."


def _viewer_ticket(websocket: WebSocket) -> str | None:
    """Read the one-use ticket from the offered protocols, never the URL.

    Only the fixed protocol is selected in the handshake response. The ticket
    remains a secret and must not be logged by HTTP-header logging middleware.
    """
    if websocket.scope.get("query_string"):
        return None
    protocols = websocket.scope.get("subprotocols", [])
    if len(protocols) != 2 or protocols[0] != SCREEN_PROTOCOL:
        return None
    credential = protocols[1]
    if not credential.startswith(TICKET_PROTOCOL_PREFIX):
        return None
    ticket = credential[len(TICKET_PROTOCOL_PREFIX):]
    return ticket if re.fullmatch(r"[A-Za-z0-9_-]{43}", ticket) else None


def _is_authorized(websocket: WebSocket, computer_id: int, agent_id: str) -> bool:
    session: Session = websocket.app.state.session_factory()
    try:
        computer = session.scalar(
            select(Computer).where(
                Computer.id == computer_id,
                Computer.agent_id == agent_id,
                Computer.authorization_status == "authorized",
            )
        )
        return bool(
            computer is not None
            and has_active_agent_credential(computer, websocket.app.state.settings)
        )
    finally:
        session.close()


def _valid_jpeg_frame(message: dict, settings) -> bool:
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
        or width > settings.screen_max_width
        or height > settings.screen_max_height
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


async def _close(websocket: WebSocket, code: int, reason: str) -> None:
    await websocket.close(code=code, reason=reason)


@screen_router.websocket("/ws/admin/computers/{computer_id}/screen")
async def screen_viewer(websocket: WebSocket, computer_id: int) -> None:
    if not _is_secure_or_loopback(websocket):
        await _close(websocket, 1008, "WSS obrigatório fora de localhost")
        return
    if not _websocket_connection_allowed(websocket, "viewer", str(computer_id)):
        await websocket.close(code=1013, reason="Limite de conexões atingido")
        return
    if not audit_available(websocket.app):
        await _close(websocket,1013,'Auditoria indisponível')
        return

    ticket = _viewer_ticket(websocket)
    if ticket is None:
        await _close(websocket, 1008, "Ticket de visualização inválido ou expirado")
        return
    streams = websocket.app.state.screen_streams
    agent_connections = websocket.app.state.agent_connections
    consumed = streams.consume_ticket(ticket, computer_id=computer_id)
    if consumed is None:
        await _close(websocket, 1008, "Ticket de visualização inválido ou expirado")
        return
    agent_id = consumed
    consents = websocket.app.state.remote_consent
    consent = consents.for_ticket(ticket, computer_id)
    if consent is None or consent.agent_id != agent_id or not technician_session_valid(websocket.app, consent):
        await _close(websocket, 1008, "Consentimento de visualização inválido")
        return
    if not await run_in_threadpool(_is_authorized, websocket, computer_id, agent_id):
        await _close(websocket, 1008, "Computador não autorizado")
        return
    connection = agent_connections.get(agent_id)
    if not connection or not connection.connected or connection.computer_id != computer_id:
        await _close(websocket, 1008, "Agente desconectado")
        return

    viewer = streams.attach(agent_id, computer_id)
    if viewer is None:
        await _close(websocket, 1008, "Viewer indisponível ou capacidade de visualização atingida")
        return
    viewer.view_request_id = consent.request_id
    viewer.principal = consent.principal
    viewer.principal_type = "bootstrap" if consent.bootstrap else "technician"
        

    receive_task = control_task = frame_task = disconnected_task = None
    try:
        await websocket.accept(subprotocol=SCREEN_PROTOCOL)
        receive_task = asyncio.create_task(websocket.receive_json())
        control_task = asyncio.create_task(viewer.control_queue.get())
        frame_task = asyncio.create_task(viewer.frame_queue.get())
        disconnected_task = asyncio.create_task(viewer.disconnected.wait())
        while True:
            done, _ = await asyncio.wait(
                {receive_task, control_task, frame_task, disconnected_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if disconnected_task in done and viewer.disconnected.is_set():
                await _close(websocket, 1001, "Canal do agente desconectado")
                break
            if not technician_session_valid(websocket.app, consents.get(viewer.view_request_id)):
                await _close(websocket, 1008, "Sessão do técnico inválida ou encerrada")
                break
            if receive_task in done:
                message = receive_task.result()
                receive_task = asyncio.create_task(websocket.receive_json())
                if not valid_viewer_message(message):
                    await _close(websocket, 1003, "Mensagem inválida")
                    break

                message_type = message.get("type")
                if message_type in {'screen.start','control.start','control.input'} and not audit_available(websocket.app):
                    await _close(websocket,1011,'Auditoria indisponível')
                    break
                if message_type == "screen.start":
                    if not consents.claim(viewer.view_request_id, "view"):
                        await _close(websocket, 1008, "Consentimento de visualização ausente ou expirado")
                        break
                    if (not await run_in_threadpool(_is_authorized, websocket, computer_id, agent_id)
                            or not consents.active(viewer.view_request_id, 'view')
                            or not technician_session_valid(websocket.app, consents.get(viewer.view_request_id))):
                        streams.publish_control(
                            agent_id,
                            {"type": "screen.start_ack", "accepted": False, "reason": "not_authorized"},
                        )
                        continue
                    current = agent_connections.get(agent_id)
                    if not current or not current.connected:
                        streams.publish_control(
                            agent_id,
                            {"type": "screen.start_ack", "accepted": False, "reason": "agent_disconnected"},
                        )
                        continue
                    if not streams.request_start(viewer):
                        streams.publish_control(
                            agent_id,
                            {"type": "screen.start_ack", "accepted": False, "reason": "already_streaming"},
                        )
                        continue
                    settings = websocket.app.state.settings
                    command = {
                        "type": "screen.start",
                        "max_fps": max(1, min(settings.screen_max_fps, 5)),
                        "max_width": min(settings.screen_max_width, 1280),
                        "max_height": min(settings.screen_max_height, 720),
                        "jpeg_quality": max(30, min(settings.screen_jpeg_quality, 85)),
                        "max_frame_bytes": min(settings.screen_max_frame_bytes, 750_000),
                    }
                    if not agent_connections.send(agent_id, command):
                        streams.agent_started(
                            agent_id,
                            {"type": "screen.start_ack", "accepted": False, "reason": "agent_busy"},
                        )
                elif message_type == "screen.stop":
                    consents.end(viewer.view_request_id, "screen_stopped")
                    if streams.request_control_stop(viewer):
                        if not agent_connections.send_urgent(agent_id, {"type": "screen.stop"}):
                            streams.agent_control_stopped(
                                agent_id,
                                {
                                    "type": "control.stop_ack",
                                    "stopped": True,
                                    "reason": "agent_disconnected",
                                },
                            )
                    if streams.request_stop(viewer):
                        if viewer.control_state == "idle" and not agent_connections.send_urgent(
                            agent_id, {"type": "screen.stop"}
                        ):
                            streams.agent_stopped(
                                agent_id,
                                {"type": "screen.stop_ack", "stopped": True},
                            )
                    else:
                        streams.publish_control(
                            agent_id, {"type": "screen.stop_ack", "stopped": True}
                        )
                elif message_type == "control.start":
                    if (not await run_in_threadpool(_is_authorized, websocket, computer_id, agent_id)
                            or not technician_session_valid(websocket.app, consents.get(viewer.view_request_id))):
                        LOGGER.warning(
                            "remote_control_start_rejected reason=not_authorized computer_id=%s agent_id=%s",
                            computer_id,
                            agent_id,
                        )
                        streams.publish_control(
                            agent_id,
                            {
                                "type": "control.start_ack",
                                "accepted": False,
                                "reason": "not_authorized",
                            },
                        )
                        continue
                    current = agent_connections.get(agent_id)
                    if not current or not current.connected:
                        LOGGER.warning(
                            "remote_control_start_rejected reason=agent_disconnected computer_id=%s agent_id=%s",
                            computer_id,
                            agent_id,
                        )
                        streams.publish_control(
                            agent_id,
                            {
                                "type": "control.start_ack",
                                "accepted": False,
                                "reason": "agent_disconnected",
                            },
                        )
                        continue
                    if viewer.state == "streaming" and viewer.control_state == "idle":
                        viewer.control_request_id = consents.claim_control(viewer.view_request_id)
                        if viewer.control_request_id is None:
                            streams.publish_control(agent_id, {"type":"control.start_ack", "accepted":False, "reason":"not_authorized"})
                            continue
                    if not streams.request_control_start(viewer):
                        reason = (
                            "screen_not_running"
                            if viewer.state != "streaming"
                            else "already_running"
                        )
                        LOGGER.warning(
                            "remote_control_start_rejected reason=%s computer_id=%s agent_id=%s",
                            reason,
                            computer_id,
                            agent_id,
                        )
                        streams.publish_control(
                            agent_id,
                            {"type": "control.start_ack", "accepted": False, "reason": reason},
                        )
                        continue
                    if not agent_connections.send(agent_id, {"type": "control.start"}):
                        LOGGER.error(
                            "remote_control_start_rejected reason=agent_queue_unavailable computer_id=%s agent_id=%s",
                            computer_id,
                            agent_id,
                        )
                        streams.agent_control_started(
                            agent_id,
                            {
                                "type": "control.start_ack",
                                "accepted": False,
                                "reason": "agent_busy",
                            },
                        )
                elif message_type == "control.stop":
                    consents.end(viewer.control_request_id, "control_stopped")
                    if streams.request_control_stop(viewer):
                        if not agent_connections.send_urgent(agent_id, {"type": "control.stop"}):
                            streams.agent_control_stopped(
                                agent_id,
                                {
                                    "type": "control.stop_ack",
                                    "stopped": True,
                                    "reason": "agent_disconnected",
                                },
                            )
                    else:
                        if viewer.control_state == "idle":
                            streams.publish_control(
                                agent_id, {"type": "control.stop_ack", "stopped": True}
                            )
                elif message_type == "control.input":
                    if (not await run_in_threadpool(_is_authorized, websocket, computer_id, agent_id)
                            or not technician_session_valid(websocket.app, consents.get(viewer.view_request_id))):
                        agent_connections.send_urgent(
                            agent_id,
                            {"type": "session.stop", "reason": "channel_unavailable"},
                        )
                        streams.agent_disconnected(agent_id)
                        await _close(websocket, 1008, "Computador não autorizado")
                        break
                    current = agent_connections.get(agent_id)
                    if (
                        viewer.state != "streaming"
                        or viewer.control_state != "active"
                        or not consents.active(viewer.view_request_id, "view")
                        or not consents.active(viewer.control_request_id, "control")
                        or not current
                        or not current.connected
                    ):
                        await _close(websocket, 1008, "Sessão de controle inativa")
                        break
                    if not agent_connections.send(agent_id, message):
                        LOGGER.error(
                            "remote_control_stopped reason=agent_queue_full computer_id=%s agent_id=%s",
                            computer_id,
                            agent_id,
                        )
                        agent_connections.send_urgent(
                            agent_id,
                            {"type": "session.stop", "reason": "authorization_revoked"},
                        )
                        streams.agent_disconnected(agent_id)
                        await _close(websocket, 1011, "Canal do agente indisponível")
                        break
                else:
                    await _close(websocket, 1003, "Mensagem não suportada no viewer")
                    break
            if control_task in done:
                await websocket.send_json(control_task.result())
                control_task = asyncio.create_task(viewer.control_queue.get())
            if frame_task in done:
                frame = frame_task.result()
                if viewer.state == "streaming":
                    await websocket.send_json(frame)
                frame_task = asyncio.create_task(viewer.frame_queue.get())
    except asyncio.CancelledError:  
        LOGGER.debug("Viewer cancelado para a máquina %s", computer_id)
        raise
    except WebSocketDisconnect:
        pass
    except (RuntimeError, ValueError):
        LOGGER.exception("Erro no viewer da máquina %s", computer_id)
    finally:
        consents.end(viewer.view_request_id, "viewer_disconnected")
        should_stop = streams.detach_and_stop_agent(viewer, agent_connections)
        if should_stop:
            LOGGER.info("Captura encerrada após desconexão do viewer: %s", agent_id)
        await cancel_tasks(receive_task, control_task, frame_task, disconnected_task)
            
