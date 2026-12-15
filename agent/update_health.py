"""Check a managed agent's authenticated channel without accepting control."""

from urllib.parse import urlsplit

from websockets.sync.client import connect

from agent import __version__
from agent.connection import (_receive_json, _send_json, validate_heartbeat_ack,
                              validate_hello_ack, websocket_url)
from agent.connection_diagnostics import ConnectionFailure
from agent.managed import verify_install


def check_managed_channel(*, security=None, connector=None):
    """Authenticate as the interactive profile owner and exchange hello.

    This probe deliberately does not acquire the agent mutex: the elevated
    updater holds it during validation. It never handles remote-control commands.
    """
    if security is None:
        from agent.windows_security import WindowsSecurity
        security = WindowsSecurity()
    context = security.context()
    if context['elevated'] or context['session'] == 0:
        raise PermissionError('Verificação exige sessão interativa sem elevação')
    profile = verify_install(security)
    if profile['authorized_sid'] != context['sid']:
        raise PermissionError('Usuário não autorizado para o perfil')
    if urlsplit(profile['server_url']).scheme != 'https':
        raise ValueError('Verificação de atualização exige HTTPS')
    target = websocket_url(profile['server_url'], profile['agent_id'])
    with (connector or connect)(
        target, additional_headers={'Authorization': 'Bearer ' + profile['credential']},
        open_timeout=10, close_timeout=5, ping_interval=20, ping_timeout=20, max_size=64 * 1024,
    ) as connection:
        _send_json(connection, {'type': 'hello', 'agent_id': profile['agent_id'], 'version': __version__})
        validate_hello_ack(_receive_json(connection, timeout=10), profile['agent_id'])
        # The server rechecks authorization and the credential on heartbeat.
        # Never treat a successful handshake alone as a working channel.
        _send_json(connection, {'type': 'heartbeat'})
        validate_heartbeat_ack(_receive_json(connection, timeout=10))
        _send_json(connection, {'type': 'disconnect'})
        if _receive_json(connection, timeout=10) != {'type': 'disconnect_ack'}:
            raise ConnectionFailure('websocket.encerramento', 'Confirmação de encerramento inválida')
    return True
