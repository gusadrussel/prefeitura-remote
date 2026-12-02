"""Disposable localhost TLS reverse-proxy smoke test; never contacts production."""
import asyncio
import json
import logging
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.request import Request, urlopen
from uuid import uuid4

import uvicorn
from websockets.sync.client import connect
from websockets.exceptions import InvalidStatus

from server.config import Settings
from server.main import create_app


def main():
    logs = []
    application_logs = []
    class Capture(logging.Handler):
        def emit(self, record):
            application_logs.append(self.format(record))
    capture = Capture()
    capture.setFormatter(logging.Formatter("%(name)s %(levelname)s %(message)s"))
    root_logger = logging.getLogger()
    root_logger.addHandler(capture)
    root_logger.setLevel(logging.INFO)
    logging.getLogger("uvicorn.error").setLevel(logging.INFO)
    logging.getLogger("uvicorn.access").setLevel(logging.INFO)
    with tempfile.TemporaryDirectory(prefix="vyntra-proxy-") as directory:
        root = Path(directory)
        cert, key = root / "cert.pem", root / "key.pem"
        openssl = Path("C:/Program Files/Git/usr/bin/openssl.exe")
        subprocess.run([str(openssl), "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-subj", "/CN=localhost", "-addext",
                        "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", str(key),
                        "-out", str(cert)], check=True, capture_output=True)
        tls_client = ssl.create_default_context(cafile=str(cert))
        tls_server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_server.load_cert_chain(cert, key)
        settings = Settings(database_url=f"sqlite:///{root / 'proxy.db'}", agent_token="",
                            dashboard_token="synthetic-test-only")
        app = create_app(settings)
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(32)
        backend_port = listener.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, log_config=None, log_level="info", access_log=True,
                                               proxy_headers=True, forwarded_allow_ips="127.0.0.1"))
        worker = threading.Thread(target=lambda: asyncio.run(server.serve(sockets=[listener]),
                                                            loop_factory=asyncio.SelectorEventLoop), daemon=True)
        worker.start()
        for _ in range(100):
            if server.started:
                break
            time.sleep(.05)
        assert server.started

        async def proxy(reader, writer):
            upstream_writer = None
            try:
                header = await reader.readuntil(b"\r\n\r\n")
                first, *rest = header[:-4].split(b"\r\n")
                method, target, version = first.split(b" ", 2)
                # This fixture's access log never records query strings or headers.
                logs.append((method.decode("ascii"), target.split(b"?", 1)[0].decode("ascii")))
                # Reject query-bearing viewer handshakes at the edge before they
                # can reach Uvicorn's default URL-bearing handshake log.
                path = target.split(b"?", 1)[0]
                if b"?" in target and path.startswith(b"/ws/admin/computers/") and path.endswith(b"/screen"):
                    writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await writer.drain()
                    return
                upstream_reader, upstream_writer = await asyncio.open_connection("127.0.0.1", backend_port)
                safe = [line for line in rest if not line.lower().startswith((b"x-forwarded-proto:", b"x-forwarded-for:"))]
                upstream_writer.write(b" ".join((method, target, version)) + b"\r\n" + b"\r\n".join(safe)
                                      + b"\r\nX-Forwarded-Proto: https\r\n\r\n")
                await upstream_writer.drain()

                async def copy(src, dst):
                    while data := await src.read(65536):
                        dst.write(data)
                        await dst.drain()
                    dst.close()
                await asyncio.gather(copy(reader, upstream_writer), copy(upstream_reader, writer))
            except (ConnectionError, asyncio.IncompleteReadError, ssl.SSLError):
                pass
            finally:
                writer.close()
                if upstream_writer:
                    upstream_writer.close()

        proxy_loop = asyncio.new_event_loop()
        ready = threading.Event()
        proxy_port = []
        def serve_proxy():
            asyncio.set_event_loop(proxy_loop)
            proxy_server = proxy_loop.run_until_complete(asyncio.start_server(proxy, "127.0.0.1", 0, ssl=tls_server))
            proxy_port.append(proxy_server.sockets[0].getsockname()[1])
            ready.set()
            proxy_loop.run_forever()
            proxy_server.close()
            proxy_loop.run_until_complete(proxy_server.wait_closed())
            proxy_loop.close()
        proxy_worker = threading.Thread(target=serve_proxy, daemon=True)
        proxy_worker.start()
        assert ready.wait(10)
        endpoint = f"https://127.0.0.1:{proxy_port[0]}"
        admin = {"Authorization": "Bearer synthetic-test-only"}
        secrets = []
        def api(path, method="GET", headers=None):
            req = Request(endpoint + path, method=method, headers=headers or admin)
            with urlopen(req, timeout=8, context=tls_client) as response:
                assert response.headers.get("cache-control") == "no-store"
                return json.load(response)
        try:
            code = api("/api/v1/admin/installation-codes", "POST")["code"]
            agent_id = str(uuid4())
            req = Request(endpoint + "/api/v1/agents/activate", method="POST", headers={
                "X-Prefeitura-Activation": code, "X-Prefeitura-Agent-Id": agent_id})
            with urlopen(req, timeout=8, context=tls_client) as response:
                credential = json.load(response)["credential"]
            secrets += [code, credential]
            request = Request(endpoint + "/api/v1/admin/computers", headers=admin)
            with urlopen(request, timeout=8, context=tls_client) as response:
                computer_id = json.load(response)[0]["id"]
            request = Request(endpoint + f"/api/v1/admin/computers/{computer_id}/authorize", method="POST", headers=admin)
            with urlopen(request, timeout=8, context=tls_client):
                pass
            base = endpoint.replace("https:", "wss:")
            with connect(base + f"/ws/agents/{agent_id}", ssl=tls_client,
                         additional_headers={"Authorization": "Bearer " + credential}) as agent:
                agent.send(json.dumps({"type": "hello", "agent_id": agent_id}))
                assert json.loads(agent.recv(timeout=8))["type"] == "hello_ack"
                request_path = f"/api/v1/admin/computers/{computer_id}/screen/access-request"
                def ask():
                    req = Request(endpoint + request_path, method="POST", headers=admin)
                    with urlopen(req, timeout=8, context=tls_client) as res:
                        request_id = json.load(res)["request_id"]
                    assert json.loads(agent.recv(timeout=8))["type"] == "session.consent_request"
                    agent.send(json.dumps({"type": "session.consent_response", "request_id": request_id, "accepted": True}))
                    assert json.loads(agent.recv(timeout=8))["approved"] is True
                    return request_id
                old = api(request_path + "/" + ask())
                assert old["status"] == "cancelled" and "Recarregue a página" in old["reason"] and "ticket" not in old
                # Execute the old dashboard's actual cancellation branch in JS.
                old_source = subprocess.run(["git", "show", "HEAD:dashboard/js/dashboard.js"],
                                            check=True, capture_output=True, text=True, encoding="utf-8").stdout
                marker = 'if (["rejected", "expired", "cancelled"].includes(result.status)) {'
                start = old_source.rindex(marker)
                end = old_source.index("          if (Date.now() >= deadline)", start)
                branch = old_source[start:end]
                js = """const result = JSON.parse(process.argv[1]); let shown = '';
                    let screenConsentRequestId = 'pending', screenState = 'consent';
                    function updateScreenStatus(value) { shown = value; }
                    (function () { BRANCH })();
                    if (shown !== 'Acesso não iniciado: ' + result.reason) process.exit(1);
                    if (screenState !== 'error' || screenConsentRequestId !== null) process.exit(2);
                """.replace("BRANCH", branch)
                subprocess.run(["node", "-e", js, json.dumps(old, ensure_ascii=False)],
                               check=True, capture_output=True)
                assert json.loads(agent.recv(timeout=8))["approved"] is False
                current = api(request_path + "/" + ask(), headers={**admin, "X-Vyntra-Viewer-Protocol": "1"})
                ticket = current["ticket"]
                canary = "synthetic-query-canary-not-a-credential"
                secrets.extend([ticket, canary])
                viewer_path = base + f"/ws/admin/computers/{computer_id}/screen"
                # Invalid ticket must not be logged either; it never authenticates.
                try:
                    with connect(viewer_path, ssl=tls_client,
                                 subprotocols=["vyntra-screen-v1", "ticket." + canary]):
                        raise AssertionError("Invalid ticket was accepted")
                except InvalidStatus as error:
                    assert error.response.status_code == 403
                # A query-bearing old request is rejected before consuming the ticket.
                try:
                    with connect(viewer_path + "?ticket=" + canary, ssl=tls_client,
                                 subprotocols=["vyntra-screen-v1", "ticket." + ticket]):
                        raise AssertionError("Legacy query was accepted")
                except InvalidStatus as error:
                    assert error.response.status_code == 403
                with connect(viewer_path, ssl=tls_client,
                             subprotocols=["vyntra-screen-v1", "ticket." + ticket]) as viewer:
                    assert viewer.subprotocol == "vyntra-screen-v1"
                    viewer.send(json.dumps({"type": "screen.start"}))
                    assert json.loads(agent.recv(timeout=8))["type"] == "screen.start"
                    agent.send(json.dumps({"type":"screen.start_ack", "accepted":True, "width":640, "height":360,
                                           "screen_width":1920, "screen_height":1080, "max_fps":3}))
                    assert json.loads(viewer.recv(timeout=8))["accepted"] is True
                try:
                    with connect(viewer_path, ssl=tls_client,
                                 subprotocols=["vyntra-screen-v1", "ticket." + ticket]):
                        raise AssertionError("A single-use ticket was accepted twice")
                except InvalidStatus as error:
                    assert error.response.status_code == 403
            text = json.dumps(logs) + "\n" + "\n".join(application_logs)
            assert all(secret not in text for secret in secrets)
            assert any("WebSocket" in line for line in application_logs), "Application handshake logs were not captured"
            print("PASS verified HTTPS/WSS proxy; previous dashboard JS shows reload message without ticket")
            print("PASS consented viewer selects fixed subprotocol; legacy query and ticket reuse rejected")
            print("PASS fixture access and application logs omit credentials, ticket, headers and query canary")
        finally:
            proxy_loop.call_soon_threadsafe(proxy_loop.stop)
            proxy_worker.join(10)
            server.should_exit = True
            worker.join(10)
            root_logger.removeHandler(capture)


if __name__ == "__main__":
    main()
