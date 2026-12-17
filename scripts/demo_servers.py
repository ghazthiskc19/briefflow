"""Private real-TCP harness for the isolated delivery recovery demonstration."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
from pathlib import Path
from types import TracebackType
from typing import Any

import uvicorn
from demo_support import DemoError
from starlette.types import ASGIApp, Message, Receive, Scope, Send


class ReceiverProbe:
    """Observe real committed responses; optionally refuse one request before dispatch."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self.fail_next = threading.Event()
        self.responses: list[str] = []
        self.refusals = 0

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        webhook = (
            scope["type"] == "http"
            and scope["method"] == "POST"
            and scope["path"] == "/webhooks/briefflow"
        )
        if webhook and self.fail_next.is_set():
            self.fail_next.clear()
            self.refusals += 1
            # This is a real transport failure in the private harness, not an
            # application endpoint or a replacement receiver implementation.
            await send({"type": "http.response.start", "status": 500, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        body = bytearray()
        status = 0

        async def observe(message: Message) -> None:
            nonlocal status
            if webhook:
                if message["type"] == "http.response.start":
                    status = message["status"]
                elif message["type"] == "http.response.body":
                    body.extend(message.get("body", b""))
                    if not message.get("more_body", False) and status == 200:
                        result = json.loads(body).get("status")
                        if result not in {"accepted", "duplicate"}:
                            raise DemoError("recovery_failed")
                        self.responses.append(result)
            await send(message)

        await self.app(scope, receive, observe)


class _ReadyServer(uvicorn.Server):
    def __init__(self, config: uvicorn.Config, ready: threading.Event) -> None:
        super().__init__(config)
        self._ready = ready

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        await super().startup(sockets=sockets)
        if self.started:
            self._ready.set()


class LocalServer:
    """Own one pre-bound loopback socket and its application lifespan."""

    def __init__(self, app: Any, *, certificates: Path | None = None) -> None:
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.bind(("127.0.0.1", 0))
        self.port = self._socket.getsockname()[1]
        self._socket.listen(32)
        self._ready = threading.Event()
        self._failed = False
        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=self.port,
            access_log=False,
            log_config=None,
            log_level="critical",
            lifespan="on",
            timeout_keep_alive=1,
            timeout_graceful_shutdown=2,
            ssl_certfile=str(certificates / "receiver.pem") if certificates else None,
            ssl_keyfile=str(certificates / "receiver-key.pem") if certificates else None,
        )
        self._server = _ReadyServer(config, self._ready)
        self._thread = threading.Thread(target=self._run, name="gate5-owned-server", daemon=True)

    def _run(self) -> None:
        try:
            asyncio.run(self._server.serve(sockets=[self._socket]))
        except BaseException:
            # Server exceptions can contain configuration and credentials.
            self._failed = True
        finally:
            self._ready.set()

    def __enter__(self) -> LocalServer:
        try:
            self._thread.start()
            if not self._ready.wait(6) or self._failed or not self._server.started:
                raise DemoError("recovery_failed")
            return self
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        self._server.should_exit = True
        if self._thread.ident is not None:
            self._thread.join(4)
        self._socket.close()
        if self._thread.is_alive():
            raise DemoError("recovery_failed")

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()
