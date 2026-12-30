"""Request ID, body size limit, security headers and one log line per request."""

import logging
import time
from uuid import uuid4

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.logging import request_id

log = logging.getLogger("app.request")


class _BodyTooLargeError(Exception):
    pass


class RequestMiddleware:
    def __init__(self, app: ASGIApp, max_body_bytes: int) -> None:
        self._app = app
        self._max = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        current = str(uuid4())
        token = request_id.set(current)
        started = time.perf_counter()
        status = 500
        responded = False
        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self._max:
                    raise _BodyTooLargeError
            return message

        async def wrapped_send(message: Message) -> None:
            nonlocal status, responded
            if message["type"] == "http.response.start":
                status, responded = message["status"], True
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = current
                headers["X-Content-Type-Options"] = "nosniff"
                headers["Referrer-Policy"] = "no-referrer"
                headers.setdefault("Cache-Control", "no-store")
            await send(message)

        async def reply(code: int, name: str, text: str) -> None:
            body = {"error": {"code": name, "message": text, "request_id": current}}
            await JSONResponse(body, status_code=code)(scope, receive, wrapped_send)

        try:
            declared = Headers(scope=scope).get("content-length", "")
            if declared.isdigit() and int(declared) > self._max:
                await reply(413, "too_large", "request body is too large")
            else:
                await self._app(scope, limited_receive, wrapped_send)
        except _BodyTooLargeError:
            if responded:
                raise
            await reply(413, "too_large", "request body is too large")
        except Exception as error:
            log.error("unhandled error", exc_info=error)
            if responded:
                raise
            await reply(500, "internal", "internal error")
        finally:
            route = scope.get("route")
            fields = {
                "method": scope["method"],
                "route": getattr(route, "path", "unmatched"),  # the template, never the raw URL
                "status": status,
                "duration_ms": round((time.perf_counter() - started) * 1000, 1),
            }
            log.info("request", extra={"fields": fields})
            request_id.reset(token)
