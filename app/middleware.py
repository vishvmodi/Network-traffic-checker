"""Pure-ASGI middleware. These run BEFORE FastAPI reads the request body, which matters:
route-level checks only run after a 25 MB upload has already been received.

Order (outermost first): CORS > SecurityHeaders > RateLimit > BodySizeLimit > app
"""

from __future__ import annotations

import math

from fastapi import HTTPException
from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .security import SlidingWindowLimiter

DOC_PATHS = ("/docs", "/redoc", "/openapi.json")


class PayloadTooLarge(HTTPException):
    """Subclasses FastAPI's HTTPException so FastAPI's body parser re-raises it as a 413
    instead of wrapping it in a generic 400."""

    def __init__(self) -> None:
        super().__init__(status_code=413, detail="Upload is too large.")


class BodySizeLimitMiddleware:
    """Reject oversized bodies two ways: by the declared Content-Length (instant), and by
    counting bytes as they stream in (catches clients that lie or use chunked encoding)."""

    def __init__(self, app: ASGIApp, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None and declared.isdigit() and int(declared) > self.max_body_bytes:
            await JSONResponse({"detail": "Upload is too large."}, status_code=413)(scope, receive, send)
            return

        received = 0

        async def counting_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body_bytes:
                    raise PayloadTooLarge
            return message

        await self.app(scope, counting_receive, send)


class RateLimitMiddleware:
    """Per-client-IP sliding-window limits. `upload` is strict, `api` is generous.

    Caveat (documented in the README): limits live in process memory, and behind a
    proxy the IP seen here is the proxy's unless it forwards the client address.
    """

    def __init__(self, app: ASGIApp, limiters: dict[str, SlidingWindowLimiter]) -> None:
        self.app = app
        self.limiters = limiters

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not scope["path"].startswith("/api"):
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        ip = client[0] if client else "unknown"
        names = ["api"]
        if scope["method"] == "POST" and scope["path"].rstrip("/") == "/api/analyses":
            names.append("upload")

        for name in names:
            retry = self.limiters[name].check(f"{name}:{ip}")
            if retry is not None:
                response = JSONResponse(
                    {"detail": "Too many requests. Please slow down."},
                    status_code=429,
                    headers={"Retry-After": str(max(1, math.ceil(retry)))},
                )
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


class SecurityHeadersMiddleware:
    """Defensive headers on every response. This API only returns JSON, so the CSP can
    forbid everything. Analysis results are private, so they must never be cached."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        is_docs = scope["path"].startswith(DOC_PATHS)

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "no-referrer"
                if not is_docs:   # Swagger UI needs scripts, so docs pages are exempt
                    headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
                if scope["path"].startswith("/api"):
                    headers["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, send_with_headers)
