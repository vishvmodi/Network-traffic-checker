"""Anonymous ownership and rate limiting.

OWNERSHIP MODEL
There are no user accounts. The first upload gives the browser a random secret in an
HttpOnly cookie. We store only its SHA-256 hash, and every query is filtered by that
hash, so one visitor can never read, download or delete another visitor's analyses.
Requests for somebody else's id get 404 (not 403) so ids cannot be probed.

Limits of this model (also in the README): clearing cookies loses access to old
analyses, and there is no cross-device login. A real product would add accounts.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import threading
import time
from collections import deque

from fastapi import Request, Response

from .config import Settings

OWNER_COOKIE = "ta_owner"
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")      # secrets.token_urlsafe(32) is 43 chars


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def read_owner(request: Request) -> str | None:
    """Owner hash from the cookie, or None if absent or malformed."""
    token = request.cookies.get(OWNER_COOKIE)
    if token and _TOKEN_RE.fullmatch(token):
        return hash_token(token)
    return None


def ensure_owner(request: Request, response: Response, settings: Settings) -> str:
    """Existing owner hash, or mint a new token and set it as an HttpOnly cookie."""
    owner = read_owner(request)
    if owner:
        return owner
    token = secrets.token_urlsafe(32)
    response.set_cookie(
        OWNER_COOKIE,
        token,
        max_age=settings.cookie_max_age_days * 86400,
        httponly=True,                    # JavaScript cannot read it, which limits XSS damage
        secure=settings.cookie_secure,    # HTTPS only in production
        samesite=settings.cookie_samesite,  # Lax: not sent on cross-site POST/DELETE (CSRF defence)
        path="/",
    )
    return hash_token(token)


class SlidingWindowLimiter:
    """At most `limit` hits per `window` seconds per key. In-memory, so per process."""

    def __init__(self, limit: int, window: float):
        self.limit = limit
        self.window = window
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str) -> float | None:
        """Record a hit. Returns None if allowed, else seconds until the next slot."""
        now = time.monotonic()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and now - hits[0] >= self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return self.window - (now - hits[0])
            hits.append(now)
            if len(self._hits) > 10_000:            # bound memory under many distinct IPs
                self._hits = {k: v for k, v in self._hits.items() if v}
            return None

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
