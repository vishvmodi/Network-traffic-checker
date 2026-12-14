"""Application factory.

    uvicorn app.main:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import logging
import threading
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from analyzer import __version__

from .api import router
from .config import Settings
from .db import Base, make_engine, make_sessionmaker
from .middleware import BodySizeLimitMiddleware, RateLimitMiddleware, SecurityHeadersMiddleware
from .models import purge_expired
from .security import SlidingWindowLimiter

logger = logging.getLogger(__name__)

MULTIPART_OVERHEAD = 64 * 1024   # boundaries and headers around the file bytes
STALE_UPLOAD_SECONDS = 3600


def _remove_stale_uploads(upload_dir) -> None:
    """Delete leftover temp captures (e.g. after a crash). Raw PCAPs must not linger."""
    cutoff = time.time() - STALE_UPLOAD_SECONDS
    for path in upload_dir.glob("*.pcap"):
        try:
            if path.stat().st_mtime < cutoff:
                path.unlink()
        except OSError:
            pass


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    engine = make_engine(settings.database_url)
    sessionmaker = make_sessionmaker(engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        settings.upload_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _remove_stale_uploads(settings.upload_dir)
        Base.metadata.create_all(engine)
        with sessionmaker() as session:
            removed = purge_expired(session, settings.retention_days)
        if removed:
            logger.info("purged %s expired analyses", removed)
        yield
        engine.dispose()

    app = FastAPI(
        title="Network Traffic Analyzer API",
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs" if settings.enable_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.enable_docs else None,
    )
    limiters = {
        "upload": SlidingWindowLimiter(settings.upload_rate_limit, settings.upload_rate_window_seconds),
        "api": SlidingWindowLimiter(settings.api_rate_limit, settings.api_rate_window_seconds),
    }
    app.state.settings = settings
    app.state.engine = engine
    app.state.sessionmaker = sessionmaker
    app.state.limiters = limiters
    app.state.analysis_slots = threading.BoundedSemaphore(settings.max_concurrent_analyses)

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        logger.exception("unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse({"detail": "Internal server error."}, status_code=500)

    app.include_router(router)

    # add_middleware wraps outward: the LAST one added is the OUTERMOST.
    app.add_middleware(BodySizeLimitMiddleware, max_body_bytes=settings.max_upload_bytes + MULTIPART_OVERHEAD)
    app.add_middleware(RateLimitMiddleware, limiters=limiters)
    app.add_middleware(SecurityHeadersMiddleware)
    if settings.cors_origin_list:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origin_list,
            allow_credentials=True,
            allow_methods=["GET", "POST", "DELETE"],
            allow_headers=["Content-Type"],
        )
    return app


app = create_app()
