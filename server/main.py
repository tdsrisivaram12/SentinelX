"""SentinelX v2 FastAPI Application Factory."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from server.auth.router import router as auth_router
from server.config.settings import get_settings
from server.database.session import create_all_tables, init_engine
from server.middleware.rate_limit import SlidingWindowRateLimiter
from server.threats.router import router as threats_router


def create_app(database_url: str | None = None, max_rpm: int | None = None) -> FastAPI:
    settings = get_settings()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        eng = init_engine(database_url or settings.database_url)
        await create_all_tables(eng)
        try:
            yield
        finally:
            await eng.dispose()

    app = FastAPI(
        title="SentinelX v2 Backend",
        version="2.0.0",
        description="Privacy-preserving Shared Threat DB, Device Pairing & Signed Command Relay",
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=r"^(https?://(127\.0\.0\.1|localhost)(:\d+)?|chrome-extension://.*)$",
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(
        SlidingWindowRateLimiter,
        max_requests_per_minute=max_rpm or settings.rate_limit_requests_per_minute,
    )

    app.include_router(auth_router)
    app.include_router(threats_router)

    # Phase 5 Pairing & Cross-Device WebSocket/Command router attached when module is present
    try:
        from server.pairing.router import router as pairing_router

        app.include_router(pairing_router)
    except ImportError:
        pass

    # Person 5 Monitoring Agent telemetry & correlation router
    try:
        from server.monitoring.router import router as monitoring_router

        app.include_router(monitoring_router)
    except ImportError:
        pass

    @app.get("/health", tags=["System"])
    async def health():
        return {"status": "ok", "version": "2.0.0"}

    return app


app = create_app()
