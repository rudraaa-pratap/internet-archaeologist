"""FastAPI application entrypoint for Internet Archaeologist."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import logging
import os
from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.results import router as results_router
from app.api.scans import (
    ApiError,
    ScanCoordinator,
    purge_expired_scans,
    recover_interrupted_scans,
    router as scans_router,
)
from app.config import RETENTION_CLEANUP_INTERVAL_S, is_public_targets_enabled
from app.db import init_db
from app.live_events import ScanEventBroker

logger = logging.getLogger(__name__)


async def _retention_cleanup_loop(application: FastAPI) -> None:
    """Periodically remove scans older than RETENTION_DAYS."""
    while True:
        await asyncio.sleep(RETENTION_CLEANUP_INTERVAL_S)
        try:
            purge_expired_scans(application)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Expired-scan retention cleanup failed.")


def _error_payload(code: str, message: str) -> dict[str, dict[str, str]]:
    return {"error": {"code": code, "message": message}}


def _mount_frontend_if_configured(application: FastAPI) -> None:
    """Serve a built frontend from FRONTEND_DIST_DIR without masking API 404s."""
    raw = os.environ.get("FRONTEND_DIST_DIR", "").strip()
    if not raw:
        return
    dist_dir = Path(raw)
    index_file = dist_dir / "index.html"
    if not index_file.is_file():
        logger.warning(
            "FRONTEND_DIST_DIR is set but %s does not contain index.html; frontend not served.",
            dist_dir,
        )
        return
    assets_dir = dist_dir / "assets"
    if assets_dir.is_dir():
        application.mount(
            "/assets",
            StaticFiles(directory=str(assets_dir)),
            name="frontend-assets",
        )

    @application.get("/", include_in_schema=False)
    async def serve_frontend_index() -> FileResponse:
        return FileResponse(index_file)


def create_app(*, start_scans: bool = True) -> FastAPI:
    """Create and configure the FastAPI application."""

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        if is_public_targets_enabled():
            firewall_state = (
                "active"
                if os.environ.get("SCANNER_EGRESS_FIREWALL_ACTIVE", "").strip().lower()
                == "strict"
                else "NOT confirmed active"
            )
            logger.warning(
                "WARNING: PUBLIC TARGET SCANNING IS ENABLED (ALLOW_PUBLIC_TARGETS + "
                "%s). All browser traffic still routes through the local filtering "
                "egress proxy; container/network egress firewall: %s. Use the Phase 6c "
                "Docker entrypoint for public deployment.",
                "CONFIRM_PUBLIC_TARGET_EGRESS",
                firewall_state,
            )
        if getattr(application.state, "session_factory", None) is None:
            init_db()
        purge_expired_scans(application)
        cleanup_task = asyncio.create_task(_retention_cleanup_loop(application))
        recover_interrupted_scans(application)
        try:
            yield
        finally:
            cleanup_task.cancel()
            try:
                await cleanup_task
            except asyncio.CancelledError:
                pass
            coordinator: ScanCoordinator = application.state.scan_coordinator
            task = coordinator.active_task
            if task is not None and not task.done():
                task.cancel()
                try:
                    await task
                except BaseException:
                    pass

    application = FastAPI(
        title="Internet Archaeologist API",
        version="0.1.0",
        lifespan=lifespan,
    )
    application.state.scan_coordinator = ScanCoordinator(start_scans=start_scans)
    application.state.scan_event_broker = ScanEventBroker()

    @application.exception_handler(ApiError)
    async def handle_api_error(_request: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(exc.code, exc.message),
        )

    @application.exception_handler(RequestValidationError)
    async def handle_validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        errors = exc.errors()
        locs = [tuple(err.get("loc", ())) for err in errors]
        only_url_errors = bool(locs) and all("url" in loc for loc in locs)
        code = "INVALID_URL" if only_url_errors else "INVALID_CONFIG"
        messages = []
        for err in errors:
            loc_str = ".".join(str(part) for part in err.get("loc", ()) if part != "body")
            msg = err.get("msg", "Invalid value")
            messages.append(f"{loc_str}: {msg}" if loc_str else msg)
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content=_error_payload(code, "; ".join(messages) or "Invalid request payload."),
        )

    @application.exception_handler(StarletteHTTPException)
    async def handle_http_exception(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(f"HTTP_{exc.status_code}", str(exc.detail)),
        )

    application.include_router(scans_router)
    application.include_router(results_router)
    _mount_frontend_if_configured(application)
    return application


app = create_app()
