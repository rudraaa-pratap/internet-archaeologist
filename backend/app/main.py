"""FastAPI application entrypoint for Internet Archaeologist."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.scans import ApiError, router as scans_router
from app.db import init_db


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


def _error_payload(code: str, message: str) -> dict[str, dict[str, str]]:
    return {"error": {"code": code, "message": message}}


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    application = FastAPI(
        title="Internet Archaeologist API",
        version="0.1.0",
        lifespan=lifespan,
    )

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
    return application


app = create_app()
