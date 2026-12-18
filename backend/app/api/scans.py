"""Scan creation and status endpoints (Phase 1)."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import Domain, Page, RequestRecord, Scan
from app.scanner.url_policy import validate_target_url
from app.schemas import (
    ScanConfigOut,
    ScanCountersOut,
    ScanCreateResponse,
    ScanRequest,
    ScanStatusResponse,
    clamp_scan_config,
)

router = APIRouter(prefix="/api/scans", tags=["scans"])


class ApiError(Exception):
    """Structured API error rendered as {'error': {'code', 'message'}}."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        self.status_code = status_code
        self.code = code
        self.message = message
        super().__init__(message)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


@router.post("", response_model=ScanCreateResponse, status_code=status.HTTP_201_CREATED)
async def create_scan(payload: ScanRequest, db: Session = Depends(get_db)) -> ScanCreateResponse:
    """Validate target URL and limits, persist a queued scan, and return scan_id immediately."""
    policy = await validate_target_url(payload.url)
    if not policy.allowed:
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code=policy.code or "BLOCKED_TARGET",
            message=policy.message or "Target URL is not allowed.",
        )

    config, warnings = clamp_scan_config(payload)
    scan = Scan(
        start_url=payload.url,
        status="queued",
        config_json=config,
        warnings_json=warnings,
        cancel_requested=False,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    return ScanCreateResponse(
        scan_id=scan.id,
        status=scan.status,
        start_url=scan.start_url,
        config=ScanConfigOut(**scan.config_json),
        warnings=list(scan.warnings_json or []),
    )


@router.get("/{scan_id}", response_model=ScanStatusResponse)
def get_scan(scan_id: str, db: Session = Depends(get_db)) -> ScanStatusResponse:
    """Return scan status, configuration, warnings, counters, and elapsed time."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ApiError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="SCAN_NOT_FOUND",
            message=f"Scan '{scan_id}' was not found.",
        )

    pages_visited = (
        db.scalar(
            select(func.count(Page.id)).where(Page.scan_id == scan.id, Page.status == "visited")
        )
        or 0
    )
    requests_captured = (
        db.scalar(select(func.count(RequestRecord.id)).where(RequestRecord.scan_id == scan.id)) or 0
    )
    domains_count = (
        db.scalar(select(func.count(Domain.id)).where(Domain.scan_id == scan.id)) or 0
    )

    elapsed_ms: float | None = None
    if scan.started_at is not None:
        end_dt = _ensure_utc(scan.finished_at) if scan.finished_at is not None else datetime.now(timezone.utc)
        elapsed_ms = max(0.0, (end_dt - _ensure_utc(scan.started_at)).total_seconds() * 1000.0)

    return ScanStatusResponse(
        scan_id=scan.id,
        start_url=scan.start_url,
        status=scan.status,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        elapsed_ms=elapsed_ms,
        counters=ScanCountersOut(
            pages_visited=pages_visited,
            requests_captured=requests_captured,
            domains=domains_count,
        ),
        config=ScanConfigOut(**scan.config_json),
        warnings=list(scan.warnings_json or []),
        cancel_requested=scan.cancel_requested,
        error=scan.error,
    )
