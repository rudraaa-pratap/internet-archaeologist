"""Scan results endpoints (pages in Phase 2; requests and graph in Phases 3–4)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.scans import ApiError
from app.db import get_db
from app.models import Page, Scan
from app.schemas import PageOut, ScanPagesResponse

router = APIRouter(prefix="/api/scans", tags=["results"])


@router.get("/{scan_id}/pages", response_model=ScanPagesResponse)
def list_scan_pages(
    scan_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> ScanPagesResponse:
    """Return paginated pages discovered during a scan, ordered deterministically by id."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ApiError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="SCAN_NOT_FOUND",
            message=f"Scan '{scan_id}' was not found.",
        )

    total = db.scalar(select(func.count(Page.id)).where(Page.scan_id == scan_id)) or 0
    rows = db.scalars(
        select(Page)
        .where(Page.scan_id == scan_id)
        .order_by(Page.id.asc())
        .offset(offset)
        .limit(limit)
    ).all()

    return ScanPagesResponse(
        scan_id=scan_id,
        total=total,
        limit=limit,
        offset=offset,
        items=[
            PageOut(
                id=row.id,
                url=row.url,
                norm_key=row.norm_key,
                title=row.title,
                depth=row.depth,
                status=row.status,
                visited_at=row.visited_at,
                links_json=list(row.links_json or []),
            )
            for row in rows
        ],
    )
