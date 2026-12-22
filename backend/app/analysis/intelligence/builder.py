"""Derived technology fingerprint persistence (Phase 7 Part 2).

Reads a scan's stored ``pages`` and ``requests`` rows (including the allowlisted
safe observations captured in Phase 7b) and rebuilds the derived
``technology_detections`` table in one transaction so detection can be re-run
without re-scanning. All detections are labeled ``inferred``; the stored evidence
retains the exact rule ID, catalog version, confidence, and observed values/row IDs.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app import config
from app.analysis.intelligence.catalog import (
    RuleCatalogError,
    TechnologyCatalog,
    load_technology_catalog,
)
from app.analysis.intelligence.technologies import (
    TechnologyDetection,
    TechnologyEvidence,
    detect_technologies,
)
from app.models import Page, RequestRecord, Scan, TechnologyDetectionRecord


@dataclass(frozen=True)
class TechnologyBuildResult:
    catalog_version: str
    detection_count: int


def _observation_map(raw: Any) -> dict[str, Any]:
    if isinstance(raw, Mapping):
        return dict(raw)
    return {}


def _evidence_to_dict(evidence: TechnologyEvidence) -> dict[str, Any]:
    return {
        "kind": evidence.kind,
        "page_id": evidence.page_id,
        "request_id": evidence.request_id,
        "field": evidence.field,
        "observed_value": evidence.observed_value,
        "matched_pattern": evidence.matched_pattern,
    }


def _detection_to_record(
    scan_id: str,
    detection: TechnologyDetection,
) -> TechnologyDetectionRecord:
    return TechnologyDetectionRecord(
        scan_id=scan_id,
        rule_id=detection.rule_id,
        rule_version=detection.rule_version,
        name=detection.name,
        category=detection.category,
        description=detection.description,
        confidence=detection.confidence,
        interpretation=detection.interpretation,
        evidence_json=[_evidence_to_dict(item) for item in detection.evidence],
        evidence_total=detection.evidence_total,
    )


def rebuild_technology_detections_for_scan(
    db: Session,
    scan: Scan,
    *,
    catalog: TechnologyCatalog | None = None,
) -> TechnologyBuildResult:
    """Delete and re-insert this scan's derived technology detections in one transaction."""
    resolved_catalog = catalog if catalog is not None else load_technology_catalog()
    pages = db.scalars(
        select(Page).where(Page.scan_id == scan.id).order_by(Page.id.asc())
    ).all()
    requests = db.scalars(
        select(RequestRecord).where(RequestRecord.scan_id == scan.id).order_by(RequestRecord.id.asc())
    ).all()

    headers_by_request = {
        request.id: _observation_map(request.safe_headers_json)
        for request in requests
        if isinstance(request.id, int)
    }
    markers_by_page = {
        page.id: _observation_map(page.dom_markers_json)
        for page in pages
        if isinstance(page.id, int)
    }

    detections = detect_technologies(
        pages,
        requests,
        resolved_catalog,
        headers_by_request=headers_by_request,
        markers_by_page=markers_by_page,
    )
    rows = [_detection_to_record(scan.id, detection) for detection in detections]

    try:
        db.execute(
            delete(TechnologyDetectionRecord).where(
                TechnologyDetectionRecord.scan_id == scan.id
            )
        )
        if rows:
            db.add_all(rows)
        db.commit()
    except Exception:
        db.rollback()
        raise

    return TechnologyBuildResult(
        catalog_version=resolved_catalog.version,
        detection_count=len(rows),
    )


def _rebuild_worker(engine, scan_id: str) -> TechnologyBuildResult | None | Exception:
    try:
        with Session(
            bind=engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        ) as session:
            scan = session.get(Scan, scan_id)
            if scan is None:
                return None
            return rebuild_technology_detections_for_scan(session, scan)
    except Exception as exc:  # returned to the event loop thread
        return exc


async def build_technologies_for_scan_bounded(
    engine,
    scan_id: str,
    *,
    timeout_s: float | None = None,
) -> TechnologyBuildResult | None:
    """Run the technology detection rebuild off the event loop, bounded by a timeout."""
    timeout = config.INTELLIGENCE_BUILD_TIMEOUT_S if timeout_s is None else timeout_s
    result = await asyncio.wait_for(
        asyncio.to_thread(_rebuild_worker, engine, scan_id),
        timeout=timeout,
    )
    if isinstance(result, Exception):
        raise result
    return result


async def intelligence_build_warnings(
    engine,
    scan_id: str,
    *,
    timeout_s: float | None = None,
) -> list[str]:
    """Build derived intelligence and return scan warnings; never raises."""
    timeout = config.INTELLIGENCE_BUILD_TIMEOUT_S if timeout_s is None else timeout_s
    try:
        await build_technologies_for_scan_bounded(engine, scan_id, timeout_s=timeout)
    except TimeoutError:
        return [
            f"Intelligence build timed out after {timeout:g}s; "
            "technology detections may be missing or stale."
        ]
    except RuleCatalogError as exc:
        return [f"Intelligence build failed: {type(exc).__name__}: {exc}"]
    except Exception as exc:
        return [f"Intelligence build failed: {type(exc).__name__}: {exc}"]
    return []
