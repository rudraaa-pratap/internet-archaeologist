"""Scan results endpoints: pages, requests, graph, and export (Phase 4)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import logging
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.analysis.blast_radius import BlastRadiusResult, build_blast_radius
from app.analysis.blast_radius_replay import (
    BlastRadiusReplayResult,
    build_blast_radius_replay,
)
from app.analysis.comparison import (
    DomainAttributes,
    PageAttributes,
    ResourceAttributes,
    ScanComparison,
    ScanSnapshot,
    StatusMix,
    build_scan_comparison,
)
from app.analysis.graph_builder import extract_hostname
from app.analysis.intelligence.api_patterns import ApiPatternCluster, cluster_api_requests
from app.analysis.intelligence.categories import (
    ThirdPartyCategoryResult,
    classify_third_party_categories,
)
from app.analysis.intelligence.catalog import load_category_catalog
from app.analysis.normalize import redact_url
from app.analysis.performance import (
    PerformanceReport,
    RequestEvidence,
    build_performance_report,
)
from app.api.scans import ApiError
from app.scanner.domain_block import normalize_blocked_domains
from app.scanner.replay import run_isolated_replay
from app.db import get_db
from app.models import (
    Domain,
    Edge,
    Node,
    Page,
    RequestRecord,
    Scan,
    TechnologyDetectionRecord,
)
from app.schemas import (
    ApiPatternClusterOut,
    ApiStatusCountOut,
    AttributeChangeOut,
    BlastRadiusEvidenceOut,
    BlastRadiusPageOut,
    BlastRadiusReplayErrorOut,
    BlastRadiusReplayMarkerChangeOut,
    BlastRadiusReplayMissingResourceOut,
    BlastRadiusReplayPageOut,
    BlastRadiusReplaySummaryOut,
    BlastRadiusResourceOut,
    BlastRadiusSummaryOut,
    CategoryDomainEvidenceOut,
    ComparabilityWarningOut,
    ComparisonSummaryOut,
    DomainAttributesOut,
    DomainComparisonSectionOut,
    DomainOut,
    EntityDiffCountsOut,
    ExportGraphOut,
    ExportIntelligenceOut,
    ExportPerformanceOut,
    ExportScanMetaOut,
    GraphEdgeOut,
    GraphNodeOut,
    PageAttributesOut,
    PageComparisonSectionOut,
    PageOut,
    PagePerformanceSummaryOut,
    PageWaterfallResponse,
    PerformanceFailureOut,
    PerformanceFindingsOut,
    PerformanceHighRequestCountOut,
    PerformanceMetricDefinitionOut,
    PerformanceRedirectChainOut,
    PerformanceRequestEvidenceOut,
    PerformanceThresholdsOut,
    RequestOut,
    ResourceAttributesOut,
    ResourceComparisonSectionOut,
    RetainedDomainOut,
    RetainedPageOut,
    RetainedResourceOut,
    ScanBlastRadiusReplayResponse,
    ScanBlastRadiusResponse,
    ScanComparisonResponse,
    ScanExportResponse,
    ScanGraphResponse,
    ScanIntelligenceResponse,
    ScanPagesResponse,
    ScanPerformanceResponse,
    ScanRequestsResponse,
    StatusMixHttpCountOut,
    StatusMixOut,
    TechnologyDetectionOut,
    TechnologyEvidenceOut,
    ThirdPartyCategoryOut,
    UnclassifiedThirdPartyDomainOut,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/scans", tags=["results"])

GRAPH_VIEW_OVERVIEW = "overview"
GRAPH_VIEW_EXPANDED = "expanded"
GRAPH_VIEWS = {GRAPH_VIEW_OVERVIEW, GRAPH_VIEW_EXPANDED}
OVERVIEW_NODE_TYPES = {"page", "domain"}
OVERVIEW_RELATIONS = {"PAGE_LINKS_TO", "DOMAIN_USED_BY_PAGE"}
EXPANDED_RELATIONS = OVERVIEW_RELATIONS | {"PAGE_REQUESTED", "RESOURCE_HOSTED_ON"}

TERMINAL_SCAN_STATUSES = {"completed", "cancelled", "failed"}

EXPORT_LIMITATIONS = (
    "Observed-only raw results from a single isolated browser session: pages, requests, "
    "domains, and graph edges are stored observations. Technology detections, API "
    "pattern clusters, and third-party categories are inferred interpretations of those "
    "observations and can be incomplete; a category match does not establish that data "
    "was transmitted or that a service is safe or unsafe. Only allowlisted response "
    "headers and DOM markers are retained. Response bodies, cookies, and auth headers "
    "are never stored; arbitrary headers are never retained; sensitive URL query values "
    "are redacted. "
    "Service workers and WebSockets are blocked, and non-proxied UDP/WebRTC is "
    "mitigated but not observed. Crawling is limited to in-scope pages within "
    "max_pages/max_depth and page/scan timeouts, respects robots.txt as a visible "
    "warning (disallowed pages are skipped), applies per-host throttling, and uses an "
    "identifying User-Agent; unvisited links, cross-origin pages, and browser "
    "background traffic are excluded. Performance findings and waterfalls are derived "
    "from approximate stored request timings and sizes; wait/time-to-first-byte and "
    "download-phase timings are not exposed by the browser capture and are not "
    "estimated."
)


def _get_scan_or_404(db: Session, scan_id: str) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ApiError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="SCAN_NOT_FOUND",
            message=f"Scan '{scan_id}' was not found.",
        )
    return scan


@router.get("/{scan_id}/pages", response_model=ScanPagesResponse)
def list_scan_pages(
    scan_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> ScanPagesResponse:
    """Return paginated pages discovered during a scan, ordered deterministically by id."""
    _get_scan_or_404(db, scan_id)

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


@router.get("/{scan_id}/pages/{page_id}/waterfall", response_model=PageWaterfallResponse)
def get_page_waterfall(
    scan_id: str,
    page_id: int,
    db: Session = Depends(get_db),
) -> PageWaterfallResponse:
    """Return one page's stored requests ordered for a waterfall view."""
    scan = _get_scan_or_404(db, scan_id)
    page = db.scalar(
        select(Page).where(Page.id == page_id, Page.scan_id == scan_id)
    )
    if page is None:
        raise ApiError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="PAGE_NOT_FOUND",
            message=f"Page '{page_id}' was not found in scan '{scan_id}'.",
        )

    rows = db.scalars(
        select(RequestRecord)
        .where(
            RequestRecord.scan_id == scan_id,
            RequestRecord.page_id == page_id,
        )
        .order_by(
            RequestRecord.started_ms.is_(None),
            RequestRecord.started_ms.asc(),
            RequestRecord.id.asc(),
        )
    ).all()

    ends = [
        float(row.started_ms) + float(row.duration_ms)
        for row in rows
        if row.started_ms is not None and row.duration_ms is not None
    ]
    timeline_end_ms = max(0.0, max(ends)) if ends else None

    return PageWaterfallResponse(
        scan_id=scan_id,
        status=scan.status,
        page=_page_out(page),
        timeline_end_ms=timeline_end_ms,
        requests=[_request_out(row, page.url, page.title) for row in rows],
    )


def _normalize_host(value: str | None) -> str:
    return (value or "").strip().lower().rstrip(".")


def _domain_filter_hosts(
    db: Session,
    scan_id: str,
    domain_filter: str,
) -> tuple[set[str], set[str]]:
    """Return (known hostnames, allowed hostnames) for a hostname/registrable filter."""
    known_hosts: set[str] = set()
    allowed_hosts: set[str] = {domain_filter}
    rows = db.scalars(select(Domain).where(Domain.scan_id == scan_id)).all()
    for row in rows:
        host = _normalize_host(row.hostname)
        if not host:
            continue
        known_hosts.add(host)
        registrable = _normalize_host(row.registrable_domain) or host
        if host == domain_filter or registrable == domain_filter:
            allowed_hosts.add(host)
    return known_hosts, allowed_hosts


def _request_matches_domain(
    host: str | None,
    domain_filter: str,
    known_hosts: set[str],
    allowed_hosts: set[str],
) -> bool:
    if host is None:
        return False
    if host in allowed_hosts:
        return True
    if domain_filter not in known_hosts and host.endswith(f".{domain_filter}"):
        return True
    return False


@router.get("/{scan_id}/requests", response_model=ScanRequestsResponse)
def list_scan_requests(
    scan_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    domain: str | None = Query(default=None),
    resource_type: str | None = Query(default=None),
    status_code: int | None = Query(default=None),
    page_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
) -> ScanRequestsResponse:
    """Return paginated observed requests with ANDed filters, ordered by id."""
    _get_scan_or_404(db, scan_id)

    conditions = [RequestRecord.scan_id == scan_id]
    if resource_type is not None:
        conditions.append(RequestRecord.resource_type == resource_type)
    if status_code is not None:
        conditions.append(RequestRecord.status_code == status_code)
    if page_id is not None:
        conditions.append(RequestRecord.page_id == page_id)

    stmt = (
        select(RequestRecord, Page.url, Page.title)
        .join(Page, Page.id == RequestRecord.page_id)
        .where(*conditions)
        .order_by(RequestRecord.id.asc())
    )

    domain_filter = _normalize_host(domain) or None
    if domain_filter is None:
        total = (
            db.scalar(
                select(func.count(RequestRecord.id))
                .select_from(RequestRecord)
                .join(Page, Page.id == RequestRecord.page_id)
                .where(*conditions)
            )
            or 0
        )
        rows = db.execute(stmt.offset(offset).limit(limit)).all()
    else:
        known_hosts, allowed_hosts = _domain_filter_hosts(db, scan_id, domain_filter)
        filtered: list[tuple[RequestRecord, str, str | None]] = []
        for req, page_url, page_title in db.execute(stmt).all():
            host = extract_hostname(req.url)
            if _request_matches_domain(host, domain_filter, known_hosts, allowed_hosts):
                filtered.append((req, page_url, page_title))
        total = len(filtered)
        rows = filtered[offset : offset + limit]

    return ScanRequestsResponse(
        scan_id=scan_id,
        total=total,
        limit=limit,
        offset=offset,
        items=[
            RequestOut(
                id=req.id,
                page_id=req.page_id,
                url=req.url,
                method=req.method,
                resource_type=req.resource_type,
                status_code=req.status_code,
                started_ms=req.started_ms,
                duration_ms=req.duration_ms,
                size_bytes=req.size_bytes,
                failed=req.failed,
                failure_text=req.failure_text,
                blocked=req.blocked,
                redirected_from_id=req.redirected_from_id,
                page_url=page_url,
                page_title=page_title,
            )
            for req, page_url, page_title in rows
        ],
    )


def _resolve_graph_domain(
    db: Session,
    scan_id: str,
    raw_domain: str | None,
    *,
    required_message: str = "The 'domain' query parameter is required when view=expanded.",
) -> str:
    if raw_domain is None or not raw_domain.strip():
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="DOMAIN_REQUIRED",
            message=required_message,
        )
    cleaned = _normalize_host(raw_domain)
    if not cleaned:
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="DOMAIN_REQUIRED",
            message=required_message,
        )

    host_to_registrable: dict[str, str] = {}
    known_registrables: set[str] = set()
    domain_rows = db.scalars(select(Domain).where(Domain.scan_id == scan_id)).all()
    for row in domain_rows:
        host = _normalize_host(row.hostname)
        if not host:
            continue
        registrable = _normalize_host(row.registrable_domain) or host
        host_to_registrable.setdefault(host, registrable)
        known_registrables.add(registrable)

    domain_nodes = db.scalars(
        select(Node).where(Node.scan_id == scan_id, Node.node_type == "domain")
    ).all()
    for node in domain_nodes:
        key = node.stable_key or ""
        if not key.startswith("domain:"):
            continue
        registrable = _normalize_host(key[len("domain:") :])
        if not registrable:
            continue
        known_registrables.add(registrable)
        metadata = node.metadata_json or {}
        hostnames = metadata.get("hostnames")
        if isinstance(hostnames, list):
            for host_value in hostnames:
                if isinstance(host_value, str):
                    host = _normalize_host(host_value)
                    if host:
                        host_to_registrable.setdefault(host, registrable)

    if cleaned in known_registrables:
        return cleaned
    if cleaned in host_to_registrable:
        return host_to_registrable[cleaned]
    raise ApiError(
        status_code=status.HTTP_400_BAD_REQUEST,
        code="UNKNOWN_DOMAIN",
        message=f"Domain '{raw_domain}' was not observed in scan '{scan_id}'.",
    )


@router.get("/{scan_id}/graph", response_model=ScanGraphResponse)
def get_scan_graph(
    scan_id: str,
    view: str = Query(default=GRAPH_VIEW_OVERVIEW),
    domain: str | None = Query(default=None),
    first_party: bool | None = Query(default=None),
    resource_type: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> ScanGraphResponse:
    """Return the stored observed graph in overview or expanded view with filters."""
    scan = _get_scan_or_404(db, scan_id)
    if view not in GRAPH_VIEWS:
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_VIEW",
            message=f"Unsupported graph view '{view}'. Use 'overview' or 'expanded'.",
        )

    resolved_domain: str | None = None
    if view == GRAPH_VIEW_EXPANDED:
        resolved_domain = _resolve_graph_domain(db, scan_id, domain)

    all_nodes = db.scalars(
        select(Node).where(Node.scan_id == scan_id).order_by(Node.id.asc())
    ).all()
    all_edges = db.scalars(
        select(Edge).where(Edge.scan_id == scan_id).order_by(Edge.id.asc())
    ).all()
    nodes_by_id = {node.id: node for node in all_nodes}

    selected_nodes: dict[int, Node] = {
        node.id: node for node in all_nodes if node.node_type in OVERVIEW_NODE_TYPES
    }
    if view == GRAPH_VIEW_OVERVIEW:
        allowed_relations = OVERVIEW_RELATIONS
    else:
        allowed_relations = EXPANDED_RELATIONS
        domain_node_ids = {
            node.id
            for node in all_nodes
            if node.node_type == "domain" and node.stable_key == f"domain:{resolved_domain}"
        }
        resource_ids: set[int] = set()
        for edge in all_edges:
            if edge.relation == "RESOURCE_HOSTED_ON" and edge.target_id in domain_node_ids:
                source = nodes_by_id.get(edge.source_id)
                if source is not None and source.node_type == "resource":
                    resource_ids.add(source.id)
        for node in all_nodes:
            if node.node_type != "resource":
                continue
            metadata = node.metadata_json or {}
            if metadata.get("registrable_domain") == resolved_domain:
                resource_ids.add(node.id)
        for resource_id in resource_ids:
            selected_nodes[resource_id] = nodes_by_id[resource_id]

    if first_party is not None:
        selected_nodes = {
            node_id: node
            for node_id, node in selected_nodes.items()
            if node.node_type not in ("domain", "resource")
            or bool((node.metadata_json or {}).get("is_first_party")) == bool(first_party)
        }

    if view == GRAPH_VIEW_EXPANDED and resource_type is not None:
        selected_nodes = {
            node_id: node
            for node_id, node in selected_nodes.items()
            if node.node_type != "resource"
            or resource_type in ((node.metadata_json or {}).get("resource_types") or [])
        }

    selected_ids = set(selected_nodes)
    selected_edges = [
        edge
        for edge in all_edges
        if edge.relation in allowed_relations
        and edge.source_id in selected_ids
        and edge.target_id in selected_ids
    ]

    return ScanGraphResponse(
        scan_id=scan_id,
        status=scan.status,
        view=view,
        domain=resolved_domain,
        nodes=[
            GraphNodeOut(
                id=node.id,
                node_type=node.node_type,
                stable_key=node.stable_key,
                label=node.label,
                metadata=dict(node.metadata_json or {}),
            )
            for node in selected_nodes.values()
        ],
        edges=[
            GraphEdgeOut(
                id=edge.id,
                source_id=edge.source_id,
                target_id=edge.target_id,
                relation=edge.relation,
                request_id=edge.request_id,
                evidence_page_id=edge.evidence_page_id,
                metadata=dict(edge.metadata_json or {}),
            )
            for edge in selected_edges
        ],
    )


def _blast_radius_response(result: BlastRadiusResult) -> ScanBlastRadiusResponse:
    return ScanBlastRadiusResponse(
        scan_id=result.scan_id,
        status=result.status,
        domain=result.domain,
        hostnames=list(result.hostnames),
        is_first_party=result.is_first_party,
        estimate=result.estimate,
        basis=result.basis,
        summary=BlastRadiusSummaryOut(
            pages=result.summary.pages,
            resources=result.summary.resources,
            requests=result.summary.requests,
            blocked_requests=result.summary.blocked_requests,
            failed_requests=result.summary.failed_requests,
        ),
        pages=[
            BlastRadiusPageOut(
                node_id=item.node_id,
                stable_key=item.stable_key,
                url=item.url,
                title=item.title,
                depth=item.depth,
                page_status=item.page_status,
                reasons=list(item.reasons),
                request_count=item.request_count,
                status_mix=_status_mix_out(item.status_mix),
                evidence=BlastRadiusEvidenceOut(
                    edge_ids=list(item.evidence.edge_ids),
                    request_ids=list(item.evidence.request_ids),
                ),
            )
            for item in result.pages
        ],
        resources=[
            BlastRadiusResourceOut(
                node_id=item.node_id,
                stable_key=item.stable_key,
                url=item.url,
                norm_key=item.norm_key,
                hostname=item.hostname,
                resource_types=list(item.resource_types),
                is_first_party=item.is_first_party,
                request_count=item.request_count,
                status_mix=_status_mix_out(item.status_mix),
                requesting_page_node_ids=list(item.requesting_page_node_ids),
                evidence=BlastRadiusEvidenceOut(
                    edge_ids=list(item.evidence.edge_ids),
                    request_ids=list(item.evidence.request_ids),
                ),
            )
            for item in result.resources
        ],
        limitations=result.limitations,
    )


@router.get("/{scan_id}/blast-radius", response_model=ScanBlastRadiusResponse)
def get_scan_blast_radius(
    scan_id: str,
    domain: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> ScanBlastRadiusResponse:
    """Return a captured-graph blast-radius estimate for one observed domain."""
    scan = _get_scan_or_404(db, scan_id)
    resolved_domain = _resolve_graph_domain(db, scan_id, domain)
    snapshot = _load_scan_snapshot(db, scan)
    nodes = db.scalars(
        select(Node).where(Node.scan_id == scan_id).order_by(Node.id.asc())
    ).all()
    edges = db.scalars(
        select(Edge).where(Edge.scan_id == scan_id).order_by(Edge.id.asc())
    ).all()
    result = build_blast_radius(
        snapshot.scan,
        snapshot.pages,
        snapshot.requests,
        nodes,
        edges,
        snapshot.domains,
        resolved_domain,
    )
    return _blast_radius_response(result)


def _blast_radius_replay_response(
    result: BlastRadiusReplayResult,
) -> ScanBlastRadiusReplayResponse:
    return ScanBlastRadiusReplayResponse(
        scan_id=result.scan_id,
        status=result.status,
        domain=result.domain,
        hostnames=list(result.hostnames),
        is_first_party=result.is_first_party,
        basis=result.basis,
        summary=BlastRadiusReplaySummaryOut(
            baseline_pages=result.summary.baseline_pages,
            replayed_pages=result.summary.replayed_pages,
            skipped_pages=result.summary.skipped_pages,
            navigation_errors=result.summary.navigation_errors,
            missing_resources=result.summary.missing_resources,
            new_errors=result.summary.new_errors,
            dom_marker_changes=result.summary.dom_marker_changes,
            replay_requests=result.summary.replay_requests,
            replay_blocked_requests=result.summary.replay_blocked_requests,
            replay_failed_requests=result.summary.replay_failed_requests,
        ),
        pages=[
            BlastRadiusReplayPageOut(
                stable_key=item.stable_key,
                url=item.url,
                baseline_status=item.baseline_status,
                baseline_title=item.baseline_title,
                replay_outcome=item.replay_outcome,
                replay_status_code=item.replay_status_code,
                replay_title=item.replay_title,
                navigation_error=item.navigation_error,
                baseline_markers=dict(item.baseline_markers),
                replay_markers=dict(item.replay_markers),
                markers_compared=item.markers_compared,
                baseline_resource_count=item.baseline_resource_count,
                replay_request_count=item.replay_request_count,
            )
            for item in result.pages
        ],
        errors=[
            BlastRadiusReplayErrorOut(
                page_stable_key=item.page_stable_key,
                page_url=item.page_url,
                source=item.source,
                kind=item.kind,
                url=item.url,
                resource_type=item.resource_type,
                status_code=item.status_code,
                failure_text=item.failure_text,
                baseline_had_error=item.baseline_had_error,
                new_in_replay=item.new_in_replay,
            )
            for item in result.errors
        ],
        missing_resources=[
            BlastRadiusReplayMissingResourceOut(
                page_stable_key=item.page_stable_key,
                page_url=item.page_url,
                stable_key=item.stable_key,
                url=item.url,
                norm_key=item.norm_key,
                hostname=item.hostname,
                resource_types=list(item.resource_types),
                is_blocked_domain=item.is_blocked_domain,
                baseline_request_count=item.baseline_request_count,
                reason=item.reason,
                replay_status_code=item.replay_status_code,
                replay_failure_text=item.replay_failure_text,
            )
            for item in result.missing_resources
        ],
        dom_marker_changes=[
            BlastRadiusReplayMarkerChangeOut(
                page_stable_key=item.page_stable_key,
                page_url=item.page_url,
                key=item.key,
                baseline=item.baseline,
                replay=item.replay,
            )
            for item in result.dom_marker_changes
        ],
        warnings=list(result.warnings),
        limitations=result.limitations,
    )


@router.post(
    "/{scan_id}/blast-radius/replay",
    response_model=ScanBlastRadiusReplayResponse,
)
async def replay_scan_blast_radius(
    scan_id: str,
    request: Request,
    domain: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> ScanBlastRadiusReplayResponse:
    """Run one transient isolated replay with the selected domain blocked."""
    scan = _get_scan_or_404(db, scan_id)
    resolved_domain = _resolve_graph_domain(
        db,
        scan_id,
        domain,
        required_message="The 'domain' query parameter is required for isolated replay.",
    )
    if scan.status not in TERMINAL_SCAN_STATUSES:
        raise ApiError(
            status_code=status.HTTP_409_CONFLICT,
            code="SCAN_ACTIVE",
            message="Isolated replay requires a finished baseline scan.",
        )

    snapshot = _load_scan_snapshot(db, scan)
    nodes = db.scalars(
        select(Node).where(Node.scan_id == scan_id).order_by(Node.id.asc())
    ).all()
    edges = db.scalars(
        select(Edge).where(Edge.scan_id == scan_id).order_by(Edge.id.asc())
    ).all()
    estimate = build_blast_radius(
        snapshot.scan,
        snapshot.pages,
        snapshot.requests,
        nodes,
        edges,
        snapshot.domains,
        resolved_domain,
    )
    blocked_domains = normalize_blocked_domains(
        (resolved_domain, *estimate.hostnames)
    )

    coordinator = request.app.state.scan_coordinator
    with coordinator.lock:
        active_db_scan = db.scalar(
            select(Scan.id).where(Scan.status.in_(("queued", "running"))).limit(1)
        )
        if coordinator.active_scan_id is not None or active_db_scan is not None:
            raise ApiError(
                status_code=status.HTTP_409_CONFLICT,
                code="SCAN_ACTIVE",
                message="An isolated replay cannot run while another scan is active.",
            )
        if not coordinator.try_begin_replay():
            raise ApiError(
                status_code=status.HTTP_409_CONFLICT,
                code="REPLAY_ALREADY_RUNNING",
                message="Another isolated replay is already running.",
            )

    try:
        resolver = getattr(request.app.state, "host_resolver", None)
        run_result = await run_isolated_replay(
            snapshot.scan,
            snapshot.pages,
            blocked_domains=blocked_domains,
            resolver=resolver,
        )
    except Exception:
        logger.exception("Isolated blast-radius replay failed for scan=%s", scan_id)
        raise ApiError(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="REPLAY_FAILED",
            message="The isolated replay could not be completed.",
        )
    finally:
        coordinator.end_replay()

    result = build_blast_radius_replay(
        scan_id=snapshot.scan.id,
        scan_status=snapshot.scan.status,
        baseline_pages=snapshot.pages,
        baseline_requests=snapshot.requests,
        replay_pages=run_result.observations,
        target_domain=resolved_domain,
        hostnames=estimate.hostnames,
        is_first_party=estimate.is_first_party,
        blocked_domains=blocked_domains,
        warnings=run_result.warnings,
    )
    return _blast_radius_replay_response(result)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _elapsed_ms(scan: Scan) -> float | None:
    if scan.started_at is None:
        return None
    end_dt = (
        _ensure_utc(scan.finished_at)
        if scan.finished_at is not None
        else datetime.now(timezone.utc)
    )
    return max(0.0, (end_dt - _ensure_utc(scan.started_at)).total_seconds() * 1000.0)


def _page_out(row: Page) -> PageOut:
    return PageOut(
        id=row.id,
        url=row.url,
        norm_key=row.norm_key,
        title=row.title,
        depth=row.depth,
        status=row.status,
        visited_at=row.visited_at,
        links_json=list(row.links_json or []),
    )


def _request_out(req: RequestRecord, page_url: str, page_title: str | None) -> RequestOut:
    return RequestOut(
        id=req.id,
        page_id=req.page_id,
        url=req.url,
        method=req.method,
        resource_type=req.resource_type,
        status_code=req.status_code,
        started_ms=req.started_ms,
        duration_ms=req.duration_ms,
        size_bytes=req.size_bytes,
        failed=req.failed,
        failure_text=req.failure_text,
        blocked=req.blocked,
        redirected_from_id=req.redirected_from_id,
        page_url=page_url,
        page_title=page_title,
    )


def _performance_evidence_out(evidence: RequestEvidence) -> PerformanceRequestEvidenceOut:
    return PerformanceRequestEvidenceOut(
        request_id=evidence.request_id,
        page_id=evidence.page_id,
        url=evidence.url,
        method=evidence.method,
        resource_type=evidence.resource_type,
        status_code=evidence.status_code,
        started_ms=evidence.started_ms,
        duration_ms=evidence.duration_ms,
        size_bytes=evidence.size_bytes,
        failed=evidence.failed,
        blocked=evidence.blocked,
        failure_text=evidence.failure_text,
    )


def _performance_report_out(report: PerformanceReport) -> ExportPerformanceOut:
    return ExportPerformanceOut(
        metric_definitions=[
            PerformanceMetricDefinitionOut(
                key=item.key,
                label=item.label,
                unit=item.unit,
                available=item.available,
                description=item.description,
            )
            for item in report.metric_definitions
        ],
        thresholds=PerformanceThresholdsOut(
            slowest_limit=report.thresholds.slowest_limit,
            long_redirect_min_hops=report.thresholds.long_redirect_min_hops,
            large_asset_bytes=report.thresholds.large_asset_bytes,
            high_request_count_per_page=report.thresholds.high_request_count_per_page,
        ),
        pages=[
            PagePerformanceSummaryOut(
                page_id=item.page_id,
                url=item.url,
                title=item.title,
                depth=item.depth,
                status=item.status,
                request_count=item.request_count,
                failed_count=item.failed_count,
                blocked_count=item.blocked_count,
                unfinished_count=item.unfinished_count,
                http_error_count=item.http_error_count,
                total_size_bytes=item.total_size_bytes,
                max_duration_ms=item.max_duration_ms,
                slowest_request_id=item.slowest_request_id,
                largest_request_id=item.largest_request_id,
            )
            for item in report.pages
        ],
        findings=PerformanceFindingsOut(
            slowest_requests=[
                _performance_evidence_out(item)
                for item in report.findings.slowest_requests
            ],
            failures=[
                PerformanceFailureOut(
                    category=item.category,
                    **_performance_evidence_out(item.evidence).model_dump(),
                )
                for item in report.findings.failures
            ],
            long_redirect_chains=[
                PerformanceRedirectChainOut(
                    request_ids=list(item.request_ids),
                    redirect_hops=item.redirect_hops,
                    urls=list(item.urls),
                    status_codes=list(item.status_codes),
                    page_id=item.page_id,
                    start_request_id=item.start_request_id,
                    final_request_id=item.final_request_id,
                )
                for item in report.findings.long_redirect_chains
            ],
            large_assets=[
                _performance_evidence_out(item)
                for item in report.findings.large_assets
            ],
            high_request_counts=[
                PerformanceHighRequestCountOut(
                    page_id=item.page_id,
                    url=item.url,
                    title=item.title,
                    status=item.status,
                    request_count=item.request_count,
                )
                for item in report.findings.high_request_counts
            ],
        ),
    )


def _build_performance_out(
    db: Session,
    scan: Scan,
    *,
    page_rows: Sequence[Page] | None = None,
    request_rows: Sequence[RequestRecord] | None = None,
) -> ExportPerformanceOut:
    """Build performance findings for terminal scans; non-terminal scans stay empty."""
    if scan.status not in TERMINAL_SCAN_STATUSES:
        return _performance_report_out(build_performance_report([], []))

    pages = (
        list(page_rows)
        if page_rows is not None
        else db.scalars(
            select(Page).where(Page.scan_id == scan.id).order_by(Page.id.asc())
        ).all()
    )
    requests = (
        list(request_rows)
        if request_rows is not None
        else db.scalars(
            select(RequestRecord)
            .where(RequestRecord.scan_id == scan.id)
            .order_by(RequestRecord.id.asc())
        ).all()
    )
    return _performance_report_out(build_performance_report(pages, requests))


def _node_out(node: Node) -> GraphNodeOut:
    return GraphNodeOut(
        id=node.id,
        node_type=node.node_type,
        stable_key=node.stable_key,
        label=node.label,
        metadata=dict(node.metadata_json or {}),
    )


def _edge_out(edge: Edge) -> GraphEdgeOut:
    return GraphEdgeOut(
        id=edge.id,
        source_id=edge.source_id,
        target_id=edge.target_id,
        relation=edge.relation,
        request_id=edge.request_id,
        evidence_page_id=edge.evidence_page_id,
        metadata=dict(edge.metadata_json or {}),
    )


def _optional_int(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _optional_str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _technology_evidence_out(raw: Any) -> TechnologyEvidenceOut:
    data = raw if isinstance(raw, Mapping) else {}
    return TechnologyEvidenceOut(
        kind=_optional_str(data.get("kind")) or "",
        page_id=_optional_int(data.get("page_id")),
        request_id=_optional_int(data.get("request_id")),
        field=_optional_str(data.get("field")),
        observed_value=_optional_str(data.get("observed_value")) or "",
        matched_pattern=_optional_str(data.get("matched_pattern")) or "",
    )


def _technology_detection_out(row: TechnologyDetectionRecord) -> TechnologyDetectionOut:
    raw_evidence = row.evidence_json if isinstance(row.evidence_json, list) else []
    evidence = [
        _technology_evidence_out(item)
        for item in raw_evidence
        if isinstance(item, Mapping)
    ]
    return TechnologyDetectionOut(
        rule_id=row.rule_id,
        rule_version=row.rule_version,
        name=row.name,
        category=row.category,
        description=row.description or "",
        confidence=row.confidence,
        interpretation=row.interpretation,
        evidence_total=(
            row.evidence_total
            if isinstance(row.evidence_total, int) and not isinstance(row.evidence_total, bool)
            else len(evidence)
        ),
        evidence=evidence,
    )


def _content_types_by_request(
    requests: Sequence[RequestRecord],
) -> dict[int, Any]:
    content_types: dict[int, Any] = {}
    for req in requests:
        headers = req.safe_headers_json
        if not isinstance(headers, Mapping):
            continue
        for raw_name, value in headers.items():
            if not isinstance(raw_name, str):
                continue
            if raw_name.strip().lower() != "content-type":
                continue
            if value is not None:
                content_types[req.id] = value
            break
    return content_types


def _api_pattern_out(cluster: ApiPatternCluster) -> ApiPatternClusterOut:
    return ApiPatternClusterOut(
        host=cluster.host,
        path_pattern=cluster.path_pattern,
        interpretation=cluster.interpretation,
        request_count=cluster.request_count,
        request_ids=list(cluster.request_ids),
        methods=list(cluster.methods),
        page_ids=list(cluster.page_ids),
        status_counts=[
            ApiStatusCountOut(status_code=code, count=count)
            for code, count in cluster.status_counts
        ],
        content_types=list(cluster.content_types),
        sample_urls=list(cluster.sample_urls),
        unique_url_count=cluster.unique_url_count,
        duration_ms_count=cluster.duration_ms_count,
        duration_ms_total=cluster.duration_ms_total,
        duration_ms_min=cluster.duration_ms_min,
        duration_ms_max=cluster.duration_ms_max,
    )


def _category_outputs(
    result: ThirdPartyCategoryResult,
) -> tuple[list[ThirdPartyCategoryOut], list[UnclassifiedThirdPartyDomainOut]]:
    categories = [
        ThirdPartyCategoryOut(
            category=category.category,
            description=category.description,
            rule_id=category.rule_id,
            rule_version=category.rule_version,
            confidence=category.confidence,
            interpretation=category.interpretation,
            domains=[
                CategoryDomainEvidenceOut(
                    hostname=item.hostname,
                    registrable_domain=item.registrable_domain,
                    matched_domain=item.matched_domain,
                    page_ids=list(item.page_ids),
                    request_ids=list(item.request_ids),
                )
                for item in category.domains
            ],
            page_ids=list(category.page_ids),
            request_count=category.request_count,
        )
        for category in result.categories
    ]
    unclassified = [
        UnclassifiedThirdPartyDomainOut(
            hostname=item.hostname,
            registrable_domain=item.registrable_domain,
            page_ids=list(item.page_ids),
            request_ids=list(item.request_ids),
            interpretation=item.interpretation,
            note=item.note,
        )
        for item in result.unclassified
    ]
    return categories, unclassified


def _build_export_intelligence(db: Session, scan: Scan) -> ExportIntelligenceOut:
    scan_id = scan.id
    detection_rows = db.scalars(
        select(TechnologyDetectionRecord)
        .where(TechnologyDetectionRecord.scan_id == scan_id)
        .order_by(TechnologyDetectionRecord.id.asc())
    ).all()
    request_rows = db.scalars(
        select(RequestRecord)
        .where(RequestRecord.scan_id == scan_id)
        .order_by(RequestRecord.id.asc())
    ).all()
    domain_rows = db.scalars(
        select(Domain)
        .where(Domain.scan_id == scan_id)
        .order_by(Domain.id.asc())
    ).all()

    technologies = [
        _technology_detection_out(row) for row in detection_rows
    ]
    technologies.sort(key=lambda item: (item.name.casefold(), item.rule_id))
    technology_catalog_versions = sorted(
        {
            row.rule_version
            for row in detection_rows
            if isinstance(row.rule_version, str) and row.rule_version
        }
    )

    clusters = cluster_api_requests(
        request_rows,
        content_types_by_request=_content_types_by_request(request_rows),
    )
    api_patterns = [_api_pattern_out(cluster) for cluster in clusters]

    category_catalog = load_category_catalog()
    category_result = classify_third_party_categories(
        scan,
        request_rows,
        domain_rows,
        category_catalog,
    )
    categories, unclassified = _category_outputs(category_result)

    return ExportIntelligenceOut(
        technology_catalog_versions=technology_catalog_versions,
        category_catalog_version=category_catalog.version,
        technologies=technologies,
        api_patterns=api_patterns,
        categories=categories,
        unclassified=unclassified,
    )


@router.get("/{scan_id}/intelligence", response_model=ScanIntelligenceResponse)
def get_scan_intelligence(
    scan_id: str,
    db: Session = Depends(get_db),
) -> ScanIntelligenceResponse:
    """Return inferred technologies, API patterns, and third-party categories with evidence."""
    scan = _get_scan_or_404(db, scan_id)
    payload = _build_export_intelligence(db, scan)
    return ScanIntelligenceResponse(
        scan_id=scan.id,
        status=scan.status,
        **payload.model_dump(),
    )


@router.get("/{scan_id}/performance", response_model=ScanPerformanceResponse)
def get_scan_performance(
    scan_id: str,
    db: Session = Depends(get_db),
) -> ScanPerformanceResponse:
    """Return deterministic performance findings and metric definitions for a scan."""
    scan = _get_scan_or_404(db, scan_id)
    payload = _build_performance_out(db, scan)
    return ScanPerformanceResponse(
        scan_id=scan.id,
        status=scan.status,
        available=scan.status in TERMINAL_SCAN_STATUSES,
        **payload.model_dump(),
    )


@router.get("/{scan_id}/export", response_model=ScanExportResponse)
def export_scan(
    scan_id: str,
    db: Session = Depends(get_db),
) -> ScanExportResponse:
    """Export a scan's stored observations, derived graph, config, and limitations."""
    scan = _get_scan_or_404(db, scan_id)

    page_rows = db.scalars(
        select(Page).where(Page.scan_id == scan_id).order_by(Page.id.asc())
    ).all()
    request_rows = db.execute(
        select(RequestRecord, Page.url, Page.title)
        .join(Page, Page.id == RequestRecord.page_id)
        .where(RequestRecord.scan_id == scan_id)
        .order_by(RequestRecord.id.asc())
    ).all()
    domain_rows = db.scalars(
        select(Domain).where(Domain.scan_id == scan_id).order_by(Domain.id.asc())
    ).all()
    node_rows = db.scalars(
        select(Node).where(Node.scan_id == scan_id).order_by(Node.id.asc())
    ).all()
    edge_rows = db.scalars(
        select(Edge).where(Edge.scan_id == scan_id).order_by(Edge.id.asc())
    ).all()

    return ScanExportResponse(
        scan=ExportScanMetaOut(
            id=scan.id,
            start_url=redact_url(scan.start_url),
            status=scan.status,
            started_at=scan.started_at,
            finished_at=scan.finished_at,
            elapsed_ms=_elapsed_ms(scan),
            error=scan.error,
            cancel_requested=scan.cancel_requested,
            warnings=list(scan.warnings_json or []),
        ),
        config=dict(scan.config_json or {}),
        environment=scan.environment_json,
        limitations=EXPORT_LIMITATIONS,
        pages=[_page_out(row) for row in page_rows],
        requests=[
            _request_out(req, page_url, page_title)
            for req, page_url, page_title in request_rows
        ],
        domains=[
            DomainOut(
                id=row.id,
                hostname=row.hostname,
                registrable_domain=row.registrable_domain,
                is_first_party=bool(row.is_first_party),
            )
            for row in domain_rows
        ],
        graph=ExportGraphOut(
            nodes=[_node_out(row) for row in node_rows],
            edges=[_edge_out(row) for row in edge_rows],
        ),
        intelligence=_build_export_intelligence(db, scan),
        performance=_build_performance_out(
            db,
            scan,
            page_rows=page_rows,
            request_rows=[req for req, _, _ in request_rows],
        ),
    )


def _load_scan_snapshot(db: Session, scan: Scan) -> ScanSnapshot:
    pages = db.scalars(
        select(Page).where(Page.scan_id == scan.id).order_by(Page.id.asc())
    ).all()
    requests = db.scalars(
        select(RequestRecord)
        .where(RequestRecord.scan_id == scan.id)
        .order_by(RequestRecord.id.asc())
    ).all()
    domains = db.scalars(
        select(Domain).where(Domain.scan_id == scan.id).order_by(Domain.id.asc())
    ).all()
    return ScanSnapshot(scan=scan, pages=pages, requests=requests, domains=domains)


def _status_mix_out(mix: StatusMix) -> StatusMixOut:
    return StatusMixOut(
        http_status_counts=[
            StatusMixHttpCountOut(status_code=code, count=count)
            for code, count in mix.http_status_counts
        ],
        blocked=mix.blocked,
        failed=mix.failed,
        unfinished=mix.unfinished,
        unknown=mix.unknown,
    )


def _page_attributes_out(item: PageAttributes) -> PageAttributesOut:
    return PageAttributesOut(
        stable_key=item.stable_key,
        url=item.url,
        title=item.title,
        depth=item.depth,
        status=item.status,
        request_count=item.request_count,
        status_mix=_status_mix_out(item.status_mix),
        resource_count=item.resource_count,
        resource_types=list(item.resource_types),
    )


def _domain_attributes_out(item: DomainAttributes) -> DomainAttributesOut:
    return DomainAttributesOut(
        stable_key=item.stable_key,
        registrable_domain=item.registrable_domain,
        hostnames=list(item.hostnames),
        is_first_party=item.is_first_party,
        request_count=item.request_count,
        status_mix=_status_mix_out(item.status_mix),
    )


def _resource_attributes_out(item: ResourceAttributes) -> ResourceAttributesOut:
    return ResourceAttributesOut(
        stable_key=item.stable_key,
        norm_key=item.norm_key,
        hostname=item.hostname,
        registrable_domain=item.registrable_domain,
        is_first_party=item.is_first_party,
        resource_types=list(item.resource_types),
        methods=list(item.methods),
        request_count=item.request_count,
        status_mix=_status_mix_out(item.status_mix),
    )


def _attribute_change_value(value: Any) -> Any:
    if isinstance(value, tuple):
        return [_attribute_change_value(item) for item in value]
    return value


def _attribute_changes_out(changes: tuple[Any, ...]) -> list[AttributeChangeOut]:
    return [
        AttributeChangeOut(
            attribute=change.attribute,
            base=_attribute_change_value(change.base),
            candidate=_attribute_change_value(change.candidate),
            delta=change.delta,
        )
        for change in changes
    ]


def _scan_comparison_response(comparison: ScanComparison) -> ScanComparisonResponse:
    return ScanComparisonResponse(
        base_scan_id=comparison.base_scan_id,
        candidate_scan_id=comparison.candidate_scan_id,
        comparable=comparison.comparable,
        warnings=[
            ComparabilityWarningOut(
                code=warning.code,
                field=warning.field,
                message=warning.message,
            )
            for warning in comparison.warnings
        ],
        summary=ComparisonSummaryOut(
            pages=EntityDiffCountsOut(
                added=comparison.summary.pages.added,
                removed=comparison.summary.pages.removed,
                retained=comparison.summary.pages.retained,
                changed=comparison.summary.pages.changed,
            ),
            domains=EntityDiffCountsOut(
                added=comparison.summary.domains.added,
                removed=comparison.summary.domains.removed,
                retained=comparison.summary.domains.retained,
                changed=comparison.summary.domains.changed,
            ),
            resources=EntityDiffCountsOut(
                added=comparison.summary.resources.added,
                removed=comparison.summary.resources.removed,
                retained=comparison.summary.resources.retained,
                changed=comparison.summary.resources.changed,
            ),
        ),
        pages=PageComparisonSectionOut(
            added=[_page_attributes_out(item) for item in comparison.pages.added],
            removed=[_page_attributes_out(item) for item in comparison.pages.removed],
            retained=[
                RetainedPageOut(
                    base=_page_attributes_out(item.base),
                    candidate=_page_attributes_out(item.candidate),
                    changes=_attribute_changes_out(item.changes),
                )
                for item in comparison.pages.retained
            ],
        ),
        domains=DomainComparisonSectionOut(
            added=[_domain_attributes_out(item) for item in comparison.domains.added],
            removed=[_domain_attributes_out(item) for item in comparison.domains.removed],
            retained=[
                RetainedDomainOut(
                    base=_domain_attributes_out(item.base),
                    candidate=_domain_attributes_out(item.candidate),
                    changes=_attribute_changes_out(item.changes),
                )
                for item in comparison.domains.retained
            ],
        ),
        resources=ResourceComparisonSectionOut(
            added=[_resource_attributes_out(item) for item in comparison.resources.added],
            removed=[_resource_attributes_out(item) for item in comparison.resources.removed],
            retained=[
                RetainedResourceOut(
                    base=_resource_attributes_out(item.base),
                    candidate=_resource_attributes_out(item.candidate),
                    changes=_attribute_changes_out(item.changes),
                )
                for item in comparison.resources.retained
            ],
        ),
        limitations=comparison.limitations,
    )


@router.get("/{scan_id}/compare", response_model=ScanComparisonResponse)
def compare_scans(
    scan_id: str,
    base_scan_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> ScanComparisonResponse:
    """Compare a candidate scan against a stored baseline scan by stable entity keys."""
    if base_scan_id is None or not base_scan_id.strip():
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="BASE_SCAN_REQUIRED",
            message="The 'base_scan_id' query parameter is required.",
        )

    candidate_scan = _get_scan_or_404(db, scan_id)
    base_scan = _get_scan_or_404(db, base_scan_id.strip())
    comparison = build_scan_comparison(
        _load_scan_snapshot(db, base_scan),
        _load_scan_snapshot(db, candidate_scan),
    )
    return _scan_comparison_response(comparison)
