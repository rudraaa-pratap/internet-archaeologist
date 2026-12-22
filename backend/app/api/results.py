"""Scan results endpoints: pages, requests, graph, and export (Phase 4)."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.analysis.graph_builder import extract_hostname
from app.analysis.normalize import redact_url
from app.api.scans import ApiError
from app.db import get_db
from app.models import Domain, Edge, Node, Page, RequestRecord, Scan
from app.schemas import (
    DomainOut,
    ExportGraphOut,
    ExportScanMetaOut,
    GraphEdgeOut,
    GraphNodeOut,
    PageOut,
    RequestOut,
    ScanExportResponse,
    ScanGraphResponse,
    ScanPagesResponse,
    ScanRequestsResponse,
)

router = APIRouter(prefix="/api/scans", tags=["results"])

GRAPH_VIEW_OVERVIEW = "overview"
GRAPH_VIEW_EXPANDED = "expanded"
GRAPH_VIEWS = {GRAPH_VIEW_OVERVIEW, GRAPH_VIEW_EXPANDED}
OVERVIEW_NODE_TYPES = {"page", "domain"}
OVERVIEW_RELATIONS = {"PAGE_LINKS_TO", "DOMAIN_USED_BY_PAGE"}
EXPANDED_RELATIONS = OVERVIEW_RELATIONS | {"PAGE_REQUESTED", "RESOURCE_HOSTED_ON"}

EXPORT_LIMITATIONS = (
    "Observed-only results from a single isolated browser session: nothing is inferred "
    "beyond stored page, request, domain, and graph observations. Response bodies, "
    "cookies, and auth headers are never stored; sensitive URL query values are "
    "redacted. Service workers and WebSockets are blocked, and non-proxied UDP/WebRTC "
    "is mitigated but not observed. Crawling is limited to in-scope pages within "
    "max_pages/max_depth and page/scan timeouts, respects robots.txt as a visible "
    "warning (disallowed pages are skipped), applies per-host throttling, and uses an "
    "identifying User-Agent; unvisited links, cross-origin pages, and browser "
    "background traffic are excluded. Technology fingerprinting, API clustering, and "
    "performance waterfalls are not part of this MVP."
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


def _resolve_graph_domain(db: Session, scan_id: str, raw_domain: str | None) -> str:
    if raw_domain is None or not raw_domain.strip():
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="DOMAIN_REQUIRED",
            message="The 'domain' query parameter is required when view=expanded.",
        )
    cleaned = _normalize_host(raw_domain)
    if not cleaned:
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="DOMAIN_REQUIRED",
            message="The 'domain' query parameter is required when view=expanded.",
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
    )
