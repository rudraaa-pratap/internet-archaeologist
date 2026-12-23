"""Offline evidence-backed graph builder (Phase 4 Part 1).

Reads stored ``pages``, ``requests``, and ``domains`` rows for a scan and
rebuilds the derived ``nodes`` and ``edges`` tables in one transaction so the
graph can be re-run without re-scanning.

Rules:
- ``page`` node: one per in-scope ``pages`` row, key ``page:<norm_key>``.
- ``domain`` node: one per registrable domain (hostname fallback), key
  ``domain:<registrable_domain>``; subdomains sharing a registrable domain
  collapse into one node.
- ``resource`` node: one per distinct normalized non-document request URL, key
  ``resource:<norm_key>``.
- Edges: ``PAGE_LINKS_TO``, ``DOMAIN_USED_BY_PAGE``, ``PAGE_REQUESTED``,
  ``RESOURCE_HOSTED_ON``; deduplicated by ``(source_id, target_id, relation)``
  with occurrence ``count`` in ``metadata_json`` and exactly one evidence
  column populated (``request_id`` XOR ``evidence_page_id``).
- ``data:``, ``blob:``, ``about:`` and any non-http(s)/malformed URL are
  skipped. Document requests never create resource nodes/edges but still
  provide ``DOMAIN_USED_BY_PAGE`` evidence.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import config
from app.analysis.normalize import in_scope, normalize
from app.models import Domain, Edge, Node, Page, RequestRecord, Scan

ALLOWED_SCHEMES = ("http", "https")
SKIPPED_SCHEMES = ("data:", "blob:", "about:")
DOCUMENT_RESOURCE_TYPE = "document"
NODE_TYPE_ORDER = {"page": 0, "domain": 1, "resource": 2}


@dataclass(frozen=True)
class GraphNodeSpec:
    node_type: str
    stable_key: str
    label: str
    metadata: dict[str, Any]


@dataclass(frozen=True)
class GraphEdgeSpec:
    source_key: str
    target_key: str
    relation: str
    request_id: int | None
    evidence_page_id: int | None
    metadata: dict[str, Any]


@dataclass(frozen=True)
class GraphBuildData:
    nodes: tuple[GraphNodeSpec, ...]
    edges: tuple[GraphEdgeSpec, ...]


@dataclass(frozen=True)
class GraphBuildResult:
    node_count: int
    edge_count: int


@dataclass
class _EdgeAccumulator:
    source_key: str
    target_key: str
    relation: str
    request_id: int | None
    evidence_page_id: int | None
    count: int = 1


@dataclass
class _ResourceAccumulator:
    norm_key: str
    url: str
    hostname: str
    registrable_domain: str
    is_first_party: bool
    resource_types: set[str] = field(default_factory=set)


def extract_hostname(url: str) -> str | None:
    """Return a lowercase hostname for an http(s) URL, or ``None`` if skipped."""
    if not isinstance(url, str):
        return None
    stripped = url.strip()
    if not stripped:
        return None
    if stripped.lower().startswith(SKIPPED_SCHEMES):
        return None
    try:
        parsed = urlsplit(stripped)
    except ValueError:
        return None
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        return None
    host = parsed.hostname
    if not host:
        return None
    return host.lower().rstrip(".") or None


def build_graph_data(
    scan: Scan,
    pages: Sequence[Page],
    requests: Sequence[RequestRecord],
    domains: Sequence[Domain],
) -> GraphBuildData:
    """Build deterministic node and edge specs purely from stored rows."""
    domain_by_host: dict[str, Domain] = {}
    for row in sorted(domains, key=lambda d: (d.hostname or "")):
        host = (row.hostname or "").strip().lower().rstrip(".")
        if host:
            domain_by_host[host] = row

    start_host = extract_hostname(scan.start_url)
    start_row = domain_by_host.get(start_host) if start_host is not None else None
    if start_row is not None:
        start_registrable = (
            (start_row.registrable_domain or "").strip().lower().rstrip(".")
            or start_host
        )
    else:
        start_registrable = start_host

    domain_hostnames: dict[str, set[str]] = {}
    domain_first_party: dict[str, bool] = {}

    def _resolve_domain(host: str) -> str:
        row = domain_by_host.get(host)
        if row is not None:
            registrable = (
                (row.registrable_domain or "").strip().lower().rstrip(".") or host
            )
            is_first_party = bool(row.is_first_party)
        else:
            # Fallback when no domains row exists (e.g. domain build failed).
            registrable = host
            is_first_party = bool(
                start_registrable is not None and registrable == start_registrable
            )
        domain_hostnames.setdefault(registrable, set()).add(host)
        domain_first_party.setdefault(registrable, is_first_party)
        return registrable

    nodes: dict[str, GraphNodeSpec] = {}
    page_node_by_norm_key: dict[str, str] = {}
    page_node_by_id: dict[int, str] = {}

    for page in sorted(pages, key=lambda p: (p.id or 0)):
        url = page.url if isinstance(page.url, str) else ""
        norm_key = page.norm_key if isinstance(page.norm_key, str) else ""
        if not url or not norm_key or not in_scope(url, scan):
            continue
        stable_key = f"page:{norm_key}"
        if stable_key in nodes:
            continue
        nodes[stable_key] = GraphNodeSpec(
            node_type="page",
            stable_key=stable_key,
            label=page.title or url,
            metadata={
                "url": url,
                "norm_key": norm_key,
                "depth": page.depth,
                "status": page.status,
            },
        )
        page_node_by_norm_key[norm_key] = stable_key
        if page.id is not None:
            page_node_by_id[page.id] = stable_key

    edges: dict[tuple[str, str, str], _EdgeAccumulator] = {}

    def _record_edge(
        source_key: str,
        target_key: str,
        relation: str,
        *,
        request_id: int | None = None,
        evidence_page_id: int | None = None,
    ) -> None:
        key = (source_key, target_key, relation)
        existing = edges.get(key)
        if existing is None:
            edges[key] = _EdgeAccumulator(
                source_key=source_key,
                target_key=target_key,
                relation=relation,
                request_id=request_id,
                evidence_page_id=evidence_page_id,
            )
        else:
            existing.count += 1

    resources: dict[str, _ResourceAccumulator] = {}

    for req in sorted(requests, key=lambda r: (r.id or 0)):
        host = extract_hostname(req.url)
        if host is None:
            continue
        page_key = page_node_by_id.get(req.page_id)
        if page_key is None:
            continue
        registrable = _resolve_domain(host)
        domain_key = f"domain:{registrable}"

        _record_edge(
            page_key,
            domain_key,
            "DOMAIN_USED_BY_PAGE",
            request_id=req.id,
        )

        resource_type = req.resource_type if isinstance(req.resource_type, str) else ""
        if resource_type.lower() == DOCUMENT_RESOURCE_TYPE:
            continue

        try:
            norm_key = normalize(req.url)
        except (TypeError, ValueError):
            continue
        resource_key = f"resource:{norm_key}"

        acc = resources.get(resource_key)
        if acc is None:
            acc = _ResourceAccumulator(
                norm_key=norm_key,
                url=req.url,
                hostname=host,
                registrable_domain=registrable,
                is_first_party=domain_first_party[registrable],
            )
            resources[resource_key] = acc
        if resource_type:
            acc.resource_types.add(resource_type)

        _record_edge(
            page_key,
            resource_key,
            "PAGE_REQUESTED",
            request_id=req.id,
        )
        _record_edge(
            resource_key,
            domain_key,
            "RESOURCE_HOSTED_ON",
            request_id=req.id,
        )

    for registrable, hostnames in sorted(domain_hostnames.items()):
        stable_key = f"domain:{registrable}"
        if stable_key in nodes:
            continue
        nodes[stable_key] = GraphNodeSpec(
            node_type="domain",
            stable_key=stable_key,
            label=registrable,
            metadata={
                "hostnames": sorted(hostnames),
                "is_first_party": bool(domain_first_party[registrable]),
            },
        )

    for resource_key, acc in sorted(resources.items()):
        if resource_key in nodes:
            continue
        nodes[resource_key] = GraphNodeSpec(
            node_type="resource",
            stable_key=resource_key,
            label=acc.norm_key,
            metadata={
                "norm_key": acc.norm_key,
                "url": acc.url,
                "resource_types": sorted(acc.resource_types),
                "hostname": acc.hostname,
                "registrable_domain": acc.registrable_domain,
                "is_first_party": bool(acc.is_first_party),
            },
        )

    for page in sorted(pages, key=lambda p: (p.id or 0)):
        source_key = page_node_by_id.get(page.id)
        if source_key is None:
            continue
        links = page.links_json or []
        if not isinstance(links, (list, tuple)):
            continue
        for raw_link in links:
            if not isinstance(raw_link, str):
                continue
            if not in_scope(raw_link, scan):
                continue
            try:
                target_norm_key = normalize(raw_link)
            except (TypeError, ValueError):
                continue
            target_key = page_node_by_norm_key.get(target_norm_key)
            if target_key is None:
                continue
            _record_edge(
                source_key,
                target_key,
                "PAGE_LINKS_TO",
                evidence_page_id=page.id,
            )

    sorted_nodes = tuple(
        sorted(
            nodes.values(),
            key=lambda spec: (
                NODE_TYPE_ORDER.get(spec.node_type, 99),
                spec.stable_key,
            ),
        )
    )
    sorted_edges = tuple(
        GraphEdgeSpec(
            source_key=acc.source_key,
            target_key=acc.target_key,
            relation=acc.relation,
            request_id=acc.request_id,
            evidence_page_id=acc.evidence_page_id,
            metadata={"count": acc.count},
        )
        for acc in sorted(
            edges.values(),
            key=lambda acc: (acc.source_key, acc.relation, acc.target_key),
        )
    )

    return GraphBuildData(nodes=sorted_nodes, edges=sorted_edges)


def rebuild_graph_for_scan(db: Session, scan: Scan) -> GraphBuildResult:
    """Synchronize this scan's ``nodes`` and ``edges`` in one transaction.

    Existing rows with the same node ``stable_key`` or edge
    ``(source, target, relation)`` are updated in place so their ids stay stable
    across live rebuilds; stale rows are removed and missing rows are inserted.
    """
    pages = db.scalars(
        select(Page).where(Page.scan_id == scan.id).order_by(Page.id.asc())
    ).all()
    requests = db.scalars(
        select(RequestRecord)
        .where(RequestRecord.scan_id == scan.id)
        .order_by(RequestRecord.id.asc())
    ).all()
    domains = db.scalars(
        select(Domain).where(Domain.scan_id == scan.id).order_by(Domain.hostname.asc())
    ).all()

    data = build_graph_data(scan, pages, requests, domains)

    try:
        existing_nodes = {
            node.stable_key: node
            for node in db.scalars(
                select(Node).where(Node.scan_id == scan.id).order_by(Node.id.asc())
            ).all()
        }
        existing_edges = db.scalars(
            select(Edge).where(Edge.scan_id == scan.id).order_by(Edge.id.asc())
        ).all()
        node_key_by_id = {node.id: node.stable_key for node in existing_nodes.values()}
        existing_edges_by_key: dict[tuple[str, str, str], Edge] = {}
        edge_key_by_edge_id: dict[int, tuple[str, str, str] | None] = {}
        for edge in existing_edges:
            source_key = node_key_by_id.get(edge.source_id)
            target_key = node_key_by_id.get(edge.target_id)
            if source_key is None or target_key is None:
                edge_key_by_edge_id[edge.id] = None
                continue
            key = (source_key, target_key, edge.relation)
            edge_key_by_edge_id[edge.id] = key
            existing_edges_by_key[key] = edge

        desired_node_keys = {spec.stable_key for spec in data.nodes}
        desired_edge_keys = {
            (spec.source_key, spec.target_key, spec.relation) for spec in data.edges
        }

        for edge in existing_edges:
            key = edge_key_by_edge_id.get(edge.id)
            if key is None or key not in desired_edge_keys:
                db.delete(edge)
        db.flush()
        for key, node in existing_nodes.items():
            if key not in desired_node_keys:
                db.delete(node)
        db.flush()

        node_rows: dict[str, Node] = {}
        new_nodes: list[Node] = []
        for spec in data.nodes:
            row = existing_nodes.get(spec.stable_key)
            if row is None:
                row = Node(
                    scan_id=scan.id,
                    node_type=spec.node_type,
                    stable_key=spec.stable_key,
                    label=spec.label,
                    metadata_json=dict(spec.metadata),
                )
                new_nodes.append(row)
            else:
                row.node_type = spec.node_type
                row.label = spec.label
                row.metadata_json = dict(spec.metadata)
            node_rows[spec.stable_key] = row
        if new_nodes:
            db.add_all(new_nodes)
        db.flush()

        edge_rows: list[Edge] = []
        new_edges: list[Edge] = []
        for spec in data.edges:
            source = node_rows[spec.source_key]
            target = node_rows[spec.target_key]
            key = (spec.source_key, spec.target_key, spec.relation)
            row = existing_edges_by_key.get(key)
            if row is None:
                row = Edge(
                    scan_id=scan.id,
                    source_id=source.id,
                    target_id=target.id,
                    relation=spec.relation,
                    request_id=spec.request_id,
                    evidence_page_id=spec.evidence_page_id,
                    metadata_json=dict(spec.metadata),
                )
                new_edges.append(row)
            else:
                row.source_id = source.id
                row.target_id = target.id
                row.request_id = spec.request_id
                row.evidence_page_id = spec.evidence_page_id
                row.metadata_json = dict(spec.metadata)
            edge_rows.append(row)
        if new_edges:
            db.add_all(new_edges)
        db.commit()
    except Exception:
        db.rollback()
        raise

    return GraphBuildResult(node_count=len(data.nodes), edge_count=len(edge_rows))


def _rebuild_worker(engine, scan_id: str) -> GraphBuildResult | None | Exception:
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
            return rebuild_graph_for_scan(session, scan)
    except Exception as exc:  # returned to the event loop thread
        return exc


async def build_graph_for_scan_bounded(
    engine,
    scan_id: str,
    *,
    timeout_s: float | None = None,
) -> GraphBuildResult | None:
    """Run the graph rebuild off the event loop, bounded by a timeout."""
    timeout = config.GRAPH_BUILD_TIMEOUT_S if timeout_s is None else timeout_s
    result = await asyncio.wait_for(
        asyncio.to_thread(_rebuild_worker, engine, scan_id),
        timeout=timeout,
    )
    if isinstance(result, Exception):
        raise result
    return result


async def graph_build_warnings(
    engine,
    scan_id: str,
    *,
    timeout_s: float | None = None,
) -> list[str]:
    """Build the graph and return scan warnings; never raises for build failures."""
    timeout = config.GRAPH_BUILD_TIMEOUT_S if timeout_s is None else timeout_s
    try:
        await build_graph_for_scan_bounded(engine, scan_id, timeout_s=timeout)
    except TimeoutError:
        return [
            f"Graph build timed out after {timeout:g}s; graph may be missing or stale."
        ]
    except Exception as exc:
        return [f"Graph build failed: {type(exc).__name__}: {exc}"]
    return []
