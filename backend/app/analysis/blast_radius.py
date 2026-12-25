"""Captured-graph blast-radius estimate (Phase 9e).

Given one stored scan and a selected registrable domain, traverse the stored
observed graph in reverse to list the pages and resources connected to that
domain:

- pages with a ``DOMAIN_USED_BY_PAGE`` edge to the domain node;
- resources with a ``RESOURCE_HOSTED_ON`` edge to the domain node;
- pages with a ``PAGE_REQUESTED`` edge to one of those resources.

The result is a **captured-graph estimate** derived only from stored rows. It
makes no network or database calls, never mutates input rows, and does not
simulate blocking the domain or claim that anything would actually break.

Request counts and status mixes mirror the comparison engine: blocked, failed,
and unfinished states take precedence over HTTP status codes, and requests are
limited to in-scope pages represented in the graph.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from app.analysis.comparison import UNFINISHED_PREFIX, StatusMix
from app.analysis.graph_builder import DOCUMENT_RESOURCE_TYPE, extract_hostname
from app.analysis.normalize import normalize
from app.models import Domain, Edge, Node, Page, RequestRecord, Scan

REASON_DOMAIN_USED_BY_PAGE = "domain_used_by_page"
REASON_HOSTED_RESOURCE_REQUESTED = "hosted_resource_requested"
REASON_ORDER = {
    REASON_DOMAIN_USED_BY_PAGE: 0,
    REASON_HOSTED_RESOURCE_REQUESTED: 1,
}

BLAST_RADIUS_BASIS = "captured_graph"

BLAST_RADIUS_LIMITATIONS = (
    "Captured-graph estimate derived only from stored observations of one scan's "
    "pages, requests, domains, nodes, and edges. It lists pages and resources "
    "connected to the selected domain in the observed graph; it does not simulate "
    "blocking the domain and does not establish that pages or features would "
    "actually fail, or that the domain is required at runtime. Unvisited links, "
    "cross-origin pages, URLs beyond crawl limits, requests inside closed popups, "
    "and blocked channels such as service workers, WebSockets, or non-proxied "
    "UDP/WebRTC are excluded. Requests are those captured during this scan only; "
    "blocked, failed, and unfinished states take precedence over HTTP status codes "
    "in status mixes. This is not a security, privacy, or dependency assessment."
)


@dataclass(frozen=True)
class BlastRadiusEvidence:
    edge_ids: tuple[int, ...] = ()
    request_ids: tuple[int, ...] = ()


@dataclass(frozen=True)
class BlastRadiusPage:
    node_id: int
    stable_key: str
    url: str
    title: str | None
    depth: int | None
    page_status: str | None
    reasons: tuple[str, ...]
    request_count: int
    status_mix: StatusMix
    evidence: BlastRadiusEvidence


@dataclass(frozen=True)
class BlastRadiusResource:
    node_id: int
    stable_key: str
    url: str
    norm_key: str
    hostname: str
    resource_types: tuple[str, ...]
    is_first_party: bool
    request_count: int
    status_mix: StatusMix
    requesting_page_node_ids: tuple[int, ...]
    evidence: BlastRadiusEvidence


@dataclass(frozen=True)
class BlastRadiusSummary:
    pages: int
    resources: int
    requests: int
    blocked_requests: int
    failed_requests: int


@dataclass(frozen=True)
class BlastRadiusResult:
    scan_id: str
    status: str
    domain: str
    hostnames: tuple[str, ...]
    is_first_party: bool
    summary: BlastRadiusSummary
    pages: tuple[BlastRadiusPage, ...] = ()
    resources: tuple[BlastRadiusResource, ...] = ()
    estimate: bool = True
    basis: str = BLAST_RADIUS_BASIS
    limitations: str = BLAST_RADIUS_LIMITATIONS


@dataclass
class _StatusMixBuilder:
    http_counts: dict[int, int] = field(default_factory=dict)
    blocked: int = 0
    failed: int = 0
    unfinished: int = 0
    unknown: int = 0

    def add_request(self, req: RequestRecord) -> None:
        if bool(getattr(req, "blocked", False)):
            self.blocked += 1
            return
        if bool(getattr(req, "failed", False)):
            self.failed += 1
            return
        failure_text = getattr(req, "failure_text", None)
        if isinstance(failure_text, str) and failure_text.startswith(UNFINISHED_PREFIX):
            self.unfinished += 1
            return
        status_code = getattr(req, "status_code", None)
        if isinstance(status_code, int) and not isinstance(status_code, bool):
            self.http_counts[status_code] = self.http_counts.get(status_code, 0) + 1
            return
        self.unknown += 1

    def freeze(self) -> StatusMix:
        return StatusMix(
            http_status_counts=tuple(sorted(self.http_counts.items())),
            blocked=self.blocked,
            failed=self.failed,
            unfinished=self.unfinished,
            unknown=self.unknown,
        )


def _normalize_host(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    host = raw.strip().lower().rstrip(".")
    return host or None


def _domain_resolution(scan: Scan, domains: Sequence[Domain]):
    """Mirror the graph builder's hostname -> (registrable, first-party) mapping."""
    rows_by_host: dict[str, Domain] = {}
    for row in sorted(
        domains,
        key=lambda d: (_normalize_host(getattr(d, "hostname", None)) or "", getattr(d, "id", 0) or 0),
    ):
        host = _normalize_host(getattr(row, "hostname", None))
        if host is not None and host not in rows_by_host:
            rows_by_host[host] = row

    start_host = extract_hostname(getattr(scan, "start_url", ""))
    start_row = rows_by_host.get(start_host) if start_host is not None else None
    if start_row is not None:
        start_registrable = (
            _normalize_host(getattr(start_row, "registrable_domain", None)) or start_host
        )
    else:
        start_registrable = start_host

    def resolve(host: str) -> tuple[str, bool]:
        row = rows_by_host.get(host)
        if row is not None:
            registrable = (
                _normalize_host(getattr(row, "registrable_domain", None)) or host
            )
            return registrable, bool(getattr(row, "is_first_party", False))
        first_party = bool(start_registrable is not None and host == start_registrable)
        return host, first_party

    return resolve


def _sorted_ints(values: Sequence[int | None]) -> tuple[int, ...]:
    return tuple(sorted({value for value in values if isinstance(value, int)}))


def build_blast_radius(
    scan: Scan,
    pages: Sequence[Page],
    requests: Sequence[RequestRecord],
    nodes: Sequence[Node],
    edges: Sequence[Edge],
    domains: Sequence[Domain],
    target_domain: str,
) -> BlastRadiusResult:
    """Pure captured-graph reverse traversal for one resolved registrable domain."""
    domain = _normalize_host(target_domain) or ""
    resolve = _domain_resolution(scan, domains)

    node_by_id: dict[int, Node] = {
        node.id: node for node in sorted(nodes, key=lambda n: n.id or 0) if node.id is not None
    }
    domain_node: Node | None = None
    for node in node_by_id.values():
        if node.node_type != "domain":
            continue
        key = node.stable_key or ""
        if key == f"domain:{domain}":
            domain_node = node
            break

    hostnames: set[str] = set()
    is_first_party = False
    for row in domains:
        host = _normalize_host(getattr(row, "hostname", None))
        registrable = _normalize_host(getattr(row, "registrable_domain", None)) or host
        if host is None:
            continue
        if registrable == domain:
            hostnames.add(host)
            is_first_party = bool(getattr(row, "is_first_party", False))
    if domain_node is not None:
        metadata = domain_node.metadata_json or {}
        raw_hostnames = metadata.get("hostnames")
        if isinstance(raw_hostnames, (list, tuple)):
            for raw in raw_hostnames:
                host = _normalize_host(raw)
                if host is not None:
                    hostnames.add(host)
        if "is_first_party" in metadata:
            is_first_party = bool(metadata.get("is_first_party"))
    if domain:
        hostnames.add(domain)

    empty_summary = BlastRadiusSummary(
        pages=0, resources=0, requests=0, blocked_requests=0, failed_requests=0
    )
    if domain_node is None or domain_node.id is None:
        return BlastRadiusResult(
            scan_id=scan.id,
            status=scan.status,
            domain=domain,
            hostnames=tuple(sorted(hostnames)),
            is_first_party=is_first_party,
            summary=empty_summary,
        )

    page_nodes = {
        node.id: node
        for node in node_by_id.values()
        if node.node_type == "page" and node.id is not None
    }
    resource_nodes = {
        node.id: node
        for node in node_by_id.values()
        if node.node_type == "resource" and node.id is not None
    }

    domain_edge_ids_by_page: dict[int, list[int]] = {}
    host_edge_ids_by_resource: dict[int, list[int]] = {}
    page_resource_edges: list[Edge] = []

    for edge in sorted(edges, key=lambda e: e.id or 0):
        if edge.id is None or edge.scan_id != scan.id:
            continue
        if edge.target_id == domain_node.id and edge.relation == "DOMAIN_USED_BY_PAGE":
            if edge.source_id in page_nodes:
                domain_edge_ids_by_page.setdefault(edge.source_id, []).append(edge.id)
        elif edge.target_id == domain_node.id and edge.relation == "RESOURCE_HOSTED_ON":
            if edge.source_id in resource_nodes:
                host_edge_ids_by_resource.setdefault(edge.source_id, []).append(edge.id)

    hosted_resource_ids = set(host_edge_ids_by_resource)
    for edge in sorted(edges, key=lambda e: e.id or 0):
        if (
            edge.id is not None
            and edge.scan_id == scan.id
            and edge.relation == "PAGE_REQUESTED"
            and edge.source_id in page_nodes
            and edge.target_id in hosted_resource_ids
        ):
            page_resource_edges.append(edge)

    resource_edges_by_page: dict[int, list[Edge]] = {}
    resource_edges_by_resource: dict[int, list[Edge]] = {}
    for edge in page_resource_edges:
        resource_edges_by_page.setdefault(edge.source_id, []).append(edge)
        resource_edges_by_resource.setdefault(edge.target_id, []).append(edge)

    page_id_by_norm_key: dict[str, int] = {}
    page_row_by_id: dict[int, Page] = {}
    for page in sorted(pages, key=lambda p: p.id or 0):
        if page.id is None:
            continue
        page_row_by_id[page.id] = page
        norm_key = page.norm_key if isinstance(page.norm_key, str) else ""
        if norm_key:
            page_id_by_norm_key.setdefault(norm_key, page.id)

    node_page_id: dict[int, int] = {}
    for node_id, node in page_nodes.items():
        key = node.stable_key or ""
        if key.startswith("page:"):
            page_id = page_id_by_norm_key.get(key[len("page:") :])
            if page_id is not None:
                node_page_id[node_id] = page_id

    in_scope_page_ids = set(node_page_id.values())
    target_requests: list[RequestRecord] = []
    requests_by_page_id: dict[int, list[RequestRecord]] = {}
    requests_by_resource_key: dict[str, list[RequestRecord]] = {}
    for req in sorted(requests, key=lambda r: r.id or 0):
        if req.id is None or req.scan_id != scan.id:
            continue
        if req.page_id not in in_scope_page_ids:
            continue
        host = extract_hostname(req.url)
        if host is None:
            continue
        registrable, _ = resolve(host)
        if registrable != domain:
            continue
        target_requests.append(req)
        requests_by_page_id.setdefault(req.page_id, []).append(req)
        resource_type = req.resource_type if isinstance(req.resource_type, str) else ""
        if resource_type.lower() == DOCUMENT_RESOURCE_TYPE:
            continue
        try:
            norm_key = normalize(req.url)
        except (TypeError, ValueError):
            continue
        requests_by_resource_key.setdefault(norm_key, []).append(req)

    edges_by_id = {
        edge.id: edge for edge in edges if edge.id is not None and edge.scan_id == scan.id
    }
    affected_page_ids = set(domain_edge_ids_by_page) | set(resource_edges_by_page)
    blast_pages: list[BlastRadiusPage] = []
    for node_id in sorted(
        affected_page_ids,
        key=lambda nid: (page_nodes[nid].stable_key or "", nid),
    ):
        node = page_nodes[node_id]
        metadata = node.metadata_json or {}
        page_id = node_page_id.get(node_id)
        page_row = page_row_by_id.get(page_id) if page_id is not None else None
        page_requests = requests_by_page_id.get(page_id, []) if page_id is not None else []
        mix = _StatusMixBuilder()
        for req in page_requests:
            mix.add_request(req)

        reasons: set[str] = set()
        evidence_edges: list[Edge] = []
        if node_id in domain_edge_ids_by_page:
            reasons.add(REASON_DOMAIN_USED_BY_PAGE)
            evidence_edges.extend(
                edges_by_id[eid]
                for eid in domain_edge_ids_by_page[node_id]
                if eid in edges_by_id
            )
        page_resource_edge_list = resource_edges_by_page.get(node_id, [])
        if page_resource_edge_list:
            reasons.add(REASON_HOSTED_RESOURCE_REQUESTED)
            evidence_edges.extend(page_resource_edge_list)

        edge_ids_sorted = _sorted_ints([edge.id for edge in evidence_edges])
        request_ids_sorted = _sorted_ints([edge.request_id for edge in evidence_edges])
        url = metadata.get("url")
        if not isinstance(url, str) or not url:
            url = page_row.url if page_row is not None else ""
        title = page_row.title if page_row is not None else None
        raw_depth = metadata.get("depth", page_row.depth if page_row is not None else None)
        depth = raw_depth if isinstance(raw_depth, int) and not isinstance(raw_depth, bool) else None
        raw_status = metadata.get("status", page_row.status if page_row is not None else None)
        page_status = raw_status if isinstance(raw_status, str) else None
        blast_pages.append(
            BlastRadiusPage(
                node_id=node_id,
                stable_key=node.stable_key or "",
                url=url,
                title=title,
                depth=depth,
                page_status=page_status,
                reasons=tuple(sorted(reasons, key=lambda code: REASON_ORDER.get(code, 99))),
                request_count=len(page_requests),
                status_mix=mix.freeze(),
                evidence=BlastRadiusEvidence(
                    edge_ids=edge_ids_sorted,
                    request_ids=request_ids_sorted,
                ),
            )
        )

    blast_resources: list[BlastRadiusResource] = []
    for node_id in sorted(
        hosted_resource_ids,
        key=lambda nid: (resource_nodes[nid].stable_key or "", nid),
    ):
        node = resource_nodes[node_id]
        metadata = node.metadata_json or {}
        key = node.stable_key or ""
        norm_key = key[len("resource:") :] if key.startswith("resource:") else ""
        if not norm_key:
            raw_norm = metadata.get("norm_key")
            norm_key = raw_norm if isinstance(raw_norm, str) else ""
        resource_requests = requests_by_resource_key.get(norm_key, [])
        mix = _StatusMixBuilder()
        for req in resource_requests:
            mix.add_request(req)

        host_edges = [edges_by_id[eid] for eid in host_edge_ids_by_resource.get(node_id, []) if eid in edges_by_id]
        requesting_edges = resource_edges_by_resource.get(node_id, [])
        all_resource_edges = host_edges + requesting_edges
        requesting_page_node_ids = _sorted_ints(
            [edge.source_id for edge in requesting_edges]
        )
        resource_types_raw = metadata.get("resource_types")
        resource_types = (
            tuple(sorted({item for item in resource_types_raw if isinstance(item, str)}))
            if isinstance(resource_types_raw, (list, tuple))
            else ()
        )
        url = metadata.get("url")
        if not isinstance(url, str) or not url:
            url = norm_key
        hostname = metadata.get("hostname")
        if not isinstance(hostname, str) or not hostname:
            hostname = extract_hostname(url) or ""
        raw_is_first_party = metadata.get("is_first_party")
        resource_first_party = (
            bool(raw_is_first_party) if isinstance(raw_is_first_party, bool) else is_first_party
        )
        blast_resources.append(
            BlastRadiusResource(
                node_id=node_id,
                stable_key=key,
                url=url,
                norm_key=norm_key,
                hostname=hostname,
                resource_types=resource_types,
                is_first_party=resource_first_party,
                request_count=len(resource_requests),
                status_mix=mix.freeze(),
                requesting_page_node_ids=requesting_page_node_ids,
                evidence=BlastRadiusEvidence(
                    edge_ids=_sorted_ints([edge.id for edge in all_resource_edges]),
                    request_ids=_sorted_ints([edge.request_id for edge in all_resource_edges]),
                ),
            )
        )

    summary = BlastRadiusSummary(
        pages=len(blast_pages),
        resources=len(blast_resources),
        requests=len(target_requests),
        blocked_requests=sum(1 for req in target_requests if bool(req.blocked)),
        failed_requests=sum(1 for req in target_requests if bool(req.failed)),
    )

    return BlastRadiusResult(
        scan_id=scan.id,
        status=scan.status,
        domain=domain,
        hostnames=tuple(sorted(hostnames)),
        is_first_party=is_first_party,
        summary=summary,
        pages=tuple(blast_pages),
        resources=tuple(blast_resources),
    )
