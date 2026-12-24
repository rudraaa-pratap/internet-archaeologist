"""Deterministic, offline scan-to-scan comparison (Phase 9b).

Compares two stored scans by stable keys matching the graph vocabulary:

- pages: ``page:<norm_key>``
- domains: ``domain:<registrable_domain>``
- resources: ``resource:<normalized redacted URL>`` (non-document requests only)

The engine derives added, removed, and retained keys with attribute changes
(request counts, status mixes, resource types, methods, hostnames, and scope /
title / depth / first-party flags). It makes no network or database calls and
never mutates input rows.

Document requests count toward page request/status attributes but do not create
resource entities (matching the graph builder). A request's blocked, failed, or
unfinished state is counted in that bucket instead of its HTTP status code.
Non-http(s) URLs such as ``data:``/``blob:``/``about:`` are skipped for domain
and resource aggregation, while still counting toward page request totals.

Comparability warnings never suppress differences. ``comparable`` is ``True``
only when no warnings were raised; ``False`` means the differences are still
reported but should be read together with the warnings.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar
from urllib.parse import urlsplit

from app.analysis.graph_builder import DOCUMENT_RESOURCE_TYPE, extract_hostname
from app.analysis.normalize import in_scope, normalize, redact_url
from app.models import Domain, Page, RequestRecord, Scan

UNFINISHED_PREFIX = "UNFINISHED:"
ROBOTS_DISALLOW_PREFIX = "robots.txt disallowed "

CONFIG_WARNING_CODE = "CONFIG_MISMATCH"
ENVIRONMENT_WARNING_CODE = "ENVIRONMENT_MISMATCH"
POSSIBLE_TRUNCATION_CODE = "POSSIBLE_TRUNCATION"
ROBOTS_EXCLUSION_CODE = "ROBOTS_EXCLUSION"
SCAN_NOT_COMPLETED_CODE = "SCAN_NOT_COMPLETED"
START_ORIGIN_MISMATCH_CODE = "START_ORIGIN_MISMATCH"
START_URL_MISMATCH_CODE = "START_URL_MISMATCH"

ENVIRONMENT_COMPARE_KEYS: tuple[str, ...] = (
    "browser",
    "browser_version",
    "scanner_user_agent",
    "python_version",
    "region",
)

COMPARISON_LIMITATIONS = (
    "Derived comparison of two stored scans' captured observations only. Added, "
    "removed, or changed keys do not establish that the site changed: differences "
    "may reflect different scan scopes or settings, crawl limits, robots.txt "
    "exclusions, blocked/failed/unfinished requests, dynamic content, third-party "
    "variability, session state, or approximate capture. Document requests count "
    "toward page request/status attributes but not resource keys. Blocked, failed, "
    "and unfinished states take precedence over HTTP status codes in status mixes. "
    "Only scans still retained by the server (default 7 days) can be compared. "
    "Environment metadata is operator-provided runtime information (region is not "
    "geolocation). This comparison is not a security or privacy assessment and does "
    "not cover blocked channels such as service workers, WebSockets, or non-proxied "
    "UDP/WebRTC."
)


@dataclass(frozen=True)
class ScanSnapshot:
    """Stored rows for one scan passed to the pure comparison engine."""

    scan: Scan
    pages: Sequence[Page] = field(default_factory=tuple)
    requests: Sequence[RequestRecord] = field(default_factory=tuple)
    domains: Sequence[Domain] = field(default_factory=tuple)


@dataclass(frozen=True)
class StatusMix:
    """Exclusive request outcome counts: HTTP status codes plus non-HTTP buckets."""

    http_status_counts: tuple[tuple[int, int], ...] = ()
    blocked: int = 0
    failed: int = 0
    unfinished: int = 0
    unknown: int = 0


@dataclass(frozen=True)
class PageAttributes:
    stable_key: str
    url: str
    title: str | None
    depth: int
    status: str
    request_count: int
    status_mix: StatusMix
    resource_count: int
    resource_types: tuple[str, ...]


@dataclass(frozen=True)
class DomainAttributes:
    stable_key: str
    registrable_domain: str
    hostnames: tuple[str, ...]
    is_first_party: bool
    request_count: int
    status_mix: StatusMix


@dataclass(frozen=True)
class ResourceAttributes:
    stable_key: str
    norm_key: str
    hostname: str
    registrable_domain: str
    is_first_party: bool
    resource_types: tuple[str, ...]
    methods: tuple[str, ...]
    request_count: int
    status_mix: StatusMix


@dataclass(frozen=True)
class AttributeChange:
    attribute: str
    base: Any
    candidate: Any
    delta: int | None = None


@dataclass(frozen=True)
class ComparabilityWarning:
    code: str
    field: str
    message: str


EntityT = TypeVar("EntityT")


@dataclass(frozen=True)
class RetainedEntity(Generic[EntityT]):
    base: EntityT
    candidate: EntityT
    changes: tuple[AttributeChange, ...]


@dataclass(frozen=True)
class ComparisonSection(Generic[EntityT]):
    added: tuple[EntityT, ...]
    removed: tuple[EntityT, ...]
    retained: tuple[RetainedEntity[EntityT], ...]


@dataclass(frozen=True)
class EntityDiffCounts:
    added: int
    removed: int
    retained: int
    changed: int


@dataclass(frozen=True)
class ComparisonSummary:
    pages: EntityDiffCounts
    domains: EntityDiffCounts
    resources: EntityDiffCounts


@dataclass(frozen=True)
class ScanComparison:
    base_scan_id: str
    candidate_scan_id: str
    comparable: bool
    warnings: tuple[ComparabilityWarning, ...]
    summary: ComparisonSummary
    pages: ComparisonSection[PageAttributes]
    domains: ComparisonSection[DomainAttributes]
    resources: ComparisonSection[ResourceAttributes]
    limitations: str = COMPARISON_LIMITATIONS


class _StatusMixBuilder:
    __slots__ = ("http_counts", "blocked", "failed", "unfinished", "unknown")

    def __init__(self) -> None:
        self.http_counts: dict[int, int] = {}
        self.blocked = 0
        self.failed = 0
        self.unfinished = 0
        self.unknown = 0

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


@dataclass
class _PageAccumulator:
    stable_key: str
    url: str
    title: str | None
    depth: int
    status: str
    status_mix: _StatusMixBuilder = field(default_factory=_StatusMixBuilder)
    request_count: int = 0
    resource_keys: set[str] = field(default_factory=set)
    resource_types: set[str] = field(default_factory=set)


@dataclass
class _DomainAccumulator:
    stable_key: str
    registrable_domain: str
    is_first_party: bool
    status_mix: _StatusMixBuilder = field(default_factory=_StatusMixBuilder)
    hostnames: set[str] = field(default_factory=set)
    request_count: int = 0


@dataclass
class _ResourceAccumulator:
    stable_key: str
    norm_key: str
    hostname: str
    registrable_domain: str
    is_first_party: bool
    status_mix: _StatusMixBuilder = field(default_factory=_StatusMixBuilder)
    resource_types: set[str] = field(default_factory=set)
    methods: set[str] = field(default_factory=set)
    request_count: int = 0


@dataclass(frozen=True)
class _SideAggregates:
    pages: dict[str, PageAttributes]
    domains: dict[str, DomainAttributes]
    resources: dict[str, ResourceAttributes]


def _config_dict(scan: Scan) -> dict[str, Any]:
    raw = getattr(scan, "config_json", None)
    if isinstance(raw, Mapping):
        return dict(raw)
    return {}


def _environment_dict(scan: Scan) -> dict[str, Any] | None:
    raw = getattr(scan, "environment_json", None)
    if isinstance(raw, Mapping):
        return dict(raw)
    return None


def _scan_warnings(scan: Scan) -> list[Any]:
    raw = getattr(scan, "warnings_json", None)
    if isinstance(raw, list):
        return list(raw)
    return []


def _normalized_host(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    host = raw.strip().lower().rstrip(".")
    return host or None


def _origin(url: Any) -> tuple[str, str, int] | None:
    if not isinstance(url, str):
        return None
    stripped = url.strip()
    if not stripped:
        return None
    try:
        parsed = urlsplit(stripped)
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    host = parsed.hostname
    if not host:
        return None
    host = host.lower().rstrip(".")
    if not host:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, host, port


def _normalized_start_url(url: Any) -> str:
    if not isinstance(url, str):
        return ""
    redacted = redact_url(url)
    try:
        return normalize(redacted)
    except (TypeError, ValueError):
        return redacted


def _start_url_warning(
    base_scan: Scan, candidate_scan: Scan
) -> ComparabilityWarning | None:
    base_origin = _origin(getattr(base_scan, "start_url", None))
    candidate_origin = _origin(getattr(candidate_scan, "start_url", None))
    if base_origin != candidate_origin:
        return ComparabilityWarning(
            code=START_ORIGIN_MISMATCH_CODE,
            field="start_url",
            message=(
                "Start origins differ (scheme, host, or port); the scans may cover "
                "different sites or scopes."
            ),
        )
    if _normalized_start_url(getattr(base_scan, "start_url", None)) != _normalized_start_url(
        getattr(candidate_scan, "start_url", None)
    ):
        return ComparabilityWarning(
            code=START_URL_MISMATCH_CODE,
            field="start_url",
            message=(
                "Start URLs differ; added or removed items may reflect a different "
                "starting page."
            ),
        )
    return None


def _short_value(value: Any, limit: int = 120) -> str:
    if value is None:
        return "unknown"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = value if isinstance(value, str) else str(value)
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text


def _has_robots_exclusion(scan: Scan) -> bool:
    return any(
        isinstance(warning, str) and warning.startswith(ROBOTS_DISALLOW_PREFIX)
        for warning in _scan_warnings(scan)
    )


def _build_warnings(
    base_snapshot: ScanSnapshot,
    candidate_snapshot: ScanSnapshot,
    base_pages: dict[str, PageAttributes],
    candidate_pages: dict[str, PageAttributes],
) -> tuple[ComparabilityWarning, ...]:
    base_scan = base_snapshot.scan
    candidate_scan = candidate_snapshot.scan
    warnings: list[ComparabilityWarning] = []

    start_warning = _start_url_warning(base_scan, candidate_scan)
    if start_warning is not None:
        warnings.append(start_warning)

    base_config = _config_dict(base_scan)
    candidate_config = _config_dict(candidate_scan)
    for key in sorted(set(base_config) | set(candidate_config)):
        base_value = base_config.get(key)
        candidate_value = candidate_config.get(key)
        if base_value != candidate_value:
            warnings.append(
                ComparabilityWarning(
                    code=CONFIG_WARNING_CODE,
                    field=f"config.{key}",
                    message=(
                        f"Crawl setting '{key}' differs between scans "
                        f"({_short_value(base_value)} vs {_short_value(candidate_value)}); "
                        "added, removed, or retained differences may reflect settings "
                        "rather than site changes."
                    ),
                )
            )

    for side, scan in (("base", base_scan), ("candidate", candidate_scan)):
        status = getattr(scan, "status", None)
        if status != "completed":
            label = "Baseline" if side == "base" else "Candidate"
            warnings.append(
                ComparabilityWarning(
                    code=SCAN_NOT_COMPLETED_CODE,
                    field=f"{side}.status",
                    message=(
                        f"{label} scan status is '{_short_value(status)}', not 'completed'; "
                        "differences may be incomplete."
                    ),
                )
            )

    base_env = _environment_dict(base_scan)
    candidate_env = _environment_dict(candidate_scan)
    if (base_env is None) != (candidate_env is None):
        warnings.append(
            ComparabilityWarning(
                code=ENVIRONMENT_WARNING_CODE,
                field="environment",
                message=(
                    "Environment metadata is missing for one scan; browser version, "
                    "region, and User-Agent cannot be confirmed to match."
                ),
            )
        )
    elif base_env is not None and candidate_env is not None:
        for key in ENVIRONMENT_COMPARE_KEYS:
            base_value = base_env.get(key)
            candidate_value = candidate_env.get(key)
            if base_value != candidate_value:
                warnings.append(
                    ComparabilityWarning(
                        code=ENVIRONMENT_WARNING_CODE,
                        field=f"environment.{key}",
                        message=(
                            f"Environment '{key}' differs between scans "
                            f"({_short_value(base_value)} vs "
                            f"{_short_value(candidate_value)}); observations may come "
                            "from different runtimes."
                        ),
                    )
                )

    for side, scan in (("base", base_scan), ("candidate", candidate_scan)):
        if _has_robots_exclusion(scan):
            label = "Baseline" if side == "base" else "Candidate"
            warnings.append(
                ComparabilityWarning(
                    code=ROBOTS_EXCLUSION_CODE,
                    field=f"{side}.warnings",
                    message=(
                        f"{label} scan skipped at least one URL disallowed by robots.txt; "
                        "that URL is absent from the comparison."
                    ),
                )
            )

    for side, scan, pages in (
        ("base", base_scan, base_pages),
        ("candidate", candidate_scan, candidate_pages),
    ):
        max_pages = _config_dict(scan).get("max_pages")
        if not isinstance(max_pages, int) or isinstance(max_pages, bool) or max_pages < 1:
            continue
        visited = sum(1 for attrs in pages.values() if attrs.status == "visited")
        if visited >= max_pages:
            label = "Baseline" if side == "base" else "Candidate"
            warnings.append(
                ComparabilityWarning(
                    code=POSSIBLE_TRUNCATION_CODE,
                    field=f"{side}.config.max_pages",
                    message=(
                        f"{label} scan visited {visited} page(s), reaching "
                        f"max_pages={max_pages}; more pages may exist beyond the crawl "
                        "limit."
                    ),
                )
            )

    return tuple(warnings)


def _resolve_domains(
    scan: Scan, domains: Sequence[Domain], hosts: Sequence[str]
) -> dict[str, tuple[str, bool]]:
    """Map each hostname to (registrable_domain, is_first_party), mirroring the graph builder."""
    rows_by_host: dict[str, Domain] = {}
    for row in sorted(
        domains,
        key=lambda d: (_normalized_host(getattr(d, "hostname", None)) or "", getattr(d, "id", 0) or 0),
    ):
        host = _normalized_host(getattr(row, "hostname", None))
        if host is not None and host not in rows_by_host:
            rows_by_host[host] = row

    start_host = extract_hostname(getattr(scan, "start_url", ""))
    start_row = rows_by_host.get(start_host) if start_host is not None else None
    if start_row is not None:
        raw_registrable = getattr(start_row, "registrable_domain", None)
        start_registrable = _normalized_host(raw_registrable) or start_host
    else:
        start_registrable = start_host

    def resolve(host: str) -> tuple[str, bool]:
        row = rows_by_host.get(host)
        if row is not None:
            registrable = _normalized_host(row.registrable_domain) or host
            return registrable, bool(row.is_first_party)
        first_party = bool(start_registrable is not None and host == start_registrable)
        return host, first_party

    return {host: resolve(host) for host in sorted(set(hosts))}


def _aggregate_side(snapshot: ScanSnapshot) -> _SideAggregates:
    scan = snapshot.scan

    # Pages: in-scope rows with a non-empty stored norm_key, deduplicated by key.
    page_accumulators: dict[str, _PageAccumulator] = {}
    page_key_by_id: dict[int, str] = {}
    for page in sorted(snapshot.pages, key=lambda p: (getattr(p, "id", 0) or 0)):
        raw_url = getattr(page, "url", None)
        raw_key = getattr(page, "norm_key", None)
        if not isinstance(raw_url, str) or not raw_url:
            continue
        if not isinstance(raw_key, str) or not raw_key:
            continue
        url = redact_url(raw_url)
        if not in_scope(url, scan):
            continue
        stable_key = f"page:{raw_key}"
        if stable_key in page_accumulators:
            continue
        title = page.title if isinstance(getattr(page, "title", None), str) else None
        raw_depth = getattr(page, "depth", 0)
        depth = raw_depth if isinstance(raw_depth, int) and not isinstance(raw_depth, bool) else 0
        status = getattr(page, "status", "")
        status = status if isinstance(status, str) else str(status)
        page_accumulators[stable_key] = _PageAccumulator(
            stable_key=stable_key,
            url=url,
            title=title,
            depth=depth,
            status=status,
        )
        page_id = getattr(page, "id", None)
        if isinstance(page_id, int) and not isinstance(page_id, bool):
            page_key_by_id.setdefault(page_id, stable_key)

    sorted_requests = sorted(
        snapshot.requests, key=lambda r: (getattr(r, "id", 0) or 0)
    )
    page_requests: list[tuple[RequestRecord, str]] = []
    for req in sorted_requests:
        page_key = page_key_by_id.get(getattr(req, "page_id", None))
        if page_key is None:
            continue
        page_requests.append((req, page_key))

    request_hosts: list[str] = []
    for req, _page_key in page_requests:
        url = getattr(req, "url", None)
        host = extract_hostname(url) if isinstance(url, str) else None
        if host is not None:
            request_hosts.append(host)
    resolved_hosts = _resolve_domains(scan, snapshot.domains, request_hosts)

    domain_accumulators: dict[str, _DomainAccumulator] = {}
    resource_accumulators: dict[str, _ResourceAccumulator] = {}

    for req, page_key in page_requests:
        page_acc = page_accumulators[page_key]
        page_acc.request_count += 1
        page_acc.status_mix.add_request(req)

        url = getattr(req, "url", None)
        if not isinstance(url, str):
            continue
        host = extract_hostname(url)
        if host is None:
            continue

        registrable, host_first_party = resolved_hosts[host]
        domain_key = f"domain:{registrable}"
        domain_acc = domain_accumulators.get(domain_key)
        if domain_acc is None:
            domain_acc = _DomainAccumulator(
                stable_key=domain_key,
                registrable_domain=registrable,
                is_first_party=host_first_party,
            )
            domain_accumulators[domain_key] = domain_acc
        domain_acc.hostnames.add(host)
        domain_acc.request_count += 1
        domain_acc.status_mix.add_request(req)

        raw_resource_type = getattr(req, "resource_type", "")
        resource_type = raw_resource_type if isinstance(raw_resource_type, str) else ""
        if resource_type.strip().lower() == DOCUMENT_RESOURCE_TYPE:
            continue

        redacted_url = redact_url(url)
        try:
            norm_key = normalize(redacted_url)
        except (TypeError, ValueError):
            continue
        resource_key = f"resource:{norm_key}"
        resource_acc = resource_accumulators.get(resource_key)
        if resource_acc is None:
            resource_acc = _ResourceAccumulator(
                stable_key=resource_key,
                norm_key=norm_key,
                hostname=host,
                registrable_domain=registrable,
                is_first_party=host_first_party,
            )
            resource_accumulators[resource_key] = resource_acc
        if resource_type:
            resource_acc.resource_types.add(resource_type)
            page_acc.resource_types.add(resource_type)
        raw_method = getattr(req, "method", None)
        if isinstance(raw_method, str):
            method = raw_method.strip().upper()
            if method:
                resource_acc.methods.add(method)
        resource_acc.request_count += 1
        resource_acc.status_mix.add_request(req)
        page_acc.resource_keys.add(resource_key)

    pages = {
        key: PageAttributes(
            stable_key=acc.stable_key,
            url=acc.url,
            title=acc.title,
            depth=acc.depth,
            status=acc.status,
            request_count=acc.request_count,
            status_mix=acc.status_mix.freeze(),
            resource_count=len(acc.resource_keys),
            resource_types=tuple(sorted(acc.resource_types)),
        )
        for key, acc in page_accumulators.items()
    }
    domains = {
        key: DomainAttributes(
            stable_key=acc.stable_key,
            registrable_domain=acc.registrable_domain,
            hostnames=tuple(sorted(acc.hostnames)),
            is_first_party=acc.is_first_party,
            request_count=acc.request_count,
            status_mix=acc.status_mix.freeze(),
        )
        for key, acc in domain_accumulators.items()
    }
    resources = {
        key: ResourceAttributes(
            stable_key=acc.stable_key,
            norm_key=acc.norm_key,
            hostname=acc.hostname,
            registrable_domain=acc.registrable_domain,
            is_first_party=acc.is_first_party,
            resource_types=tuple(sorted(acc.resource_types)),
            methods=tuple(sorted(acc.methods)),
            request_count=acc.request_count,
            status_mix=acc.status_mix.freeze(),
        )
        for key, acc in resource_accumulators.items()
    }
    return _SideAggregates(pages=pages, domains=domains, resources=resources)


def _append_change(
    changes: list[AttributeChange],
    attribute: str,
    base_value: Any,
    candidate_value: Any,
) -> None:
    if base_value == candidate_value:
        return
    delta: int | None = None
    if (
        isinstance(base_value, int)
        and not isinstance(base_value, bool)
        and isinstance(candidate_value, int)
        and not isinstance(candidate_value, bool)
    ):
        delta = candidate_value - base_value
    changes.append(
        AttributeChange(
            attribute=attribute,
            base=base_value,
            candidate=candidate_value,
            delta=delta,
        )
    )


def _append_status_mix_changes(
    changes: list[AttributeChange], base: StatusMix, candidate: StatusMix
) -> None:
    base_http = dict(base.http_status_counts)
    candidate_http = dict(candidate.http_status_counts)
    for code in sorted(set(base_http) | set(candidate_http)):
        _append_change(
            changes,
            f"status_mix.http.{code}",
            base_http.get(code, 0),
            candidate_http.get(code, 0),
        )
    for bucket in ("blocked", "failed", "unfinished", "unknown"):
        _append_change(
            changes,
            f"status_mix.{bucket}",
            getattr(base, bucket),
            getattr(candidate, bucket),
        )


def _page_changes(base: PageAttributes, candidate: PageAttributes) -> tuple[AttributeChange, ...]:
    changes: list[AttributeChange] = []
    _append_change(changes, "url", base.url, candidate.url)
    _append_change(changes, "title", base.title, candidate.title)
    _append_change(changes, "depth", base.depth, candidate.depth)
    _append_change(changes, "status", base.status, candidate.status)
    _append_change(changes, "request_count", base.request_count, candidate.request_count)
    _append_status_mix_changes(changes, base.status_mix, candidate.status_mix)
    _append_change(changes, "resource_count", base.resource_count, candidate.resource_count)
    _append_change(changes, "resource_types", base.resource_types, candidate.resource_types)
    return tuple(changes)


def _domain_changes(
    base: DomainAttributes, candidate: DomainAttributes
) -> tuple[AttributeChange, ...]:
    changes: list[AttributeChange] = []
    _append_change(changes, "hostnames", base.hostnames, candidate.hostnames)
    _append_change(changes, "is_first_party", base.is_first_party, candidate.is_first_party)
    _append_change(changes, "request_count", base.request_count, candidate.request_count)
    _append_status_mix_changes(changes, base.status_mix, candidate.status_mix)
    return tuple(changes)


def _resource_changes(
    base: ResourceAttributes, candidate: ResourceAttributes
) -> tuple[AttributeChange, ...]:
    changes: list[AttributeChange] = []
    _append_change(changes, "hostname", base.hostname, candidate.hostname)
    _append_change(
        changes,
        "registrable_domain",
        base.registrable_domain,
        candidate.registrable_domain,
    )
    _append_change(changes, "is_first_party", base.is_first_party, candidate.is_first_party)
    _append_change(changes, "resource_types", base.resource_types, candidate.resource_types)
    _append_change(changes, "methods", base.methods, candidate.methods)
    _append_change(changes, "request_count", base.request_count, candidate.request_count)
    _append_status_mix_changes(changes, base.status_mix, candidate.status_mix)
    return tuple(changes)


def _compare_section(
    base_map: dict[str, EntityT],
    candidate_map: dict[str, EntityT],
    change_fn: Callable[[EntityT, EntityT], tuple[AttributeChange, ...]],
) -> ComparisonSection[EntityT]:
    added = tuple(candidate_map[key] for key in sorted(candidate_map) if key not in base_map)
    removed = tuple(base_map[key] for key in sorted(base_map) if key not in candidate_map)
    retained = tuple(
        RetainedEntity(
            base=base_map[key],
            candidate=candidate_map[key],
            changes=change_fn(base_map[key], candidate_map[key]),
        )
        for key in sorted(set(base_map) & set(candidate_map))
    )
    return ComparisonSection(added=added, removed=removed, retained=retained)


def _counts(section: ComparisonSection[Any]) -> EntityDiffCounts:
    return EntityDiffCounts(
        added=len(section.added),
        removed=len(section.removed),
        retained=len(section.retained),
        changed=sum(1 for item in section.retained if item.changes),
    )


def build_scan_comparison(
    base: ScanSnapshot, candidate: ScanSnapshot
) -> ScanComparison:
    """Compare two stored scan snapshots deterministically without DB or network access."""
    base_agg = _aggregate_side(base)
    candidate_agg = _aggregate_side(candidate)
    warnings = _build_warnings(base, candidate, base_agg.pages, candidate_agg.pages)
    pages = _compare_section(base_agg.pages, candidate_agg.pages, _page_changes)
    domains = _compare_section(base_agg.domains, candidate_agg.domains, _domain_changes)
    resources = _compare_section(
        base_agg.resources, candidate_agg.resources, _resource_changes
    )
    summary = ComparisonSummary(
        pages=_counts(pages),
        domains=_counts(domains),
        resources=_counts(resources),
    )
    base_scan_id = getattr(base.scan, "id", "")
    candidate_scan_id = getattr(candidate.scan, "id", "")
    return ScanComparison(
        base_scan_id=base_scan_id if isinstance(base_scan_id, str) else str(base_scan_id),
        candidate_scan_id=(
            candidate_scan_id
            if isinstance(candidate_scan_id, str)
            else str(candidate_scan_id)
        ),
        comparable=not warnings,
        warnings=warnings,
        summary=summary,
        pages=pages,
        domains=domains,
        resources=resources,
    )
