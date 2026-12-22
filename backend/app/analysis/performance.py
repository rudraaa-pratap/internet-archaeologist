"""Deterministic, evidence-backed performance analysis (Phase 8a).

This module derives performance findings purely from stored ``pages`` and
``requests`` observations. It makes no network or database calls and never
invents timing phases the browser capture does not expose.

Available timing facts:
- ``started_ms``: approximate request start offset from the page visit start.
- ``duration_ms``: approximate elapsed time from the request event to the
  finished/failed event; ``None`` for unfinished requests.
- ``size_bytes``: Playwright-reported transferred response body plus headers;
  ``None`` when unavailable.

Wait/time-to-first-byte and download-phase timings are not exposed by the
Playwright request events captured in this project and are reported as
unavailable rather than estimated.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass

from app import config
from app.models import Page, RequestRecord

FAILURE_CATEGORIES = ("blocked", "failed", "unfinished", "http_error")
UNFINISHED_PREFIX = "UNFINISHED:"


@dataclass(frozen=True)
class MetricDefinition:
    key: str
    label: str
    unit: str
    available: bool
    description: str


@dataclass(frozen=True)
class PerformanceThresholds:
    slowest_limit: int
    long_redirect_min_hops: int
    large_asset_bytes: int
    high_request_count_per_page: int


@dataclass(frozen=True)
class RequestEvidence:
    request_id: int
    page_id: int
    url: str
    method: str
    resource_type: str
    status_code: int | None
    started_ms: float | None
    duration_ms: float | None
    size_bytes: int | None
    failed: bool
    blocked: bool
    failure_text: str | None


@dataclass(frozen=True)
class FailureFinding:
    category: str
    evidence: RequestEvidence


@dataclass(frozen=True)
class RedirectChainFinding:
    request_ids: tuple[int, ...]
    redirect_hops: int
    urls: tuple[str, ...]
    status_codes: tuple[int | None, ...]
    page_id: int
    start_request_id: int
    final_request_id: int


@dataclass(frozen=True)
class HighRequestPageFinding:
    page_id: int
    url: str
    title: str | None
    status: str
    request_count: int


@dataclass(frozen=True)
class PagePerformanceSummary:
    page_id: int
    url: str
    title: str | None
    depth: int
    status: str
    request_count: int
    failed_count: int
    blocked_count: int
    unfinished_count: int
    http_error_count: int
    total_size_bytes: int
    max_duration_ms: float | None
    slowest_request_id: int | None
    largest_request_id: int | None


@dataclass(frozen=True)
class PerformanceFindings:
    slowest_requests: tuple[RequestEvidence, ...]
    failures: tuple[FailureFinding, ...]
    long_redirect_chains: tuple[RedirectChainFinding, ...]
    large_assets: tuple[RequestEvidence, ...]
    high_request_counts: tuple[HighRequestPageFinding, ...]


@dataclass(frozen=True)
class PerformanceReport:
    metric_definitions: tuple[MetricDefinition, ...]
    thresholds: PerformanceThresholds
    pages: tuple[PagePerformanceSummary, ...]
    findings: PerformanceFindings


METRIC_DEFINITIONS: tuple[MetricDefinition, ...] = (
    MetricDefinition(
        key="started_ms",
        label="Start offset",
        unit="ms",
        available=True,
        description=(
            "Approximate offset from the start of the page visit to when the request "
            "event reached the scanner; measured in Python, not DevTools-precision."
        ),
    ),
    MetricDefinition(
        key="duration_ms",
        label="Request duration",
        unit="ms",
        available=True,
        description=(
            "Approximate elapsed time from the request event to requestfinished or "
            "requestfailed; null for unfinished requests."
        ),
    ),
    MetricDefinition(
        key="size_bytes",
        label="Transferred size",
        unit="bytes",
        available=True,
        description=(
            "Playwright-reported transferred response body plus response headers; "
            "null when unavailable. Not decoded body size and not a stored body."
        ),
    ),
    MetricDefinition(
        key="wait_ms",
        label="Wait / time to first byte",
        unit="ms",
        available=False,
        description=(
            "Not exposed by the Playwright request events captured by this scanner; "
            "not estimated."
        ),
    ),
    MetricDefinition(
        key="download_ms",
        label="Download phase",
        unit="ms",
        available=False,
        description=(
            "Not exposed by the Playwright request events captured by this scanner; "
            "not estimated."
        ),
    ),
    MetricDefinition(
        key="redirect_hops",
        label="Redirect hops",
        unit="hops",
        available=True,
        description=(
            "Number of redirect links followed from a chain's first request to its "
            "final request, derived from redirected_from_id."
        ),
    ),
)

DEFAULT_THRESHOLDS = PerformanceThresholds(
    slowest_limit=config.PERF_SLOWEST_LIMIT,
    long_redirect_min_hops=config.PERF_LONG_REDIRECT_MIN_HOPS,
    large_asset_bytes=config.PERF_LARGE_ASSET_BYTES,
    high_request_count_per_page=config.PERF_HIGH_REQUEST_COUNT_PER_PAGE,
)


def is_unfinished_request(req: RequestRecord) -> bool:
    """Return True when the collector marked the request as unfinished."""
    text = req.failure_text
    return isinstance(text, str) and text.startswith(UNFINISHED_PREFIX)


def classify_request_issue(req: RequestRecord) -> str | None:
    """Classify a request into at most one failure/finding category."""
    if req.blocked:
        return "blocked"
    if req.failed:
        return "failed"
    if is_unfinished_request(req):
        return "unfinished"
    status_code = req.status_code
    if isinstance(status_code, int) and not isinstance(status_code, bool) and status_code >= 400:
        return "http_error"
    return None


def request_evidence(req: RequestRecord) -> RequestEvidence:
    """Convert a stored request row into compact evidence for a finding."""
    return RequestEvidence(
        request_id=req.id,
        page_id=req.page_id,
        url=req.url,
        method=req.method,
        resource_type=req.resource_type,
        status_code=req.status_code,
        started_ms=req.started_ms,
        duration_ms=req.duration_ms,
        size_bytes=req.size_bytes,
        failed=bool(req.failed),
        blocked=bool(req.blocked),
        failure_text=req.failure_text,
    )


def _valid_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _valid_size(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _build_page_summaries(
    pages: Sequence[Page],
    requests_by_page: dict[int, list[RequestRecord]],
) -> list[PagePerformanceSummary]:
    summaries: list[PagePerformanceSummary] = []
    for page in sorted(pages, key=lambda row: (row.id or 0)):
        page_requests = requests_by_page.get(page.id, [])
        counts = {category: 0 for category in FAILURE_CATEGORIES}
        for req in page_requests:
            category = classify_request_issue(req)
            if category is not None:
                counts[category] += 1

        total_size = sum(
            req.size_bytes for req in page_requests if _valid_size(req.size_bytes)
        )

        timed = [
            req
            for req in page_requests
            if req.duration_ms is not None and _valid_number(req.duration_ms)
        ]
        slowest = (
            sorted(timed, key=lambda req: (-float(req.duration_ms), req.id or 0))[0]
            if timed
            else None
        )
        sized = [req for req in page_requests if _valid_size(req.size_bytes)]
        largest = (
            sorted(sized, key=lambda req: (-int(req.size_bytes), req.id or 0))[0]
            if sized
            else None
        )

        summaries.append(
            PagePerformanceSummary(
                page_id=page.id,
                url=page.url,
                title=page.title,
                depth=page.depth,
                status=page.status,
                request_count=len(page_requests),
                failed_count=counts["failed"],
                blocked_count=counts["blocked"],
                unfinished_count=counts["unfinished"],
                http_error_count=counts["http_error"],
                total_size_bytes=total_size,
                max_duration_ms=float(slowest.duration_ms) if slowest is not None else None,
                slowest_request_id=slowest.id if slowest is not None else None,
                largest_request_id=largest.id if largest is not None else None,
            )
        )
    return summaries


def _build_redirect_chains(
    requests: Sequence[RequestRecord],
    *,
    min_hops: int,
) -> list[RedirectChainFinding]:
    request_by_id = {req.id: req for req in requests if req.id is not None}
    children: dict[int, list[RequestRecord]] = defaultdict(list)
    roots: list[RequestRecord] = []

    for req in sorted(requests, key=lambda row: (row.id or 0)):
        parent_id = req.redirected_from_id
        if parent_id is not None and parent_id in request_by_id and parent_id != req.id:
            children[parent_id].append(req)
        else:
            roots.append(req)

    chains: list[RedirectChainFinding] = []

    def walk(path: list[RequestRecord], seen_ids: set[int]) -> None:
        current = path[-1]
        next_rows = [
            child
            for child in sorted(children.get(current.id, []), key=lambda row: (row.id or 0))
            if child.id not in seen_ids
        ]
        if not next_rows:
            hops = len(path) - 1
            if hops >= min_hops:
                chains.append(
                    RedirectChainFinding(
                        request_ids=tuple(row.id for row in path),
                        redirect_hops=hops,
                        urls=tuple(row.url for row in path),
                        status_codes=tuple(row.status_code for row in path),
                        page_id=path[0].page_id,
                        start_request_id=path[0].id,
                        final_request_id=path[-1].id,
                    )
                )
            return
        for child in next_rows:
            walk(path + [child], seen_ids | {child.id})

    for root in roots:
        walk([root], {root.id})

    chains.sort(key=lambda item: (-item.redirect_hops, item.request_ids))
    return chains


def build_performance_report(
    pages: Sequence[Page],
    requests: Sequence[RequestRecord],
    *,
    thresholds: PerformanceThresholds | None = None,
) -> PerformanceReport:
    """Build deterministic page summaries and findings from stored rows."""
    active_thresholds = thresholds or DEFAULT_THRESHOLDS
    sorted_requests = sorted(requests, key=lambda row: (row.id or 0))

    requests_by_page: dict[int, list[RequestRecord]] = defaultdict(list)
    for req in sorted_requests:
        requests_by_page[req.page_id].append(req)

    page_summaries = _build_page_summaries(pages, requests_by_page)

    timed_requests = [
        req
        for req in sorted_requests
        if req.duration_ms is not None and _valid_number(req.duration_ms)
    ]
    slowest = sorted(
        timed_requests,
        key=lambda req: (-float(req.duration_ms), req.id or 0),
    )[: max(0, active_thresholds.slowest_limit)]

    failures: list[FailureFinding] = []
    for req in sorted_requests:
        category = classify_request_issue(req)
        if category is not None:
            failures.append(
                FailureFinding(category=category, evidence=request_evidence(req))
            )

    large_assets = sorted(
        (
            req
            for req in sorted_requests
            if _valid_size(req.size_bytes)
            and int(req.size_bytes) >= active_thresholds.large_asset_bytes
        ),
        key=lambda req: (-int(req.size_bytes), req.id or 0),
    )

    redirect_chains = _build_redirect_chains(
        sorted_requests,
        min_hops=max(0, active_thresholds.long_redirect_min_hops),
    )

    high_counts = [
        HighRequestPageFinding(
            page_id=summary.page_id,
            url=summary.url,
            title=summary.title,
            status=summary.status,
            request_count=summary.request_count,
        )
        for summary in page_summaries
        if summary.request_count >= active_thresholds.high_request_count_per_page
    ]
    high_counts.sort(key=lambda item: (-item.request_count, item.page_id))

    return PerformanceReport(
        metric_definitions=METRIC_DEFINITIONS,
        thresholds=active_thresholds,
        pages=tuple(page_summaries),
        findings=PerformanceFindings(
            slowest_requests=tuple(request_evidence(req) for req in slowest),
            failures=tuple(failures),
            long_redirect_chains=tuple(redirect_chains),
            large_assets=tuple(request_evidence(req) for req in large_assets),
            high_request_counts=tuple(high_counts),
        ),
    )
