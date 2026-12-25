"""Controlled isolated-replay blast-radius comparison (Phase 9f).

The pure comparison in this module takes a stored baseline scan snapshot plus
transient observations from an isolated replay run (fresh browser session with the
selected domain blocked). It compares:

- page navigation outcomes and request errors against baseline observations;
- baseline non-document resources that did not successfully load in the replay
  (missing resources, including blocked/failed/error outcomes);
- allowlisted DOM markers on pages that rendered in both baseline and replay.

It never touches the database, network, or browser, and it never mutates inputs.
The runner that produces the transient replay observations lives in
``app.scanner.replay``.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from app.analysis.comparison import UNFINISHED_PREFIX
from app.analysis.graph_builder import DOCUMENT_RESOURCE_TYPE, extract_hostname
from app.analysis.normalize import normalize
from app.models import Page, RequestRecord
from app.scanner.domain_block import host_matches_blocked_domains
from app.scanner.safe_observations import sanitize_dom_markers

BLAST_RADIUS_REPLAY_BASIS = "isolated_replay"

BLAST_RADIUS_REPLAY_LIMITATIONS = (
    "Controlled isolated replay: a fresh single-session headless browser re-visited "
    "the baseline scan's stored visited pages through the local filtering egress "
    "proxy while requests to the selected domain and its observed hostnames were "
    "blocked. Results compare one replay run against stored baseline observations "
    "only; timing, dynamic content, personalization, ads, consent banners, and "
    "site changes can create noise, and a single replay is not proof of production "
    "impact. Only baseline visited pages within crawl/timeout limits are replayed; "
    "pages whose stored redacted URL contains [REDACTED] query values are skipped "
    "because the original URL is intentionally not retained. Missing resources are "
    "baseline non-document resources that loaded successfully in the baseline but were "
    "absent, blocked, failed, unfinished, or returned HTTP errors in replay on pages "
    "that rendered; resources already failing in the baseline are reported under "
    "errors instead, and pages that were skipped or failed to navigate report a page "
    "outcome instead. DOM marker comparison uses "
    "only the existing allowlisted markers and only for pages that rendered in replay. "
    "Service workers, "
    "WebSockets, browser background traffic, response bodies, screenshots, and "
    "cross-origin/unvisited pages are excluded. This is an observation, not a "
    "security, privacy, or dependency assessment."
)

REPLAY_OUTCOMES = frozenset({"visited", "http_error", "blocked", "failed", "skipped"})
MISSING_RESOURCE_REASONS = frozenset(
    {"not_requested", "blocked", "failed", "unfinished", "http_error", "unknown"}
)
_ERROR_KIND_ORDER = {
    "blocked": 0,
    "failed": 1,
    "unfinished": 2,
    "http_error": 3,
}
_MISSING_REASON_ORDER = {
    "blocked": 0,
    "failed": 1,
    "unfinished": 2,
    "http_error": 3,
    "unknown": 4,
    "not_requested": 5,
}


@dataclass(frozen=True)
class ReplayRequestObservation:
    """Transient request observation captured during replay (no persistence)."""

    url: str
    method: str
    resource_type: str
    status_code: int | None
    failed: bool = False
    failure_text: str | None = None
    blocked: bool = False


@dataclass(frozen=True)
class ReplayPageObservation:
    """Transient page visit observation captured during replay."""

    norm_key: str
    outcome: str
    status_code: int | None = None
    title: str | None = None
    navigation_error: str | None = None
    dom_markers: dict[str, str] = field(default_factory=dict)
    requests: tuple[ReplayRequestObservation, ...] = ()


@dataclass(frozen=True)
class ReplayMarkerChange:
    page_stable_key: str
    page_url: str
    key: str
    baseline: str | None
    replay: str | None


@dataclass(frozen=True)
class ReplayError:
    page_stable_key: str
    page_url: str
    source: str
    kind: str
    url: str
    resource_type: str | None
    status_code: int | None
    failure_text: str | None
    baseline_had_error: bool
    new_in_replay: bool


@dataclass(frozen=True)
class ReplayMissingResource:
    page_stable_key: str
    page_url: str
    stable_key: str
    url: str
    norm_key: str
    hostname: str
    resource_types: tuple[str, ...]
    is_blocked_domain: bool
    baseline_request_count: int
    reason: str
    replay_status_code: int | None
    replay_failure_text: str | None


@dataclass(frozen=True)
class ReplayPageResult:
    stable_key: str
    url: str
    baseline_status: str
    baseline_title: str | None
    replay_outcome: str
    replay_status_code: int | None
    replay_title: str | None
    navigation_error: str | None
    baseline_markers: dict[str, str]
    replay_markers: dict[str, str]
    markers_compared: bool
    baseline_resource_count: int
    replay_request_count: int


@dataclass(frozen=True)
class ReplaySummary:
    baseline_pages: int
    replayed_pages: int
    skipped_pages: int
    navigation_errors: int
    missing_resources: int
    new_errors: int
    dom_marker_changes: int
    replay_requests: int
    replay_blocked_requests: int
    replay_failed_requests: int


@dataclass(frozen=True)
class BlastRadiusReplayResult:
    scan_id: str
    status: str
    domain: str
    hostnames: tuple[str, ...]
    is_first_party: bool
    basis: str
    summary: ReplaySummary
    pages: tuple[ReplayPageResult, ...]
    errors: tuple[ReplayError, ...]
    missing_resources: tuple[ReplayMissingResource, ...]
    dom_marker_changes: tuple[ReplayMarkerChange, ...]
    warnings: tuple[str, ...]
    limitations: str


@dataclass
class _BaselineResourceGroup:
    norm_key: str
    url: str
    hostname: str
    resource_types: set[str] = field(default_factory=set)
    request_count: int = 0
    error_kinds: set[str] = field(default_factory=set)
    any_success: bool = False


@dataclass
class _ReplayResourceGroup:
    norm_key: str
    url: str
    resource_types: set[str] = field(default_factory=set)
    request_count: int = 0
    error_kinds: set[str] = field(default_factory=set)
    status_codes: set[int] = field(default_factory=set)
    failure_texts: set[str] = field(default_factory=set)
    any_success: bool = False


def _is_unfinished(failure_text: Any) -> bool:
    return isinstance(failure_text, str) and failure_text.startswith(UNFINISHED_PREFIX)


def _request_error_kind(
    *,
    status_code: int | None,
    failed: bool,
    failure_text: str | None,
    blocked: bool,
) -> str | None:
    if blocked:
        return "blocked"
    if failed:
        return "failed"
    if _is_unfinished(failure_text):
        return "unfinished"
    if isinstance(status_code, int) and not isinstance(status_code, bool) and status_code >= 400:
        return "http_error"
    return None


def _is_request_success(
    *,
    status_code: int | None,
    failed: bool,
    failure_text: str | None,
    blocked: bool,
) -> bool:
    if failed or blocked or _is_unfinished(failure_text):
        return False
    return (
        isinstance(status_code, int)
        and not isinstance(status_code, bool)
        and 100 <= status_code < 400
    )


def _http_resource_key(url: Any) -> str | None:
    if not isinstance(url, str):
        return None
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return None
    try:
        return normalize(url)
    except (TypeError, ValueError):
        return None


def _pick_error_kind(error_kinds: Iterable[str]) -> str | None:
    ordered = sorted(error_kinds, key=lambda kind: _ERROR_KIND_ORDER.get(kind, 99))
    return ordered[0] if ordered else None


def _pick_failure_text(group: _ReplayResourceGroup) -> str | None:
    if group.failure_texts:
        return sorted(group.failure_texts)[0]
    kind = _pick_error_kind(group.error_kinds)
    return kind


def _pick_status_code(group: _ReplayResourceGroup) -> int | None:
    if group.status_codes:
        return sorted(group.status_codes)[0]
    return None


def _build_baseline_groups(
    page_requests: Sequence[RequestRecord],
) -> dict[str, _BaselineResourceGroup]:
    groups: dict[str, _BaselineResourceGroup] = {}
    for req in sorted(page_requests, key=lambda row: row.id or 0):
        if req.id is None:
            continue
        resource_type = req.resource_type if isinstance(req.resource_type, str) else ""
        if resource_type.lower() == DOCUMENT_RESOURCE_TYPE:
            continue
        norm_key = _http_resource_key(req.url)
        hostname = extract_hostname(req.url)
        if norm_key is None or hostname is None:
            continue
        group = groups.get(norm_key)
        if group is None:
            group = _BaselineResourceGroup(
                norm_key=norm_key,
                url=req.url,
                hostname=hostname,
            )
            groups[norm_key] = group
        if resource_type:
            group.resource_types.add(resource_type)
        group.request_count += 1
        kind = _request_error_kind(
            status_code=req.status_code,
            failed=bool(req.failed),
            failure_text=req.failure_text,
            blocked=bool(req.blocked),
        )
        if kind is not None:
            group.error_kinds.add(kind)
        if _is_request_success(
            status_code=req.status_code,
            failed=bool(req.failed),
            failure_text=req.failure_text,
            blocked=bool(req.blocked),
        ):
            group.any_success = True
    return groups


def _build_replay_groups(
    requests: Sequence[ReplayRequestObservation],
) -> dict[str, _ReplayResourceGroup]:
    groups: dict[str, _ReplayResourceGroup] = {}
    for req in requests:
        resource_type = req.resource_type if isinstance(req.resource_type, str) else ""
        if resource_type.lower() == DOCUMENT_RESOURCE_TYPE:
            continue
        norm_key = _http_resource_key(req.url)
        if norm_key is None:
            continue
        group = groups.get(norm_key)
        if group is None:
            group = _ReplayResourceGroup(norm_key=norm_key, url=req.url)
            groups[norm_key] = group
        if resource_type:
            group.resource_types.add(resource_type)
        group.request_count += 1
        if isinstance(req.status_code, int) and not isinstance(req.status_code, bool):
            group.status_codes.add(req.status_code)
        if isinstance(req.failure_text, str) and req.failure_text:
            group.failure_texts.add(req.failure_text)
        kind = _request_error_kind(
            status_code=req.status_code,
            failed=bool(req.failed),
            failure_text=req.failure_text,
            blocked=bool(req.blocked),
        )
        if kind is not None:
            group.error_kinds.add(kind)
        if _is_request_success(
            status_code=req.status_code,
            failed=bool(req.failed),
            failure_text=req.failure_text,
            blocked=bool(req.blocked),
        ):
            group.any_success = True
    return groups


def _baseline_navigation_had_error(
    page: Page,
    page_requests: Sequence[RequestRecord],
) -> bool:
    if page.status == "failed":
        return True
    for req in page_requests:
        if (req.resource_type or "").lower() != DOCUMENT_RESOURCE_TYPE:
            continue
        if (
            _request_error_kind(
                status_code=req.status_code,
                failed=bool(req.failed),
                failure_text=req.failure_text,
                blocked=bool(req.blocked),
            )
            is not None
        ):
            return True
    return False


def build_blast_radius_replay(
    *,
    scan_id: str,
    scan_status: str,
    baseline_pages: Sequence[Page],
    baseline_requests: Sequence[RequestRecord],
    replay_pages: Sequence[ReplayPageObservation],
    target_domain: str,
    hostnames: Sequence[str],
    is_first_party: bool,
    blocked_domains: Sequence[str],
    warnings: Sequence[str] = (),
) -> BlastRadiusReplayResult:
    """Compare transient replay observations against stored baseline rows."""
    observations_by_key: dict[str, ReplayPageObservation] = {}
    for obs in replay_pages:
        if isinstance(obs.norm_key, str) and obs.norm_key:
            observations_by_key.setdefault(obs.norm_key, obs)

    requests_by_page_id: dict[int, list[RequestRecord]] = {}
    for req in sorted(baseline_requests, key=lambda row: row.id or 0):
        if req.page_id is None:
            continue
        requests_by_page_id.setdefault(req.page_id, []).append(req)

    combined_warnings = [str(item) for item in warnings if isinstance(item, str)]
    seen_warnings = set(combined_warnings)

    def _add_warning(message: str) -> None:
        if message not in seen_warnings:
            seen_warnings.add(message)
            combined_warnings.append(message)

    visited_pages = [
        page
        for page in sorted(
            baseline_pages,
            key=lambda row: (
                f"page:{row.norm_key}" if isinstance(row.norm_key, str) else "page:",
                row.id or 0,
            ),
        )
        if page.status == "visited"
    ]

    page_results: list[ReplayPageResult] = []
    errors: list[ReplayError] = []
    missing_resources: list[ReplayMissingResource] = []
    marker_changes: list[ReplayMarkerChange] = []

    total_replay_requests = 0
    total_replay_blocked = 0
    total_replay_failed = 0

    for page in visited_pages:
        norm_key = page.norm_key if isinstance(page.norm_key, str) else ""
        stable_key = f"page:{norm_key}"
        page_url = page.url if isinstance(page.url, str) else ""
        page_requests = requests_by_page_id.get(page.id, []) if page.id is not None else []
        baseline_groups = _build_baseline_groups(page_requests)
        baseline_markers = sanitize_dom_markers(page.dom_markers_json or {})
        baseline_nav_error = _baseline_navigation_had_error(page, page_requests)

        obs = observations_by_key.get(norm_key)
        if obs is None:
            _add_warning(
                f"No replay observation was captured for {page_url}; page marked skipped."
            )
            obs = ReplayPageObservation(norm_key=norm_key, outcome="skipped")

        outcome = obs.outcome if obs.outcome in REPLAY_OUTCOMES else "skipped"
        requests = tuple(obs.requests)
        if outcome != "skipped":
            total_replay_requests += len(requests)
            total_replay_blocked += sum(1 for req in requests if req.blocked)
            total_replay_failed += sum(1 for req in requests if req.failed)

        markers_compared = outcome in {"visited", "http_error"}
        replay_markers = (
            sanitize_dom_markers(obs.dom_markers) if markers_compared else {}
        )
        navigation_error = obs.navigation_error if outcome in {"blocked", "failed"} else None

        if outcome in {"blocked", "failed"}:
            kind = "blocked" if outcome == "blocked" else "failed"
            errors.append(
                ReplayError(
                    page_stable_key=stable_key,
                    page_url=page_url,
                    source="navigation",
                    kind=kind,
                    url=page_url,
                    resource_type=DOCUMENT_RESOURCE_TYPE,
                    status_code=obs.status_code,
                    failure_text=obs.navigation_error or kind,
                    baseline_had_error=baseline_nav_error,
                    new_in_replay=not baseline_nav_error,
                )
            )
        elif outcome == "http_error":
            errors.append(
                ReplayError(
                    page_stable_key=stable_key,
                    page_url=page_url,
                    source="navigation",
                    kind="http_error",
                    url=page_url,
                    resource_type=DOCUMENT_RESOURCE_TYPE,
                    status_code=obs.status_code,
                    failure_text=None,
                    baseline_had_error=baseline_nav_error,
                    new_in_replay=not baseline_nav_error,
                )
            )

        if markers_compared:
            for marker_key in sorted(set(baseline_markers) | set(replay_markers)):
                baseline_value = baseline_markers.get(marker_key)
                replay_value = replay_markers.get(marker_key)
                if baseline_value != replay_value:
                    marker_changes.append(
                        ReplayMarkerChange(
                            page_stable_key=stable_key,
                            page_url=page_url,
                            key=marker_key,
                            baseline=baseline_value,
                            replay=replay_value,
                        )
                    )

        replay_groups = _build_replay_groups(requests)

        if markers_compared:
            for replay_key in sorted(replay_groups):
                replay_group = replay_groups[replay_key]
                if replay_group.any_success:
                    continue
                error_kind = _pick_error_kind(replay_group.error_kinds)
                if error_kind is None:
                    continue
                baseline_group = baseline_groups.get(replay_key)
                baseline_had_error = bool(
                    baseline_group is not None and baseline_group.error_kinds
                )
                errors.append(
                    ReplayError(
                        page_stable_key=stable_key,
                        page_url=page_url,
                        source="request",
                        kind=error_kind,
                        url=replay_group.url,
                        resource_type=(
                            sorted(replay_group.resource_types)[0]
                            if replay_group.resource_types
                            else None
                        ),
                        status_code=_pick_status_code(replay_group),
                        failure_text=_pick_failure_text(replay_group),
                        baseline_had_error=baseline_had_error,
                        new_in_replay=not baseline_had_error,
                    )
                )

            for baseline_key in sorted(baseline_groups):
                baseline_group = baseline_groups[baseline_key]
                if not baseline_group.any_success:
                    continue
                replay_group = replay_groups.get(baseline_key)
                if replay_group is not None and replay_group.any_success:
                    continue
                if replay_group is None:
                    reason = "not_requested"
                    replay_status_code = None
                    replay_failure_text = None
                else:
                    reason = _pick_error_kind(replay_group.error_kinds) or "unknown"
                    replay_status_code = _pick_status_code(replay_group)
                    replay_failure_text = _pick_failure_text(replay_group)
                missing_resources.append(
                    ReplayMissingResource(
                        page_stable_key=stable_key,
                        page_url=page_url,
                        stable_key=f"resource:{baseline_key}",
                        url=baseline_group.url,
                        norm_key=baseline_key,
                        hostname=baseline_group.hostname,
                        resource_types=tuple(sorted(baseline_group.resource_types)),
                        is_blocked_domain=host_matches_blocked_domains(
                            baseline_group.hostname, blocked_domains
                        ),
                        baseline_request_count=baseline_group.request_count,
                        reason=reason,
                        replay_status_code=replay_status_code,
                        replay_failure_text=replay_failure_text,
                    )
                )

        page_results.append(
            ReplayPageResult(
                stable_key=stable_key,
                url=page_url,
                baseline_status=page.status,
                baseline_title=page.title,
                replay_outcome=outcome,
                replay_status_code=obs.status_code,
                replay_title=obs.title,
                navigation_error=navigation_error,
                baseline_markers=baseline_markers,
                replay_markers=replay_markers,
                markers_compared=markers_compared,
                baseline_resource_count=len(baseline_groups),
                replay_request_count=len(requests),
            )
        )

    errors.sort(
        key=lambda item: (
            item.page_stable_key,
            item.source,
            _ERROR_KIND_ORDER.get(item.kind, 99),
            item.url,
            item.status_code if item.status_code is not None else -1,
        )
    )
    missing_resources.sort(
        key=lambda item: (
            item.page_stable_key,
            _MISSING_REASON_ORDER.get(item.reason, 99),
            item.stable_key,
        )
    )
    marker_changes.sort(
        key=lambda item: (item.page_stable_key, item.key)
    )
    page_results.sort(key=lambda item: item.stable_key)

    replayed_pages = sum(1 for item in page_results if item.replay_outcome != "skipped")
    navigation_errors = sum(1 for item in errors if item.source == "navigation")
    summary = ReplaySummary(
        baseline_pages=len(page_results),
        replayed_pages=replayed_pages,
        skipped_pages=len(page_results) - replayed_pages,
        navigation_errors=navigation_errors,
        missing_resources=len(missing_resources),
        new_errors=sum(1 for item in errors if item.new_in_replay),
        dom_marker_changes=len(marker_changes),
        replay_requests=total_replay_requests,
        replay_blocked_requests=total_replay_blocked,
        replay_failed_requests=total_replay_failed,
    )

    normalized_hostnames = tuple(
        sorted(
            {
                host.strip().lower().rstrip(".")
                for host in hostnames
                if isinstance(host, str) and host.strip()
            }
        )
    )
    normalized_domain = target_domain.strip().lower().rstrip(".")

    return BlastRadiusReplayResult(
        scan_id=scan_id,
        status=scan_status,
        domain=normalized_domain,
        hostnames=normalized_hostnames,
        is_first_party=bool(is_first_party),
        basis=BLAST_RADIUS_REPLAY_BASIS,
        summary=summary,
        pages=tuple(page_results),
        errors=tuple(errors),
        missing_resources=tuple(missing_resources),
        dom_marker_changes=tuple(marker_changes),
        warnings=tuple(combined_warnings),
        limitations=BLAST_RADIUS_REPLAY_LIMITATIONS,
    )
