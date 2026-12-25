"""Bounded isolated replay runner for Phase 9f blast-radius v2.

This runner re-visits the stored baseline scan's visited pages in a fresh
headless Chromium session with the selected domain blocked at the EgressProxy
and route guard. Observations are kept in memory only: no pages, requests,
nodes, or scan rows are written to SQLite.

Safety boundaries match the normal crawler:
- a fresh context (no persistent profile, cookies, or service workers);
- all traffic through the per-replay filtering EgressProxy;
- the existing fixture-only/public-target gates are never relaxed;
- page timeout, settle time, total timeout, request cap, and robots.txt checks
  remain bounded;
- context, browser, Playwright, and proxy are closed in a ``finally`` block.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass
import time
from urllib.parse import urlsplit
from urllib.robotparser import RobotFileParser

from app.analysis.blast_radius_replay import (
    ReplayPageObservation,
    ReplayRequestObservation,
)
from app.analysis.normalize import REDACTED_PLACEHOLDER, in_scope, redact_url
from app.config import (
    DEFAULT_PAGE_TIMEOUT_MS,
    DEFAULT_REQUEST_BATCH_SIZE,
    DEFAULT_SETTLE_TIME_MS,
    FIXTURE_ALLOWED_HOSTS,
    MAX_PAGES_CAP,
    MAX_REQUESTS_PER_PAGE,
    MIN_PAGE_TIMEOUT_MS,
    MIN_SETTLE_TIME_MS,
    PAGE_TIMEOUT_MS_CAP,
    PER_HOST_DELAY_S,
    ROBOTS_CHECK_TIMEOUT_MS,
    SCANNER_USER_AGENT,
    SCAN_TOTAL_TIMEOUT_S,
    SETTLE_TIME_MS_CAP,
)
from app.models import Page, Scan
from app.scanner import url_policy
from app.scanner.browser import BrowserSession
from app.scanner.collectors import PageRequestCollector
from app.scanner.domain_block import (
    host_matches_blocked_domains,
    normalize_blocked_domains,
)
from app.scanner.egress_proxy import BlockReason
from app.scanner.safe_observations import sanitize_dom_markers

_MAX_ERROR_TEXT_LENGTH = 512
_MAX_TITLE_LENGTH = 1024
_HTTP_SCHEMES = frozenset({"http", "https"})


@dataclass(frozen=True)
class ReplayRunResult:
    """Transient observations captured by one isolated replay run."""

    observations: tuple[ReplayPageObservation, ...]
    warnings: tuple[str, ...]


def _clamp_int(value: object, default: int, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        value = default
    return max(minimum, min(value, maximum))


def _bounded_text(value: object, *, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = "".join(ch for ch in value if ch == "\n" or ch == "\t" or ord(ch) >= 32)
    cleaned = cleaned.strip()
    if not cleaned:
        return None
    return cleaned[:limit]


def _url_is_replayable(url: object, scan: Scan) -> bool:
    if not isinstance(url, str) or not url.strip():
        return False
    if REDACTED_PLACEHOLDER in url:
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme.lower() not in _HTTP_SCHEMES or not parsed.hostname:
        return False
    return in_scope(url, scan)


def _observation_from_visit(
    *,
    norm_key: str,
    visit_result,
    records: Sequence,
) -> ReplayPageObservation:
    requests = tuple(
        ReplayRequestObservation(
            url=record.url,
            method=record.method,
            resource_type=record.resource_type,
            status_code=record.status_code,
            failed=bool(record.failed),
            failure_text=record.failure_text,
            blocked=bool(record.blocked),
        )
        for record in records
    )

    if visit_result.blocked:
        return ReplayPageObservation(
            norm_key=norm_key,
            outcome="blocked",
            status_code=None,
            title=None,
            navigation_error=(
                _bounded_text(visit_result.navigation_error, limit=_MAX_ERROR_TEXT_LENGTH)
                or BlockReason.DOMAIN_BLOCKED.value
            ),
            dom_markers={},
            requests=requests,
        )

    navigation_error = _bounded_text(
        visit_result.navigation_error, limit=_MAX_ERROR_TEXT_LENGTH
    )
    if navigation_error is not None or visit_result.final_url is None:
        return ReplayPageObservation(
            norm_key=norm_key,
            outcome="failed",
            status_code=None,
            title=None,
            navigation_error=navigation_error or "navigation_failed",
            dom_markers={},
            requests=requests,
        )

    title = _bounded_text(visit_result.title, limit=_MAX_TITLE_LENGTH)
    markers = sanitize_dom_markers(visit_result.dom_markers or {})
    if visit_result.http_error:
        return ReplayPageObservation(
            norm_key=norm_key,
            outcome="http_error",
            status_code=visit_result.status_code,
            title=title,
            navigation_error=None,
            dom_markers=markers,
            requests=requests,
        )
    return ReplayPageObservation(
        norm_key=norm_key,
        outcome="visited",
        status_code=visit_result.status_code,
        title=title,
        navigation_error=None,
        dom_markers=markers,
        requests=requests,
    )


async def run_isolated_replay(
    scan: Scan,
    baseline_pages: Sequence[Page],
    *,
    blocked_domains: Sequence[str],
    allowed_hosts: tuple[str, ...] = FIXTURE_ALLOWED_HOSTS,
    allowed_port: int | None = None,
    resolver: url_policy.HostResolver | None = None,
    total_timeout_s: float = SCAN_TOTAL_TIMEOUT_S,
    per_host_delay_s: float = PER_HOST_DELAY_S,
    check_robots: bool = True,
    browser_session: BrowserSession | None = None,
    max_requests_per_page: int = MAX_REQUESTS_PER_PAGE,
    request_batch_size: int = DEFAULT_REQUEST_BATCH_SIZE,
) -> ReplayRunResult:
    """Replay stored baseline visited pages with ``blocked_domains`` blocked.

    Only ``status="visited"`` baseline pages are considered, ordered by stored
    page id. Pages whose stored URL contains ``[REDACTED]`` query values,
    malformed/out-of-scope URLs, pages disallowed by robots.txt, pages beyond
    ``MAX_PAGES_CAP``, and pages skipped due to timeout produce an explicit
    ``outcome="skipped"`` observation without launching a navigation.
    """
    normalized_blocked = normalize_blocked_domains(blocked_domains)
    cfg = dict(scan.config_json or {})
    page_timeout_ms = _clamp_int(
        cfg.get("page_timeout_ms"),
        DEFAULT_PAGE_TIMEOUT_MS,
        MIN_PAGE_TIMEOUT_MS,
        PAGE_TIMEOUT_MS_CAP,
    )
    settle_time_ms = _clamp_int(
        cfg.get("settle_time_ms"),
        DEFAULT_SETTLE_TIME_MS,
        MIN_SETTLE_TIME_MS,
        SETTLE_TIME_MS_CAP,
    )
    resolved_port = url_policy.FIXTURE_ALLOWED_PORT if allowed_port is None else allowed_port

    warnings: list[str] = []
    seen_warnings: set[str] = set()

    def _add_warning(message: str) -> None:
        if message and message not in seen_warnings:
            seen_warnings.add(message)
            warnings.append(message)

    visited_pages = sorted(
        (page for page in baseline_pages if getattr(page, "status", None) == "visited"),
        key=lambda page: (
            page.id if isinstance(page.id, int) else 0,
            getattr(page, "norm_key", "") if isinstance(page.norm_key, str) else "",
        ),
    )

    observations_by_key: dict[str, ReplayPageObservation] = {}
    ordered_keys: list[str] = []
    seen_keys: set[str] = set()
    candidates: list[tuple[Page, str, str]] = []
    capped_count = 0

    for page in visited_pages:
        norm_key = page.norm_key if isinstance(page.norm_key, str) else ""
        page_url = page.url if isinstance(page.url, str) else ""
        safe_url = redact_url(page_url) if page_url else ""
        if norm_key in seen_keys:
            continue
        seen_keys.add(norm_key)
        ordered_keys.append(norm_key)

        if not _url_is_replayable(page_url, scan):
            if REDACTED_PLACEHOLDER in page_url:
                _add_warning(
                    f"Baseline page {safe_url} contains redacted query values and was skipped in isolated replay."
                )
            else:
                _add_warning(
                    f"Baseline page {safe_url or norm_key} is not a replayable in-scope http(s) URL and was skipped."
                )
            observations_by_key[norm_key] = ReplayPageObservation(
                norm_key=norm_key, outcome="skipped"
            )
            continue

        if len(candidates) >= MAX_PAGES_CAP:
            capped_count += 1
            observations_by_key[norm_key] = ReplayPageObservation(
                norm_key=norm_key, outcome="skipped"
            )
            continue

        candidates.append((page, page_url, norm_key))

    if capped_count > 0:
        _add_warning(
            f"Isolated replay capped at MAX_PAGES_CAP ({MAX_PAGES_CAP}) pages; "
            f"{capped_count} baseline visited page(s) were not replayed."
        )

    if not candidates:
        return ReplayRunResult(
            observations=tuple(
                observations_by_key[key]
                for key in ordered_keys
                if key in observations_by_key
            ),
            warnings=tuple(warnings),
        )

    owns_session = browser_session is None
    session = (
        browser_session
        if browser_session is not None
        else BrowserSession(
            allowed_hosts=allowed_hosts,
            allowed_port=resolved_port,
            resolver=resolver,
            blocked_domains=normalized_blocked,
        )
    )

    robots_cache: dict[str, RobotFileParser | None] = {}
    robots_checked_origins: set[str] = set()
    last_visit_by_host: dict[str, float] = {}

    async def _robots_allows(url: str, *, timeout_ms: int) -> bool:
        if not check_robots:
            return True
        try:
            parsed = urlsplit(url)
        except ValueError:
            return True
        origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        if not origin or origin == "://":
            return True
        host = (parsed.hostname or "").lower().rstrip(".")
        if host_matches_blocked_domains(host, normalized_blocked):
            # The origin itself is intentionally blocked; let the navigation
            # outcome report the block instead of fetching robots.txt.
            return True
        if origin not in robots_checked_origins:
            robots_checked_origins.add(origin)
            fetcher = getattr(session, "fetch_robots_txt", None)
            if fetcher is None:
                robots_cache[origin] = None
            else:
                try:
                    status_code, body, error = await fetcher(
                        origin + "/",
                        timeout_ms=min(timeout_ms, ROBOTS_CHECK_TIMEOUT_MS),
                    )
                except Exception:
                    status_code, body, error = None, None, "robots.txt fetch failed"
                if error:
                    _add_warning(
                        f"robots.txt check failed for {redact_url(origin)}/; "
                        "continuing without robots restrictions."
                    )
                    robots_cache[origin] = None
                elif status_code == 200 and body is not None:
                    parser = RobotFileParser()
                    parser.parse(body.splitlines())
                    robots_cache[origin] = parser
                else:
                    robots_cache[origin] = None
        parser = robots_cache.get(origin)
        if parser is None:
            return True
        if parser.can_fetch(SCANNER_USER_AGENT, url):
            return True
        _add_warning(
            f"robots.txt disallowed {redact_url(url)}; page skipped in isolated replay."
        )
        return False

    async def _wait_for_host_throttle(url: str, deadline: float) -> None:
        if per_host_delay_s <= 0:
            return
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            host = ""
        if not host:
            return
        last = last_visit_by_host.get(host)
        if last is None:
            return
        wait_s = per_host_delay_s - (time.monotonic() - last)
        if wait_s <= 0:
            return
        remaining_s = deadline - time.monotonic()
        if remaining_s <= 0:
            return
        if remaining_s <= max(0.5, per_host_delay_s * 2):
            return
        await asyncio.sleep(min(wait_s, remaining_s))

    try:
        if owns_session:
            await session.start()

        start_time = time.monotonic()
        deadline = start_time + max(0.001, float(total_timeout_s))
        timeout_warned = False

        for candidate_index, (_page, page_url, norm_key) in enumerate(candidates):
            remaining_s = deadline - time.monotonic()
            if remaining_s <= 0:
                remaining_count = len(candidates) - candidate_index
                _add_warning(
                    f"Isolated replay stopped early because the total replay timeout "
                    f"({total_timeout_s:g}s) was reached; {remaining_count} page(s) were not replayed."
                )
                timeout_warned = True
                for _remaining_page, _remaining_url, remaining_key in candidates[candidate_index:]:
                    observations_by_key[remaining_key] = ReplayPageObservation(
                        norm_key=remaining_key, outcome="skipped"
                    )
                break

            remaining_ms = max(1, int(remaining_s * 1000))
            safe_url = redact_url(page_url)
            if not await _robots_allows(
                page_url, timeout_ms=min(page_timeout_ms, remaining_ms)
            ):
                observations_by_key[norm_key] = ReplayPageObservation(
                    norm_key=norm_key, outcome="skipped"
                )
                continue

            await _wait_for_host_throttle(page_url, deadline)
            remaining_s = deadline - time.monotonic()
            if remaining_s <= 0:
                if not timeout_warned:
                    remaining_count = len(candidates) - candidate_index
                    _add_warning(
                        f"Isolated replay stopped early because the total replay timeout "
                        f"({total_timeout_s:g}s) was reached; {remaining_count} page(s) were not replayed."
                    )
                    timeout_warned = True
                for _remaining_page, _remaining_url, remaining_key in candidates[candidate_index:]:
                    observations_by_key[remaining_key] = ReplayPageObservation(
                        norm_key=remaining_key, outcome="skipped"
                    )
                break

            host = (urlsplit(page_url).hostname or "").lower()
            last_visit_by_host[host] = time.monotonic()

            collector = PageRequestCollector(
                persist=False,
                proxy=session.proxy,
                max_requests_per_page=max_requests_per_page,
                batch_size=request_batch_size,
            )
            remaining_s = deadline - time.monotonic()
            effective_timeout_ms = max(1, min(page_timeout_ms, int(remaining_s * 1000)))
            effective_settle_ms = max(
                0, min(settle_time_ms, int(remaining_s * 1000) - 50)
            )

            try:
                visit_result = await session.visit(
                    page_url,
                    page_timeout_ms=effective_timeout_ms,
                    settle_time_ms=effective_settle_ms,
                    collector=collector,
                )
            except Exception as exc:
                _add_warning(
                    f"Isolated replay failed to visit {safe_url}: {type(exc).__name__}."
                )
                observations_by_key[norm_key] = ReplayPageObservation(
                    norm_key=norm_key,
                    outcome="failed",
                    navigation_error="replay_visit_error",
                    requests=(),
                )
                continue

            for warning in collector.build_warnings(safe_url):
                _add_warning(warning)

            observations_by_key[norm_key] = _observation_from_visit(
                norm_key=norm_key,
                visit_result=visit_result,
                records=collector.snapshot_records(),
            )
    finally:
        if owns_session:
            await session.close()

    ordered_observations = tuple(
        observations_by_key[key]
        for key in ordered_keys
        if key in observations_by_key
    )
    return ReplayRunResult(
        observations=ordered_observations,
        warnings=tuple(warnings),
    )
