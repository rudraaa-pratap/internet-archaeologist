"""Bounded breadth-first crawler that persists Page observations to SQLite (Phase 2).

Navigation vs. storage boundary:
- The crawler navigates in Playwright using REAL (unredacted, un-normalized) URLs.
- Only ``redact_url()`` values and ``normalize()`` keys are written to SQLite
  (``pages.url``, ``pages.norm_key``, and ``pages.links_json``).
"""

from __future__ import annotations

import asyncio
import time
from collections import deque
from collections.abc import Awaitable, Callable
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit
from urllib.robotparser import RobotFileParser

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analysis.domains import domain_build_warnings
from app.analysis.graph_builder import graph_build_warnings
from app.analysis.intelligence.builder import intelligence_build_warnings
from app.analysis.normalize import in_scope, normalize, redact_url
from app.config import (
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_PAGES,
    DEFAULT_PAGE_TIMEOUT_MS,
    DEFAULT_REQUEST_BATCH_SIZE,
    DEFAULT_SETTLE_TIME_MS,
    FIXTURE_ALLOWED_HOSTS,
    MAX_DEPTH_CAP,
    MAX_PAGES_CAP,
    MAX_REQUESTS_PER_PAGE,
    MIN_DEPTH,
    MIN_PAGE_TIMEOUT_MS,
    MIN_PAGES,
    MIN_SETTLE_TIME_MS,
    PAGE_TIMEOUT_MS_CAP,
    PER_HOST_DELAY_S,
    PUBLIC_TARGETS_SCAN_WARNING,
    ROBOTS_CHECK_TIMEOUT_MS,
    SCANNER_USER_AGENT,
    SCAN_TOTAL_TIMEOUT_S,
    SETTLE_TIME_MS_CAP,
    is_public_targets_enabled,
)
from app.models import Page, Scan
from app.scanner import url_policy
from app.scanner.browser import BrowserSession, build_environment_metadata
from app.scanner.collectors import PageRequestCollector
from app.scanner.safe_observations import sanitize_dom_markers

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CrawlResult:
    """Summary returned by ``crawl()`` after persisting all ``Page`` rows."""

    scan_id: str
    status: str
    pages_visited: int
    pages_skipped: int
    pages_failed: int
    pages_queued: int
    distinct_final_urls: tuple[str, ...]
    warnings: tuple[str, ...]
    stop_reason: str | None = None


def _clamp_int(value: object, default: int, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        value = default
    return max(minimum, min(value, maximum))


def _append_warning(scan: Scan, message: str) -> None:
    warnings = list(scan.warnings_json or [])
    warnings.append(message)
    scan.warnings_json = warnings


def _upsert_page(
    db: Session,
    pages_by_key: dict[str, Page],
    *,
    scan_id: str,
    real_url: str,
    norm_key: str,
    depth: int,
    status: str,
    title: str | None = None,
    visited_at: datetime | None = None,
    links_json: list[str] | None = None,
    dom_markers: dict[str, str] | None = None,
) -> Page:
    """Create or update a Page row using only redacted URLs and normalized keys."""
    safe_stored_url = redact_url(real_url)
    safe_links = [redact_url(link) for link in (links_json or [])]
    safe_markers = sanitize_dom_markers(dom_markers or {})

    existing = pages_by_key.get(norm_key)
    if existing is None:
        existing = db.scalar(
            select(Page).where(Page.scan_id == scan_id, Page.norm_key == norm_key)
        )
        if existing is not None:
            pages_by_key[norm_key] = existing

    if existing is not None:
        existing.url = safe_stored_url
        existing.depth = depth
        existing.status = status
        existing.title = title
        existing.visited_at = visited_at
        existing.links_json = safe_links
        existing.dom_markers_json = safe_markers
        return existing

    page = Page(
        scan_id=scan_id,
        url=safe_stored_url,
        norm_key=norm_key,
        title=title,
        depth=depth,
        status=status,
        visited_at=visited_at,
        links_json=safe_links,
        dom_markers_json=safe_markers,
    )
    db.add(page)
    pages_by_key[norm_key] = page
    return page


async def crawl(
    scan: Scan,
    db: Session,
    *,
    browser_session: BrowserSession | None = None,
    should_cancel: Callable[[], bool] | None = None,
    cancel_event: asyncio.Event | None = None,
    on_live_update: Callable[[], Awaitable[None]] | None = None,
    total_timeout_s: float = SCAN_TOTAL_TIMEOUT_S,
    allow_localhost: bool | None = None,
    allowed_hosts: tuple[str, ...] = FIXTURE_ALLOWED_HOSTS,
    allowed_port: int | None = None,
    max_requests_per_page: int = MAX_REQUESTS_PER_PAGE,
    request_batch_size: int = DEFAULT_REQUEST_BATCH_SIZE,
    resolver: url_policy.HostResolver | None = None,
    per_host_delay_s: float = PER_HOST_DELAY_S,
    check_robots: bool = True,
) -> CrawlResult:
    """Run a bounded breadth-first crawl for ``scan`` and persist ``pages`` rows.

    - Deduplicates on ``normalize(url)`` both before enqueuing and when popping.
    - Runs ``in_scope``, ``is_safe_url`` (non-blocking DNS via ``asyncio.to_thread``),
      and deduplication on both the requested URL and the post-redirect final URL.
    - Counts only ``status="visited"`` pages toward ``max_pages``.
    - Commits to SQLite after every page.
    """
    cfg = dict(scan.config_json or {})
    max_pages = _clamp_int(cfg.get("max_pages"), DEFAULT_MAX_PAGES, MIN_PAGES, MAX_PAGES_CAP)
    max_depth = _clamp_int(cfg.get("max_depth"), DEFAULT_MAX_DEPTH, MIN_DEPTH, MAX_DEPTH_CAP)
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

    if is_public_targets_enabled() and PUBLIC_TARGETS_SCAN_WARNING not in (scan.warnings_json or []):
        _append_warning(scan, PUBLIC_TARGETS_SCAN_WARNING)

    scan.status = "running"
    if scan.started_at is None:
        scan.started_at = datetime.now(timezone.utc)
    db.commit()

    queue: deque[tuple[str, str, int]] = deque()
    seen: set[str] = set()
    popped_keys: set[str] = set()
    visited_final_keys: set[str] = set()
    distinct_final_urls: list[str] = []
    pages_by_key: dict[str, Page] = {
        page.norm_key: page
        for page in db.scalars(select(Page).where(Page.scan_id == scan.id)).all()
    }

    visited_count = 0
    skipped_count = 0
    failed_count = 0
    depth_limit_hit = False
    timed_out_by_scan_budget = False
    stop_reason: str | None = None
    last_visit_by_host: dict[str, float] = {}
    robots_cache: dict[str, RobotFileParser | None] = {}
    robots_checked_origins: set[str] = set()
    robots_warnings: set[str] = set()

    async def _enqueue_candidate(real_url: str, depth: int) -> None:
        nonlocal skipped_count, depth_limit_hit
        try:
            norm_key = normalize(real_url)
        except ValueError:
            return

        # Deduplicate before adding to the queue so duplicates never accumulate.
        if norm_key in seen or norm_key in pages_by_key:
            return

        if not in_scope(real_url, scan):
            seen.add(norm_key)
            _upsert_page(
                db,
                pages_by_key,
                scan_id=scan.id,
                real_url=real_url,
                norm_key=norm_key,
                depth=depth,
                status="skipped",
                links_json=[],
            )
            skipped_count += 1
            return

        safe = await url_policy.is_safe_url(
            real_url,
            allow_localhost=allow_localhost,
            allowed_hosts=allowed_hosts,
            allowed_port=resolved_port,
            resolver=resolver,
        )
        if not safe:
            seen.add(norm_key)
            _upsert_page(
                db,
                pages_by_key,
                scan_id=scan.id,
                real_url=real_url,
                norm_key=norm_key,
                depth=depth,
                status="skipped",
                links_json=[],
            )
            skipped_count += 1
            return

        seen.add(norm_key)
        _upsert_page(
            db,
            pages_by_key,
            scan_id=scan.id,
            real_url=real_url,
            norm_key=norm_key,
            depth=depth,
            status="queued",
            links_json=[],
        )
        if depth > max_depth:
            depth_limit_hit = True
            return

        queue.append((real_url, norm_key, depth))

    start_time = time.monotonic()
    deadline = start_time + max(0.001, float(total_timeout_s))

    async def _notify_live_update() -> None:
        if on_live_update is None:
            return
        try:
            await on_live_update()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Live progress update callback failed for scan=%s", scan.id)

    owns_session = browser_session is None
    session = (
        browser_session
        if browser_session is not None
        else BrowserSession(
            allowed_hosts=allowed_hosts,
            allowed_port=resolved_port,
            resolver=resolver,
        )
    )

    async def _visit_cancellable(
        url: str,
        *,
        page_timeout_ms_arg: int,
        settle_time_ms_arg: int,
        collector_arg: PageRequestCollector,
    ):
        # Before starting each visit, check cancel_event so a cancel arriving between
        # the between-page check and visit startup is never missed.
        if cancel_event is not None and cancel_event.is_set():
            return None

        if cancel_event is None:
            return await session.visit(
                url,
                page_timeout_ms=page_timeout_ms_arg,
                settle_time_ms=settle_time_ms_arg,
                collector=collector_arg,
            )

        visit_task = asyncio.create_task(
            session.visit(
                url,
                page_timeout_ms=page_timeout_ms_arg,
                settle_time_ms=settle_time_ms_arg,
                collector=collector_arg,
            )
        )
        # During a visit, ONLY cancel_event is watched (never poll should_cancel()).
        watch_task = asyncio.create_task(cancel_event.wait())
        try:
            done, _ = await asyncio.wait(
                {visit_task, watch_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if watch_task in done and not visit_task.done():
                visit_task.cancel()
                try:
                    await visit_task
                except asyncio.CancelledError:
                    pass
                return None
            return await visit_task
        finally:
            if not watch_task.done():
                watch_task.cancel()
                try:
                    await watch_task
                except asyncio.CancelledError:
                    pass

    async def _robots_allows(url: str, *, timeout_ms: int) -> bool:
        """Check cached robots.txt rules for ``url`` and emit a visible warning if disallowed."""
        if not check_robots:
            return True
        try:
            parsed = urlsplit(url)
        except ValueError:
            return True
        origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        if not origin or origin == "://":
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
                    warning = (
                        f"robots.txt check failed for {redact_url(origin)}/; "
                        "continuing without robots restrictions."
                    )
                    if warning not in robots_warnings:
                        robots_warnings.add(warning)
                        _append_warning(scan, warning)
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
        warning = f"robots.txt disallowed {redact_url(url)}; page skipped."
        if warning not in robots_warnings:
            robots_warnings.add(warning)
            _append_warning(scan, warning)
        return False

    async def _wait_for_host_throttle(url: str) -> str | None:
        """Sleep until the per-host delay has elapsed; return a stop reason if interrupted."""
        if per_host_delay_s <= 0:
            return None
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            host = ""
        if not host:
            return None
        last = last_visit_by_host.get(host)
        if last is None:
            return None
        wait_s = per_host_delay_s - (time.monotonic() - last)
        if wait_s <= 0:
            return None
        remaining_s = deadline - time.monotonic()
        if remaining_s <= 0:
            return "timeout"
        # Do not spend a tight remaining scan budget on an artificial throttle delay.
        if remaining_s <= max(0.5, per_host_delay_s * 2):
            return None
        sleep_s = min(wait_s, remaining_s)
        if cancel_event is not None:
            try:
                await asyncio.wait_for(cancel_event.wait(), timeout=sleep_s)
                return "cancelled"
            except asyncio.TimeoutError:
                pass
        else:
            await asyncio.sleep(sleep_s)
        if time.monotonic() >= deadline:
            return "timeout"
        return None

    completed_loop = False
    try:
        if cancel_event is not None and cancel_event.is_set():
            stop_reason = "cancelled"
        else:
            if owns_session:
                await session.start()
            browser_version = getattr(session, "browser_version", None)
            scan.environment_json = build_environment_metadata(browser_version)
            db.commit()

            await _enqueue_candidate(scan.start_url, 0)
            db.commit()
            await _notify_live_update()

            while queue:
                # Between pages, should_cancel() is the only cancellation check.
                if should_cancel is not None and should_cancel():
                    stop_reason = "cancelled"
                    break

                if visited_count >= max_pages:
                    stop_reason = "max_pages"
                    break

                remaining_s = deadline - time.monotonic()
                if remaining_s <= 0:
                    stop_reason = "timeout"
                    break

                real_url, norm_key, depth = queue.popleft()

                # Deduplicate again when popping (e.g. if a redirect landed on this URL earlier).
                if norm_key in popped_keys or norm_key in visited_final_keys:
                    existing = pages_by_key.get(norm_key)
                    if existing is not None and existing.status == "queued":
                        db.delete(existing)
                        pages_by_key.pop(norm_key, None)
                        db.commit()
                    continue
                popped_keys.add(norm_key)

                if not in_scope(real_url, scan):
                    _upsert_page(
                        db,
                        pages_by_key,
                        scan_id=scan.id,
                        real_url=real_url,
                        norm_key=norm_key,
                        depth=depth,
                        status="skipped",
                        links_json=[],
                    )
                    skipped_count += 1
                    db.commit()
                    await _notify_live_update()
                    continue

                safe_before = await url_policy.is_safe_url(
                    real_url,
                    allow_localhost=allow_localhost,
                    allowed_hosts=allowed_hosts,
                    allowed_port=resolved_port,
                    resolver=resolver,
                )
                if not safe_before:
                    _upsert_page(
                        db,
                        pages_by_key,
                        scan_id=scan.id,
                        real_url=real_url,
                        norm_key=norm_key,
                        depth=depth,
                        status="skipped",
                        links_json=[],
                    )
                    skipped_count += 1
                    db.commit()
                    await _notify_live_update()
                    continue

                remaining_ms = max(1, int((deadline - time.monotonic()) * 1000))
                if not await _robots_allows(real_url, timeout_ms=min(page_timeout_ms, remaining_ms)):
                    _upsert_page(
                        db,
                        pages_by_key,
                        scan_id=scan.id,
                        real_url=real_url,
                        norm_key=norm_key,
                        depth=depth,
                        status="skipped",
                        links_json=[],
                    )
                    skipped_count += 1
                    db.commit()
                    await _notify_live_update()
                    continue

                throttle_stop = await _wait_for_host_throttle(real_url)
                if throttle_stop is not None:
                    stop_reason = throttle_stop
                    break
                host = (urlsplit(real_url).hostname or "").lower()
                last_visit_by_host[host] = time.monotonic()

                current_page = _upsert_page(
                    db,
                    pages_by_key,
                    scan_id=scan.id,
                    real_url=real_url,
                    norm_key=norm_key,
                    depth=depth,
                    status=pages_by_key[norm_key].status if norm_key in pages_by_key else "queued",
                    links_json=pages_by_key[norm_key].links_json if norm_key in pages_by_key else [],
                    dom_markers=(
                        pages_by_key[norm_key].dom_markers_json
                        if norm_key in pages_by_key
                        else None
                    ),
                )
                if current_page.id is None:
                    db.flush()

                collector = PageRequestCollector(
                    db=db,
                    scan_id=scan.id,
                    page_id=current_page.id,
                    proxy=session.proxy,
                    max_requests_per_page=max_requests_per_page,
                    batch_size=request_batch_size,
                )

                remaining_ms = max(1, int((deadline - time.monotonic()) * 1000))
                effective_timeout_ms = min(page_timeout_ms, remaining_ms)
                effective_settle_ms = min(settle_time_ms, max(0, remaining_ms - 50))

                try:
                    visit_result = await _visit_cancellable(
                        real_url,
                        page_timeout_ms_arg=effective_timeout_ms,
                        settle_time_ms_arg=effective_settle_ms,
                        collector_arg=collector,
                    )
                except Exception:
                    for warning in collector.build_warnings(redact_url(real_url)):
                        _append_warning(scan, warning)
                    _upsert_page(
                        db,
                        pages_by_key,
                        scan_id=scan.id,
                        real_url=real_url,
                        norm_key=norm_key,
                        depth=depth,
                        status="failed",
                        links_json=[],
                    )
                    failed_count += 1
                    db.commit()
                    await _notify_live_update()
                    if time.monotonic() >= deadline:
                        timed_out_by_scan_budget = True
                    continue

                for warning in collector.build_warnings(redact_url(real_url)):
                    _append_warning(scan, warning)

                if visit_result is None:
                    db.commit()
                    stop_reason = "cancelled"
                    break

                if visit_result.blocked:
                    _upsert_page(
                        db,
                        pages_by_key,
                        scan_id=scan.id,
                        real_url=real_url,
                        norm_key=norm_key,
                        depth=depth,
                        status="skipped",
                        links_json=[],
                    )
                    skipped_count += 1
                    db.commit()
                    await _notify_live_update()
                    continue

                if visit_result.navigation_error is not None or visit_result.final_url is None:
                    _upsert_page(
                        db,
                        pages_by_key,
                        scan_id=scan.id,
                        real_url=real_url,
                        norm_key=norm_key,
                        depth=depth,
                        status="failed",
                        links_json=[],
                    )
                    failed_count += 1
                    db.commit()
                    await _notify_live_update()
                    if time.monotonic() >= deadline:
                        timed_out_by_scan_budget = True
                    continue

                final_url = visit_result.final_url
                try:
                    final_key = normalize(final_url)
                except ValueError:
                    _upsert_page(
                        db,
                        pages_by_key,
                        scan_id=scan.id,
                        real_url=real_url,
                        norm_key=norm_key,
                        depth=depth,
                        status="skipped",
                        links_json=[],
                    )
                    skipped_count += 1
                    db.commit()
                    await _notify_live_update()
                    continue

                # Re-validate the final post-redirect URL against scope, safety policy, and dedupe.
                final_in_scope = in_scope(final_url, scan)
                final_safe = False
                if final_in_scope:
                    final_safe = await url_policy.is_safe_url(
                        final_url,
                        allow_localhost=allow_localhost,
                        allowed_hosts=allowed_hosts,
                        allowed_port=resolved_port,
                        resolver=resolver,
                    )

                if not final_in_scope or not final_safe:
                    _upsert_page(
                        db,
                        pages_by_key,
                        scan_id=scan.id,
                        real_url=real_url,
                        norm_key=norm_key,
                        depth=depth,
                        status="skipped",
                        links_json=[],
                    )
                    skipped_count += 1
                    db.commit()
                    await _notify_live_update()
                    continue

                if not await _robots_allows(final_url, timeout_ms=page_timeout_ms):
                    _upsert_page(
                        db,
                        pages_by_key,
                        scan_id=scan.id,
                        real_url=real_url,
                        norm_key=norm_key,
                        depth=depth,
                        status="skipped",
                        title=visit_result.title,
                        links_json=list(visit_result.links),
                        dom_markers=dict(visit_result.dom_markers),
                    )
                    skipped_count += 1
                    db.commit()
                    await _notify_live_update()
                    continue

                if final_key in visited_final_keys:
                    _upsert_page(
                        db,
                        pages_by_key,
                        scan_id=scan.id,
                        real_url=real_url,
                        norm_key=norm_key,
                        depth=depth,
                        status="skipped",
                        title=visit_result.title,
                        links_json=list(visit_result.links),
                        dom_markers=dict(visit_result.dom_markers),
                    )
                    skipped_count += 1
                    db.commit()
                    await _notify_live_update()
                    continue

                visited_final_keys.add(final_key)
                seen.add(final_key)
                distinct_final_urls.append(redact_url(final_url))

                # If the redirect target was separately queued and not yet visited, remove its
                # redundant queued row so it is never fetched a second time.
                if final_key != norm_key:
                    redundant_queued = pages_by_key.get(final_key)
                    if redundant_queued is not None and redundant_queued.status == "queued":
                        db.delete(redundant_queued)
                        pages_by_key.pop(final_key, None)

                _upsert_page(
                    db,
                    pages_by_key,
                    scan_id=scan.id,
                    real_url=real_url,
                    norm_key=norm_key,
                    depth=depth,
                    status="visited",
                    title=visit_result.title,
                    visited_at=datetime.now(timezone.utc),
                    links_json=list(visit_result.links),
                    dom_markers=dict(visit_result.dom_markers),
                )
                visited_count += 1

                for child_real_url in visit_result.navigation_links:
                    await _enqueue_candidate(child_real_url, depth + 1)

                db.commit()
                await _notify_live_update()

        completed_loop = True
    finally:
        if owns_session:
            await session.close()

    if completed_loop:
        queued_count = sum(1 for p in pages_by_key.values() if p.status == "queued")

        if stop_reason is None and timed_out_by_scan_budget:
            stop_reason = "timeout"

        if stop_reason == "cancelled":
            scan.status = "cancelled"
            _append_warning(
                scan,
                f"Crawl stopped early because cancellation was requested; "
                f"{queued_count} discovered page(s) left unvisited.",
            )
        elif stop_reason == "timeout":
            scan.status = "completed"
            _append_warning(
                scan,
                f"Crawl stopped early because total scan timeout ({total_timeout_s}s) was reached; "
                f"{queued_count} discovered page(s) left unvisited.",
            )
        elif stop_reason == "max_pages":
            scan.status = "completed"
            _append_warning(
                scan,
                f"Crawl stopped early because max_pages ({max_pages}) was reached; "
                f"{queued_count} discovered page(s) left unvisited.",
            )
        elif depth_limit_hit and queued_count > 0:
            stop_reason = "max_depth"
            scan.status = "completed"
            _append_warning(
                scan,
                f"Crawl stopped early because max_depth ({max_depth}) was reached; "
                f"{queued_count} discovered page(s) left unvisited.",
            )
        else:
            scan.status = "completed"

        # Build derived domains BEFORE the final status is committed, so anyone
        # observing a terminal scan also sees its domain rows. Domain build
        # failures/timeouts become warnings and never raise here.
        for warning in await domain_build_warnings(db.get_bind(), scan.id):
            _append_warning(scan, warning)

        # Build the derived graph AFTER domains and BEFORE the final status is
        # committed; graph failures/timeouts become warnings and never raise.
        for warning in await graph_build_warnings(db.get_bind(), scan.id):
            _append_warning(scan, warning)

        # Build derived intelligence AFTER graph and BEFORE the final status is
        # committed; failures/timeouts become warnings and never raise.
        for warning in await intelligence_build_warnings(db.get_bind(), scan.id):
            _append_warning(scan, warning)

        scan.finished_at = datetime.now(timezone.utc)
        db.commit()

    return CrawlResult(
        scan_id=scan.id,
        status=scan.status,
        pages_visited=visited_count,
        pages_skipped=skipped_count,
        pages_failed=failed_count,
        pages_queued=sum(1 for p in pages_by_key.values() if p.status == "queued"),
        distinct_final_urls=tuple(distinct_final_urls),
        warnings=tuple(scan.warnings_json or ()),
        stop_reason=stop_reason,
    )
