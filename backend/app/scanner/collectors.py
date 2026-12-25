"""Per-page Playwright network request collector and batched SQLite persister (Phase 3 Part 3).

Design invariants:
- Event handlers (``request``, ``response``, ``requestfinished``, ``requestfailed``,
  ``popup``) are strictly synchronous, never ``await``, and never touch SQLite.
- Events are keyed by Playwright ``Request`` object identity (``id(req)`` while holding
  a strong reference to ``req``), never by URL, so duplicate/concurrent URLs and
  multi-hop redirect chains never collide or merge.
- No cookies, ``Authorization`` headers, arbitrary request/response headers, form
  bodies, or response bodies are ever stored. On proxy error status codes,
  ``x-proxy-block-reason`` is read to correlate proxy refusals against
  ``EgressProxy.decisions``. Genuine response headers are filtered in memory through
  the small ``safe_observations.SAFE_RESPONSE_HEADER_NAMES`` allowlist before storage;
  all other response headers (including ``Set-Cookie``, ``Cookie``, and
  ``Authorization``) are dropped.
- Blocked requests (proxy refusals, ``CONNECT`` tunnel refusals, and route-guard aborts)
  always store ``status_code=None``, ``blocked=True``, ``failed=False``, and only a fixed
  block reason code in ``failure_text``.
- Unfinished requests at the end of a page visit store ``duration_ms=None``,
  ``failed=False``, and ``failure_text="UNFINISHED:<reason>"``; ``failed=True`` is
  reserved for network/browser-reported or upstream connection failures.
- Database persistence uses bulk inserts (parents before children for redirect chains),
  commits in batches and in ``finally``, and never raises or blocks browser cleanup.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import logging
import time
from urllib.parse import urlsplit

from playwright.async_api import Error as PlaywrightError, Page, Request, Response
from sqlalchemy import insert
from sqlalchemy.orm import Session

from app.analysis.normalize import redact_url
from app.config import (
    DEFAULT_REQUEST_BATCH_SIZE,
    MAX_REQUESTS_PER_PAGE,
    MAX_STORED_URL_LENGTH,
    REQUEST_SIZES_PER_CALL_TIMEOUT_S,
    REQUEST_SIZES_TOTAL_TIMEOUT_S,
)
from app.models import RequestRecord
from app.scanner.egress_proxy import BlockReason, EgressProxy, ProxyDecision
from app.scanner.safe_observations import extract_safe_response_headers

logger = logging.getLogger(__name__)

_SCHEME_ONLY_PREFIXES = ("data:", "blob:", "about:")
_PROXY_ERROR_STATUSES = frozenset({400, 403, 413, 431, 502, 503})
_BLOCK_REASON_VALUES = frozenset(reason.value for reason in BlockReason)
_UPSTREAM_ERROR_REASONS = frozenset(
    {
        BlockReason.UPSTREAM_CONNECT_FAILED.value,
        BlockReason.UPSTREAM_BAD_RESPONSE.value,
    }
)
ROUTE_GUARD_BLOCKED_CODE = "ROUTE_GUARD_BLOCKED"


def sanitize_request_url(raw_url: str, *, max_length: int = MAX_STORED_URL_LENGTH) -> str:
    """Redact sensitive query params and cap length; store scheme-only for data/blob/about."""
    if not isinstance(raw_url, str):
        return ""
    stripped = raw_url.strip()
    lowered = stripped.lower()
    for prefix in _SCHEME_ONLY_PREFIXES:
        if lowered.startswith(prefix):
            return prefix

    redacted = redact_url(stripped)
    if len(redacted) > max_length:
        return redacted[:max_length]
    return redacted


def _extract_host_port(url: str) -> tuple[str, int] | None:
    """Return canonical lowercase (host, effective_port) for http(s)/ws(s) URLs, or None."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https", "ws", "wss"}:
        return None
    if not parsed.hostname:
        return None
    host = parsed.hostname.lower().rstrip(".")
    try:
        ip_obj = ipaddress.ip_address(host)
        host = ip_obj.compressed
    except ValueError:
        pass
    try:
        explicit_port = parsed.port
    except ValueError:
        return None
    default_port = 443 if scheme in {"https", "wss"} else 80
    return host, (explicit_port if explicit_port is not None else default_port)


def _extract_size_bytes(sizes: object) -> int | None:
    """Compute transferred size from Playwright's Request.sizes() dict without body reads."""
    if not isinstance(sizes, dict):
        return None
    body_size = sizes.get("responseBodySize")
    headers_size = sizes.get("responseHeadersSize")
    if isinstance(body_size, int) and body_size >= 0:
        if isinstance(headers_size, int) and headers_size >= 0:
            return body_size + headers_size
        return body_size
    return None


@dataclass
class _CapturedRequest:
    """In-memory mutable request record keyed by Playwright Request object identity."""

    req_ref: Request | None
    url: str
    method: str
    resource_type: str
    started_ms: float
    start_mono: float
    parent: "_CapturedRequest | None" = None
    status_code: int | None = None
    duration_ms: float | None = None
    size_bytes: int | None = None
    failed: bool = False
    failure_text: str | None = None
    blocked: bool = False
    finished: bool = False
    ended: bool = False
    size_attempted: bool = False
    db_id: int | None = None
    flushed: bool = False
    safe_headers: dict[str, list[str]] = field(default_factory=dict)

    def is_ready_for_mid_batch(self) -> bool:
        """Return True once the request has reached a terminal state and is not yet flushed."""
        return self.ended and not self.flushed

    def to_insert_dict(self, *, scan_id: str, page_id: int) -> dict[str, object]:
        return {
            "scan_id": scan_id,
            "page_id": page_id,
            "url": self.url,
            "method": self.method,
            "resource_type": self.resource_type,
            "status_code": self.status_code,
            "started_ms": self.started_ms,
            "duration_ms": self.duration_ms,
            "size_bytes": self.size_bytes,
            "failed": self.failed,
            "failure_text": self.failure_text,
            "blocked": self.blocked,
            "redirected_from_id": self.parent.db_id if self.parent is not None else None,
            "safe_headers_json": dict(self.safe_headers),
        }


@dataclass(frozen=True)
class CapturedRequestRecord:
    """Immutable in-memory request observation (used by isolated replay, no persistence)."""

    url: str
    method: str
    resource_type: str
    status_code: int | None
    failed: bool
    failure_text: str | None
    blocked: bool


class PageRequestCollector:
    """Collects network requests for a single Playwright Page visit and flushes to SQLite.

    Set ``persist=False`` for transient observation collection (isolated replay):
    records are still captured with the same event/proxy-correlation semantics but
    are never written to SQLite.
    """

    def __init__(
        self,
        *,
        db: Session | None = None,
        scan_id: str = "",
        page_id: int | None = None,
        persist: bool = True,
        proxy: EgressProxy | None = None,
        max_requests_per_page: int = MAX_REQUESTS_PER_PAGE,
        batch_size: int = DEFAULT_REQUEST_BATCH_SIZE,
    ) -> None:
        if persist and (db is None or page_id is None):
            raise ValueError("PageRequestCollector persistence requires db and page_id.")
        self._persist = persist
        self._db = db
        self.scan_id = scan_id
        self.page_id = page_id if page_id is not None else 0
        self._proxy = proxy
        self._max_requests = max(1, int(max_requests_per_page))
        self._batch_size = max(1, int(batch_size))

        self._page_t0_mono = time.monotonic()
        self._visit_start_utc = datetime.now(timezone.utc)

        self._records_by_req_id: dict[int, _CapturedRequest] = {}
        self._ordered_records: list[_CapturedRequest] = []
        self._route_blocked_reasons: dict[int, str] = {}
        self._matched_decision_ids: set[int] = set()

        self._page: Page | None = None
        self._closed: bool = False
        self._popups: list[Page] = []
        self._popup_close_tasks: list[asyncio.Task[None]] = []

        self.batch_event = asyncio.Event()
        self.dropped_requests: int = 0
        self.popup_count: int = 0
        self.flush_errors: int = 0
        self._last_flush_error: str | None = None

    @property
    def is_closed(self) -> bool:
        return self._closed

    @property
    def captured_count(self) -> int:
        return len(self._ordered_records)

    @property
    def pending_settled_count(self) -> int:
        return sum(1 for rec in self._ordered_records if rec.is_ready_for_mid_batch())

    def snapshot_records(self) -> tuple[CapturedRequestRecord, ...]:
        """Return captured observations in request-event order (no persistence required)."""
        return tuple(
            CapturedRequestRecord(
                url=rec.url,
                method=rec.method,
                resource_type=rec.resource_type,
                status_code=rec.status_code,
                failed=rec.failed,
                failure_text=rec.failure_text,
                blocked=rec.blocked,
            )
            for rec in self._ordered_records
        )

    def attach(self, page: Page) -> None:
        """Attach synchronous Playwright listeners to a single fresh Page."""
        if self._closed:
            return
        self._page = page
        self._page_t0_mono = time.monotonic()
        self._visit_start_utc = datetime.now(timezone.utc)
        page.on("request", self._on_request)
        page.on("response", self._on_response)
        page.on("requestfinished", self._on_requestfinished)
        page.on("requestfailed", self._on_requestfailed)
        page.on("popup", self._on_popup)

    def _detach_listeners(self) -> None:
        page = self._page
        if page is None:
            return
        for event_name, handler in (
            ("request", self._on_request),
            ("response", self._on_response),
            ("requestfinished", self._on_requestfinished),
            ("requestfailed", self._on_requestfailed),
            ("popup", self._on_popup),
        ):
            try:
                page.remove_listener(event_name, handler)
            except Exception:
                pass

    def _notify_batch_if_ready(self) -> None:
        if self.pending_settled_count >= self._batch_size:
            self.batch_event.set()

    def _ensure_record(self, req: Request) -> _CapturedRequest | None:
        req_key = id(req)
        existing = self._records_by_req_id.get(req_key)
        if existing is not None:
            return existing

        if len(self._ordered_records) >= self._max_requests:
            self.dropped_requests += 1
            return None

        now = time.monotonic()
        started_ms = max(0.0, (now - self._page_t0_mono) * 1000.0)

        parent_rec: _CapturedRequest | None = None
        try:
            parent_req = req.redirected_from
        except PlaywrightError:
            parent_req = None
        if parent_req is not None:
            parent_rec = self._records_by_req_id.get(id(parent_req))

        method = (req.method or "GET").upper()[:16]
        resource_type = (req.resource_type or "other")[:64]
        safe_url = sanitize_request_url(req.url)

        rec = _CapturedRequest(
            req_ref=req,
            url=safe_url,
            method=method,
            resource_type=resource_type,
            started_ms=started_ms,
            start_mono=now,
            parent=parent_rec,
        )

        pending_route_reason = self._route_blocked_reasons.pop(req_key, None)
        if pending_route_reason is not None:
            rec.blocked = True
            rec.failed = False
            rec.status_code = None
            rec.failure_text = pending_route_reason

        self._records_by_req_id[req_key] = rec
        self._ordered_records.append(rec)
        return rec

    def _match_proxy_decision(
        self,
        url: str,
        *,
        expected_reason: str | None = None,
        method_filter: str | None = None,
    ) -> ProxyDecision | None:
        if self._proxy is None:
            return None
        host_port = _extract_host_port(url)
        host, port = host_port if host_port is not None else ("", None)
        decisions = self._proxy.decisions

        # Search newest-first within this page visit window; prefer unmatched decisions first.
        fallback: ProxyDecision | None = None
        for dec in reversed(decisions):
            if dec.timestamp < self._visit_start_utc:
                break
            if dec.allowed:
                continue
            if method_filter is not None and dec.method != method_filter:
                continue
            if expected_reason is not None and dec.reason != expected_reason:
                continue

            host_matches = dec.host == host or (expected_reason is not None and dec.host == "")
            port_matches = dec.port == port or (expected_reason is not None and dec.port is None)
            if not (host_matches and port_matches):
                continue

            dec_id = id(dec)
            if dec_id not in self._matched_decision_ids:
                self._matched_decision_ids.add(dec_id)
                return dec
            if fallback is None:
                fallback = dec
        return fallback

    def mark_route_blocked(self, req: Request, reason_code: str) -> None:
        """Called synchronously by BrowserSession._route_guard before aborting a request."""
        if self._closed:
            return
        req_key = id(req)
        rec = self._records_by_req_id.get(req_key)
        if rec is None:
            self._route_blocked_reasons[req_key] = reason_code
            rec = self._ensure_record(req)
            if rec is None:
                self._route_blocked_reasons.pop(req_key, None)
                return
        rec.blocked = True
        rec.failed = False
        rec.status_code = None
        rec.failure_text = reason_code

    def _on_request(self, req: Request) -> None:
        if self._closed:
            return
        if id(req) in self._records_by_req_id:
            return
        self._ensure_record(req)

    def _on_response(self, resp: Response) -> None:
        if self._closed:
            return
        req = resp.request
        rec = self._records_by_req_id.get(id(req))
        if rec is None:
            rec = self._ensure_record(req)
            if rec is None:
                return

        if rec.blocked or rec.failed:
            return

        try:
            raw_headers = resp.headers
        except Exception:
            raw_headers = {}

        status = resp.status
        if status in _PROXY_ERROR_STATUSES:
            proxy_reason: str | None = None
            if isinstance(raw_headers, Mapping):
                for header_name, header_value in raw_headers.items():
                    if (
                        isinstance(header_name, str)
                        and header_name.lower() == "x-proxy-block-reason"
                        and isinstance(header_value, str)
                    ):
                        proxy_reason = header_value
                        break
            if proxy_reason in _BLOCK_REASON_VALUES:
                matched = self._match_proxy_decision(req.url, expected_reason=proxy_reason)
                if matched is not None:
                    if proxy_reason in _UPSTREAM_ERROR_REASONS:
                        rec.blocked = False
                        rec.failed = True
                        rec.status_code = None
                        rec.failure_text = proxy_reason
                    else:
                        rec.blocked = True
                        rec.failed = False
                        rec.status_code = None
                        rec.failure_text = proxy_reason
                    return

        rec.status_code = status
        try:
            rec.safe_headers = extract_safe_response_headers(raw_headers)
        except Exception:
            rec.safe_headers = {}

    def _on_requestfinished(self, req: Request) -> None:
        if self._closed:
            return
        rec = self._records_by_req_id.get(id(req))
        if rec is None:
            return

        now = time.monotonic()
        if not rec.ended:
            rec.duration_ms = max(0.0, (now - rec.start_mono) * 1000.0)
        rec.finished = True
        rec.ended = True
        self._notify_batch_if_ready()

    def _on_requestfailed(self, req: Request) -> None:
        if self._closed:
            return
        rec = self._records_by_req_id.get(id(req))
        if rec is None:
            rec = self._ensure_record(req)
            if rec is None:
                return

        now = time.monotonic()
        if rec.duration_ms is None:
            rec.duration_ms = max(0.0, (now - rec.start_mono) * 1000.0)
        rec.ended = True

        if rec.blocked:
            rec.failed = False
            rec.status_code = None
            self._notify_batch_if_ready()
            return

        if rec.finished:
            # Post-finish failure event should not overwrite an already completed request.
            self._notify_batch_if_ready()
            return

        if rec.status_code is not None:
            # A real HTTP response was already observed; a later browser abort
            # (e.g. net::ERR_ABORTED for a 404 script) must not erase that status.
            self._notify_batch_if_ready()
            return

        matched_decision = self._match_proxy_decision(req.url, method_filter="CONNECT")
        if matched_decision is None:
            # Plain HTTP proxy refusals can surface as requestfailed without a
            # response event (e.g. a cross-origin fetch whose CORS check fails).
            matched_decision = self._match_proxy_decision(req.url)
        if matched_decision is not None:
            if matched_decision.reason in _UPSTREAM_ERROR_REASONS:
                rec.blocked = False
                rec.failed = True
                rec.status_code = None
                rec.failure_text = matched_decision.reason
            else:
                rec.blocked = True
                rec.failed = False
                rec.status_code = None
                rec.failure_text = matched_decision.reason
            self._notify_batch_if_ready()
            return

        failure = req.failure
        if failure == "net::ERR_BLOCKED_BY_CLIENT":
            rec.blocked = True
            rec.failed = False
            rec.status_code = None
            rec.failure_text = ROUTE_GUARD_BLOCKED_CODE
        else:
            rec.blocked = False
            rec.failed = True
            rec.status_code = None
            rec.failure_text = str(failure) if failure else "REQUEST_FAILED"

        self._notify_batch_if_ready()

    def _on_popup(self, popup: Page) -> None:
        if self._closed:
            return
        self.popup_count += 1
        self._popups.append(popup)
        try:
            task = asyncio.create_task(self._close_popup_safely(popup))
            self._popup_close_tasks.append(task)
        except RuntimeError:
            pass

    @staticmethod
    async def _close_popup_safely(popup: Page) -> None:
        try:
            if not popup.is_closed():
                await popup.close()
        except Exception:
            pass

    async def close_popups(self) -> None:
        """Await any pending popup-close tasks and ensure all tracked popups are closed."""
        tasks = list(self._popup_close_tasks)
        self._popup_close_tasks.clear()
        if tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*tasks, return_exceptions=True),
                    timeout=1.0,
                )
            except Exception:
                for task in tasks:
                    if not task.done():
                        task.cancel()
        for popup in self._popups:
            await self._close_popup_safely(popup)
        self._popups.clear()

    def close(self, *, unfinished_reason: str = "page_ended") -> None:
        """Freeze captured state, mark unfinished requests, and detach page listeners."""
        if self._closed:
            return
        self._closed = True
        self._detach_listeners()
        for rec in self._ordered_records:
            if not rec.ended:
                if not rec.blocked and not rec.failed and not rec.finished:
                    rec.failed = False
                    rec.duration_ms = None
                    rec.failure_text = f"UNFINISHED:{unfinished_reason}"
                rec.ended = True
            rec.req_ref = None if rec.flushed or rec.blocked or rec.failed or not rec.finished else rec.req_ref

    async def _populate_sizes(
        self,
        records: list[_CapturedRequest],
        *,
        per_call_timeout_s: float = REQUEST_SIZES_PER_CALL_TIMEOUT_S,
        total_timeout_s: float = REQUEST_SIZES_TOTAL_TIMEOUT_S,
    ) -> None:
        """Fetch Request.sizes() only during finalization with strict per-call and total bounds."""
        deadline = time.monotonic() + max(0.0, total_timeout_s)
        for rec in records:
            if (
                rec.size_attempted
                or not rec.finished
                or rec.blocked
                or rec.failed
                or rec.req_ref is None
            ):
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            rec.size_attempted = True
            try:
                sizes = await asyncio.wait_for(
                    rec.req_ref.sizes(),
                    timeout=min(per_call_timeout_s, remaining),
                )
                rec.size_bytes = _extract_size_bytes(sizes)
            except asyncio.CancelledError:
                raise
            except Exception:
                rec.size_bytes = None
            finally:
                rec.req_ref = None

    def _bulk_insert_records(self, records: list[_CapturedRequest]) -> None:
        """Bulk-insert records in topological waves (parents before children) inside one tx."""
        if not records:
            return
        if not self._persist:
            for rec in records:
                rec.flushed = True
                rec.req_ref = None
            return

        pending = list(records)
        inserted_in_tx: list[_CapturedRequest] = []
        try:
            while pending:
                wave = [
                    rec for rec in pending if rec.parent is None or rec.parent.db_id is not None
                ]
                if not wave:
                    # Defensive guard against unexpected cycles or dropped parents:
                    # detach remaining parent links so rows still flush safely.
                    for rec in pending:
                        rec.parent = None
                    wave = list(pending)

                payload = [
                    rec.to_insert_dict(scan_id=self.scan_id, page_id=self.page_id) for rec in wave
                ]
                inserted_ids = list(
                    self._db.scalars(insert(RequestRecord).returning(RequestRecord.id), payload).all()
                )
                if len(inserted_ids) != len(wave):
                    raise RuntimeError(
                        f"Bulk insert returned {len(inserted_ids)} ids for {len(wave)} rows."
                    )

                wave_ids = {id(rec) for rec in wave}
                for rec, row_id in zip(wave, inserted_ids):
                    rec.db_id = row_id
                    inserted_in_tx.append(rec)
                pending = [rec for rec in pending if id(rec) not in wave_ids]

            self._db.commit()
        except Exception as exc:
            for rec in inserted_in_tx:
                rec.db_id = None
            try:
                self._db.rollback()
            except Exception:
                pass
            self.flush_errors += 1
            self._last_flush_error = f"{type(exc).__name__}: {exc}"
            logger.exception(
                "Failed to flush %d request record(s) for scan=%s page=%s",
                len(records),
                self.scan_id,
                self.page_id,
            )
            return

        for rec in inserted_in_tx:
            rec.flushed = True
            rec.req_ref = None

    async def flush_ready_batches(self) -> None:
        """Finalize sizes and bulk-insert ready batches when >= batch_size settled rows exist."""
        self.batch_event.clear()
        while True:
            ready = [rec for rec in self._ordered_records if rec.is_ready_for_mid_batch()]
            if len(ready) < self._batch_size:
                break
            batch = ready[: self._batch_size]
            await self._populate_sizes(batch)
            self._bulk_insert_records(batch)
            if self.flush_errors > 0 and not batch[0].flushed:
                # Avoid spinning on repeated flush errors mid-page; remaining rows retry at finalize.
                break

    async def finalize(self, *, unfinished_reason: str = "page_ended") -> None:
        """Close collector, populate sizes (bounded), and bulk-insert all remaining records."""
        self.close(unfinished_reason=unfinished_reason)
        remaining = [rec for rec in self._ordered_records if not rec.flushed]
        if remaining:
            await self._populate_sizes(remaining)
            for idx in range(0, len(remaining), self._batch_size):
                self._bulk_insert_records(remaining[idx : idx + self._batch_size])

    def flush_remaining_sync(self) -> None:
        """Synchronously bulk-insert any unflushed records (safe in finally / on cancel)."""
        if not self._closed:
            self.close(unfinished_reason="cancelled")
        for rec in self._ordered_records:
            rec.req_ref = None
        remaining = [rec for rec in self._ordered_records if not rec.flushed]
        for idx in range(0, len(remaining), self._batch_size):
            self._bulk_insert_records(remaining[idx : idx + self._batch_size])

    def build_warnings(self, page_url_redacted: str) -> list[str]:
        """Return at most one summary warning per condition for this page visit."""
        warnings: list[str] = []
        if self.dropped_requests > 0:
            warnings.append(
                f"Page {page_url_redacted} exceeded MAX_REQUESTS_PER_PAGE ({self._max_requests}); "
                f"{self.dropped_requests} additional request(s) were not recorded."
            )
        if self.popup_count > 0:
            warnings.append(
                f"Page {page_url_redacted} opened {self.popup_count} popup(s) which were closed; "
                f"requests inside popups were not recorded."
            )
        if self.flush_errors > 0:
            warnings.append(
                f"Page {page_url_redacted} encountered {self.flush_errors} database flush error(s) "
                f"({self._last_flush_error or 'unknown error'}); some request records may be missing."
            )
        return warnings
