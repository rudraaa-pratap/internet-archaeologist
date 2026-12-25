"""Scan creation, status, background execution, startup recovery, and cancellation endpoints."""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import AsyncIterator, Awaitable, Callable, Generator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, FastAPI, Query, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy import case, delete, func, select, text
from sqlalchemy.orm import Session

from app.analysis.domains import domain_build_warnings
from app.analysis.graph_builder import graph_build_warnings
from app.analysis.intelligence.builder import intelligence_build_warnings
from app.analysis.normalize import redact_url
from app.config import (
    MAX_CONCURRENT_SCANS,
    PUBLIC_TARGETS_SCAN_WARNING,
    RETENTION_DAYS,
    SSE_HEARTBEAT_INTERVAL_S,
    is_public_targets_enabled,
)
from app.db import SessionLocal, get_db
from app.live_events import (
    EVENT_BATCH_TYPE,
    TERMINAL_SCAN_STATUSES,
    ScanEventBroker,
    build_scan_event_payload,
    build_scan_status_response,
    publish_scan_update,
)
from app.models import (
    Domain,
    Edge,
    Node,
    Page,
    RequestRecord,
    Scan,
    TechnologyDetectionRecord,
)
from app.scanner.browser import build_environment_metadata, is_fixture_url_allowed
from app.scanner.crawler import CrawlResult, crawl
from app.scanner.url_policy import validate_public_target_url, validate_target_url
from app.schemas import (
    ScanCancelResponse,
    ScanConfigOut,
    ScanCountersOut,
    ScanCreateResponse,
    ScanDeleteResponse,
    ScanHistoryItemOut,
    ScanHistoryResponse,
    ScanRequest,
    ScanStatusResponse,
    clamp_scan_config,
)

router = APIRouter(prefix="/api/scans", tags=["scans"])

NON_FIXTURE_GATE_ERROR = "Non-fixture targets are disabled until the egress proxy is implemented"
INTERRUPTED_BY_RESTART_ERROR = "Interrupted by server restart"


class ApiError(Exception):
    """Structured API error rendered as {'error': {'code', 'message'}}."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        self.status_code = status_code
        self.code = code
        self.message = message
        super().__init__(message)


class ScanCoordinator:
    """In-process coordinator enforcing MAX_CONCURRENT_SCANS and cancellation events."""

    def __init__(
        self,
        *,
        start_scans: bool = True,
        crawl_fn: Callable[..., Awaitable[CrawlResult]] = crawl,
    ) -> None:
        self.lock = threading.RLock()
        self.start_scans = start_scans
        self.crawl_fn = crawl_fn
        self.active_scan_id: str | None = None
        self.active_task: asyncio.Task[None] | None = None
        self.active_replay = False
        self.cancel_events: dict[str, tuple[asyncio.Event, asyncio.AbstractEventLoop]] = {}

    def try_begin_replay(self) -> bool:
        """Reserve the single browser slot for an isolated blast-radius replay."""
        with self.lock:
            if self.active_replay:
                return False
            self.active_replay = True
            return True

    def end_replay(self) -> None:
        with self.lock:
            self.active_replay = False

    def register_cancel_event(self, scan_id: str, loop: asyncio.AbstractEventLoop) -> asyncio.Event:
        with self.lock:
            existing = self.cancel_events.get(scan_id)
            if existing is not None:
                event, _ = existing
                self.cancel_events[scan_id] = (event, loop)
                return event
            event = asyncio.Event()
            self.cancel_events[scan_id] = (event, loop)
            return event

    def get_cancel_event(self, scan_id: str) -> asyncio.Event | None:
        with self.lock:
            entry = self.cancel_events.get(scan_id)
            return entry[0] if entry is not None else None

    def request_cancel(self, scan_id: str) -> None:
        with self.lock:
            entry = self.cancel_events.get(scan_id)
        if entry is not None:
            event, loop = entry
            try:
                loop.call_soon_threadsafe(event.set)
            except RuntimeError:
                pass

    def release(self, scan_id: str) -> None:
        with self.lock:
            if self.active_scan_id == scan_id:
                self.active_scan_id = None
                self.active_task = None
            self.cancel_events.pop(scan_id, None)


@contextmanager
def open_app_db_session(app: FastAPI) -> Generator[Session, None, None]:
    """Open an independent SQLAlchemy Session using the app's configured DB or override."""
    factory = getattr(app.state, "session_factory", None)
    if factory is not None:
        db = factory()
        try:
            yield db
        finally:
            db.close()
        return

    override = app.dependency_overrides.get(get_db)
    if override is not None:
        gen = override()
        db = next(gen)
        try:
            yield db
        finally:
            try:
                next(gen)
            except StopIteration:
                pass
        return

    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _delete_scan_rows(db: Session, scan_id: str) -> None:
    """Delete a scan and all child rows in foreign-key-safe order."""
    db.execute(delete(Edge).where(Edge.scan_id == scan_id))
    db.execute(delete(Node).where(Node.scan_id == scan_id))
    db.execute(
        delete(TechnologyDetectionRecord).where(
            TechnologyDetectionRecord.scan_id == scan_id
        )
    )
    db.execute(delete(RequestRecord).where(RequestRecord.scan_id == scan_id))
    db.execute(delete(Page).where(Page.scan_id == scan_id))
    db.execute(delete(Domain).where(Domain.scan_id == scan_id))
    db.execute(delete(Scan).where(Scan.id == scan_id))


def purge_expired_scans(
    app: FastAPI,
    *,
    now: datetime | None = None,
    retention_days: int = RETENTION_DAYS,
) -> int:
    """Delete scans older than the retention window; returns the number removed."""
    reference_now = _ensure_utc(now) if now is not None else datetime.now(timezone.utc)
    cutoff = reference_now - timedelta(days=retention_days)
    with open_app_db_session(app) as db:
        scans = db.scalars(select(Scan)).all()
        expired_ids: list[str] = []
        for scan in scans:
            timestamp = scan.finished_at or scan.started_at
            if timestamp is None:
                continue
            if _ensure_utc(timestamp) < cutoff:
                expired_ids.append(scan.id)
        for scan_id in expired_ids:
            _delete_scan_rows(db, scan_id)
        if expired_ids:
            db.commit()
            broker = getattr(app.state, "scan_event_broker", None)
            if broker is not None:
                for scan_id in expired_ids:
                    broker.drop(scan_id)
        return len(expired_ids)


def recover_interrupted_scans(app: FastAPI) -> int:
    """Mark any scans left queued/running from a prior process as failed on startup."""
    now = datetime.now(timezone.utc)
    with open_app_db_session(app) as db:
        interrupted = db.scalars(
            select(Scan).where(Scan.status.in_(("queued", "running")))
        ).all()
        if not interrupted:
            return 0
        for scan in interrupted:
            scan.status = "failed"
            scan.error = INTERRUPTED_BY_RESTART_ERROR
            scan.finished_at = now
        db.commit()
        return len(interrupted)


async def _build_derived_before_finalize(db: Session, scan: Scan) -> None:
    """Run bounded domain, graph, and intelligence builds and attach warnings (never raises)."""
    warnings = list(await domain_build_warnings(db.get_bind(), scan.id))
    warnings.extend(await graph_build_warnings(db.get_bind(), scan.id))
    warnings.extend(await intelligence_build_warnings(db.get_bind(), scan.id))
    if warnings:
        existing = list(scan.warnings_json or [])
        existing.extend(warnings)
        scan.warnings_json = existing


def _ensure_public_targets_warning(scan: Scan) -> None:
    if not is_public_targets_enabled():
        return
    existing = list(scan.warnings_json or [])
    if PUBLIC_TARGETS_SCAN_WARNING not in existing:
        existing.append(PUBLIC_TARGETS_SCAN_WARNING)
        scan.warnings_json = existing


async def run_scan_background(app: FastAPI, scan_id: str) -> None:
    """Execute a queued scan in its own DB session and always release the concurrency slot."""
    coordinator: ScanCoordinator = app.state.scan_coordinator
    broker: ScanEventBroker = getattr(app.state, "scan_event_broker", None)
    if broker is None:
        broker = ScanEventBroker()
        app.state.scan_event_broker = broker
    cancel_event = coordinator.register_cancel_event(scan_id, asyncio.get_running_loop())

    try:
        with open_app_db_session(app) as db:
            scan = db.get(Scan, scan_id)
            if scan is None:
                return
            engine = db.get_bind()

            _ensure_public_targets_warning(scan)
            if scan.environment_json is None:
                scan.environment_json = build_environment_metadata()

            if scan.cancel_requested or (cancel_event is not None and cancel_event.is_set()):
                if scan.started_at is None:
                    scan.started_at = datetime.now(timezone.utc)
                scan.status = "cancelled"
                await _build_derived_before_finalize(db, scan)
                scan.finished_at = datetime.now(timezone.utc)
                db.commit()
                coordinator.release(scan_id)
                await publish_scan_update(
                    broker, engine, scan_id, refresh_graph=False, terminal=True
                )
                return

            resolver = getattr(app.state, "host_resolver", None)
            allowed_target, _ = is_fixture_url_allowed(scan.start_url)
            if not allowed_target and is_public_targets_enabled():
                public_policy = await validate_public_target_url(
                    scan.start_url,
                    resolver=resolver,
                )
                allowed_target = public_policy.allowed
            if not allowed_target:
                now = datetime.now(timezone.utc)
                if scan.started_at is None:
                    scan.started_at = now
                scan.status = "failed"
                scan.error = NON_FIXTURE_GATE_ERROR
                await _build_derived_before_finalize(db, scan)
                scan.finished_at = now
                db.commit()
                coordinator.release(scan_id)
                await publish_scan_update(
                    broker, engine, scan_id, refresh_graph=False, terminal=True
                )
                return

            scan.status = "running"
            if scan.started_at is None:
                scan.started_at = datetime.now(timezone.utc)
            db.commit()
            await publish_scan_update(
                broker, engine, scan_id, refresh_graph=False, terminal=False
            )

            def _should_cancel() -> bool:
                if cancel_event is not None and cancel_event.is_set():
                    return True
                with open_app_db_session(app) as check_db:
                    row = check_db.get(Scan, scan_id)
                    return bool(row is not None and row.cancel_requested)

            async def _on_live_update() -> None:
                await publish_scan_update(
                    broker, engine, scan_id, refresh_graph=True, terminal=False
                )

            await coordinator.crawl_fn(
                scan,
                db,
                should_cancel=_should_cancel,
                cancel_event=cancel_event,
                resolver=resolver,
                on_live_update=_on_live_update,
            )
            coordinator.release(scan_id)
            await publish_scan_update(
                broker, engine, scan_id, refresh_graph=False, terminal=True
            )
    except asyncio.CancelledError:
        with open_app_db_session(app) as err_db:
            scan = err_db.get(Scan, scan_id)
            if scan is not None and scan.status in ("queued", "running"):
                scan.status = "failed"
                scan.error = INTERRUPTED_BY_RESTART_ERROR
                try:
                    await _build_derived_before_finalize(err_db, scan)
                except asyncio.CancelledError:
                    scan.warnings_json = list(scan.warnings_json or []) + [
                        "Domain/graph/intelligence build was interrupted by task cancellation."
                    ]
                scan.finished_at = datetime.now(timezone.utc)
                err_db.commit()
                coordinator.release(scan_id)
                try:
                    await publish_scan_update(
                        broker,
                        err_db.get_bind(),
                        scan_id,
                        refresh_graph=False,
                        terminal=True,
                    )
                except asyncio.CancelledError:
                    broker.close(scan_id)
        raise
    except Exception as exc:
        with open_app_db_session(app) as err_db:
            scan = err_db.get(Scan, scan_id)
            if scan is not None and scan.status in ("queued", "running"):
                if scan.started_at is None:
                    scan.started_at = datetime.now(timezone.utc)
                scan.status = "failed"
                scan.error = str(exc) or type(exc).__name__
                await _build_derived_before_finalize(err_db, scan)
                scan.finished_at = datetime.now(timezone.utc)
                err_db.commit()
                coordinator.release(scan_id)
                await publish_scan_update(
                    broker,
                    err_db.get_bind(),
                    scan_id,
                    refresh_graph=False,
                    terminal=True,
                )
    finally:
        coordinator.release(scan_id)
        broker.close(scan_id)


async def _launch_scan_task(app: FastAPI, scan_id: str) -> None:
    """Spawn the scan coroutine as an independent asyncio Task and guard slot release."""
    coordinator: ScanCoordinator = app.state.scan_coordinator
    try:
        task = asyncio.create_task(run_scan_background(app, scan_id))
        with coordinator.lock:
            coordinator.active_task = task
        task.add_done_callback(lambda _t: coordinator.release(scan_id))
    except Exception:
        coordinator.release(scan_id)
        raise


def _get_event_broker(app: FastAPI) -> ScanEventBroker:
    broker: ScanEventBroker | None = getattr(app.state, "scan_event_broker", None)
    if broker is None:
        broker = ScanEventBroker()
        app.state.scan_event_broker = broker
    return broker


def _format_sse_batch(batch: dict[str, object]) -> str:
    payload = json.dumps(batch, separators=(",", ":"), ensure_ascii=False)
    return f"id: {batch['seq']}\nevent: {EVENT_BATCH_TYPE}\ndata: {payload}\n\n"


def _batch_is_terminal(batch: dict[str, object]) -> bool:
    events = batch.get("events")
    if not isinstance(events, list):
        return False
    for event in events:
        if not isinstance(event, dict) or event.get("type") != "scan_status":
            continue
        data = event.get("data")
        if isinstance(data, dict) and data.get("status") in TERMINAL_SCAN_STATUSES:
            return True
    return False


async def _scan_event_stream(
    channel,
    after_seq: int,
) -> AsyncIterator[str]:
    queue, replay, closed = channel.subscribe(after_seq)
    try:
        for batch in replay:
            yield _format_sse_batch(batch)
            if _batch_is_terminal(batch):
                return
        if closed:
            return
        while True:
            try:
                batch = await asyncio.wait_for(
                    queue.get(), timeout=SSE_HEARTBEAT_INTERVAL_S
                )
            except asyncio.TimeoutError:
                yield ": keep-alive\n\n"
                continue
            if batch is None:
                return
            yield _format_sse_batch(batch)
            if _batch_is_terminal(batch):
                return
    finally:
        channel.unsubscribe(queue)


def _parse_last_event_id(request: Request, query_value: int | None) -> int:
    if query_value is not None:
        return max(0, query_value)
    raw_header = request.headers.get("last-event-id")
    if raw_header is None:
        return 0
    try:
        return max(0, int(raw_header.strip()))
    except ValueError:
        return 0


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


@router.post("", response_model=ScanCreateResponse, status_code=status.HTTP_201_CREATED)
async def create_scan(
    payload: ScanRequest,
    background_tasks: BackgroundTasks,
    request: Request,
    db: Session = Depends(get_db),
) -> ScanCreateResponse:
    """Validate target URL and limits, acquire the concurrency slot, and start the scan."""
    resolver = getattr(request.app.state, "host_resolver", None)
    policy = await validate_target_url(payload.url, resolver=resolver)
    if not policy.allowed:
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code=policy.code or "BLOCKED_TARGET",
            message=policy.message or "Target URL is not allowed.",
        )

    config, warnings = clamp_scan_config(payload)
    if is_public_targets_enabled() and PUBLIC_TARGETS_SCAN_WARNING not in warnings:
        warnings.append(PUBLIC_TARGETS_SCAN_WARNING)
    coordinator: ScanCoordinator = request.app.state.scan_coordinator

    slot_taken = False
    scan: Scan | None = None
    try:
        with coordinator.lock:
            if coordinator.start_scans:
                active_db_scan = db.scalar(
                    select(Scan.id).where(Scan.status.in_(("queued", "running"))).limit(1)
                )
                if (
                    coordinator.active_scan_id is not None
                    or coordinator.active_replay
                    or active_db_scan is not None
                ):
                    raise ApiError(
                        status_code=status.HTTP_409_CONFLICT,
                        code="SCAN_ALREADY_RUNNING",
                        message=f"Another scan is already running (MAX_CONCURRENT_SCANS={MAX_CONCURRENT_SCANS}).",
                    )

            scan = Scan(
                start_url=payload.url,
                status="queued",
                config_json=config,
                warnings_json=warnings,
                environment_json=build_environment_metadata(),
                cancel_requested=False,
            )
            db.add(scan)
            db.commit()
            db.refresh(scan)

            if coordinator.start_scans:
                coordinator.active_scan_id = scan.id
                coordinator.register_cancel_event(scan.id, asyncio.get_running_loop())
                slot_taken = True

        broker = _get_event_broker(request.app)
        broker.ensure_channel(
            scan.id,
            initial_events=build_scan_event_payload(db, scan),
            terminal=False,
        )

        if coordinator.start_scans:
            background_tasks.add_task(_launch_scan_task, request.app, scan.id)
    except Exception:
        if slot_taken and scan is not None:
            coordinator.release(scan.id)
        raise

    return ScanCreateResponse(
        scan_id=scan.id,
        status=scan.status,
        start_url=scan.start_url,
        config=ScanConfigOut(**scan.config_json),
        warnings=list(scan.warnings_json or []),
    )


def _history_elapsed_ms(scan: Scan) -> float | None:
    if scan.started_at is None:
        return None
    end_dt = (
        _ensure_utc(scan.finished_at)
        if scan.finished_at is not None
        else datetime.now(timezone.utc)
    )
    return max(0.0, (end_dt - _ensure_utc(scan.started_at)).total_seconds() * 1000.0)


def _history_counters(
    db: Session, scan_ids: list[str]
) -> dict[str, ScanCountersOut]:
    if not scan_ids:
        return {}
    pages_visited = dict(
        db.execute(
            select(Page.scan_id, func.count(Page.id))
            .where(Page.scan_id.in_(scan_ids), Page.status == "visited")
            .group_by(Page.scan_id)
        ).all()
    )
    request_rows = db.execute(
        select(
            RequestRecord.scan_id,
            func.count(RequestRecord.id),
            func.coalesce(
                func.sum(case((RequestRecord.blocked.is_(True), 1), else_=0)), 0
            ),
            func.coalesce(
                func.sum(case((RequestRecord.failed.is_(True), 1), else_=0)), 0
            ),
        )
        .where(RequestRecord.scan_id.in_(scan_ids))
        .group_by(RequestRecord.scan_id)
    ).all()
    requests_by_scan = {
        row[0]: (int(row[1] or 0), int(row[2] or 0), int(row[3] or 0))
        for row in request_rows
    }
    domains = dict(
        db.execute(
            select(Domain.scan_id, func.count(Domain.id))
            .where(Domain.scan_id.in_(scan_ids))
            .group_by(Domain.scan_id)
        ).all()
    )
    counters: dict[str, ScanCountersOut] = {}
    for scan_id in scan_ids:
        total_requests, blocked_requests, failed_requests = requests_by_scan.get(
            scan_id, (0, 0, 0)
        )
        counters[scan_id] = ScanCountersOut(
            pages_visited=int(pages_visited.get(scan_id, 0)),
            requests_captured=total_requests,
            domains=int(domains.get(scan_id, 0)),
            blocked_requests=blocked_requests,
            failed_requests=failed_requests,
        )
    return counters


@router.get("", response_model=ScanHistoryResponse)
def list_scans(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> ScanHistoryResponse:
    """List stored scans newest-first with config, counters, and environment metadata."""
    total = db.scalar(select(func.count(Scan.id))) or 0
    # Scans have no created_at column; SQLite rowid preserves insertion order,
    # so ordering by it descending lists the newest scan first (NULL timestamps included).
    rows = db.scalars(
        select(Scan).order_by(text("scans.rowid DESC")).offset(offset).limit(limit)
    ).all()
    counters = _history_counters(db, [row.id for row in rows])
    return ScanHistoryResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[
            ScanHistoryItemOut(
                scan_id=row.id,
                start_url=redact_url(row.start_url),
                status=row.status,
                started_at=row.started_at,
                finished_at=row.finished_at,
                elapsed_ms=_history_elapsed_ms(row),
                error=row.error,
                warnings_count=len(row.warnings_json or []),
                config=dict(row.config_json or {}),
                counters=counters[row.id],
                environment=row.environment_json,
            )
            for row in rows
        ],
    )


@router.get("/{scan_id}", response_model=ScanStatusResponse)
def get_scan(scan_id: str, db: Session = Depends(get_db)) -> ScanStatusResponse:
    """Return scan status, configuration, warnings, counters, and live/final elapsed time."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ApiError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="SCAN_NOT_FOUND",
            message=f"Scan '{scan_id}' was not found.",
        )
    return build_scan_status_response(db, scan)


@router.get("/{scan_id}/events")
async def stream_scan_events(
    scan_id: str,
    request: Request,
    last_event_id: int | None = None,
) -> StreamingResponse:
    """Stream batched, sequence-numbered scan progress and graph snapshots as SSE."""
    with open_app_db_session(request.app) as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            raise ApiError(
                status_code=status.HTTP_404_NOT_FOUND,
                code="SCAN_NOT_FOUND",
                message=f"Scan '{scan_id}' was not found.",
            )
        broker = _get_event_broker(request.app)
        channel = broker.get_channel(scan_id)
        if channel is None:
            terminal = scan.status in TERMINAL_SCAN_STATUSES
            channel = broker.ensure_channel(
                scan_id,
                initial_events=build_scan_event_payload(db, scan),
                terminal=terminal,
            )

    after_seq = _parse_last_event_id(request, last_event_id)
    return StreamingResponse(
        _scan_event_stream(channel, after_seq),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.delete("/{scan_id}", response_model=ScanDeleteResponse)
def delete_scan(
    scan_id: str,
    request: Request,
    db: Session = Depends(get_db),
) -> ScanDeleteResponse:
    """Delete a terminal scan and all of its associated rows."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ApiError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="SCAN_NOT_FOUND",
            message=f"Scan '{scan_id}' was not found.",
        )
    if scan.status in ("queued", "running"):
        raise ApiError(
            status_code=status.HTTP_409_CONFLICT,
            code="SCAN_ACTIVE",
            message="Cancel the scan before deleting it.",
        )
    _delete_scan_rows(db, scan_id)
    db.commit()
    broker = getattr(request.app.state, "scan_event_broker", None)
    if broker is not None:
        broker.drop(scan_id)
    return ScanDeleteResponse(scan_id=scan_id, deleted=True)


@router.post("/{scan_id}/cancel", response_model=ScanCancelResponse)
def cancel_scan(
    scan_id: str,
    request: Request,
    db: Session = Depends(get_db),
) -> ScanCancelResponse:
    """Request cancellation for a queued/running scan, or return current terminal status."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ApiError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="SCAN_NOT_FOUND",
            message=f"Scan '{scan_id}' was not found.",
        )

    if scan.status in ("completed", "cancelled", "failed"):
        return ScanCancelResponse(
            scan_id=scan.id,
            status=scan.status,
            cancel_requested=scan.cancel_requested,
        )

    scan.cancel_requested = True
    db.commit()
    db.refresh(scan)

    coordinator: ScanCoordinator = request.app.state.scan_coordinator
    coordinator.request_cancel(scan.id)

    return ScanCancelResponse(
        scan_id=scan.id,
        status=scan.status,
        cancel_requested=scan.cancel_requested,
    )
