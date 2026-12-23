"""In-process Server-Sent Events (SSE) broker for live scan progress (Phase 8c).

The broker keeps a bounded, sequence-numbered event history per scan so a client
can reconnect with ``Last-Event-ID`` and replay missed batches. Events are
published as batches containing the scan ID, a monotonically increasing
per-scan sequence number, and one or more typed event payloads:

- ``scan_status``: a ``ScanStatusResponse`` snapshot (status, counters, warnings).
- ``graph``: the current stored overview graph (pages + domains + their edges).

Live graph snapshots are derived from stored rows only; no schema changes are
needed. When a live update runs while a scan is active, the domain and graph
tables are rebuilt first so the streamed overview grows with each observed page.
"""

from __future__ import annotations

import asyncio
from collections import deque
from datetime import datetime, timezone
import logging
import threading
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import config
from app.analysis import domains as domains_analysis
from app.analysis import graph_builder as graph_builder_module
from app.models import Domain, Edge, Node, Page, RequestRecord, Scan
from app.schemas import (
    GraphEdgeOut,
    GraphNodeOut,
    ScanConfigOut,
    ScanCountersOut,
    ScanGraphResponse,
    ScanStatusResponse,
)

logger = logging.getLogger(__name__)

TERMINAL_SCAN_STATUSES = frozenset({"completed", "cancelled", "failed"})
OVERVIEW_NODE_TYPES = frozenset({"page", "domain"})
OVERVIEW_RELATIONS = frozenset({"PAGE_LINKS_TO", "DOMAIN_USED_BY_PAGE"})
EVENT_BATCH_TYPE = "scan_batch"
DEFAULT_EVENT_HISTORY_LIMIT = 500


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def build_scan_status_response(db: Session, scan: Scan) -> ScanStatusResponse:
    """Build the same status payload as ``GET /api/scans/{id}`` from stored rows."""
    pages_visited = (
        db.scalar(
            select(func.count(Page.id)).where(Page.scan_id == scan.id, Page.status == "visited")
        )
        or 0
    )
    requests_captured = (
        db.scalar(select(func.count(RequestRecord.id)).where(RequestRecord.scan_id == scan.id)) or 0
    )
    blocked_requests = (
        db.scalar(
            select(func.count(RequestRecord.id)).where(
                RequestRecord.scan_id == scan.id, RequestRecord.blocked.is_(True)
            )
        )
        or 0
    )
    failed_requests = (
        db.scalar(
            select(func.count(RequestRecord.id)).where(
                RequestRecord.scan_id == scan.id, RequestRecord.failed.is_(True)
            )
        )
        or 0
    )
    domains_count = (
        db.scalar(select(func.count(Domain.id)).where(Domain.scan_id == scan.id)) or 0
    )

    elapsed_ms: float | None = None
    if scan.started_at is not None:
        end_dt = (
            _ensure_utc(scan.finished_at)
            if scan.finished_at is not None
            else datetime.now(timezone.utc)
        )
        elapsed_ms = max(0.0, (end_dt - _ensure_utc(scan.started_at)).total_seconds() * 1000.0)

    return ScanStatusResponse(
        scan_id=scan.id,
        start_url=scan.start_url,
        status=scan.status,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        elapsed_ms=elapsed_ms,
        counters=ScanCountersOut(
            pages_visited=pages_visited,
            requests_captured=requests_captured,
            domains=domains_count,
            blocked_requests=blocked_requests,
            failed_requests=failed_requests,
        ),
        config=ScanConfigOut(**scan.config_json),
        warnings=list(scan.warnings_json or []),
        cancel_requested=bool(scan.cancel_requested),
        error=scan.error,
    )


def build_overview_graph_response(db: Session, scan: Scan) -> ScanGraphResponse:
    """Return the stored overview graph (pages + domains) without filtering."""
    all_nodes = db.scalars(
        select(Node).where(Node.scan_id == scan.id).order_by(Node.id.asc())
    ).all()
    selected_nodes = [node for node in all_nodes if node.node_type in OVERVIEW_NODE_TYPES]
    selected_ids = {node.id for node in selected_nodes}
    all_edges = db.scalars(
        select(Edge).where(Edge.scan_id == scan.id).order_by(Edge.id.asc())
    ).all()
    selected_edges = [
        edge
        for edge in all_edges
        if edge.relation in OVERVIEW_RELATIONS
        and edge.source_id in selected_ids
        and edge.target_id in selected_ids
    ]
    return ScanGraphResponse(
        scan_id=scan.id,
        status=scan.status,
        view="overview",
        domain=None,
        nodes=[
            GraphNodeOut(
                id=node.id,
                node_type=node.node_type,
                stable_key=node.stable_key,
                label=node.label,
                metadata=dict(node.metadata_json or {}),
            )
            for node in selected_nodes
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


def build_scan_event_payload(db: Session, scan: Scan) -> list[dict[str, Any]]:
    """Build one batch's typed events (status snapshot + overview graph)."""
    status_payload = build_scan_status_response(db, scan).model_dump(mode="json")
    graph_payload = build_overview_graph_response(db, scan).model_dump(mode="json")
    return [
        {"type": "scan_status", "data": status_payload},
        {"type": "graph", "data": graph_payload},
    ]


class ScanEventChannel:
    """Per-scan sequence-numbered event history and subscriber fan-out."""

    def __init__(self, scan_id: str, *, history_limit: int = DEFAULT_EVENT_HISTORY_LIMIT) -> None:
        self.scan_id = scan_id
        self._history: deque[dict[str, Any]] = deque(maxlen=max(1, history_limit))
        self._subscribers: set[asyncio.Queue[dict[str, Any] | None]] = set()
        self._next_seq = 1
        self.closed = False

    @property
    def last_seq(self) -> int:
        return self._next_seq - 1

    def publish(self, events: list[dict[str, Any]], *, terminal: bool = False) -> dict[str, Any] | None:
        if self.closed:
            return None
        batch = {
            "scan_id": self.scan_id,
            "seq": self._next_seq,
            "events": events,
        }
        self._next_seq += 1
        self._history.append(batch)
        for queue in list(self._subscribers):
            queue.put_nowait(batch)
        if terminal:
            self.close()
        return batch

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        for queue in list(self._subscribers):
            queue.put_nowait(None)

    def subscribe(
        self, after_seq: int = 0
    ) -> tuple[asyncio.Queue[dict[str, Any] | None], list[dict[str, Any]], bool]:
        queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        replay = [batch for batch in self._history if int(batch["seq"]) > after_seq]
        self._subscribers.add(queue)
        return queue, replay, self.closed

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any] | None]) -> None:
        self._subscribers.discard(queue)


class ScanEventBroker:
    """Thread-safe registry of per-scan event channels (asyncio objects stay on loop)."""

    def __init__(self, *, history_limit: int = DEFAULT_EVENT_HISTORY_LIMIT) -> None:
        self._lock = threading.RLock()
        self._channels: dict[str, ScanEventChannel] = {}
        self._history_limit = history_limit

    def get_channel(self, scan_id: str) -> ScanEventChannel | None:
        with self._lock:
            return self._channels.get(scan_id)

    def ensure_channel(
        self,
        scan_id: str,
        *,
        initial_events: list[dict[str, Any]] | None = None,
        terminal: bool = False,
    ) -> ScanEventChannel:
        with self._lock:
            channel = self._channels.get(scan_id)
            created = channel is None
            if channel is None:
                channel = ScanEventChannel(scan_id, history_limit=self._history_limit)
                self._channels[scan_id] = channel
            if created and initial_events is not None and not channel.closed:
                channel.publish(initial_events, terminal=terminal)
            elif terminal:
                channel.close()
            return channel

    def publish(
        self,
        scan_id: str,
        events: list[dict[str, Any]],
        *,
        terminal: bool = False,
    ) -> dict[str, Any] | None:
        channel = self.ensure_channel(scan_id)
        return channel.publish(events, terminal=terminal)

    def close(self, scan_id: str) -> None:
        channel = self.get_channel(scan_id)
        if channel is not None:
            channel.close()

    def drop(self, scan_id: str) -> None:
        with self._lock:
            channel = self._channels.pop(scan_id, None)
            if channel is not None:
                channel.close()


def _snapshot_worker(engine, scan_id: str) -> list[dict[str, Any]] | None:
    with Session(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    ) as session:
        scan = session.get(Scan, scan_id)
        if scan is None:
            return None
        return build_scan_event_payload(session, scan)


def _live_refresh_worker(engine, scan_id: str) -> list[dict[str, Any]] | None:
    with Session(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    ) as session:
        scan = session.get(Scan, scan_id)
        if scan is None:
            return None
        if scan.status in ("queued", "running"):
            try:
                domains_analysis.rebuild_domains_for_scan(session, scan)
            except Exception:
                try:
                    session.rollback()
                except Exception:
                    pass
                logger.exception("Live domain refresh failed for scan=%s", scan_id)
            try:
                graph_builder_module.rebuild_graph_for_scan(session, scan)
            except Exception:
                try:
                    session.rollback()
                except Exception:
                    pass
                logger.exception("Live graph refresh failed for scan=%s", scan_id)
        return build_scan_event_payload(session, scan)


async def publish_scan_update(
    broker: ScanEventBroker,
    engine,
    scan_id: str,
    *,
    refresh_graph: bool,
    terminal: bool,
) -> None:
    """Rebuild live derived data (optional) and publish one batch; never raises."""
    timeout = config.GRAPH_BUILD_TIMEOUT_S + config.DOMAIN_BUILD_TIMEOUT_S
    try:
        worker = _live_refresh_worker if refresh_graph else _snapshot_worker
        payload = await asyncio.wait_for(
            asyncio.to_thread(worker, engine, scan_id),
            timeout=timeout,
        )
    except asyncio.CancelledError:
        if terminal:
            broker.close(scan_id)
        raise
    except Exception:
        logger.exception("Live event snapshot failed for scan=%s", scan_id)
        if terminal:
            broker.close(scan_id)
        return

    if payload is None:
        if terminal:
            broker.close(scan_id)
        return
    try:
        broker.publish(scan_id, payload, terminal=terminal)
    except Exception:
        logger.exception("Live event publish failed for scan=%s", scan_id)
        if terminal:
            broker.close(scan_id)
