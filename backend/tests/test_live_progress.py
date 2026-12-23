"""Phase 8c live progress tests: SSE broker, sequence replay, live graph snapshots."""

from __future__ import annotations

import asyncio
import json
import socket
import time
from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import requests
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.analysis import graph_builder as graph_builder_module
from app.api import scans as scans_module
from app.api.scans import purge_expired_scans, run_scan_background
from app.db import create_db_engine, get_db, init_db
from app.live_events import (
    ScanEventBroker,
    build_scan_event_payload,
    publish_scan_update,
)
from app.main import create_app
from app.models import Domain, Page, RequestRecord, Scan
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread


def _bind_single_loopback() -> tuple[int, list[socket.socket]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(128)
    sock.setblocking(False)
    return port, [sock]


def _status_event(status: str) -> dict:
    return {"type": "scan_status", "data": {"status": status}}


def _make_scan(
    db: Session,
    *,
    start_url: str = "http://127.0.0.1:8001/",
    status: str = "running",
    cancel_requested: bool = False,
    finished_at: datetime | None = None,
) -> Scan:
    scan = Scan(
        start_url=start_url,
        status=status,
        config_json={
            "max_pages": 5,
            "max_depth": 2,
            "same_origin_only": True,
            "page_timeout_ms": 10000,
            "settle_time_ms": 50,
        },
        warnings_json=[],
        cancel_requested=cancel_requested,
        finished_at=finished_at,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def _parse_sse_chunks(text: str) -> list[tuple[str | None, dict]]:
    """Parse SSE frames from the response text into (event name, JSON data)."""
    frames: list[tuple[str | None, dict]] = []
    event_name: str | None = None
    data_lines: list[str] = []
    for line in text.splitlines():
        if line == "":
            if data_lines:
                frames.append((event_name, json.loads("\n".join(data_lines))))
            event_name = None
            data_lines = []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("event:"):
            event_name = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            data_lines.append(line.split(":", 1)[1].lstrip())
    if data_lines:
        frames.append((event_name, json.loads("\n".join(data_lines))))
    return frames


def _stream_batches(
    base_url: str,
    scan_id: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, object] | None = None,
    timeout: float = 15.0,
) -> list[dict]:
    """Read an SSE response until the server closes the stream."""
    resp = requests.get(
        f"{base_url}/api/scans/{scan_id}/events",
        headers=headers,
        params=params,
        stream=True,
        timeout=(2.0, timeout),
    )
    assert resp.status_code == 200
    try:
        batches: list[dict] = []
        event_name: str | None = None
        data_lines: list[str] = []
        last_id: str | None = None
        for raw_line in resp.iter_lines(decode_unicode=True):
            if raw_line is None:
                continue
            line = raw_line.rstrip("\r")
            if line == "":
                if data_lines:
                    batch = json.loads("\n".join(data_lines))
                    assert event_name == "scan_batch"
                    assert last_id == str(batch["seq"])
                    batches.append(batch)
                event_name = None
                data_lines = []
                last_id = None
                continue
            if line.startswith(":"):
                continue
            if line.startswith("event:"):
                event_name = line.split(":", 1)[1].strip()
            elif line.startswith("id:"):
                last_id = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                data_lines.append(line.split(":", 1)[1].lstrip())
        if data_lines:
            batches.append(json.loads("\n".join(data_lines)))
        return batches
    finally:
        resp.close()


@pytest.fixture
def db_factory(tmp_path: Path) -> Generator[sessionmaker[Session], None, None]:
    engine = create_db_engine(f"sqlite:///{tmp_path / 'live_events.db'}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    try:
        yield factory
    finally:
        engine.dispose()


@pytest.fixture
def live_api_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[str, sessionmaker[Session], FastAPI], None, None]:
    """Real FastAPI app with isolated SQLite DB and fixture-only DNS mocking."""
    db_path = tmp_path / "live_progress_api.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    real_getaddrinfo = socket.getaddrinfo

    def _mock_getaddrinfo(host, port, *args, **kwargs):
        if host.lower() == "localhost":
            return [
                (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port or 0))
            ]
        if host in ("127.0.0.1", "::1"):
            return real_getaddrinfo(host, port, *args, **kwargs)
        raise socket.gaierror(f"Mock DNS error for {host}")

    monkeypatch.setattr(socket, "getaddrinfo", _mock_getaddrinfo)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")

    app = create_app(start_scans=True)
    app.state.session_factory = SessionLocal

    def _override_get_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    port, sockets = _bind_single_loopback()
    server, thread = start_uvicorn_in_thread(app, sockets)
    try:
        yield f"http://127.0.0.1:{port}", SessionLocal, app
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


def test_broker_sequences_replays_initial_events_and_closes_on_terminal() -> None:
    broker = ScanEventBroker(history_limit=10)
    channel = broker.ensure_channel(
        "scan-1", initial_events=[_status_event("queued")], terminal=False
    )
    assert channel.last_seq == 1

    # Re-ensuring an existing channel must not duplicate its initial batch.
    broker.ensure_channel("scan-1", initial_events=[_status_event("queued")])
    assert channel.last_seq == 1

    queue, replay, closed = channel.subscribe(after_seq=0)
    assert not closed
    assert [batch["seq"] for batch in replay] == [1]
    assert replay[0]["scan_id"] == "scan-1"
    assert replay[0]["events"] == [_status_event("queued")]

    published = broker.publish("scan-1", [_status_event("running")])
    assert published is not None and published["seq"] == 2
    assert queue.get_nowait()["seq"] == 2

    _, replay_after_one, _ = channel.subscribe(after_seq=1)
    assert [batch["seq"] for batch in replay_after_one] == [2]

    terminal_batch = broker.publish(
        "scan-1", [_status_event("completed")], terminal=True
    )
    assert terminal_batch is not None and terminal_batch["seq"] == 3
    assert channel.closed is True
    assert queue.get_nowait()["seq"] == 3
    assert queue.get_nowait() is None

    _, full_replay, closed = channel.subscribe(after_seq=0)
    assert closed is True
    assert [batch["seq"] for batch in full_replay] == [1, 2, 3]
    _, caught_up_replay, closed_after = channel.subscribe(after_seq=3)
    assert caught_up_replay == []
    assert closed_after is True
    channel.unsubscribe(queue)


def test_broker_history_limit_and_drop_close_subscribers() -> None:
    broker = ScanEventBroker(history_limit=2)
    channel = broker.ensure_channel("scan-1")
    broker.publish("scan-1", [_status_event("queued")])
    broker.publish("scan-1", [_status_event("running")])
    broker.publish("scan-1", [_status_event("running")])

    queue, replay, closed = channel.subscribe(after_seq=0)
    assert not closed
    assert [batch["seq"] for batch in replay] == [2, 3]
    _, replay_after_two, _ = channel.subscribe(after_seq=2)
    assert [batch["seq"] for batch in replay_after_two] == [3]

    broker.drop("scan-1")
    assert broker.get_channel("scan-1") is None
    assert channel.closed is True
    assert queue.get_nowait() is None


def test_event_stream_heartbeats_ends_on_terminal_and_unsubscribes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(scans_module, "SSE_HEARTBEAT_INTERVAL_S", 0.05)

    async def scenario() -> None:
        broker = ScanEventBroker()
        channel = broker.ensure_channel(
            "scan-1", initial_events=[_status_event("running")], terminal=False
        )
        stream = scans_module._scan_event_stream(channel, after_seq=1)

        first = await asyncio.wait_for(anext(stream), timeout=1.0)
        assert first == ": keep-alive\n\n"
        assert len(channel._subscribers) == 1

        broker.publish("scan-1", [_status_event("completed")], terminal=True)
        second = await asyncio.wait_for(anext(stream), timeout=1.0)
        assert second.startswith("id: 2\nevent: scan_batch\ndata: ")
        payload = json.loads(second.split("data: ", 1)[1].strip())
        assert payload["seq"] == 2
        assert payload["events"] == [_status_event("completed")]
        with pytest.raises(StopAsyncIteration):
            await anext(stream)
        assert len(channel._subscribers) == 0

        # Cancelling a waiting stream must also unsubscribe its queue.
        waiting = broker.ensure_channel("scan-2", initial_events=[_status_event("running")])
        stream2 = scans_module._scan_event_stream(waiting, after_seq=1)
        task = asyncio.create_task(anext(stream2))
        await asyncio.sleep(0.01)
        assert len(waiting._subscribers) == 1
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert len(waiting._subscribers) == 0

    asyncio.run(scenario())


def test_live_refresh_grows_overview_and_preserves_graph_ids(
    db_factory: sessionmaker[Session],
) -> None:
    with db_factory() as db:
        scan = _make_scan(db, status="running")
        page = Page(
            scan_id=scan.id,
            url="http://127.0.0.1:8001/",
            norm_key="http://127.0.0.1:8001/",
            depth=0,
            status="visited",
            title="Fixture Home",
            links_json=[],
        )
        db.add(page)
        db.flush()
        db.add(
            Domain(
                scan_id=scan.id,
                hostname="127.0.0.1",
                registrable_domain="127.0.0.1",
                is_first_party=True,
            )
        )
        db.add(
            RequestRecord(
                scan_id=scan.id,
                page_id=page.id,
                url="http://127.0.0.1:8001/",
                method="GET",
                resource_type="document",
                status_code=200,
            )
        )
        db.commit()
        scan_id = scan.id
        engine = db.get_bind()

    broker = ScanEventBroker()
    asyncio.run(
        publish_scan_update(broker, engine, scan_id, refresh_graph=True, terminal=False)
    )
    channel = broker.get_channel(scan_id)
    assert channel is not None and channel.last_seq == 1
    first_batch = channel._history[-1]
    event_types = [event["type"] for event in first_batch["events"]]
    assert event_types == ["scan_status", "graph"]
    first_status = first_batch["events"][0]["data"]
    first_graph = first_batch["events"][1]["data"]
    assert first_status["status"] == "running"
    assert first_status["counters"]["pages_visited"] == 1
    assert first_graph["view"] == "overview"
    assert {node["node_type"] for node in first_graph["nodes"]} == {"page", "domain"}
    first_node_ids = {node["stable_key"]: node["id"] for node in first_graph["nodes"]}
    node_key_by_id = {node["id"]: node["stable_key"] for node in first_graph["nodes"]}
    first_edge_ids = {
        (
            node_key_by_id[edge["source_id"]],
            node_key_by_id[edge["target_id"]],
            edge["relation"],
        ): edge["id"]
        for edge in first_graph["edges"]
    }

    # Add a second page/request and refresh again; existing ids must remain stable.
    with db_factory() as db:
        scan_row = db.get(Scan, scan_id)
        assert scan_row is not None
        page2 = Page(
            scan_id=scan_id,
            url="http://127.0.0.1:8001/about",
            norm_key="http://127.0.0.1:8001/about",
            depth=1,
            status="queued",
            title="About",
            links_json=[],
        )
        db.add(page2)
        db.flush()
        home = db.scalars(select(Page).where(Page.scan_id == scan_id)).first()
        assert home is not None
        home.links_json = ["http://127.0.0.1:8001/about"]
        db.add(
            RequestRecord(
                scan_id=scan_id,
                page_id=home.id,
                url="http://127.0.0.1:8001/static/app.js",
                method="GET",
                resource_type="script",
                status_code=200,
            )
        )
        db.commit()

    asyncio.run(
        publish_scan_update(broker, engine, scan_id, refresh_graph=True, terminal=False)
    )
    second_batch = channel._history[-1]
    second_graph = second_batch["events"][1]["data"]
    assert len(second_graph["nodes"]) == len(first_graph["nodes"]) + 1
    second_node_ids = {node["stable_key"]: node["id"] for node in second_graph["nodes"]}
    for key, node_id in first_node_ids.items():
        assert second_node_ids[key] == node_id
    node_key_by_id2 = {node["id"]: node["stable_key"] for node in second_graph["nodes"]}
    second_edge_ids = {
        (
            node_key_by_id2[edge["source_id"]],
            node_key_by_id2[edge["target_id"]],
            edge["relation"],
        ): edge["id"]
        for edge in second_graph["edges"]
    }
    for key, edge_id in first_edge_ids.items():
        assert second_edge_ids[key] == edge_id
    # Existing DOMAIN_USED_BY_PAGE count grew in place.
    domain_edge_keys = [key for key in second_edge_ids if key[2] == "DOMAIN_USED_BY_PAGE"]
    assert len(domain_edge_keys) == 1
    assert any(
        edge["id"] == second_edge_ids[domain_edge_keys[0]]
        and edge["metadata"]["count"] == 2
        for edge in second_graph["edges"]
    )

    with db_factory() as db:
        scan_row = db.get(Scan, scan_id)
        assert scan_row is not None
        scan_row.status = "completed"
        db.commit()

    asyncio.run(
        publish_scan_update(broker, engine, scan_id, refresh_graph=False, terminal=True)
    )
    terminal_batch = channel._history[-1]
    assert terminal_batch["seq"] == 3
    assert terminal_batch["events"][0]["data"]["status"] == "completed"
    assert channel.closed is True


def test_live_refresh_failure_still_publishes_snapshot(
    db_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with db_factory() as db:
        scan = _make_scan(db, status="running")
        db.add(
            Page(
                scan_id=scan.id,
                url="http://127.0.0.1:8001/",
                norm_key="http://127.0.0.1:8001/",
                depth=0,
                status="visited",
                title="Fixture Home",
                links_json=[],
            )
        )
        db.commit()
        scan_id = scan.id
        engine = db.get_bind()

    def _broken_rebuild(db: Session, scan: Scan):
        raise RuntimeError("live graph exploded")

    monkeypatch.setattr(graph_builder_module, "rebuild_graph_for_scan", _broken_rebuild)
    broker = ScanEventBroker()
    asyncio.run(
        publish_scan_update(broker, engine, scan_id, refresh_graph=True, terminal=False)
    )
    channel = broker.get_channel(scan_id)
    assert channel is not None and channel.last_seq == 1
    batch = channel._history[-1]
    assert batch["events"][0]["data"]["status"] == "running"
    assert batch["events"][1]["data"]["view"] == "overview"
    assert batch["events"][1]["data"]["nodes"] == []


def test_sse_unknown_scan_and_legacy_terminal_snapshot(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
) -> None:
    base_url, SessionLocal, app = live_api_env

    missing = requests.get(f"{base_url}/api/scans/missing/events", timeout=2.0)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "SCAN_NOT_FOUND"

    with SessionLocal() as db:
        scan = _make_scan(db, status="completed", finished_at=datetime.now(timezone.utc))
        scan_id = scan.id

    # A legacy/seeded terminal scan with no broker channel streams one terminal snapshot.
    resp = requests.get(f"{base_url}/api/scans/{scan_id}/events", stream=True, timeout=2.0)
    assert resp.status_code == 200
    try:
        assert "text/event-stream" in resp.headers["content-type"]
        assert resp.headers["cache-control"] == "no-cache"
        assert resp.headers["x-accel-buffering"] == "no"
        body = resp.content.decode("utf-8")
    finally:
        resp.close()
    frames = _parse_sse_chunks(body)
    assert len(frames) == 1
    event_name, batch = frames[0]
    assert event_name == "scan_batch"
    assert batch["scan_id"] == scan_id
    assert batch["seq"] == 1
    assert [event["type"] for event in batch["events"]] == ["scan_status", "graph"]
    assert batch["events"][0]["data"]["status"] == "completed"
    assert batch["events"][1]["data"]["nodes"] == []

    # Already at the terminal sequence: the stream is empty and closes immediately.
    caught_up = requests.get(
        f"{base_url}/api/scans/{scan_id}/events",
        headers={"Last-Event-ID": "1"},
        timeout=2.0,
    )
    assert caught_up.status_code == 200
    assert caught_up.text == ""
    assert app.state.scan_event_broker.get_channel(scan_id) is not None


def test_sse_replays_from_last_event_id_header_and_query_param(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
) -> None:
    base_url, SessionLocal, app = live_api_env
    with SessionLocal() as db:
        scan = _make_scan(db, status="running")
        scan_id = scan.id
        snapshot = build_scan_event_payload(db, scan)

    broker = app.state.scan_event_broker
    broker.publish(scan_id, snapshot)
    broker.publish(scan_id, snapshot)
    broker.publish(scan_id, snapshot, terminal=True)

    by_header = _stream_batches(
        base_url, scan_id, headers={"Last-Event-ID": "1"}
    )
    assert [batch["seq"] for batch in by_header] == [2, 3]

    by_query = _stream_batches(
        base_url, scan_id, params={"last_event_id": 2}, headers={"Last-Event-ID": "0"}
    )
    assert [batch["seq"] for batch in by_query] == [3]

    invalid_header = _stream_batches(
        base_url, scan_id, headers={"Last-Event-ID": "not-a-number"}
    )
    assert [batch["seq"] for batch in invalid_header] == [1, 2, 3]


def test_sse_client_disconnect_unsubscribes_and_delete_retention_drop_channels(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, SessionLocal, app = live_api_env
    monkeypatch.setattr(scans_module, "SSE_HEARTBEAT_INTERVAL_S", 0.05)

    with SessionLocal() as db:
        scan = _make_scan(db, status="running")
        scan_id = scan.id
        snapshot = build_scan_event_payload(db, scan)
    broker = app.state.scan_event_broker
    channel = broker.ensure_channel(scan_id, initial_events=snapshot, terminal=False)

    resp = requests.get(f"{base_url}/api/scans/{scan_id}/events", stream=True, timeout=(2.0, 2.0))
    assert resp.status_code == 200
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and len(channel._subscribers) == 0:
        time.sleep(0.01)
    assert len(channel._subscribers) == 1
    resp.close()
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and len(channel._subscribers) != 0:
        time.sleep(0.02)
    assert len(channel._subscribers) == 0

    # Deleting a terminal scan drops its channel and closes existing subscribers.
    with SessionLocal() as db:
        terminal = _make_scan(db, status="completed", finished_at=datetime.now(timezone.utc))
        terminal_id = terminal.id
    terminal_channel = broker.ensure_channel(
        terminal_id, initial_events=[_status_event("completed")]
    )
    queue, _, _ = terminal_channel.subscribe()
    delete_resp = requests.delete(f"{base_url}/api/scans/{terminal_id}", timeout=2.0)
    assert delete_resp.status_code == 200
    assert broker.get_channel(terminal_id) is None
    assert terminal_channel.closed is True
    assert queue.get_nowait() is None

    # Retention purge drops expired scan channels too.
    with SessionLocal() as db:
        old = _make_scan(
            db,
            status="completed",
            finished_at=datetime.now(timezone.utc) - timedelta(days=8),
        )
        old_id = old.id
    old_channel = broker.ensure_channel(
        old_id, initial_events=[_status_event("completed")]
    )
    old_queue, _, _ = old_channel.subscribe()
    assert purge_expired_scans(app) >= 1
    assert broker.get_channel(old_id) is None
    assert old_channel.closed is True
    assert old_queue.get_nowait() is None


def test_cancelled_and_failed_scans_stream_terminal_batches(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, SessionLocal, app = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)
    app.state.scan_coordinator.start_scans = False

    cancelled_resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0},
        timeout=2.0,
    )
    assert cancelled_resp.status_code == 201
    cancelled_id = cancelled_resp.json()["scan_id"]
    cancel_resp = requests.post(f"{base_url}/api/scans/{cancelled_id}/cancel", timeout=2.0)
    assert cancel_resp.status_code == 200
    asyncio.run(run_scan_background(app, cancelled_id))
    cancelled_batches = _stream_batches(base_url, cancelled_id)
    assert [batch["seq"] for batch in cancelled_batches] == [1, 2]
    assert cancelled_batches[0]["events"][0]["data"]["status"] == "queued"
    assert cancelled_batches[-1]["events"][0]["data"]["status"] == "cancelled"

    async def _exploding_crawl(scan, db, **kwargs):
        raise RuntimeError("live stream failure")

    app.state.scan_coordinator.crawl_fn = _exploding_crawl
    failed_resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0},
        timeout=2.0,
    )
    assert failed_resp.status_code == 201
    failed_id = failed_resp.json()["scan_id"]
    asyncio.run(run_scan_background(app, failed_id))
    failed_batches = _stream_batches(base_url, failed_id)
    assert failed_batches[-1]["events"][0]["data"]["status"] == "failed"
    assert failed_batches[-1]["events"][0]["data"]["error"] == "live stream failure"
    assert failed_id not in app.state.scan_coordinator.cancel_events
    assert app.state.scan_coordinator.active_scan_id is None


def test_fixture_scan_streams_growing_overview_graph_and_ends_completed(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, _, app = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    create_resp = requests.post(
        f"{base_url}/api/scans",
        json={
            "url": f"{fixture_url}/",
            "max_pages": 3,
            "max_depth": 1,
            "settle_time_ms": 100,
        },
        timeout=2.0,
    )
    assert create_resp.status_code == 201
    scan_id = create_resp.json()["scan_id"]

    resp = requests.get(
        f"{base_url}/api/scans/{scan_id}/events",
        stream=True,
        timeout=(2.0, 20.0),
    )
    assert resp.status_code == 200
    batches: list[dict] = []
    event_name: str | None = None
    last_id: str | None = None
    data_lines: list[str] = []
    try:
        for raw_line in resp.iter_lines(decode_unicode=True):
            if raw_line is None:
                continue
            line = raw_line.rstrip("\r")
            if line == "":
                if data_lines:
                    assert event_name == "scan_batch"
                    batch = json.loads("\n".join(data_lines))
                    assert last_id == str(batch["seq"])
                    batches.append(batch)
                event_name = None
                last_id = None
                data_lines = []
                continue
            if line.startswith(":"):
                continue
            if line.startswith("event:"):
                event_name = line.split(":", 1)[1].strip()
            elif line.startswith("id:"):
                last_id = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                data_lines.append(line.split(":", 1)[1].lstrip())
    finally:
        resp.close()

    assert batches
    assert [batch["seq"] for batch in batches] == list(range(1, len(batches) + 1))
    assert {batch["scan_id"] for batch in batches} == {scan_id}
    statuses = [batch["events"][0]["data"]["status"] for batch in batches]
    assert statuses[-1] == "completed"
    assert set(statuses) <= {"queued", "running", "completed"}

    node_ids_by_key: dict[str, int] = {}
    edge_ids_by_key: dict[tuple[str, str, str], int] = {}
    graph_node_counts: list[int] = []
    final_graph = None
    for batch in batches:
        assert [event["type"] for event in batch["events"]] == ["scan_status", "graph"]
        status_event = batch["events"][0]["data"]
        graph = batch["events"][1]["data"]
        assert graph["scan_id"] == scan_id
        assert graph["status"] == status_event["status"]
        assert graph["view"] == "overview"
        assert {node["node_type"] for node in graph["nodes"]} <= {"page", "domain"}
        assert {
            edge["relation"] for edge in graph["edges"]
        } <= {"PAGE_LINKS_TO", "DOMAIN_USED_BY_PAGE"}
        graph_node_counts.append(len(graph["nodes"]))
        if status_event["status"] == "completed":
            final_graph = graph

        nodes_by_id = {node["id"]: node["stable_key"] for node in graph["nodes"]}
        for node in graph["nodes"]:
            if node["stable_key"] in node_ids_by_key:
                assert node_ids_by_key[node["stable_key"]] == node["id"]
            else:
                node_ids_by_key[node["stable_key"]] = node["id"]
        for edge in graph["edges"]:
            key = (
                nodes_by_id[edge["source_id"]],
                nodes_by_id[edge["target_id"]],
                edge["relation"],
            )
            if key in edge_ids_by_key:
                assert edge_ids_by_key[key] == edge["id"]
            else:
                edge_ids_by_key[key] = edge["id"]

    assert any(
        later > earlier
        for earlier, later in zip(graph_node_counts, graph_node_counts[1:])
    ), f"expected graph growth across batches, saw {graph_node_counts}"
    assert final_graph is not None
    assert final_graph["nodes"]
    final_status = batches[-1]["events"][0]["data"]
    assert final_status["counters"]["pages_visited"] >= 1
    assert final_status["counters"]["requests_captured"] > 0
    assert app.state.scan_event_broker.get_channel(scan_id) is not None
    assert app.state.scan_event_broker.get_channel(scan_id).closed is True
