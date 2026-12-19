"""Phase 2 Part 4 tests for scan lifecycle, concurrency, cancellation, recovery, and /pages API."""

from __future__ import annotations

import asyncio
import os
import socket
import subprocess
import threading
import time
from collections.abc import Generator
from datetime import datetime, timezone
from pathlib import Path

import pytest
import requests
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session, sessionmaker

from app.api.scans import INTERRUPTED_BY_RESTART_ERROR, NON_FIXTURE_GATE_ERROR
from app.db import create_db_engine, get_db, init_db
from app.main import create_app
from app.models import Scan
from app.scanner.browser import BrowserSession
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread


def _bind_single_loopback() -> tuple[int, list[socket.socket]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(128)
    sock.setblocking(False)
    return port, [sock]


def _get_descendant_chromium_pids() -> list[tuple[int, str]]:
    """Return any child/descendant Playwright driver or headless Chromium PIDs of this process."""
    out = subprocess.check_output(["ps", "-eo", "pid,ppid,comm"], text=True)
    children_by_ppid: dict[int, list[tuple[int, str]]] = {}
    for line in out.splitlines()[1:]:
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
        except ValueError:
            continue
        children_by_ppid.setdefault(ppid, []).append((pid, parts[2]))

    descendants: list[tuple[int, str]] = []
    stack = [os.getpid()]
    visited: set[int] = set()
    while stack:
        current = stack.pop()
        for child_pid, comm in children_by_ppid.get(current, []):
            if child_pid in visited:
                continue
            visited.add(child_pid)
            stack.append(child_pid)
            lowered = comm.lower()
            if any(token in lowered for token in ("chrome", "chromium", "headless", "node")):
                descendants.append((child_pid, comm))
    return descendants


def _poll_scan_until(
    base_url: str,
    scan_id: str,
    target_statuses: set[str],
    *,
    timeout_s: float = 15.0,
) -> dict:
    deadline = time.monotonic() + timeout_s
    last_body: dict = {}
    while time.monotonic() < deadline:
        resp = requests.get(f"{base_url}/api/scans/{scan_id}", timeout=2.0)
        assert resp.status_code == 200
        last_body = resp.json()
        if last_body["status"] in target_statuses:
            return last_body
        time.sleep(0.05)
    raise AssertionError(f"Scan {scan_id} did not reach {target_statuses} within {timeout_s}s; last={last_body}")


@pytest.fixture
def live_api_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[str, sessionmaker[Session], FastAPI], None, None]:
    """Start real FastAPI app with isolated SQLite DB and offline DNS mock for example.com."""
    db_path = tmp_path / "phase2_part4.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    real_getaddrinfo = socket.getaddrinfo

    def _mock_getaddrinfo(host, port, *args, **kwargs):
        if host.lower() == "example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", port or 0))]
        if host.lower() == "localhost":
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port or 0))]
        if host in ("127.0.0.1", "::1"):
            return real_getaddrinfo(host, port, *args, **kwargs)
        raise socket.gaierror(f"Mock DNS error for {host}")

    monkeypatch.setattr(socket, "getaddrinfo", _mock_getaddrinfo)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")

    app = create_app(start_scans=True)
    app.state.session_factory = TestingSessionLocal

    def _override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db

    port, sockets = _bind_single_loopback()
    server, thread = start_uvicorn_in_thread(app, sockets)
    try:
        yield f"http://127.0.0.1:{port}", TestingSessionLocal, app
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


def test_full_scan_lifecycle_and_pages_pagination(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, _, _ = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    create_resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 20, "max_depth": 2, "settle_time_ms": 50},
        timeout=2.0,
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    scan_id = created["scan_id"]
    assert created["status"] == "queued"

    final_status = _poll_scan_until(base_url, scan_id, {"completed", "failed", "cancelled"})
    assert final_status["status"] == "completed"
    assert final_status["started_at"] is not None
    assert final_status["finished_at"] is not None
    assert final_status["elapsed_ms"] is not None and final_status["elapsed_ms"] >= 0.0
    assert final_status["counters"]["pages_visited"] == 5
    assert final_status["error"] is None

    # Fixed elapsed_ms after finishing
    second_check = requests.get(f"{base_url}/api/scans/{scan_id}", timeout=2.0).json()
    assert second_check["elapsed_ms"] == final_status["elapsed_ms"]

    # GET /api/scans/{id}/pages
    pages_resp = requests.get(f"{base_url}/api/scans/{scan_id}/pages", timeout=2.0)
    assert pages_resp.status_code == 200
    pages_body = pages_resp.json()
    assert pages_body["scan_id"] == scan_id
    assert pages_body["total"] == 5
    items = pages_body["items"]
    assert len(items) == 5
    ids = [item["id"] for item in items]
    assert ids == sorted(ids)
    assert all(item["status"] == "visited" for item in items)
    by_key = {item["norm_key"]: item for item in items}
    assert by_key[f"{fixture_url}/old-page"]["title"] == "Redirect Target — Fixture Site"

    # Pagination is stable and ordered by id
    page_slice = requests.get(f"{base_url}/api/scans/{scan_id}/pages?limit=2&offset=2", timeout=2.0).json()
    assert page_slice["total"] == 5
    assert page_slice["limit"] == 2
    assert page_slice["offset"] == 2
    assert [item["id"] for item in page_slice["items"]] == ids[2:4]

    # Unknown scan ID returns 404 SCAN_NOT_FOUND
    missing_pages = requests.get(f"{base_url}/api/scans/does-not-exist/pages", timeout=2.0)
    assert missing_pages.status_code == 404
    assert missing_pages.json()["error"]["code"] == "SCAN_NOT_FOUND"


def test_elapsed_ms_is_live_while_running_and_fixed_after_finish(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, _, _ = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 2, "max_depth": 1, "settle_time_ms": 600},
        timeout=2.0,
    )
    assert resp.status_code == 201
    scan_id = resp.json()["scan_id"]

    running_body = _poll_scan_until(base_url, scan_id, {"running", "completed"})
    if running_body["status"] == "running":
        first_elapsed = running_body["elapsed_ms"]
        assert first_elapsed is not None
        time.sleep(0.15)
        second_body = requests.get(f"{base_url}/api/scans/{scan_id}", timeout=2.0).json()
        if second_body["status"] == "running":
            assert second_body["elapsed_ms"] > first_elapsed

    finished = _poll_scan_until(base_url, scan_id, {"completed"})
    again = requests.get(f"{base_url}/api/scans/{scan_id}", timeout=2.0).json()
    assert again["elapsed_ms"] == finished["elapsed_ms"]


def test_simultaneous_post_scans_one_succeeds_one_gets_409_and_recovers_after_done(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, _, _ = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    barrier = threading.Barrier(2)
    responses: list[requests.Response] = []
    lock = threading.Lock()

    def _fire() -> None:
        barrier.wait(timeout=5.0)
        r = requests.post(
            f"{base_url}/api/scans",
            json={"url": f"{fixture_url}/", "max_pages": 2, "max_depth": 1, "settle_time_ms": 300},
            timeout=5.0,
        )
        with lock:
            responses.append(r)

    t1 = threading.Thread(target=_fire)
    t2 = threading.Thread(target=_fire)
    t1.start()
    t2.start()
    t1.join(timeout=10.0)
    t2.join(timeout=10.0)

    statuses = sorted(r.status_code for r in responses)
    assert statuses == [201, 409]

    winner = next(r for r in responses if r.status_code == 201).json()
    rejected = next(r for r in responses if r.status_code == 409).json()
    assert rejected["error"]["code"] == "SCAN_ALREADY_RUNNING"

    # Wait for winner to finish, then verify concurrency slot is released
    _poll_scan_until(base_url, winner["scan_id"], {"completed"})
    third = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0, "settle_time_ms": 0},
        timeout=5.0,
    )
    assert third.status_code == 201
    _poll_scan_until(base_url, third.json()["scan_id"], {"completed"})


def test_concurrency_slot_released_if_runner_never_starts(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, SessionLocal, app = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    # Simulate _launch_scan_task failing before the runner ever starts
    async def _broken_launcher(target_app: FastAPI, scan_id: str) -> None:
        try:
            raise RuntimeError("Task spawn failed")
        finally:
            target_app.state.scan_coordinator.release(scan_id)

    with monkeypatch.context() as mp:
        mp.setattr("app.api.scans._launch_scan_task", _broken_launcher)

        resp1 = requests.post(
            f"{base_url}/api/scans",
            json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0, "settle_time_ms": 0},
            timeout=2.0,
        )
        assert resp1.status_code == 201
        time.sleep(0.1)
        assert app.state.scan_coordinator.active_scan_id is None

        # Clean up the simulated stuck queued DB row so a real scan can proceed
        with SessionLocal() as db:
            row = db.get(Scan, resp1.json()["scan_id"])
            assert row is not None
            row.status = "failed"
            db.commit()

    resp2 = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0, "settle_time_ms": 0},
        timeout=2.0,
    )
    assert resp2.status_code == 201
    done2 = _poll_scan_until(base_url, resp2.json()["scan_id"], {"completed"})
    assert done2["status"] == "completed"


def test_startup_recovery_marks_queued_and_running_scans_failed(tmp_path: Path) -> None:
    db_path = tmp_path / "recovery.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with TestingSessionLocal() as db:
        s_queued = Scan(start_url="http://127.0.0.1:8001/", status="queued", config_json={}, warnings_json=[])
        s_running = Scan(
            start_url="http://127.0.0.1:8001/",
            status="running",
            started_at=datetime.now(timezone.utc),
            config_json={},
            warnings_json=[],
        )
        s_done = Scan(
            start_url="http://127.0.0.1:8001/",
            status="completed",
            started_at=datetime.now(timezone.utc),
            finished_at=datetime.now(timezone.utc),
            config_json={},
            warnings_json=[],
        )
        db.add_all([s_queued, s_running, s_done])
        db.commit()
        q_id, r_id, d_id = s_queued.id, s_running.id, s_done.id

    app = create_app(start_scans=True)
    app.state.session_factory = TestingSessionLocal
    port, sockets = _bind_single_loopback()
    server, thread = start_uvicorn_in_thread(app, sockets)
    try:
        with TestingSessionLocal() as db:
            q_row = db.get(Scan, q_id)
            r_row = db.get(Scan, r_id)
            d_row = db.get(Scan, d_id)
            assert q_row is not None and r_row is not None and d_row is not None

            assert q_row.status == "failed"
            assert q_row.error == INTERRUPTED_BY_RESTART_ERROR
            assert q_row.finished_at is not None

            assert r_row.status == "failed"
            assert r_row.error == INTERRUPTED_BY_RESTART_ERROR
            assert r_row.finished_at is not None

            assert d_row.status == "completed"
            assert d_row.error is None
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


def test_cancel_rules_unknown_terminal_and_pre_start(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, SessionLocal, app = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    # 1. Unknown ID -> 404 SCAN_NOT_FOUND
    missing = requests.post(f"{base_url}/api/scans/non-existent-id/cancel", timeout=2.0)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "SCAN_NOT_FOUND"

    # 2. Terminal scans -> HTTP 200, unchanged
    with SessionLocal() as db:
        term_scans = [
            Scan(start_url=f"{fixture_url}/", status="completed", config_json={}, warnings_json=[], cancel_requested=False),
            Scan(start_url=f"{fixture_url}/", status="cancelled", config_json={}, warnings_json=[], cancel_requested=True),
            Scan(start_url=f"{fixture_url}/", status="failed", error="boom", config_json={}, warnings_json=[], cancel_requested=False),
        ]
        db.add_all(term_scans)
        db.commit()
        term_ids = [(s.id, s.status, s.cancel_requested) for s in term_scans]

    for sid, expected_status, expected_cancel in term_ids:
        r = requests.post(f"{base_url}/api/scans/{sid}/cancel", timeout=2.0)
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == expected_status
        assert body["cancel_requested"] is expected_cancel

    # 3. Cancelled while queued before runner starts -> ends as "cancelled" and never opens a browser
    browser_started = False
    orig_start = BrowserSession.start

    async def _spy_start(self) -> None:
        nonlocal browser_started
        browser_started = True
        await orig_start(self)

    monkeypatch.setattr(BrowserSession, "start", _spy_start)

    runner_gate = threading.Event()
    orig_run_bg = __import__("app.api.scans", fromlist=["run_scan_background"]).run_scan_background

    async def _gated_run_bg(target_app: FastAPI, scan_id: str) -> None:
        while not runner_gate.is_set():
            await asyncio.sleep(0.02)
        await orig_run_bg(target_app, scan_id)

    monkeypatch.setattr("app.api.scans.run_scan_background", _gated_run_bg)

    queued_resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 5, "max_depth": 1, "settle_time_ms": 0},
        timeout=2.0,
    )
    assert queued_resp.status_code == 201
    queued_id = queued_resp.json()["scan_id"]

    cancel_resp = requests.post(f"{base_url}/api/scans/{queued_id}/cancel", timeout=2.0)
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["cancel_requested"] is True

    runner_gate.set()
    done = _poll_scan_until(base_url, queued_id, {"cancelled", "completed", "failed"})
    assert done["status"] == "cancelled"
    assert browser_started is False
    assert app.state.scan_coordinator.active_scan_id is None


def test_mid_visit_cancel_stops_quickly_and_closes_all_chromium_processes(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, _, app = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    # Large settle_time_ms so the visit stays busy long enough to cancel mid-visit
    create_resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 5, "max_depth": 2, "settle_time_ms": 8000},
        timeout=2.0,
    )
    assert create_resp.status_code == 201
    scan_id = create_resp.json()["scan_id"]

    _poll_scan_until(base_url, scan_id, {"running"})
    # Give Chromium a brief moment to enter the slow page visit
    time.sleep(0.4)

    t0 = time.monotonic()
    cancel_resp = requests.post(f"{base_url}/api/scans/{scan_id}/cancel", timeout=2.0)
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["cancel_requested"] is True

    done = _poll_scan_until(base_url, scan_id, {"cancelled", "completed", "failed"}, timeout_s=5.0)
    cancel_elapsed = time.monotonic() - t0

    assert done["status"] == "cancelled"
    assert done["finished_at"] is not None
    assert cancel_elapsed < 3.0
    assert app.state.scan_coordinator.active_scan_id is None
    # Browser/Playwright must already be shut down before status became "cancelled"
    assert _get_descendant_chromium_pids() == []


def test_non_fixture_public_url_fails_immediately_without_opening_browser(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, _, app = live_api_env

    browser_started = False
    orig_start = BrowserSession.start

    async def _spy_start(self) -> None:
        nonlocal browser_started
        browser_started = True
        await orig_start(self)

    monkeypatch.setattr(BrowserSession, "start", _spy_start)

    create_resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": "https://example.com/", "max_pages": 5, "max_depth": 1},
        timeout=2.0,
    )
    assert create_resp.status_code == 201
    scan_id = create_resp.json()["scan_id"]

    done = _poll_scan_until(base_url, scan_id, {"failed", "completed", "cancelled"})
    assert done["status"] == "failed"
    assert done["error"] == NON_FIXTURE_GATE_ERROR
    assert done["finished_at"] is not None
    assert browser_started is False
    assert app.state.scan_coordinator.active_scan_id is None


def test_mid_scan_exception_marks_failed_closes_browser_and_releases_slot(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, _, app = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    async def _crashing_crawl(scan, db, **kwargs):
        # Open a real BrowserSession inside a simulated crash to verify finally cleanup
        async with BrowserSession(allowed_port=fixture_port) as session:
            await session.visit(f"{fixture_url}/", settle_time_ms=0)
            raise RuntimeError("Simulated database or crawler crash mid-scan")

    app.state.scan_coordinator.crawl_fn = _crashing_crawl

    create_resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 5, "max_depth": 1},
        timeout=2.0,
    )
    assert create_resp.status_code == 201
    scan_id = create_resp.json()["scan_id"]

    done = _poll_scan_until(base_url, scan_id, {"failed", "completed", "cancelled"})
    assert done["status"] == "failed"
    assert done["error"] is not None and "Simulated database or crawler crash mid-scan" in done["error"]
    assert done["finished_at"] is not None
    assert app.state.scan_coordinator.active_scan_id is None
    assert _get_descendant_chromium_pids() == []

    # Verify slot is usable again for a normal scan
    from app.scanner.crawler import crawl as real_crawl

    app.state.scan_coordinator.crawl_fn = real_crawl
    next_resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0, "settle_time_ms": 0},
        timeout=2.0,
    )
    assert next_resp.status_code == 201
    next_done = _poll_scan_until(base_url, next_resp.json()["scan_id"], {"completed"})
    assert next_done["status"] == "completed"


def test_cancel_from_different_thread_signals_loop_safely_and_cleans_up(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, _, app = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    create_resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 5, "max_depth": 2, "settle_time_ms": 8000},
        timeout=2.0,
    )
    assert create_resp.status_code == 201
    scan_id = create_resp.json()["scan_id"]

    _poll_scan_until(base_url, scan_id, {"running"})
    time.sleep(0.3)

    cancel_thread_errors: list[BaseException] = []

    def _cancel_worker() -> None:
        try:
            resp = requests.post(f"{base_url}/api/scans/{scan_id}/cancel", timeout=2.0)
            assert resp.status_code == 200
            assert resp.json()["cancel_requested"] is True
        except BaseException as exc:  # pragma: no cover
            cancel_thread_errors.append(exc)

    worker = threading.Thread(target=_cancel_worker)
    worker.start()
    worker.join(timeout=5.0)
    assert cancel_thread_errors == []

    done = _poll_scan_until(base_url, scan_id, {"cancelled", "completed", "failed"}, timeout_s=5.0)
    assert done["status"] == "cancelled"
    assert app.state.scan_coordinator.active_scan_id is None
    assert scan_id not in app.state.scan_coordinator.cancel_events
    assert _get_descendant_chromium_pids() == []

    # Verify request_cancel safely ignores a closed event loop
    closed_loop = asyncio.new_event_loop()
    closed_loop.close()
    app.state.scan_coordinator.register_cancel_event("closed-loop-scan", closed_loop)
    try:
        app.state.scan_coordinator.request_cancel("closed-loop-scan")
    finally:
        app.state.scan_coordinator.release("closed-loop-scan")
