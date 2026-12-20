"""Phase 3 Part 4 tests: domain build runs before terminal status and counters."""

from __future__ import annotations

import socket
import time
from collections.abc import Generator
from pathlib import Path

import pytest
import requests
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.analysis import domains as domains_module
from app.db import create_db_engine, get_db, init_db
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
        time.sleep(0.02)
    raise AssertionError(
        f"Scan {scan_id} did not reach {target_statuses} within {timeout_s}s; last={last_body}"
    )


@pytest.fixture
def live_api_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[str, sessionmaker[Session], FastAPI], None, None]:
    db_path = tmp_path / "phase3_part4.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    TestingSessionLocal = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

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


def test_completed_scan_has_domains_visible_with_terminal_status_and_counters(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, SessionLocal, app = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    create_resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 20, "max_depth": 2, "settle_time_ms": 150},
        timeout=2.0,
    )
    assert create_resp.status_code == 201
    scan_id = create_resp.json()["scan_id"]

    # The very first response that reports a terminal status must already
    # include the persisted domains (built before the final commit).
    done = _poll_scan_until(base_url, scan_id, {"completed", "failed", "cancelled"})
    assert done["status"] == "completed"
    assert done["counters"]["pages_visited"] == 5
    assert done["counters"]["domains"] == 2
    assert done["counters"]["blocked_requests"] == 0
    assert done["counters"]["failed_requests"] == 0

    with SessionLocal() as db:
        rows = db.scalars(
            select(Domain).where(Domain.scan_id == scan_id).order_by(Domain.hostname)
        ).all()
        assert {
            row.hostname: (row.registrable_domain, row.is_first_party) for row in rows
        } == {
            "127.0.0.1": ("127.0.0.1", True),
            "localhost": ("localhost", False),
        }
        db_request_count = len(
            db.scalars(select(RequestRecord).where(RequestRecord.scan_id == scan_id)).all()
        )
        assert done["counters"]["requests_captured"] == db_request_count
    assert app.state.scan_coordinator.active_scan_id is None


def test_cancelled_scan_builds_domains_before_cancelled_status(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, SessionLocal, app = live_api_env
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

    # Wait until requests to both fixture hosts have been captured, then cancel.
    deadline = time.monotonic() + 10.0
    both_hosts_seen = False
    while time.monotonic() < deadline:
        with SessionLocal() as db:
            urls = db.scalars(
                select(RequestRecord.url).where(RequestRecord.scan_id == scan_id)
            ).all()
        if any("127.0.0.1" in u for u in urls) and any("localhost" in u for u in urls):
            both_hosts_seen = True
            break
        time.sleep(0.03)
    assert both_hosts_seen

    cancel_resp = requests.post(f"{base_url}/api/scans/{scan_id}/cancel", timeout=2.0)
    assert cancel_resp.status_code == 200

    done = _poll_scan_until(base_url, scan_id, {"cancelled", "completed", "failed"}, timeout_s=5.0)
    assert done["status"] == "cancelled"
    assert done["counters"]["domains"] == 2
    with SessionLocal() as db:
        rows = db.scalars(select(Domain).where(Domain.scan_id == scan_id)).all()
        assert {(r.hostname, r.is_first_party) for r in rows} == {
            ("127.0.0.1", True),
            ("localhost", False),
        }
    assert app.state.scan_coordinator.active_scan_id is None


def test_failed_scan_builds_domains_and_domain_failure_preserves_original_error(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, SessionLocal, app = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    async def _partial_crawl_then_crash(scan, db, **kwargs):
        page = Page(
            scan_id=scan.id,
            url=f"{fixture_url}/",
            norm_key=f"{fixture_url}/",
            depth=0,
            status="visited",
            title="Fixture Home",
            links_json=[],
        )
        db.add(page)
        db.flush()
        db.add_all(
            [
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page.id,
                    url=f"{fixture_url}/",
                    method="GET",
                    resource_type="document",
                    status_code=200,
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page.id,
                    url=f"http://localhost:{fixture_port}/third-party/tracker.js",
                    method="GET",
                    resource_type="script",
                    status_code=200,
                ),
            ]
        )
        db.commit()
        raise RuntimeError("original crawler explosion")

    from app.scanner.crawler import crawl as real_crawl

    # A: failed scan with working domain build gets domains before "failed" is visible.
    app.state.scan_coordinator.crawl_fn = _partial_crawl_then_crash
    resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0, "settle_time_ms": 0},
        timeout=2.0,
    )
    assert resp.status_code == 201
    failed = _poll_scan_until(base_url, resp.json()["scan_id"], {"failed"})
    assert failed["error"] == "original crawler explosion"
    assert failed["counters"]["domains"] == 2
    with SessionLocal() as db:
        rows = db.scalars(
            select(Domain).where(Domain.scan_id == resp.json()["scan_id"])
        ).all()
        assert {(r.hostname, r.is_first_party) for r in rows} == {
            ("127.0.0.1", True),
            ("localhost", False),
        }
    assert app.state.scan_coordinator.active_scan_id is None

    # B: failed scan whose domain build also fails keeps the original error and
    # records the domain build failure as a warning, without hiding either.
    def _broken_domain_build(db: Session, scan: Scan):
        raise RuntimeError("domain database exploded")

    with monkeypatch.context() as mp:
        mp.setattr(domains_module, "rebuild_domains_for_scan", _broken_domain_build)
        resp2 = requests.post(
            f"{base_url}/api/scans",
            json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0, "settle_time_ms": 0},
            timeout=2.0,
        )
        assert resp2.status_code == 201
        scan_id2 = resp2.json()["scan_id"]
        failed2 = _poll_scan_until(base_url, scan_id2, {"failed"})
        assert failed2["status"] == "failed"
        assert failed2["error"] == "original crawler explosion"
        assert any(
            "Domain build failed" in w and "domain database exploded" in w
            for w in failed2["warnings"]
        )
        assert failed2["counters"]["domains"] == 0
        assert app.state.scan_coordinator.active_scan_id is None

    # Slot remains usable after both failed scans.
    app.state.scan_coordinator.crawl_fn = real_crawl
    resp3 = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0, "settle_time_ms": 0},
        timeout=2.0,
    )
    assert resp3.status_code == 201
    done3 = _poll_scan_until(base_url, resp3.json()["scan_id"], {"completed"})
    assert done3["status"] == "completed"
    assert done3["counters"]["domains"] == 2


def test_completed_scan_domain_build_failure_becomes_warning(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, SessionLocal, app = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    def _broken_domain_build(db: Session, scan: Scan):
        raise RuntimeError("simulated domain failure")

    monkeypatch.setattr(domains_module, "rebuild_domains_for_scan", _broken_domain_build)

    resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0, "settle_time_ms": 100},
        timeout=2.0,
    )
    assert resp.status_code == 201
    scan_id = resp.json()["scan_id"]
    done = _poll_scan_until(base_url, scan_id, {"completed", "failed", "cancelled"})
    assert done["status"] == "completed"
    assert done["error"] is None
    assert done["counters"]["requests_captured"] > 0
    assert done["counters"]["domains"] == 0
    assert any(
        "Domain build failed" in w and "simulated domain failure" in w
        for w in done["warnings"]
    )
    with SessionLocal() as db:
        assert db.scalars(select(Domain).where(Domain.scan_id == scan_id)).all() == []
    assert app.state.scan_coordinator.active_scan_id is None


def test_scan_warning_added_when_offline_snapshot_is_unavailable(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, SessionLocal, _ = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    def _missing_snapshot():
        raise RuntimeError("snapshot missing")

    monkeypatch.setattr(domains_module, "_create_offline_extractor", _missing_snapshot)

    resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0, "settle_time_ms": 100},
        timeout=2.0,
    )
    assert resp.status_code == 201
    scan_id = resp.json()["scan_id"]
    done = _poll_scan_until(base_url, scan_id, {"completed", "failed", "cancelled"})
    assert done["status"] == "completed"
    assert any("hostname-only" in w for w in done["warnings"])
    assert done["counters"]["domains"] == 2
    with SessionLocal() as db:
        rows = db.scalars(select(Domain).where(Domain.scan_id == scan_id)).all()
        assert {
            (row.hostname, row.registrable_domain, row.is_first_party) for row in rows
        } == {
            ("127.0.0.1", "127.0.0.1", True),
            ("localhost", "localhost", False),
        }


def test_domain_build_timeout_warns_and_does_not_delay_slot_release(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, _, app = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)
    monkeypatch.setattr("app.config.DOMAIN_BUILD_TIMEOUT_S", 0.05)

    async def _fast_crash(scan, db, **kwargs):
        raise RuntimeError("fast original failure")

    def _slow_domain_build(db: Session, scan: Scan):
        time.sleep(0.6)
        return None

    monkeypatch.setattr(domains_module, "rebuild_domains_for_scan", _slow_domain_build)
    app.state.scan_coordinator.crawl_fn = _fast_crash

    started = time.monotonic()
    resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0, "settle_time_ms": 0},
        timeout=2.0,
    )
    assert resp.status_code == 201
    failed = _poll_scan_until(base_url, resp.json()["scan_id"], {"failed"}, timeout_s=2.0)
    elapsed = time.monotonic() - started

    assert failed["status"] == "failed"
    assert failed["error"] == "fast original failure"
    assert any("Domain build timed out" in w for w in failed["warnings"])
    assert elapsed < 0.5, f"Scan slot was delayed by slow domain build ({elapsed:.2f}s)"
    assert app.state.scan_coordinator.active_scan_id is None


def test_get_scan_counters_report_blocked_and_failed_requests(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
) -> None:
    base_url, SessionLocal, _ = live_api_env
    with SessionLocal() as db:
        scan = Scan(
            start_url="http://127.0.0.1:8001/",
            status="completed",
            config_json={
                "max_pages": 20,
                "max_depth": 2,
                "same_origin_only": True,
                "page_timeout_ms": 15000,
                "settle_time_ms": 1500,
            },
            warnings_json=[],
            cancel_requested=False,
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)
        page = Page(
            scan_id=scan.id,
            url="http://127.0.0.1:8001/",
            norm_key="http://127.0.0.1:8001/",
            depth=0,
            status="visited",
            links_json=[],
        )
        db.add(page)
        db.commit()
        db.refresh(page)
        db.add_all(
            [
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page.id,
                    url="http://127.0.0.1:8001/",
                    method="GET",
                    resource_type="document",
                    status_code=200,
                    blocked=False,
                    failed=False,
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page.id,
                    url="http://127.0.0.1:9999/blocked-1",
                    method="GET",
                    resource_type="fetch",
                    status_code=None,
                    blocked=True,
                    failed=False,
                    failure_text="PORT_NOT_ALLOWED",
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page.id,
                    url="http://127.0.0.1:9999/blocked-2",
                    method="GET",
                    resource_type="fetch",
                    status_code=None,
                    blocked=True,
                    failed=False,
                    failure_text="PORT_NOT_ALLOWED",
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page.id,
                    url="http://127.0.0.1:9999/failed-1",
                    method="GET",
                    resource_type="fetch",
                    status_code=None,
                    blocked=False,
                    failed=True,
                    failure_text="UPSTREAM_CONNECT_FAILED",
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page.id,
                    url="http://127.0.0.1:8001/unfinished.js",
                    method="GET",
                    resource_type="script",
                    status_code=None,
                    blocked=False,
                    failed=False,
                    failure_text="UNFINISHED:timeout",
                ),
            ]
        )
        db.commit()
        scan_id = scan.id

    body = requests.get(f"{base_url}/api/scans/{scan_id}", timeout=2.0).json()
    assert body["counters"] == {
        "pages_visited": 1,
        "requests_captured": 5,
        "domains": 0,
        "blocked_requests": 2,
        "failed_requests": 1,
    }
