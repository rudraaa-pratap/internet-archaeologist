"""Phase 6b hardening tests: responsible crawling, environment metadata, deletion, retention."""

from __future__ import annotations

import asyncio
import socket
import time
from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import requests
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.api.scans import purge_expired_scans
from app.config import PER_HOST_DELAY_S, RETENTION_DAYS, SCANNER_USER_AGENT
from app.db import create_db_engine, get_db, init_db
from app.main import create_app
from app.models import (
    Domain,
    Edge,
    Node,
    Page,
    RequestRecord,
    Scan,
    TechnologyDetectionRecord,
)
from app.scanner.crawler import crawl
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread


def _bind_single_loopback_ephemeral() -> tuple[int, list[socket.socket]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(128)
    sock.setblocking(False)
    return port, [sock]


def _bind_dual_loopback_ephemeral() -> tuple[int, list[socket.socket]]:
    for _ in range(20):
        s4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s4.bind(("127.0.0.1", 0))
        port = s4.getsockname()[1]
        s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        try:
            s6.bind(("::1", port))
        except OSError:
            s4.close()
            s6.close()
            continue
        s4.listen(128)
        s4.setblocking(False)
        s6.listen(128)
        s6.setblocking(False)
        return port, [s4, s6]
    raise RuntimeError("Could not bind dual loopback ephemeral port")


@pytest.fixture
def db_session_factory(tmp_path: Path) -> Generator[sessionmaker[Session], None, None]:
    db_path = tmp_path / "hardening_6b.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    try:
        yield factory
    finally:
        engine.dispose()


def _create_scan(
    db: Session,
    start_url: str,
    *,
    max_pages: int = 10,
    max_depth: int = 2,
    settle_time_ms: int = 0,
) -> Scan:
    scan = Scan(
        start_url=start_url,
        status="queued",
        config_json={
            "max_pages": max_pages,
            "max_depth": max_depth,
            "same_origin_only": True,
            "page_timeout_ms": 10000,
            "settle_time_ms": settle_time_ms,
        },
        warnings_json=[],
        cancel_requested=False,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def test_per_host_throttling_delays_repeated_page_visits_to_same_host(
    db_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = FastAPI()
    page_hits: list[tuple[str, float]] = []

    def _hit(path: str) -> None:
        page_hits.append((path, time.monotonic()))

    @app.get("/", response_class=HTMLResponse)
    def home() -> HTMLResponse:
        _hit("/")
        return HTMLResponse("<title>Home</title><a href='/a'>A</a>")

    @app.get("/a", response_class=HTMLResponse)
    def page_a() -> HTMLResponse:
        _hit("/a")
        return HTMLResponse("<title>A</title><a href='/b'>B</a>")

    @app.get("/b", response_class=HTMLResponse)
    def page_b() -> HTMLResponse:
        _hit("/b")
        return HTMLResponse("<title>B</title>")

    port, sockets = _bind_dual_loopback_ephemeral()
    server, thread = start_uvicorn_in_thread(app, sockets)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", port)
    try:
        with db_session_factory() as db:
            scan = _create_scan(db, f"http://127.0.0.1:{port}/", max_pages=5, max_depth=3)
            result = asyncio.run(
                crawl(
                    scan,
                    db,
                    allowed_port=port,
                    per_host_delay_s=0.15,
                    check_robots=False,
                )
            )
        assert result.pages_visited == 3
        assert [path for path, _ in page_hits] == ["/", "/a", "/b"]
        first_gap = page_hits[1][1] - page_hits[0][1]
        second_gap = page_hits[2][1] - page_hits[1][1]
        assert first_gap >= 0.12, f"Expected per-host delay between visits, got {first_gap:.3f}s"
        assert second_gap >= 0.12, f"Expected per-host delay between visits, got {second_gap:.3f}s"
        assert PER_HOST_DELAY_S > 0
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)


def test_robots_txt_disallowed_path_is_skipped_with_visible_warning_and_identifying_user_agent(
    db_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = FastAPI()
    hits: list[str] = []
    user_agents: list[tuple[str, str | None]] = []

    @app.middleware("http")
    async def _record_headers(request: Request, call_next):
        user_agents.append((request.url.path, request.headers.get("user-agent")))
        return await call_next(request)

    @app.get("/robots.txt", response_class=PlainTextResponse)
    def robots() -> PlainTextResponse:
        return PlainTextResponse("User-agent: *\nDisallow: /private\n")

    @app.get("/", response_class=HTMLResponse)
    def home() -> HTMLResponse:
        hits.append("/")
        return HTMLResponse(
            "<title>Home</title>"
            "<a href='/public'>Public</a>"
            "<a href='/private'>Private</a>"
        )

    @app.get("/public", response_class=HTMLResponse)
    def public() -> HTMLResponse:
        hits.append("/public")
        return HTMLResponse("<title>Public</title>")

    @app.get("/private", response_class=HTMLResponse)
    def private() -> HTMLResponse:
        hits.append("/private")
        return HTMLResponse("<title>Private</title>")

    port, sockets = _bind_dual_loopback_ephemeral()
    server, thread = start_uvicorn_in_thread(app, sockets)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", port)
    try:
        with db_session_factory() as db:
            scan = _create_scan(db, f"http://127.0.0.1:{port}/", max_pages=10, max_depth=1)
            result = asyncio.run(crawl(scan, db, allowed_port=port, per_host_delay_s=0))
            rows = db.scalars(select(Page).where(Page.scan_id == scan.id)).all()
            status_by_key = {row.norm_key: row.status for row in rows}

        assert result.pages_visited == 2
        assert result.pages_skipped == 1
        assert "/private" not in hits
        assert status_by_key[f"http://127.0.0.1:{port}/"] == "visited"
        assert status_by_key[f"http://127.0.0.1:{port}/public"] == "visited"
        assert status_by_key[f"http://127.0.0.1:{port}/private"] == "skipped"
        assert any(
            "robots.txt disallowed" in warning
            and f"http://127.0.0.1:{port}/private" in warning
            and "page skipped" in warning
            for warning in result.warnings
        )
        assert any(path == "/robots.txt" for path, _ in user_agents)
        assert all(ua == SCANNER_USER_AGENT for _, ua in user_agents)
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)


def test_robots_txt_missing_is_allowed_without_robots_warning(
    db_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = FastAPI()

    @app.get("/", response_class=HTMLResponse)
    def home() -> HTMLResponse:
        return HTMLResponse("<title>Home</title>")

    port, sockets = _bind_dual_loopback_ephemeral()
    server, thread = start_uvicorn_in_thread(app, sockets)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", port)
    try:
        with db_session_factory() as db:
            scan = _create_scan(db, f"http://127.0.0.1:{port}/", max_pages=1, max_depth=0)
            result = asyncio.run(crawl(scan, db, allowed_port=port, per_host_delay_s=0))
        assert result.pages_visited == 1
        assert not any("robots.txt" in warning for warning in result.warnings)
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)


def test_crawl_populates_environment_metadata_with_browser_version_and_time(
    fixture_server: tuple[str, int],
    db_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setenv("SCANNER_REGION", "fixture-crawl-lab")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)
    with db_session_factory() as db:
        scan = _create_scan(db, f"{fixture_url}/", max_pages=1, max_depth=0)
        asyncio.run(crawl(scan, db, allowed_port=fixture_port, per_host_delay_s=0))
        scan_id = scan.id

    with db_session_factory() as db:
        stored = db.get(Scan, scan_id)
        assert stored is not None
        env = stored.environment_json
        assert isinstance(env, dict)
        assert env["browser"] == "chromium"
        assert isinstance(env["browser_version"], str) and env["browser_version"]
        assert env["region"] == "fixture-crawl-lab"
        assert env["scanner_user_agent"] == SCANNER_USER_AGENT
        assert isinstance(env["python_version"], str) and env["python_version"]
        parsed = datetime.fromisoformat(env["timestamp"])
        assert parsed.tzinfo is not None
        assert abs((datetime.now(timezone.utc) - parsed).total_seconds()) < 60


def _seed_scan_with_children(db: Session, *, status: str = "completed") -> str:
    scan = Scan(
        start_url="http://127.0.0.1:8001/",
        status=status,
        started_at=datetime.now(timezone.utc),
        finished_at=datetime.now(timezone.utc) if status in ("completed", "failed", "cancelled") else None,
        config_json={"max_pages": 1, "max_depth": 0},
        warnings_json=[],
        cancel_requested=False,
    )
    db.add(scan)
    db.flush()
    page = Page(
        scan_id=scan.id,
        url="http://127.0.0.1:8001/",
        norm_key="http://127.0.0.1:8001/",
        depth=0,
        status="visited",
        links_json=[],
    )
    db.add(page)
    db.flush()
    req = RequestRecord(
        scan_id=scan.id,
        page_id=page.id,
        url="http://127.0.0.1:8001/",
        method="GET",
        resource_type="document",
        status_code=200,
    )
    domain = Domain(
        scan_id=scan.id,
        hostname="127.0.0.1",
        registrable_domain="127.0.0.1",
        is_first_party=True,
    )
    node_page = Node(
        scan_id=scan.id,
        node_type="page",
        stable_key="page:http://127.0.0.1:8001/",
        label="Home",
        metadata_json={},
    )
    node_domain = Node(
        scan_id=scan.id,
        node_type="domain",
        stable_key="domain:127.0.0.1",
        label="127.0.0.1",
        metadata_json={},
    )
    db.add_all([req, domain, node_page, node_domain])
    db.flush()
    edge = Edge(
        scan_id=scan.id,
        source_id=node_page.id,
        target_id=node_domain.id,
        relation="DOMAIN_USED_BY_PAGE",
        request_id=req.id,
        evidence_page_id=None,
        metadata_json={"count": 1},
    )
    detection = TechnologyDetectionRecord(
        scan_id=scan.id,
        rule_id="tech-test",
        rule_version="test-1",
        name="Test Tech",
        category="Testing",
        description="",
        confidence="high",
        interpretation="inferred",
        evidence_json=[],
        evidence_total=0,
    )
    db.add_all([edge, detection])
    db.commit()
    return scan.id


@pytest.fixture
def api_env(tmp_path: Path) -> Generator[tuple[str, sessionmaker[Session], FastAPI], None, None]:
    db_path = tmp_path / "hardening_api.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    app = create_app(start_scans=False)
    app.state.session_factory = SessionLocal

    def _override_get_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    port, sockets = _bind_single_loopback_ephemeral()
    server, thread = start_uvicorn_in_thread(app, sockets)
    try:
        yield f"http://127.0.0.1:{port}", SessionLocal, app
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


def test_delete_scan_endpoint_rules_and_cascade(
    api_env: tuple[str, sessionmaker[Session], FastAPI],
) -> None:
    base_url, SessionLocal, _ = api_env

    missing = requests.delete(f"{base_url}/api/scans/does-not-exist", timeout=2.0)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "SCAN_NOT_FOUND"

    with SessionLocal() as db:
        delete_id = _seed_scan_with_children(db, status="completed")
        keep_id = _seed_scan_with_children(db, status="completed")
        active_id = _seed_scan_with_children(db, status="running")
        queued_id = _seed_scan_with_children(db, status="queued")

    for scan_id in (active_id, queued_id):
        resp = requests.delete(f"{base_url}/api/scans/{scan_id}", timeout=2.0)
        assert resp.status_code == 409
        assert resp.json()["error"]["code"] == "SCAN_ACTIVE"

    resp = requests.delete(f"{base_url}/api/scans/{delete_id}", timeout=2.0)
    assert resp.status_code == 200
    assert resp.json() == {"scan_id": delete_id, "deleted": True}
    assert requests.get(f"{base_url}/api/scans/{delete_id}", timeout=2.0).status_code == 404
    assert requests.delete(f"{base_url}/api/scans/{delete_id}", timeout=2.0).status_code == 404

    with SessionLocal() as db:
        for model in (
            Page,
            RequestRecord,
            Domain,
            Node,
            Edge,
            TechnologyDetectionRecord,
        ):
            remaining = db.scalars(select(model).where(model.scan_id == delete_id)).all()
            assert remaining == [], f"{model.__name__} rows remained after delete"
        kept = db.get(Scan, keep_id)
        assert kept is not None
        assert db.scalars(select(Page).where(Page.scan_id == keep_id)).all()
        assert db.get(Scan, active_id) is not None
        assert db.get(Scan, queued_id) is not None


def test_retention_purges_only_expired_scans_and_all_child_rows(
    api_env: tuple[str, sessionmaker[Session], FastAPI],
) -> None:
    _, SessionLocal, app = api_env
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        old_completed = Scan(
            start_url="http://127.0.0.1:8001/old",
            status="completed",
            started_at=now - timedelta(days=8),
            finished_at=now - timedelta(days=8),
            config_json={},
            warnings_json=[],
            cancel_requested=False,
        )
        db.add(old_completed)
        db.flush()
        old_page = Page(
            scan_id=old_completed.id,
            url="http://127.0.0.1:8001/old",
            norm_key="http://127.0.0.1:8001/old",
            depth=0,
            status="visited",
            links_json=[],
        )
        db.add(old_page)
        db.flush()
        old_req = RequestRecord(
            scan_id=old_completed.id,
            page_id=old_page.id,
            url="http://127.0.0.1:8001/old",
            method="GET",
            resource_type="document",
            status_code=200,
        )
        old_node_page = Node(
            scan_id=old_completed.id,
            node_type="page",
            stable_key="page:http://127.0.0.1:8001/old",
            label="Old",
            metadata_json={},
        )
        old_node_domain = Node(
            scan_id=old_completed.id,
            node_type="domain",
            stable_key="domain:127.0.0.1",
            label="127.0.0.1",
            metadata_json={},
        )
        db.add_all([old_req, old_node_page, old_node_domain])
        db.flush()
        db.add(
            Edge(
                scan_id=old_completed.id,
                source_id=old_node_page.id,
                target_id=old_node_domain.id,
                relation="DOMAIN_USED_BY_PAGE",
                request_id=old_req.id,
                evidence_page_id=None,
                metadata_json={"count": 1},
            )
        )
        db.add(
            TechnologyDetectionRecord(
                scan_id=old_completed.id,
                rule_id="tech-old",
                rule_version="test-1",
                name="Old Tech",
                category="Testing",
                description="",
                confidence="high",
                interpretation="inferred",
                evidence_json=[],
                evidence_total=0,
            )
        )
        old_failed = Scan(
            start_url="http://127.0.0.1:8001/old-failed",
            status="failed",
            started_at=now - timedelta(days=9),
            finished_at=None,
            config_json={},
            warnings_json=[],
            cancel_requested=False,
        )
        recent = Scan(
            start_url="http://127.0.0.1:8001/recent",
            status="completed",
            started_at=now - timedelta(days=6, hours=23),
            finished_at=now - timedelta(days=6, hours=23),
            config_json={},
            warnings_json=[],
            cancel_requested=False,
        )
        db.add_all([old_failed, recent])
        db.commit()
        old_id = old_completed.id
        old_failed_id = old_failed.id
        recent_id = recent.id

    removed = purge_expired_scans(app, now=now)
    assert removed == 2
    assert RETENTION_DAYS == 7
    with SessionLocal() as db:
        assert db.get(Scan, old_id) is None
        assert db.get(Scan, old_failed_id) is None
        assert db.get(Scan, recent_id) is not None
        for model in (
            Page,
            RequestRecord,
            Domain,
            Node,
            Edge,
            TechnologyDetectionRecord,
        ):
            assert db.scalars(select(model).where(model.scan_id == old_id)).all() == []


def test_startup_lifespan_and_periodic_cleanup_remove_expired_scans(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "retention_startup.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    old_time = datetime.now(timezone.utc) - timedelta(days=8)
    with SessionLocal() as db:
        startup_old = Scan(
            start_url="http://127.0.0.1:8001/startup-old",
            status="completed",
            started_at=old_time,
            finished_at=old_time,
            config_json={},
            warnings_json=[],
            cancel_requested=False,
        )
        recent = Scan(
            start_url="http://127.0.0.1:8001/recent",
            status="completed",
            started_at=datetime.now(timezone.utc),
            finished_at=datetime.now(timezone.utc),
            config_json={},
            warnings_json=[],
            cancel_requested=False,
        )
        db.add_all([startup_old, recent])
        db.commit()
        startup_old_id = startup_old.id
        recent_id = recent.id

    monkeypatch.setattr("app.main.RETENTION_CLEANUP_INTERVAL_S", 0.05)
    app = create_app(start_scans=False)
    app.state.session_factory = SessionLocal
    port, sockets = _bind_single_loopback_ephemeral()
    server, thread = start_uvicorn_in_thread(app, sockets)
    try:
        with SessionLocal() as db:
            assert db.get(Scan, startup_old_id) is None
            assert db.get(Scan, recent_id) is not None
            periodic_old = Scan(
                start_url="http://127.0.0.1:8001/periodic-old",
                status="completed",
                started_at=old_time,
                finished_at=old_time,
                config_json={},
                warnings_json=[],
                cancel_requested=False,
            )
            db.add(periodic_old)
            db.commit()
            periodic_old_id = periodic_old.id

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            with SessionLocal() as db:
                if db.get(Scan, periodic_old_id) is None:
                    break
            time.sleep(0.05)
        with SessionLocal() as db:
            assert db.get(Scan, periodic_old_id) is None
            assert db.get(Scan, recent_id) is not None
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


@pytest.fixture
def live_api_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[str, sessionmaker[Session]], None, None]:
    db_path = tmp_path / "hardening_live.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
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
    port, sockets = _bind_single_loopback_ephemeral()
    server, thread = start_uvicorn_in_thread(app, sockets)
    try:
        yield f"http://127.0.0.1:{port}", SessionLocal
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


def test_live_scan_export_includes_environment_browser_version_and_time(
    live_api_env: tuple[str, sessionmaker[Session]],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, _ = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("SCANNER_REGION", "export-region")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0, "settle_time_ms": 0},
        timeout=2.0,
    )
    assert resp.status_code == 201
    scan_id = resp.json()["scan_id"]

    deadline = time.monotonic() + 15.0
    status_body: dict = {}
    while time.monotonic() < deadline:
        status_resp = requests.get(f"{base_url}/api/scans/{scan_id}", timeout=2.0)
        assert status_resp.status_code == 200
        status_body = status_resp.json()
        if status_body["status"] in ("completed", "failed", "cancelled"):
            break
        time.sleep(0.05)
    assert status_body.get("status") == "completed"

    export_resp = requests.get(f"{base_url}/api/scans/{scan_id}/export", timeout=2.0)
    assert export_resp.status_code == 200
    export_body = export_resp.json()
    env = export_body["environment"]
    assert isinstance(env, dict)
    assert env["browser"] == "chromium"
    assert isinstance(env["browser_version"], str) and env["browser_version"]
    assert env["region"] == "export-region"
    assert env["scanner_user_agent"] == SCANNER_USER_AGENT
    assert datetime.fromisoformat(env["timestamp"]).tzinfo is not None
    assert "robots.txt" in export_body["limitations"]
    assert "per-host throttling" in export_body["limitations"]
