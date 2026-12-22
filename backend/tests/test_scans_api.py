"""Integration tests for SQLite 6-table schema, clamping warnings, and Phase 1 API routes."""

from __future__ import annotations

import socket
from collections.abc import Generator
from pathlib import Path

import pytest
import requests
from sqlalchemy import inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.config import (
    MAX_DEPTH_CAP,
    MAX_PAGES_CAP,
    MIN_DEPTH,
    MIN_PAGE_TIMEOUT_MS,
    MIN_PAGES,
    MIN_SETTLE_TIME_MS,
    PAGE_TIMEOUT_MS_CAP,
    SETTLE_TIME_MS_CAP,
)
from app.db import create_db_engine, get_db, init_db
from app.main import create_app
from app.models import Edge, Node, Page, RequestRecord, Scan
from app.schemas import ScanRequest, clamp_scan_config
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread


def _bind_single_loopback_ephemeral() -> tuple[int, list[socket.socket]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(128)
    sock.setblocking(False)
    return port, [sock]


@pytest.fixture
def api_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[tuple[str, sessionmaker[Session]], None, None]:
    """Start FastAPI with an isolated SQLite DB and mocked DNS (no internet)."""
    db_path = tmp_path / "phase1_test.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    # Mock DNS so public domain tests work offline while allowing local HTTP test client connections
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
    monkeypatch.delenv("DEV_ALLOW_LOCALHOST", raising=False)

    app = create_app(start_scans=False)
    app.state.session_factory = TestingSessionLocal

    def _override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db

    port, sockets = _bind_single_loopback_ephemeral()
    server, thread = start_uvicorn_in_thread(app, sockets)
    try:
        yield f"http://127.0.0.1:{port}", TestingSessionLocal
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


def test_sqlite_schema_tables_indexes_and_edge_constraint(tmp_path: Path) -> None:
    engine = create_db_engine(f"sqlite:///{tmp_path / 'schema.db'}")
    init_db(engine)
    inspector = inspect(engine)

    tables = set(inspector.get_table_names())
    assert tables == {
        "scans",
        "pages",
        "requests",
        "domains",
        "nodes",
        "edges",
        "technology_detections",
    }

    tech_indexes = {idx["name"] for idx in inspector.get_indexes("technology_detections")}
    assert "uq_technology_detections_scan_rule" in tech_indexes

    req_indexes = {idx["name"] for idx in inspector.get_indexes("requests")}
    assert {"ix_requests_scan_page", "ix_requests_scan_resource_type", "ix_requests_scan_status_code"} <= req_indexes

    node_indexes = {idx["name"] for idx in inspector.get_indexes("nodes")}
    assert "uq_nodes_scan_stable_key" in node_indexes

    edge_indexes = {idx["name"] for idx in inspector.get_indexes("edges")}
    assert {"uq_edges_scan_src_tgt_rel", "ix_edges_scan_source", "ix_edges_scan_target"} <= edge_indexes

    page_indexes = {idx["name"] for idx in inspector.get_indexes("pages")}
    assert "uq_pages_scan_norm_key" in page_indexes

    SessionFactory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    with SessionFactory() as db:
        scan = Scan(start_url="https://example.com", status="queued", config_json={}, warnings_json=[])
        db.add(scan)
        db.flush()

        page = Page(scan_id=scan.id, url="https://example.com/", norm_key="https://example.com/", depth=0, status="visited")
        db.add(page)
        db.flush()

        req = RequestRecord(
            scan_id=scan.id,
            page_id=page.id,
            url="https://example.com/",
            method="GET",
            resource_type="document",
        )
        n1 = Node(scan_id=scan.id, node_type="page", stable_key="page:1", label="Home", metadata_json={})
        n2 = Node(scan_id=scan.id, node_type="domain", stable_key="domain:example.com", label="example.com", metadata_json={})
        db.add_all([req, n1, n2])
        db.flush()

        # Both null violates CHECK constraint
        bad_edge_none = Edge(
            scan_id=scan.id,
            source_id=n1.id,
            target_id=n2.id,
            relation="DOMAIN_USED_BY_PAGE",
            request_id=None,
            evidence_page_id=None,
        )
        db.add(bad_edge_none)
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()

        # Re-create valid parent rows and test both non-null violates CHECK constraint
        scan = Scan(start_url="https://example.com", status="queued", config_json={}, warnings_json=[])
        db.add(scan)
        db.flush()
        page = Page(scan_id=scan.id, url="https://example.com/", norm_key="https://example.com/", depth=0, status="visited")
        db.add(page)
        db.flush()
        req = RequestRecord(scan_id=scan.id, page_id=page.id, url="https://example.com/", method="GET", resource_type="document")
        n1 = Node(scan_id=scan.id, node_type="page", stable_key="page:1", label="Home", metadata_json={})
        n2 = Node(scan_id=scan.id, node_type="domain", stable_key="domain:example.com", label="example.com", metadata_json={})
        db.add_all([req, n1, n2])
        db.flush()

        bad_edge_both = Edge(
            scan_id=scan.id,
            source_id=n1.id,
            target_id=n2.id,
            relation="DOMAIN_USED_BY_PAGE",
            request_id=req.id,
            evidence_page_id=page.id,
        )
        db.add(bad_edge_both)
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()

    engine.dispose()


def test_clamp_scan_config_above_caps_and_below_mins() -> None:
    req_high = ScanRequest(
        url="https://example.com/",
        max_pages=999,
        max_depth=10,
        same_origin_only=True,
        page_timeout_ms=120000,
        settle_time_ms=60000,
    )
    cfg_high, warnings_high = clamp_scan_config(req_high)
    assert cfg_high == {
        "max_pages": MAX_PAGES_CAP,
        "max_depth": MAX_DEPTH_CAP,
        "same_origin_only": True,
        "page_timeout_ms": PAGE_TIMEOUT_MS_CAP,
        "settle_time_ms": SETTLE_TIME_MS_CAP,
    }
    assert len(warnings_high) == 4
    assert any("max_pages clamped from 999 to 50" in w for w in warnings_high)
    assert any("max_depth clamped from 10 to 3" in w for w in warnings_high)
    assert any("page_timeout_ms clamped from 120000 to 30000" in w for w in warnings_high)
    assert any("settle_time_ms clamped from 60000 to 10000" in w for w in warnings_high)

    req_low = ScanRequest(
        url="https://example.com/",
        max_pages=0,
        max_depth=-2,
        same_origin_only=False,
        page_timeout_ms=10,
        settle_time_ms=-100,
    )
    cfg_low, warnings_low = clamp_scan_config(req_low)
    assert cfg_low == {
        "max_pages": MIN_PAGES,
        "max_depth": MIN_DEPTH,
        "same_origin_only": False,
        "page_timeout_ms": MIN_PAGE_TIMEOUT_MS,
        "settle_time_ms": MIN_SETTLE_TIME_MS,
    }
    assert len(warnings_low) == 4


def test_post_scans_rejects_blocked_invalid_url_and_invalid_config(
    api_env: tuple[str, sessionmaker[Session]],
) -> None:
    base_url, SessionLocal = api_env

    # Blocked target
    blocked = requests.post(
        f"{base_url}/api/scans",
        json={"url": "http://169.254.169.254/latest/meta-data/"},
        timeout=2.0,
    )
    assert blocked.status_code == 400
    assert blocked.json()["error"]["code"] == "BLOCKED_TARGET"

    # Invalid URL (malformed port / missing scheme)
    invalid_url = requests.post(
        f"{base_url}/api/scans",
        json={"url": "http://example.com:99999/"},
        timeout=2.0,
    )
    assert invalid_url.status_code == 400
    assert invalid_url.json()["error"]["code"] == "INVALID_URL"

    empty_url = requests.post(
        f"{base_url}/api/scans",
        json={"url": ""},
        timeout=2.0,
    )
    assert empty_url.status_code == 400
    assert empty_url.json()["error"]["code"] == "INVALID_URL"

    # Invalid config (bad type, bool for int, extra field, malformed JSON)
    bad_type = requests.post(
        f"{base_url}/api/scans",
        json={"url": "https://example.com/", "max_pages": "many"},
        timeout=2.0,
    )
    assert bad_type.status_code == 400
    assert bad_type.json()["error"]["code"] == "INVALID_CONFIG"

    bad_bool_int = requests.post(
        f"{base_url}/api/scans",
        json={"url": "https://example.com/", "max_pages": True},
        timeout=2.0,
    )
    assert bad_bool_int.status_code == 400
    assert bad_bool_int.json()["error"]["code"] == "INVALID_CONFIG"

    bad_extra = requests.post(
        f"{base_url}/api/scans",
        json={"url": "https://example.com/", "unexpected": 1},
        timeout=2.0,
    )
    assert bad_extra.status_code == 400
    assert bad_extra.json()["error"]["code"] == "INVALID_CONFIG"

    bad_json = requests.post(
        f"{base_url}/api/scans",
        data="{not json",
        headers={"Content-Type": "application/json"},
        timeout=2.0,
    )
    assert bad_json.status_code == 400
    assert bad_json.json()["error"]["code"] == "INVALID_CONFIG"

    with SessionLocal() as db:
        assert db.scalars(select(Scan)).all() == []


def test_post_and_get_scan_persists_clamped_config_and_warnings(
    api_env: tuple[str, sessionmaker[Session]],
) -> None:
    base_url, SessionLocal = api_env

    create_resp = requests.post(
        f"{base_url}/api/scans",
        json={
            "url": "https://example.com/",
            "max_pages": 250,
            "max_depth": 9,
            "same_origin_only": True,
            "page_timeout_ms": 99999,
            "settle_time_ms": 50000,
        },
        timeout=2.0,
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    scan_id = created["scan_id"]
    assert created["status"] == "queued"
    assert created["start_url"] == "https://example.com/"
    assert created["config"] == {
        "max_pages": MAX_PAGES_CAP,
        "max_depth": MAX_DEPTH_CAP,
        "same_origin_only": True,
        "page_timeout_ms": PAGE_TIMEOUT_MS_CAP,
        "settle_time_ms": SETTLE_TIME_MS_CAP,
    }
    assert len(created["warnings"]) == 4

    # Check GET /api/scans/{id}
    get_resp = requests.get(f"{base_url}/api/scans/{scan_id}", timeout=2.0)
    assert get_resp.status_code == 200
    body = get_resp.json()
    assert body["scan_id"] == scan_id
    assert body["status"] == "queued"
    assert body["start_url"] == "https://example.com/"
    assert body["config"] == created["config"]
    assert body["warnings"] == created["warnings"]
    assert body["counters"] == {
        "pages_visited": 0,
        "requests_captured": 0,
        "domains": 0,
        "blocked_requests": 0,
        "failed_requests": 0,
    }
    assert body["elapsed_ms"] is None
    assert body["cancel_requested"] is False

    # Verify saved database row directly
    with SessionLocal() as db:
        row = db.get(Scan, scan_id)
        assert row is not None
        assert row.status == "queued"
        assert row.start_url == "https://example.com/"
        assert row.config_json == created["config"]
        assert row.warnings_json == created["warnings"]

    # Unknown scan ID returns structured 404
    missing = requests.get(f"{base_url}/api/scans/non-existent-id", timeout=2.0)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "SCAN_NOT_FOUND"


def test_api_accepts_fixture_url_only_when_dev_allow_localhost_enabled(
    api_env: tuple[str, sessionmaker[Session]],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, _ = api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")

    ok = requests.post(f"{base_url}/api/scans", json={"url": f"{fixture_url}/"}, timeout=2.0)
    assert ok.status_code == 201
    assert ok.json()["status"] == "queued"

    # Wrong port on fixture host is still rejected
    wrong_port = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"http://127.0.0.1:{fixture_port + 1}/"},
        timeout=2.0,
    )
    assert wrong_port.status_code == 400
    assert wrong_port.json()["error"]["code"] == "BLOCKED_TARGET"
