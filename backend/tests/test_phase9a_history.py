"""Phase 9a tests: environment metadata region and scan history API."""

from __future__ import annotations

import json
import socket
from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import requests
from sqlalchemy.orm import Session, sessionmaker

from app.config import (
    DEFAULT_SCANNER_REGION,
    MAX_SCANNER_REGION_LENGTH,
    SCANNER_USER_AGENT,
)
from app.db import create_db_engine, get_db, init_db
from app.main import create_app
from app.models import Domain, Page, RequestRecord, Scan
from app.scanner.browser import build_environment_metadata
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread


def _bind_single_loopback() -> tuple[int, list[socket.socket]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(128)
    sock.setblocking(False)
    return port, [sock]


@pytest.fixture
def api_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Generator[tuple[str, sessionmaker[Session]], None, None]:
    """Start FastAPI with an isolated SQLite DB and offline DNS mock."""
    db_path = tmp_path / "phase9a.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    TestingSessionLocal = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    real_getaddrinfo = socket.getaddrinfo

    def _mock_getaddrinfo(host, port, *args, **kwargs):
        if host.lower() == "example.com":
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "",
                    ("93.184.216.34", port or 0),
                )
            ]
        if host.lower() in ("localhost", "127.0.0.1", "::1"):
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

    port, sockets = _bind_single_loopback()
    server, thread = start_uvicorn_in_thread(app, sockets)
    try:
        yield f"http://127.0.0.1:{port}", TestingSessionLocal
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


def test_environment_metadata_includes_configured_region_and_is_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SCANNER_REGION", raising=False)
    env = build_environment_metadata()
    assert set(env) == {
        "browser",
        "browser_version",
        "region",
        "scanner_user_agent",
        "python_version",
        "timestamp",
    }
    assert env["browser"] is None
    assert env["browser_version"] is None
    assert env["region"] == DEFAULT_SCANNER_REGION
    assert env["scanner_user_agent"] == SCANNER_USER_AGENT
    parsed = datetime.fromisoformat(env["timestamp"])
    assert parsed.tzinfo is not None

    monkeypatch.setenv("SCANNER_REGION", "  eu-west-1  ")
    env = build_environment_metadata("123.0.4567.8")
    assert env["browser"] == "chromium"
    assert env["browser_version"] == "123.0.4567.8"
    assert env["region"] == "eu-west-1"

    monkeypatch.setenv("SCANNER_REGION", "   ")
    assert build_environment_metadata()["region"] == DEFAULT_SCANNER_REGION

    monkeypatch.setenv("SCANNER_REGION", "r" * (MAX_SCANNER_REGION_LENGTH + 10))
    assert build_environment_metadata()["region"] == "r" * MAX_SCANNER_REGION_LENGTH


def test_created_scan_stores_environment_metadata_and_history_lists_it(
    api_env: tuple[str, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, SessionLocal = api_env
    monkeypatch.setenv("SCANNER_REGION", "lab-region-1")
    secret = "HISTORY_SECRET_SENTINEL_9A"

    resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"https://example.com/?token={secret}"},
        timeout=2.0,
    )
    assert resp.status_code == 201
    created = resp.json()
    scan_id = created["scan_id"]

    # The scan status route still works alongside the new collection route.
    status_resp = requests.get(f"{base_url}/api/scans/{scan_id}", timeout=2.0)
    assert status_resp.status_code == 200
    assert status_resp.json()["scan_id"] == scan_id

    history_resp = requests.get(f"{base_url}/api/scans", timeout=2.0)
    assert history_resp.status_code == 200
    body = history_resp.json()
    assert body["total"] == 1
    assert body["limit"] == 100
    assert body["offset"] == 0
    assert len(body["items"]) == 1
    item = body["items"][0]

    assert set(item) == {
        "scan_id",
        "start_url",
        "status",
        "started_at",
        "finished_at",
        "elapsed_ms",
        "error",
        "warnings_count",
        "config",
        "counters",
        "environment",
    }
    assert item["scan_id"] == scan_id
    assert item["status"] == "queued"
    assert item["start_url"] == "https://example.com/?token=[REDACTED]"
    assert secret not in json.dumps(body)
    assert item["started_at"] is None
    assert item["finished_at"] is None
    assert item["elapsed_ms"] is None
    assert item["error"] is None
    assert item["warnings_count"] == len(created["warnings"])
    assert item["config"] == created["config"]
    assert item["counters"] == {
        "pages_visited": 0,
        "requests_captured": 0,
        "domains": 0,
        "blocked_requests": 0,
        "failed_requests": 0,
    }

    environment = item["environment"]
    assert isinstance(environment, dict)
    assert environment["region"] == "lab-region-1"
    assert environment["browser"] is None
    assert environment["browser_version"] is None
    assert environment["scanner_user_agent"] == SCANNER_USER_AGENT
    assert isinstance(environment["python_version"], str) and environment["python_version"]
    timestamp = datetime.fromisoformat(environment["timestamp"])
    assert timestamp.tzinfo is not None
    assert abs((datetime.now(timezone.utc) - timestamp).total_seconds()) < 60

    with SessionLocal() as db:
        row = db.get(Scan, scan_id)
        assert row is not None
        assert row.environment_json == environment


def test_scan_history_empty_db(api_env: tuple[str, sessionmaker[Session]]) -> None:
    base_url, _ = api_env
    resp = requests.get(f"{base_url}/api/scans", timeout=2.0)
    assert resp.status_code == 200
    assert resp.json() == {"total": 0, "limit": 100, "offset": 0, "items": []}


def test_scan_history_is_newest_first_paginated_and_bounds_validated(
    api_env: tuple[str, sessionmaker[Session]],
) -> None:
    base_url, _ = api_env
    scan_ids: list[str] = []
    for suffix in ("a", "b", "c"):
        resp = requests.post(
            f"{base_url}/api/scans",
            json={"url": f"https://example.com/{suffix}"},
            timeout=2.0,
        )
        assert resp.status_code == 201
        scan_ids.append(resp.json()["scan_id"])

    default_resp = requests.get(f"{base_url}/api/scans", timeout=2.0)
    assert default_resp.status_code == 200
    default_body = default_resp.json()
    assert default_body["total"] == 3
    assert [item["scan_id"] for item in default_body["items"]] == list(
        reversed(scan_ids)
    )

    page_resp = requests.get(
        f"{base_url}/api/scans?limit=2&offset=1", timeout=2.0
    )
    assert page_resp.status_code == 200
    page_body = page_resp.json()
    assert page_body["total"] == 3
    assert page_body["limit"] == 2
    assert page_body["offset"] == 1
    assert [item["scan_id"] for item in page_body["items"]] == [
        scan_ids[1],
        scan_ids[0],
    ]

    max_resp = requests.get(f"{base_url}/api/scans?limit=500", timeout=2.0)
    assert max_resp.status_code == 200
    assert max_resp.json()["limit"] == 500

    beyond_resp = requests.get(f"{base_url}/api/scans?offset=10", timeout=2.0)
    assert beyond_resp.status_code == 200
    assert beyond_resp.json()["total"] == 3
    assert beyond_resp.json()["items"] == []

    for query in ("limit=0", "limit=501", "offset=-1"):
        bad_resp = requests.get(f"{base_url}/api/scans?{query}", timeout=2.0)
        assert bad_resp.status_code == 400
        error = bad_resp.json()["error"]
        assert error["code"] == "INVALID_CONFIG"
        assert isinstance(error["message"], str) and error["message"]


def test_scan_history_counts_elapsed_legacy_config_and_redaction(
    api_env: tuple[str, sessionmaker[Session]],
) -> None:
    base_url, SessionLocal = api_env
    secret = "HISTORY_COUNTER_SECRET_42"
    started = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    finished = started + timedelta(milliseconds=1500)

    with SessionLocal() as db:
        scan = Scan(
            start_url=f"https://www.example.com/?token={secret}&lang=en",
            status="completed",
            started_at=started,
            finished_at=finished,
            config_json={"max_pages": 2},
            warnings_json=["first warning", "second warning"],
            environment_json=None,
            cancel_requested=False,
            error=None,
        )
        db.add(scan)
        db.flush()
        scan_id = scan.id

        pages = [
            Page(
                scan_id=scan_id,
                url="https://www.example.com/",
                norm_key="https://www.example.com/",
                depth=0,
                status="visited",
                links_json=[],
            ),
            Page(
                scan_id=scan_id,
                url="https://www.example.com/next",
                norm_key="https://www.example.com/next",
                depth=1,
                status="visited",
                links_json=[],
            ),
            Page(
                scan_id=scan_id,
                url="https://www.example.com/skipped",
                norm_key="https://www.example.com/skipped",
                depth=1,
                status="skipped",
                links_json=[],
            ),
            Page(
                scan_id=scan_id,
                url="https://www.example.com/queued",
                norm_key="https://www.example.com/queued",
                depth=1,
                status="queued",
                links_json=[],
            ),
        ]
        db.add_all(pages)
        db.flush()

        db.add_all(
            [
                RequestRecord(
                    scan_id=scan_id,
                    page_id=pages[0].id,
                    url="https://www.example.com/",
                    method="GET",
                    resource_type="document",
                    status_code=200,
                ),
                RequestRecord(
                    scan_id=scan_id,
                    page_id=pages[0].id,
                    url="https://www.example.com/app.js",
                    method="GET",
                    resource_type="script",
                    status_code=200,
                ),
                RequestRecord(
                    scan_id=scan_id,
                    page_id=pages[1].id,
                    url="http://127.0.0.1:9/blocked",
                    method="GET",
                    resource_type="xhr",
                    status_code=None,
                    blocked=True,
                    failure_text="ROUTE_GUARD_BLOCKED",
                ),
                RequestRecord(
                    scan_id=scan_id,
                    page_id=pages[1].id,
                    url="https://www.example.com/missing",
                    method="GET",
                    resource_type="image",
                    status_code=None,
                    failed=True,
                    failure_text="net::ERR_FAILED",
                ),
            ]
        )
        db.add_all(
            [
                Domain(
                    scan_id=scan_id,
                    hostname="www.example.com",
                    registrable_domain="example.com",
                    is_first_party=True,
                ),
                Domain(
                    scan_id=scan_id,
                    hostname="cdn.example.net",
                    registrable_domain="example.net",
                    is_first_party=False,
                ),
            ]
        )
        db.commit()

    resp = requests.get(f"{base_url}/api/scans", timeout=2.0)
    assert resp.status_code == 200
    body = resp.json()
    assert secret not in json.dumps(body)
    assert len(body["items"]) == 1
    item = body["items"][0]
    assert item["scan_id"] == scan_id
    assert item["start_url"] == "https://www.example.com/?token=[REDACTED]&lang=en"
    assert item["status"] == "completed"
    assert item["config"] == {"max_pages": 2}
    assert item["environment"] is None
    assert item["warnings_count"] == 2
    assert item["elapsed_ms"] == pytest.approx(1500.0)
    assert item["counters"] == {
        "pages_visited": 2,
        "requests_captured": 4,
        "domains": 2,
        "blocked_requests": 1,
        "failed_requests": 1,
    }
