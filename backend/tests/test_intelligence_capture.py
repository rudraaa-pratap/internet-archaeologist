"""Phase 7b tests: safe header/DOM capture, migration, and live persistence."""

from __future__ import annotations

import asyncio
import socket
import sqlite3
from collections.abc import Generator
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI, Response
from fastapi.responses import HTMLResponse
from sqlalchemy import inspect as sa_inspect, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.analysis.intelligence import builder as intelligence_builder
from app.analysis.intelligence.catalog import load_technology_catalog
from app.db import create_db_engine, init_db
from app.models import Page, RequestRecord, Scan, TechnologyDetectionRecord
from app.scanner.browser import BrowserSession, visit
from app.scanner.collectors import PageRequestCollector
from app.scanner.crawler import crawl
from app.scanner.egress_proxy import BlockReason, ProxyDecision
from app.scanner.safe_observations import (
    MAX_SAFE_HEADER_VALUE_LENGTH,
    extract_safe_response_headers,
    sanitize_dom_markers,
)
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
def db_env(tmp_path: Path) -> Generator[tuple[sessionmaker[Session], Path], None, None]:
    db_path = tmp_path / "intelligence_capture.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    try:
        yield factory, db_path
    finally:
        engine.dispose()


def _create_scan(db: Session, start_url: str, *, settle_time_ms: int = 100) -> Scan:
    scan = Scan(
        start_url=start_url,
        status="queued",
        config_json={
            "max_pages": 2,
            "max_depth": 0,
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


# ---------------------------------------------------------------------------
# 1. Safe header allowlist
# ---------------------------------------------------------------------------


def test_extract_safe_response_headers_allowlists_normalizes_and_bounds() -> None:
    headers = {
        "Content-Type": "text/html; charset=utf-8",
        "SERVER": "nginx/1.25",
        "X-Powered-By": [
            "PHP/8.3",
            "PHP/8.3",
            "ASP.NET",
            "Express",
            "Fourth",
            "Fifth",
            123,
        ],
        "Cf-Ray": "abc123",
        "Set-Cookie": "session=server_cookie_secret",
        "Cookie": "client=client_cookie_secret",
        "Authorization": "Bearer auth_secret",
        "X-Secret": "arbitrary_header_secret",
        "Content-Length": "42",
    }
    result = extract_safe_response_headers(headers)
    assert result == {
        "cf-ray": ["abc123"],
        "content-type": ["text/html; charset=utf-8"],
        "server": ["nginx/1.25"],
        "x-powered-by": ["PHP/8.3", "ASP.NET", "Express", "Fourth"],
    }
    assert list(result) == sorted(result)


def test_extract_safe_response_headers_clips_values_and_drops_non_strings() -> None:
    long_value = "A" * (MAX_SAFE_HEADER_VALUE_LENGTH + 200)
    result = extract_safe_response_headers(
        {
            "server": ["  nginx  ", "", None, 5, ["nested"]],
            "x-generator": long_value,
            "content-type": {"not": "a string"},
        }
    )
    assert result["server"] == ["nginx"]
    assert len(result["x-generator"][0]) == MAX_SAFE_HEADER_VALUE_LENGTH
    assert "content-type" not in result
    assert extract_safe_response_headers(None) == {}
    assert extract_safe_response_headers([("server", "nginx")]) == {}


def test_extract_safe_response_headers_drops_credential_like_values() -> None:
    result = extract_safe_response_headers(
        {
            "Server": "Bearer abc123",
            "X-Generator": "Set-Cookie: sid=1",
            "X-Powered-By": "Authorization: basic",
            "CF-Ray": "normal-value",
        }
    )
    assert result == {"cf-ray": ["normal-value"]}


def test_sanitize_dom_markers_keeps_only_allowlisted_keys_and_bounds_values() -> None:
    long_value = "B" * 600
    markers = sanitize_dom_markers(
        {
            "meta_generator": "WordPress 6.4",
            "html_attr:data-reactroot": "",
            "html_attr:ng-version": "17.2.0",
            "html_attr:data-other": "nope",
            "global:React": "present",
            "global:Vue": "false",
            "global:Shopify": "present",
            "global:SecretGlobal": "present",
            "html_attr:ng-version-extra": long_value,
            "meta_generator_extra": "nope",
        }
    )
    assert markers == {
        "global:React": "present",
        "global:Shopify": "present",
        "html_attr:data-reactroot": "",
        "html_attr:ng-version": "17.2.0",
        "meta_generator": "WordPress 6.4",
    }
    assert list(markers) == sorted(markers)

    clipped = sanitize_dom_markers({"meta_generator": long_value})
    assert len(clipped["meta_generator"]) == 512
    assert sanitize_dom_markers({"meta_generator": "   "}) == {}
    assert sanitize_dom_markers({"meta_generator": 5}) == {}
    assert sanitize_dom_markers({"html_attr:ng-version": "Set-Cookie: x"}) == {}
    assert sanitize_dom_markers(None) == {}
    assert sanitize_dom_markers(["meta_generator"]) == {}


# ---------------------------------------------------------------------------
# 2. Collector response header capture
# ---------------------------------------------------------------------------


def test_collector_persists_only_safe_headers_and_drops_secrets(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    factory, _ = db_env
    with factory() as db:
        scan = _create_scan(db, "http://127.0.0.1:8001/")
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

        collector = PageRequestCollector(db=db, scan_id=scan.id, page_id=page.id)
        req = SimpleNamespace(
            url="http://127.0.0.1:8001/",
            method="GET",
            resource_type="document",
            redirected_from=None,
        )
        collector._on_request(req)  # type: ignore[arg-type]
        collector._on_response(
            SimpleNamespace(
                request=req,
                status=200,
                headers={
                    "content-type": "text/html; charset=utf-8",
                    "server": "uvicorn",
                    "x-powered-by": "PHP/8.3",
                    "set-cookie": "sid=response_cookie_secret",
                    "authorization": "Bearer response_auth_secret",
                    "x-custom": "not-allowlisted",
                },
            )  # type: ignore[arg-type]
        )
        collector._on_requestfinished(req)  # type: ignore[arg-type]
        collector.close(unfinished_reason="page_ended")
        collector.flush_remaining_sync()

        rows = db.scalars(select(RequestRecord).where(RequestRecord.page_id == page.id)).all()
        assert len(rows) == 1
        row = rows[0]
        assert row.safe_headers_json == {
            "content-type": ["text/html; charset=utf-8"],
            "server": ["uvicorn"],
            "x-powered-by": ["PHP/8.3"],
        }
        serialized = repr(row.safe_headers_json)
        assert "response_cookie_secret" not in serialized
        assert "response_auth_secret" not in serialized
        assert "not-allowlisted" not in serialized


def test_collector_proxy_block_does_not_persist_spoofed_or_proxy_headers(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    factory, _ = db_env
    with factory() as db:
        scan = _create_scan(db, "http://127.0.0.1:8001/")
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

        decision = ProxyDecision(
            allowed=False,
            method="GET",
            host="127.0.0.1",
            port=8001,
            resolved_ip=None,
            reason=BlockReason.NON_GLOBAL_IP.value,
            timestamp=datetime.now(timezone.utc),
        )
        fake_proxy = SimpleNamespace(decisions=[decision])
        collector = PageRequestCollector(
            db=db,
            scan_id=scan.id,
            page_id=page.id,
            proxy=fake_proxy,  # type: ignore[arg-type]
        )
        # Ensure the decision is inside this collector's visit window.
        collector._visit_start_utc = datetime(2000, 1, 1, tzinfo=timezone.utc)
        req = SimpleNamespace(
            url="http://127.0.0.1:8001/blocked",
            method="GET",
            resource_type="document",
            redirected_from=None,
        )
        collector._on_request(req)  # type: ignore[arg-type]
        collector._on_response(
            SimpleNamespace(
                request=req,
                status=403,
                headers={
                    "x-proxy-block-reason": BlockReason.NON_GLOBAL_IP.value,
                    "server": "spoofed-upstream",
                },
            )  # type: ignore[arg-type]
        )
        collector._on_requestfinished(req)  # type: ignore[arg-type]
        collector.close(unfinished_reason="page_ended")
        collector.flush_remaining_sync()

        row = db.scalar(select(RequestRecord).where(RequestRecord.page_id == page.id))
        assert row is not None
        assert row.blocked is True
        assert row.status_code is None
        assert row.failure_text == BlockReason.NON_GLOBAL_IP.value
        assert row.safe_headers_json == {}


# ---------------------------------------------------------------------------
# 3. DOM marker extraction via real Chromium and live crawl persistence
# ---------------------------------------------------------------------------


def _build_marker_app() -> FastAPI:
    app = FastAPI()

    @app.get("/", response_class=HTMLResponse)
    def home() -> HTMLResponse:
        return HTMLResponse(
            """<!DOCTYPE html>
<html lang="en" data-reactroot="" ng-version="17.2.0" data-secret-attr="not-captured">
<head>
  <meta charset="utf-8" />
  <meta name="Generator" content="WordPress 6.4" />
  <title>Marker Page</title>
</head>
<body>
  <p>Marker page body secret text is never stored.</p>
  <script>
    window.React = {};
    window.__NEXT_DATA__ = { page: "home" };
    window.SecretGlobal = { secret: "not-captured" };
  </script>
</body>
</html>"""
        )

    return app


def test_browser_visit_extracts_only_allowlisted_dom_markers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = _build_marker_app()
    port, sockets = _bind_single_loopback()
    server, thread = start_uvicorn_in_thread(app, sockets)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", port)
    try:
        result = asyncio.run(
            visit(f"http://127.0.0.1:{port}/", settle_time_ms=50)
        )
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)

    assert result.ok is True
    assert result.dom_markers == {
        "global:React": "present",
        "global:__NEXT_DATA__": "present",
        "html_attr:data-reactroot": "",
        "html_attr:ng-version": "17.2.0",
        "meta_generator": "WordPress 6.4",
    }
    assert list(result.dom_markers) == sorted(result.dom_markers)
    assert "SecretGlobal" not in repr(result.dom_markers)
    assert "secret-attr" not in repr(result.dom_markers)


def test_live_crawl_persists_safe_observations_and_technology_detections(
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory, db_path = db_env
    app = _build_marker_app()

    @app.get("/headers-page")
    def headers_page() -> Response:
        return HTMLResponse(
            """<!DOCTYPE html><html><head><title>Headers Page</title></head>
<body><p>Body content</p></body></html>""",
            headers={
                "X-Powered-By": "PHP/8.3",
                "X-Secret": "arbitrary_header_secret_888",
            },
        )

    # Add a Set-Cookie header on the marker home page.
    @app.middleware("http")
    async def add_cookie(request, call_next):
        response = await call_next(request)
        response.set_cookie("srv", "cookie_secret_999", path="/")
        return response

    port, sockets = _bind_single_loopback()
    server, thread = start_uvicorn_in_thread(app, sockets)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", port)
    try:
        with factory() as db:
            scan = _create_scan(db, f"http://127.0.0.1:{port}/")
            result = asyncio.run(
                crawl(
                    scan,
                    db,
                    allowed_port=port,
                    per_host_delay_s=0,
                    check_robots=False,
                )
            )
            scan_id = scan.id
            assert result.status == "completed"
            pages = db.scalars(select(Page).where(Page.scan_id == scan_id)).all()
            visited = [p for p in pages if p.status == "visited"]
            assert len(visited) == 1
            assert visited[0].dom_markers_json == {
                "global:React": "present",
                "global:__NEXT_DATA__": "present",
                "html_attr:data-reactroot": "",
                "html_attr:ng-version": "17.2.0",
                "meta_generator": "WordPress 6.4",
            }

            requests_rows = db.scalars(
                select(RequestRecord).where(RequestRecord.scan_id == scan_id)
            ).all()
            doc_rows = [r for r in requests_rows if r.resource_type == "document"]
            assert len(doc_rows) == 1
            safe_headers = doc_rows[0].safe_headers_json
            assert safe_headers["content-type"] == ["text/html; charset=utf-8"]
            assert set(safe_headers) <= {
                "content-type",
                "server",
                "x-powered-by",
                "cf-ray",
                "x-aspnet-version",
                "x-drupal-cache",
                "x-generator",
                "x-shopify-stage",
                "x-vercel-id",
            }
            assert "set-cookie" not in safe_headers
            assert "cookie_secret_999" not in repr(safe_headers)
            assert "arbitrary_header_secret_888" not in repr(safe_headers)

            detections = db.scalars(
                select(TechnologyDetectionRecord).where(
                    TechnologyDetectionRecord.scan_id == scan_id
                )
            ).all()
            by_name = {row.name: row for row in detections}
            assert {"WordPress", "React"} <= set(by_name)
            catalog = load_technology_catalog()
            assert all(row.rule_version == catalog.version for row in detections)
            assert all(row.interpretation == "inferred" for row in detections)
            wordpress = by_name["WordPress"]
            kinds = {item["kind"] for item in wordpress.evidence_json}
            assert "html_marker" in kinds
            assert any(
                item["observed_value"] == "WordPress 6.4"
                for item in wordpress.evidence_json
            )
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)

    raw_bytes = db_path.read_bytes()
    for secret in (
        "cookie_secret_999",
        "arbitrary_header_secret_888",
        "Marker page body secret text is never stored.",
        "not-captured",
    ):
        assert secret.encode("utf-8") not in raw_bytes


def test_crawl_warns_when_intelligence_build_fails_without_failing_scan(
    db_env: tuple[sessionmaker[Session], Path],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory, _ = db_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    def _broken_catalog():
        from app.analysis.intelligence.catalog import RuleCatalogError

        raise RuleCatalogError("broken catalog")

    monkeypatch.setattr(intelligence_builder, "load_technology_catalog", _broken_catalog)

    with factory() as db:
        scan = _create_scan(db, f"{fixture_url}/", settle_time_ms=20)
        result = asyncio.run(
            crawl(
                scan,
                db,
                allowed_port=fixture_port,
                per_host_delay_s=0,
                check_robots=False,
            )
        )
        scan_id = scan.id
        assert result.status == "completed"
        assert any(
            "Intelligence build failed" in warning and "RuleCatalogError" in warning
            for warning in result.warnings
        )
        rows = db.scalars(
            select(TechnologyDetectionRecord).where(
                TechnologyDetectionRecord.scan_id == scan_id
            )
        ).all()
        assert rows == []


# ---------------------------------------------------------------------------
# 4. Backwards-compatible schema migration
# ---------------------------------------------------------------------------


def test_init_db_adds_new_observation_columns_to_legacy_database(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE scans (
            id VARCHAR(36) PRIMARY KEY,
            start_url TEXT NOT NULL,
            status VARCHAR(32) NOT NULL,
            started_at DATETIME,
            finished_at DATETIME,
            config_json JSON NOT NULL,
            warnings_json JSON NOT NULL,
            environment_json JSON,
            cancel_requested BOOLEAN NOT NULL,
            error TEXT
        );
        CREATE TABLE pages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id VARCHAR(36) NOT NULL,
            url TEXT NOT NULL,
            norm_key TEXT NOT NULL,
            title TEXT,
            depth INTEGER NOT NULL,
            status VARCHAR(32) NOT NULL,
            visited_at DATETIME,
            links_json JSON NOT NULL
        );
        CREATE TABLE requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id VARCHAR(36) NOT NULL,
            page_id INTEGER NOT NULL,
            url TEXT NOT NULL,
            method VARCHAR(16) NOT NULL,
            resource_type VARCHAR(64) NOT NULL,
            status_code INTEGER,
            started_ms FLOAT,
            duration_ms FLOAT,
            size_bytes INTEGER,
            failed BOOLEAN NOT NULL,
            failure_text TEXT,
            blocked BOOLEAN NOT NULL,
            redirected_from_id INTEGER
        );
        INSERT INTO scans (
            id, start_url, status, config_json, warnings_json, cancel_requested
        ) VALUES (
            'legacy-scan', 'http://127.0.0.1:8001/', 'completed', '{}', '[]', 0
        );
        INSERT INTO pages (
            scan_id, url, norm_key, title, depth, status, links_json
        ) VALUES (
            'legacy-scan', 'http://127.0.0.1:8001/', 'http://127.0.0.1:8001/',
            'Legacy', 0, 'visited', '[]'
        );
        INSERT INTO requests (
            scan_id, page_id, url, method, resource_type, status_code, failed, blocked
        ) VALUES (
            'legacy-scan', 1, 'http://127.0.0.1:8001/', 'GET', 'document', 200, 0, 0
        );
        """
    )
    conn.commit()
    conn.close()

    engine = create_db_engine(f"sqlite:///{db_path}")
    try:
        init_db(engine)
        inspector = sa_inspect(engine)
        assert "technology_detections" in inspector.get_table_names()
        assert "dom_markers_json" in {
            col["name"] for col in inspector.get_columns("pages")
        }
        assert "safe_headers_json" in {
            col["name"] for col in inspector.get_columns("requests")
        }

        SessionFactory = sessionmaker(
            bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
        )
        with SessionFactory() as db:
            page = db.scalar(select(Page).where(Page.scan_id == "legacy-scan"))
            req = db.scalar(select(RequestRecord).where(RequestRecord.scan_id == "legacy-scan"))
            assert page is not None and page.dom_markers_json == {}
            assert req is not None and req.safe_headers_json == {}

            # Re-running init_db is idempotent.
            init_db(engine)
            rows = db.execute(text("SELECT COUNT(*) FROM technology_detections")).scalar()
            assert rows == 0
    finally:
        engine.dispose()
