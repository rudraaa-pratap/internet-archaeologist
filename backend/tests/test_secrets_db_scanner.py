"""Phase 3 Part 4 tests for backend/scripts/scan_db_for_secrets.py."""

from __future__ import annotations

import asyncio
import socket
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI, Request as FastAPIRequest
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy.orm import Session, sessionmaker

from app.db import create_db_engine, init_db
from app.models import Page, RequestRecord, Scan
from app.scanner.crawler import crawl
from scripts.scan_db_for_secrets import scan_db_for_secrets
from tests.conftest import BACKEND_ROOT, REPO_ROOT, start_uvicorn_in_thread, stop_uvicorn_in_thread

SCRIPT_PATH = BACKEND_ROOT / "scripts" / "scan_db_for_secrets.py"


def _bind_dual_loopback() -> tuple[int, list[socket.socket]]:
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


def test_secrets_scan_is_clean_for_test_only_secret_page(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A real crawl of a test-only page with cookies/Authorization/token= must scan clean."""
    seen_auth_headers: list[str | None] = []
    seen_tokens: list[str | None] = []

    # Test-only server (not a sixth page in fixtures/test-site/).
    app = FastAPI()

    @app.get("/", response_class=HTMLResponse)
    def secret_page() -> HTMLResponse:
        html = """<!DOCTYPE html>
<html>
<head><title>Scanner Secrets Page</title></head>
<body>
  <a href="/next?session=xyz&ok=1">Next</a>
  <script>
    document.cookie = "js_cookie=client_cookie_secret_clean_111; path=/";
    window.__sent = fetch("/api/secret?token=abc123&session=xyz&keep=yes", {
      headers: { "Authorization": "Bearer top_secret_auth_clean_222" }
    });
  </script>
</body>
</html>"""
        resp = HTMLResponse(content=html)
        resp.set_cookie("srv_cookie", "server_cookie_secret_clean_333", path="/")
        return resp

    @app.get("/api/secret")
    def api_secret(request: FastAPIRequest, token: str | None = None) -> JSONResponse:
        seen_auth_headers.append(request.headers.get("authorization"))
        seen_tokens.append(token)
        return JSONResponse({"ok": True})

    @app.get("/next", response_class=HTMLResponse)
    def next_page() -> HTMLResponse:
        return HTMLResponse("<title>Next</title>")

    port, sockets = _bind_dual_loopback()
    server, thread = start_uvicorn_in_thread(app, sockets)
    db_path = tmp_path / "clean_secrets_scan.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    SessionFactory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", port)

    sentinels = (
        "server_cookie_secret_clean_333",
        "client_cookie_secret_clean_111",
        "top_secret_auth_clean_222",
        "abc123",
        "xyz",
    )
    try:
        with SessionFactory() as db:
            scan = Scan(
                start_url=f"http://127.0.0.1:{port}/",
                status="queued",
                config_json={
                    "max_pages": 5,
                    "max_depth": 1,
                    "same_origin_only": True,
                    "page_timeout_ms": 10000,
                    "settle_time_ms": 200,
                },
                warnings_json=[],
                cancel_requested=False,
            )
            db.add(scan)
            db.commit()
            db.refresh(scan)
            res = asyncio.run(crawl(scan, db, allowed_port=port))
            assert res.status == "completed"
            assert seen_auth_headers == ["Bearer top_secret_auth_clean_222"]
            assert seen_tokens == ["abc123"]
            rows = db.query(RequestRecord).filter(RequestRecord.scan_id == scan.id).all()
            assert any("token=[REDACTED]" in r.url for r in rows)
            assert any("session=[REDACTED]" in r.url for r in rows)

        findings = scan_db_for_secrets(db_path, sentinels)
        assert findings == [], f"Expected a clean scan, got: {findings}"

        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), str(db_path), *sentinels],
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
            timeout=30,
        )
        assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
        assert "OK" in proc.stdout
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


def test_secrets_scan_finds_column_leak_and_raw_bytes_only_leak(
    tmp_path: Path,
) -> None:
    # A: leak into a real table column.
    col_db = tmp_path / "column_leak.db"
    engine = create_db_engine(f"sqlite:///{col_db}")
    init_db(engine)
    SessionFactory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    column_sentinel = "COLUMN_LEAK_SENTINEL_444"
    with SessionFactory() as db:
        scan = Scan(
            start_url=f"https://example.com/?leak={column_sentinel}",
            status="queued",
            config_json={},
            warnings_json=[],
            cancel_requested=False,
        )
        db.add(scan)
        db.commit()
    engine.dispose()

    col_findings = scan_db_for_secrets(col_db, [column_sentinel])
    assert any(
        f.kind == "sentinel"
        and f.location.startswith("scans.start_url")
        and column_sentinel in f.detail
        for f in col_findings
    ), f"Column leak not found: {col_findings}"

    proc_col = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), str(col_db), column_sentinel],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        timeout=30,
    )
    assert proc_col.returncode == 1
    assert "FOUND" in proc_col.stdout

    # B: leak only into the raw .db bytes (never stored in any table/column).
    raw_db = tmp_path / "raw_leak.db"
    engine2 = create_db_engine(f"sqlite:///{raw_db}")
    init_db(engine2)
    SessionFactory2 = sessionmaker(bind=engine2, autoflush=False, autocommit=False, expire_on_commit=False)
    with SessionFactory2() as db:
        scan2 = Scan(
            start_url="https://example.com/",
            status="queued",
            config_json={},
            warnings_json=[],
            cancel_requested=False,
        )
        db.add(scan2)
        db.commit()
    engine2.dispose()

    raw_sentinel = "RAW_BYTES_ONLY_LEAK_555"
    with open(raw_db, "ab") as handle:
        handle.write(b"\x00" + raw_sentinel.encode("utf-8") + b"\x00")

    raw_findings = scan_db_for_secrets(raw_db, [raw_sentinel])
    sentinel_findings = [
        f for f in raw_findings if f.kind == "sentinel" and raw_sentinel in f.detail
    ]
    assert sentinel_findings, f"Raw-bytes leak not found: {raw_findings}"
    assert all(f.location.startswith("raw:") for f in sentinel_findings), (
        f"Raw-only leak should not be in a column: {sentinel_findings}"
    )

    proc_raw = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), str(raw_db), raw_sentinel],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        timeout=30,
    )
    assert proc_raw.returncode == 1
    assert "raw:" in proc_raw.stdout


def test_secrets_scan_finds_forbidden_patterns_and_unredacted_query_params(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "pattern_leak.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    SessionFactory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    with SessionFactory() as db:
        scan = Scan(
            start_url="https://example.com/?token=plain_token_value&session=plain_session_value",
            status="queued",
            config_json={},
            warnings_json=[
                "Authorization: Bearer leaked_header_value",
                "Set-Cookie: sid=leaked_cookie_value",
            ],
            cancel_requested=False,
        )
        db.add(scan)
        db.commit()
        scan_id = scan.id
        page = Page(
            scan_id=scan_id,
            url="https://example.com/?password=plain_password_value",
            norm_key="https://example.com/",
            depth=0,
            status="visited",
            links_json=[],
        )
        db.add(page)
        db.commit()
    engine.dispose()

    findings = scan_db_for_secrets(db_path)
    kinds = {f.kind for f in findings}
    details = " | ".join(f.detail for f in findings)
    assert "unredacted_query" in kinds
    assert "pattern" in kinds
    assert "token='plain_token_value'" in details
    assert "session='plain_session_value'" in details
    assert "password='plain_password_value'" in details
    assert "Bearer header" in details
    assert "Authorization header" in details
    assert "Set-Cookie header" in details

    proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), str(db_path)],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        timeout=30,
    )
    assert proc.returncode == 1
