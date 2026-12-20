"""Phase 3 Part 3 tests: per-page request capture, redaction, blocks, caps, and resilience."""

from __future__ import annotations

import asyncio
import inspect
import os
import socket
import subprocess
import threading
import time
from collections.abc import Generator
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from fastapi import FastAPI, Request as FastAPIRequest, Response as FastAPIResponse
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy import inspect as sa_inspect, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.config import MAX_REQUESTS_PER_PAGE, MAX_STORED_URL_LENGTH
from app.db import create_db_engine, init_db
from app.models import Page, RequestRecord, Scan
from app.scanner.browser import BrowserSession
from app.scanner.collectors import PageRequestCollector, ROUTE_GUARD_BLOCKED_CODE, sanitize_request_url
from app.scanner.crawler import crawl
from app.scanner.egress_proxy import BlockReason
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread

# Chromium may automatically request /favicon.ico on HTML page loads even when no
# <link rel="icon"> exists in the fixture HTML; list it explicitly rather than hiding it.
EXPECTED_EXTRA_CHROMIUM_PATHS = frozenset({"/favicon.ico"})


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


def _start_connection_trap() -> tuple[
    int, list[tuple[str, int]], threading.Event, socket.socket, threading.Thread
]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(32)
    sock.settimeout(0.05)
    port = sock.getsockname()[1]
    hits: list[tuple[str, int]] = []
    stop_event = threading.Event()

    def _accept_loop() -> None:
        while not stop_event.is_set():
            try:
                conn, addr = sock.accept()
                hits.append(addr)
                conn.close()
            except TimeoutError:
                continue
            except OSError:
                break

    thread = threading.Thread(target=_accept_loop, daemon=True)
    thread.start()
    return port, hits, stop_event, sock, thread


def _get_descendant_browser_pids() -> list[tuple[int, str]]:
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


def _assert_port_closed(port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        with pytest.raises(OSError):
            s.connect(("127.0.0.1", port))


@pytest.fixture
def db_env(tmp_path: Path) -> Generator[tuple[sessionmaker[Session], Path], None, None]:
    db_path = tmp_path / "request_capture.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    try:
        yield factory, db_path
    finally:
        engine.dispose()


def _create_scan(
    db: Session,
    start_url: str,
    *,
    max_pages: int = 20,
    max_depth: int = 2,
    page_timeout_ms: int = 10000,
    settle_time_ms: int = 150,
) -> Scan:
    scan = Scan(
        start_url=start_url,
        status="queued",
        config_json={
            "max_pages": max_pages,
            "max_depth": max_depth,
            "same_origin_only": True,
            "page_timeout_ms": page_timeout_ms,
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
# 1. Production defaults & unit-level sanitization / out-of-order / late events
# ---------------------------------------------------------------------------


def test_production_defaults_and_url_sanitization(db_env: tuple[sessionmaker[Session], Path]) -> None:
    assert MAX_REQUESTS_PER_PAGE == 500
    assert MAX_STORED_URL_LENGTH == 2048
    sig_crawl = inspect.signature(crawl)
    assert sig_crawl.parameters["max_requests_per_page"].default == 500
    sig_col = inspect.signature(PageRequestCollector.__init__)
    assert sig_col.parameters["max_requests_per_page"].default == 500

    assert sanitize_request_url("data:text/plain;base64,SGVsbG8=") == "data:"
    assert sanitize_request_url("BLOB:http://127.0.0.1:8001/uuid-1234") == "blob:"
    assert sanitize_request_url("about:blank") == "about:"

    redacted = sanitize_request_url("http://127.0.0.1:8001/cb?token=abc123&session=xyz&ok=1")
    assert "abc123" not in redacted
    assert "xyz" not in redacted
    assert "token=[REDACTED]" in redacted
    assert "session=[REDACTED]" in redacted
    assert "ok=1" in redacted

    long_url = "http://127.0.0.1:8001/" + ("a" * 3000)
    capped = sanitize_request_url(long_url)
    assert len(capped) == MAX_STORED_URL_LENGTH


def test_out_of_order_post_failure_and_late_events_unit(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    factory, _ = db_env
    with factory() as db:
        scan = _create_scan(db, "http://127.0.0.1:8001/")
        p1 = Page(
            scan_id=scan.id,
            url="http://127.0.0.1:8001/",
            norm_key="http://127.0.0.1:8001/",
            depth=0,
            status="visited",
            links_json=[],
        )
        p2 = Page(
            scan_id=scan.id,
            url="http://127.0.0.1:8001/about",
            norm_key="http://127.0.0.1:8001/about",
            depth=1,
            status="visited",
            links_json=[],
        )
        db.add_all([p1, p2])
        db.commit()
        db.refresh(p1)
        db.refresh(p2)

        c1 = PageRequestCollector(db=db, scan_id=scan.id, page_id=p1.id)

        req_a = SimpleNamespace(
            url="http://127.0.0.1:8001/a.js",
            method="GET",
            resource_type="script",
            redirected_from=None,
            failure=None,
        )
        resp_a = SimpleNamespace(request=req_a, status=200, headers={})

        # Out-of-order: response before request, duplicate request, finished, then late requestfailed
        c1._on_response(resp_a)  # type: ignore[arg-type]
        c1._on_request(req_a)  # type: ignore[arg-type]
        c1._on_request(req_a)  # type: ignore[arg-type]
        c1._on_requestfinished(req_a)  # type: ignore[arg-type]
        req_a.failure = "net::ERR_ABORTED"
        c1._on_requestfailed(req_a)  # type: ignore[arg-type]

        # Post-failure late response & finished on failed request
        req_b = SimpleNamespace(
            url="http://127.0.0.1:8001/b.js",
            method="GET",
            resource_type="script",
            redirected_from=None,
            failure="net::ERR_CONNECTION_REFUSED",
        )
        c1._on_request(req_b)  # type: ignore[arg-type]
        c1._on_requestfailed(req_b)  # type: ignore[arg-type]
        resp_b = SimpleNamespace(request=req_b, status=200, headers={})
        c1._on_response(resp_b)  # type: ignore[arg-type]
        c1._on_requestfinished(req_b)  # type: ignore[arg-type]

        c1.close(unfinished_reason="page_ended")

        # Late events after collector closed must be ignored
        req_late = SimpleNamespace(
            url="http://127.0.0.1:8001/late.js",
            method="GET",
            resource_type="script",
            redirected_from=None,
            failure=None,
        )
        c1._on_request(req_late)  # type: ignore[arg-type]
        c1._on_response(SimpleNamespace(request=req_late, status=200, headers={}))  # type: ignore[arg-type]
        c1._on_requestfinished(req_late)  # type: ignore[arg-type]
        c1.flush_remaining_sync()

        # Page 2 collector must never receive Page 1's late events
        c2 = PageRequestCollector(db=db, scan_id=scan.id, page_id=p2.id)
        req_p2 = SimpleNamespace(
            url="http://127.0.0.1:8001/about.css",
            method="GET",
            resource_type="stylesheet",
            redirected_from=None,
            failure=None,
        )
        c2._on_request(req_p2)  # type: ignore[arg-type]
        c2._on_response(SimpleNamespace(request=req_p2, status=200, headers={}))  # type: ignore[arg-type]
        c2._on_requestfinished(req_p2)  # type: ignore[arg-type]
        c2.close(unfinished_reason="page_ended")
        c2.flush_remaining_sync()

        p1_rows = db.scalars(
            select(RequestRecord).where(RequestRecord.page_id == p1.id).order_by(RequestRecord.id)
        ).all()
        assert len(p1_rows) == 2
        assert p1_rows[0].url.endswith("/a.js")
        assert p1_rows[0].status_code == 200
        assert p1_rows[0].failed is False
        assert p1_rows[1].url.endswith("/b.js")
        assert p1_rows[1].failed is True
        assert p1_rows[1].status_code is None

        p2_rows = db.scalars(
            select(RequestRecord).where(RequestRecord.page_id == p2.id).order_by(RequestRecord.id)
        ).all()
        assert len(p2_rows) == 1
        assert p2_rows[0].url.endswith("/about.css")


def test_unit_batch_redirect_chain_sizes_failure_and_flush_recovery(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    """Verify multi-batch parent-before-child inserts, req.sizes() error fallback, and flush error recovery."""
    factory, _ = db_env

    async def _bad_sizes():
        raise RuntimeError("sizes unavailable")

    async def _slow_sizes():
        await asyncio.sleep(1.0)
        return {"responseBodySize": 100, "responseHeadersSize": 50}

    async def _good_sizes():
        return {"responseBodySize": 120, "responseHeadersSize": 30}

    with factory() as db:
        scan = _create_scan(db, "http://127.0.0.1:8001/")
        page = Page(
            scan_id=scan.id,
            url="http://127.0.0.1:8001/hop1",
            norm_key="http://127.0.0.1:8001/hop1",
            depth=0,
            status="visited",
            links_json=[],
        )
        db.add(page)
        db.commit()
        db.refresh(page)

        collector = PageRequestCollector(
            db=db,
            scan_id=scan.id,
            page_id=page.id,
            batch_size=2,
        )

        hop1 = SimpleNamespace(
            url="http://127.0.0.1:8001/hop1",
            method="GET",
            resource_type="document",
            redirected_from=None,
            failure=None,
            sizes=_good_sizes,
        )
        hop2 = SimpleNamespace(
            url="http://127.0.0.1:8001/hop2",
            method="GET",
            resource_type="document",
            redirected_from=hop1,
            failure=None,
            sizes=_bad_sizes,
        )
        hop3 = SimpleNamespace(
            url="http://127.0.0.1:8001/hop3",
            method="GET",
            resource_type="document",
            redirected_from=hop2,
            failure=None,
            sizes=_slow_sizes,
        )
        unfinished = SimpleNamespace(
            url="http://127.0.0.1:8001/pending.js",
            method="GET",
            resource_type="script",
            redirected_from=None,
            failure=None,
        )

        for req, status in ((hop1, 302), (hop2, 302), (hop3, 200)):
            collector._on_request(req)  # type: ignore[arg-type]
            collector._on_response(SimpleNamespace(request=req, status=status, headers={}))  # type: ignore[arg-type]
            collector._on_requestfinished(req)  # type: ignore[arg-type]

        collector._on_request(unfinished)  # type: ignore[arg-type]

        # Simulate one flush failure on first batch, then recover at finalize
        orig_commit = db.commit
        commit_calls = 0

        def _fail_first_commit() -> None:
            nonlocal commit_calls
            commit_calls += 1
            if commit_calls == 1:
                raise RuntimeError("transient sqlite busy")
            orig_commit()

        db.commit = _fail_first_commit  # type: ignore[method-assign]
        asyncio.run(collector.flush_ready_batches())
        assert collector.flush_errors == 1

        asyncio.run(collector.finalize(unfinished_reason="page_ended"))
        warnings = collector.build_warnings("http://127.0.0.1:8001/hop1")
        assert len(warnings) == 1
        assert "database flush error" in warnings[0].lower()

        rows = db.scalars(
            select(RequestRecord)
            .where(RequestRecord.page_id == page.id)
            .order_by(RequestRecord.id)
        ).all()
        assert len(rows) == 4
        assert rows[0].url.endswith("/hop1") and rows[0].redirected_from_id is None and rows[0].size_bytes == 150
        assert rows[1].url.endswith("/hop2") and rows[1].redirected_from_id == rows[0].id and rows[1].size_bytes is None
        assert rows[2].url.endswith("/hop3") and rows[2].redirected_from_id == rows[1].id and rows[2].size_bytes is None
        assert rows[3].url.endswith("/pending.js")
        assert rows[3].failed is False
        assert rows[3].duration_ms is None
        assert rows[3].failure_text == "UNFINISHED:page_ended"


def test_unit_block_correlation_and_route_guard_single_row(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    """Verify route-guard abort+requestfailed=1 row, proxy 403->NULL, spoofed 403->403, CONNECT match."""
    from datetime import datetime, timedelta, timezone
    from app.scanner.egress_proxy import ProxyDecision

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

        decisions_list: list[ProxyDecision] = [
            # Stale decision from before this page visit must not match origin spoof
            ProxyDecision(
                allowed=False,
                method="GET",
                host="127.0.0.1",
                port=8001,
                resolved_ip="127.0.0.1",
                reason=BlockReason.PORT_NOT_ALLOWED.value,
                timestamp=datetime.now(timezone.utc) - timedelta(seconds=5),
            )
        ]

        class _FakeProxy:
            @property
            def decisions(self):
                return tuple(decisions_list)

        collector = PageRequestCollector(
            db=db,
            scan_id=scan.id,
            page_id=page.id,
            proxy=_FakeProxy(),  # type: ignore[arg-type]
        )

        decisions_list.extend(
            [
                ProxyDecision(
                    allowed=False,
                    method="GET",
                    host="169.254.169.254",
                    port=80,
                    resolved_ip="169.254.169.254",
                    reason=BlockReason.NON_GLOBAL_IP.value,
                    timestamp=datetime.now(timezone.utc),
                ),
                ProxyDecision(
                    allowed=False,
                    method="CONNECT",
                    host="127.0.0.1",
                    port=9999,
                    resolved_ip=None,
                    reason=BlockReason.PORT_NOT_ALLOWED.value,
                    timestamp=datetime.now(timezone.utc),
                ),
                ProxyDecision(
                    allowed=False,
                    method="GET",
                    host="127.0.0.1",
                    port=8888,
                    resolved_ip="127.0.0.1",
                    reason=BlockReason.UPSTREAM_CONNECT_FAILED.value,
                    timestamp=datetime.now(timezone.utc),
                ),
            ]
        )

        # 1. Route guard abort + requestfailed -> 1 row, status_code=None, blocked=True, failed=False
        req_rg = SimpleNamespace(
            url="http://127.0.0.1:7777/evil.png",
            method="GET",
            resource_type="image",
            redirected_from=None,
            failure="net::ERR_BLOCKED_BY_CLIENT",
        )
        collector._on_request(req_rg)  # type: ignore[arg-type]
        collector.mark_route_blocked(req_rg, ROUTE_GUARD_BLOCKED_CODE)  # type: ignore[arg-type]
        collector._on_requestfailed(req_rg)  # type: ignore[arg-type]

        # 2. Proxy-blocked HTTP 403 -> status_code=None, blocked=True, failure_text=NON_GLOBAL_IP
        req_px = SimpleNamespace(
            url="http://169.254.169.254/latest/meta-data/",
            method="GET",
            resource_type="fetch",
            redirected_from=None,
            failure=None,
        )
        collector._on_request(req_px)  # type: ignore[arg-type]
        collector._on_response(
            SimpleNamespace(
                request=req_px,
                status=403,
                headers={"x-proxy-block-reason": BlockReason.NON_GLOBAL_IP.value},
            )  # type: ignore[arg-type]
        )
        collector._on_requestfinished(req_px)  # type: ignore[arg-type]

        # 3. Real origin 403 trying to spoof X-Proxy-Block-Reason -> keeps status_code=403, blocked=False
        req_origin = SimpleNamespace(
            url="http://127.0.0.1:8001/forbidden",
            method="GET",
            resource_type="image",
            redirected_from=None,
            failure=None,
        )
        collector._on_request(req_origin)  # type: ignore[arg-type]
        collector._on_response(
            SimpleNamespace(
                request=req_origin,
                status=403,
                headers={"x-proxy-block-reason": BlockReason.PORT_NOT_ALLOWED.value},
            )  # type: ignore[arg-type]
        )
        collector._on_requestfinished(req_origin)  # type: ignore[arg-type]

        # 4. CONNECT tunnel refusal via requestfailed -> matched by (host, port)
        req_conn = SimpleNamespace(
            url="https://127.0.0.1:9999/tls",
            method="GET",
            resource_type="fetch",
            redirected_from=None,
            failure="net::ERR_TUNNEL_CONNECTION_FAILED",
        )
        collector._on_request(req_conn)  # type: ignore[arg-type]
        collector._on_requestfailed(req_conn)  # type: ignore[arg-type]

        # 5. Proxy 502 UPSTREAM_CONNECT_FAILED -> failed=True, blocked=False, status_code=None
        req_up = SimpleNamespace(
            url="http://127.0.0.1:8888/down",
            method="GET",
            resource_type="document",
            redirected_from=None,
            failure=None,
        )
        collector._on_request(req_up)  # type: ignore[arg-type]
        collector._on_response(
            SimpleNamespace(
                request=req_up,
                status=502,
                headers={"x-proxy-block-reason": BlockReason.UPSTREAM_CONNECT_FAILED.value},
            )  # type: ignore[arg-type]
        )
        collector._on_requestfinished(req_up)  # type: ignore[arg-type]

        collector.close(unfinished_reason="page_ended")
        collector.flush_remaining_sync()

        rows = db.scalars(
            select(RequestRecord).where(RequestRecord.page_id == page.id).order_by(RequestRecord.id)
        ).all()
        assert len(rows) == 5

        assert rows[0].blocked is True and rows[0].failed is False and rows[0].status_code is None
        assert rows[0].failure_text == ROUTE_GUARD_BLOCKED_CODE

        assert rows[1].blocked is True and rows[1].failed is False and rows[1].status_code is None
        assert rows[1].failure_text == BlockReason.NON_GLOBAL_IP.value

        assert rows[2].blocked is False and rows[2].failed is False and rows[2].status_code == 403

        assert rows[3].blocked is True and rows[3].failed is False and rows[3].status_code is None
        assert rows[3].failure_text == BlockReason.PORT_NOT_ALLOWED.value

        assert rows[4].blocked is False and rows[4].failed is True and rows[4].status_code is None
        assert rows[4].failure_text == BlockReason.UPSTREAM_CONNECT_FAILED.value


# ---------------------------------------------------------------------------
# 2. Full fixture crawl: exact counts, statuses, 302 redirect chain, cleanup
# ---------------------------------------------------------------------------


def test_full_fixture_crawl_captures_exact_requests_statuses_and_redirect_chain(
    fixture_server: tuple[str, int],
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_url, fixture_port = fixture_server
    factory, _ = db_env
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    expected_per_page: dict[str, list[tuple[str, str, str, int]]] = {
        f"{fixture_url}/": [
            ("127.0.0.1", "/", "document", 200),
            ("127.0.0.1", "/static/style.css", "stylesheet", 200),
            ("127.0.0.1", "/static/app.js", "script", 200),
            ("localhost", "/third-party/tracker.js", "script", 200),
            ("127.0.0.1", "/static/logo.svg", "image", 200),
            ("127.0.0.1", "/static/banner.svg", "image", 200),
            ("127.0.0.1", "/static/missing.js", "script", 404),
            ("127.0.0.1", "/api/mock-data", "fetch", 200),
        ],
        f"{fixture_url}/about": [
            ("127.0.0.1", "/about", "document", 200),
            ("127.0.0.1", "/static/style.css", "stylesheet", 200),
            ("127.0.0.1", "/static/app.js", "script", 200),
            ("localhost", "/third-party/tracker.js", "script", 200),
            ("127.0.0.1", "/static/logo.svg", "image", 200),
        ],
        f"{fixture_url}/blog": [
            ("127.0.0.1", "/blog", "document", 200),
            ("127.0.0.1", "/static/style.css", "stylesheet", 200),
            ("127.0.0.1", "/static/app.js", "script", 200),
            ("localhost", "/third-party/tracker.js", "script", 200),
            ("127.0.0.1", "/static/banner.svg", "image", 200),
        ],
        f"{fixture_url}/contact": [
            ("127.0.0.1", "/contact", "document", 200),
            ("127.0.0.1", "/static/style.css", "stylesheet", 200),
            ("127.0.0.1", "/static/app.js", "script", 200),
            ("localhost", "/third-party/tracker.js", "script", 200),
        ],
        f"{fixture_url}/old-page": [
            ("127.0.0.1", "/old-page", "document", 302),
            ("127.0.0.1", "/redirect-target", "document", 200),
            ("127.0.0.1", "/static/style.css", "stylesheet", 200),
            ("127.0.0.1", "/static/app.js", "script", 200),
            ("localhost", "/third-party/tracker.js", "script", 200),
        ],
    }

    captured_proxy_ports: list[int] = []
    orig_start = BrowserSession.start

    async def _track_proxy(self: BrowserSession) -> None:
        await orig_start(self)
        assert self.proxy.port is not None
        captured_proxy_ports.append(self.proxy.port)

    monkeypatch.setattr(BrowserSession, "start", _track_proxy)
    fd_before = len(os.listdir("/dev/fd")) if os.path.isdir("/dev/fd") else None

    with factory() as db:
        scan = _create_scan(db, f"{fixture_url}/", max_pages=20, max_depth=2, settle_time_ms=250)
        res = asyncio.run(crawl(scan, db, allowed_port=fixture_port))
        assert res.status == "completed"
        assert res.pages_visited == 5

        pages = db.scalars(select(Page).where(Page.scan_id == scan.id)).all()
        pages_by_id = {p.id: p for p in pages}
        all_reqs = db.scalars(
            select(RequestRecord).where(RequestRecord.scan_id == scan.id).order_by(RequestRecord.id)
        ).all()
        assert len(all_reqs) >= 27

        reqs_by_page_key: dict[str, list[RequestRecord]] = {}
        for r in all_reqs:
            reqs_by_page_key.setdefault(pages_by_id[r.page_id].norm_key, []).append(r)

        for page_key, expected_items in expected_per_page.items():
            page_reqs = reqs_by_page_key[page_key]
            core_observed = []
            extras = []
            for r in page_reqs:
                split = urlsplit(r.url)
                if split.path in EXPECTED_EXTRA_CHROMIUM_PATHS:
                    extras.append(split.path)
                else:
                    core_observed.append((split.hostname, split.path, r.resource_type, r.status_code))
                assert r.blocked is False
                assert r.failed is False
                assert r.started_ms is not None and r.started_ms >= 0.0
                assert r.duration_ms is not None and r.duration_ms >= 0.0

            assert sorted(core_observed) == sorted(expected_items), (
                f"Mismatch on {page_key}: observed={core_observed} extras={extras}"
            )

        # Verify 302 redirect chain on /old-page -> /redirect-target (both hops, parent before child)
        old_page_reqs = reqs_by_page_key[f"{fixture_url}/old-page"]
        hop1 = next(r for r in old_page_reqs if urlsplit(r.url).path == "/old-page")
        hop2 = next(r for r in old_page_reqs if urlsplit(r.url).path == "/redirect-target")
        assert hop1.status_code == 302
        assert hop1.redirected_from_id is None
        assert hop2.status_code == 200
        assert hop2.redirected_from_id == hop1.id
        assert hop1.id < hop2.id

    assert len(captured_proxy_ports) == 1
    _assert_port_closed(captured_proxy_ports[0])
    assert _get_descendant_browser_pids() == []
    if fd_before is not None:
        fd_after = len(os.listdir("/dev/fd"))
        assert fd_after <= fd_before + 2, f"Open FD count grew from {fd_before} to {fd_after}"


# ---------------------------------------------------------------------------
# 3. Proxy block (NULL status), route guard single row, real 403, conn refused
# ---------------------------------------------------------------------------


def test_blocked_real_403_and_connection_refused_semantics(
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory, _ = db_env
    trap_port, trap_hits, stop_event, trap_sock, trap_thread = _start_connection_trap()

    # Closed port for genuine upstream connection refused (502 UPSTREAM_CONNECT_FAILED)
    closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed_sock.bind(("127.0.0.1", 0))
    closed_port = closed_sock.getsockname()[1]
    closed_sock.close()

    app = FastAPI()

    @app.get("/", response_class=HTMLResponse)
    def home() -> HTMLResponse:
        return HTMLResponse(
            f"""<!DOCTYPE html>
<html>
<head><title>Blocks & Failures</title></head>
<body>
  <img src="/real-403.png" />
  <img src="/spoofed-403.png" />
  <img src="http://127.0.0.1:{trap_port}/route-blocked.png" />
</body>
</html>"""
        )

    @app.get("/real-403.png")
    def real_403() -> FastAPIResponse:
        return FastAPIResponse(content=b"nope", status_code=403)

    @app.get("/spoofed-403.png")
    def spoofed_403() -> FastAPIResponse:
        # Target attempts to spoof proxy header; must still keep 403 & blocked=False!
        return FastAPIResponse(
            content=b"spoof",
            status_code=403,
            headers={"X-Proxy-Block-Reason": "PORT_NOT_ALLOWED"},
        )

    @app.get("/proxy-blocked-subresources", response_class=HTMLResponse)
    def proxy_blocked_subresources() -> HTMLResponse:
        return HTMLResponse(
            f"""<!DOCTYPE html>
<html>
<head><title>Proxy Block Only</title></head>
<body>
  <script>
    window.__done = Promise.allSettled([
      fetch("http://127.0.0.1:{trap_port}/proxy-http-block"),
      fetch("https://127.0.0.1:{trap_port}/proxy-connect-block"),
      fetch("http://169.254.169.254/latest/meta-data/"),
      new Promise((resolve) => {{
        try {{
          const ws = new WebSocket("ws://127.0.0.1:{trap_port}/ws-tunnel");
          ws.onerror = () => resolve("err");
          ws.onclose = () => resolve("close");
        }} catch (e) {{ resolve("throw"); }}
        setTimeout(() => resolve("to"), 1000);
      }})
    ]);
  </script>
</body>
</html>"""
        )

    site_port, site_sockets = _bind_dual_loopback()
    server, thread = start_uvicorn_in_thread(app, site_sockets)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", site_port)

    try:
        # A. Route guard enabled: real 403 + spoofed 403 + route-guard single row
        with factory() as db:
            scan = _create_scan(db, f"http://127.0.0.1:{site_port}/", max_pages=1, max_depth=0, settle_time_ms=100)
            res = asyncio.run(crawl(scan, db, allowed_port=site_port))
            assert res.pages_visited == 1

            rows = db.scalars(select(RequestRecord).where(RequestRecord.scan_id == scan.id)).all()
            by_path = {}
            for r in rows:
                by_path.setdefault(urlsplit(r.url).path, []).append(r)

            assert len(by_path["/real-403.png"]) == 1
            r_403 = by_path["/real-403.png"][0]
            assert r_403.status_code == 403
            assert r_403.blocked is False
            assert r_403.failed is False

            assert len(by_path["/spoofed-403.png"]) == 1
            r_spoof = by_path["/spoofed-403.png"][0]
            assert r_spoof.status_code == 403
            assert r_spoof.blocked is False
            assert r_spoof.failed is False

            # Route guard abort + requestfailed MUST produce exactly ONE row
            assert len(by_path["/route-blocked.png"]) == 1
            r_rg = by_path["/route-blocked.png"][0]
            assert r_rg.status_code is None
            assert r_rg.blocked is True
            assert r_rg.failed is False
            assert r_rg.failure_text == ROUTE_GUARD_BLOCKED_CODE
            assert trap_hits == []

        # B. Route guard disabled: proxy refuses HTTP + link-local + CONNECT tunnel
        with factory() as db:
            scan2 = _create_scan(
                db,
                f"http://127.0.0.1:{site_port}/proxy-blocked-subresources",
                max_pages=1,
                max_depth=0,
                settle_time_ms=400,
            )

            async def _run_proxy_blocks() -> None:
                async with BrowserSession(allowed_port=site_port, route_guard_enabled=False) as session:
                    await crawl(scan2, db, browser_session=session, allowed_port=site_port)

            asyncio.run(_run_proxy_blocks())
            rows2 = db.scalars(select(RequestRecord).where(RequestRecord.scan_id == scan2.id)).all()
            by_url = {r.url: r for r in rows2}

            r_port = by_url[f"http://127.0.0.1:{trap_port}/proxy-http-block"]
            assert r_port.status_code is None
            assert r_port.blocked is True
            assert r_port.failed is False
            assert r_port.failure_text == BlockReason.PORT_NOT_ALLOWED.value

            r_conn_block = by_url[f"https://127.0.0.1:{trap_port}/proxy-connect-block"]
            assert r_conn_block.status_code is None
            assert r_conn_block.blocked is True
            assert r_conn_block.failed is False
            assert r_conn_block.failure_text == BlockReason.PORT_NOT_ALLOWED.value

            r_ll = by_url["http://169.254.169.254/latest/meta-data/"]
            assert r_ll.status_code is None
            assert r_ll.blocked is True
            assert r_ll.failed is False
            assert r_ll.failure_text == BlockReason.NON_GLOBAL_IP.value
            assert trap_hits == []

        # C. Connection refused (closed upstream port) -> failed=True, blocked=False, status_code=NULL
        with factory() as db:
            scan3 = _create_scan(db, f"http://127.0.0.1:{closed_port}/", max_pages=1, max_depth=0, settle_time_ms=50)
            res3 = asyncio.run(crawl(scan3, db, allowed_port=closed_port))
            assert res3.pages_failed == 1
            rows3 = db.scalars(
                select(RequestRecord)
                .where(RequestRecord.scan_id == scan3.id)
                .order_by(RequestRecord.id)
            ).all()
            assert len(rows3) >= 1
            r_conn = next(r for r in rows3 if urlsplit(r.url).path == "/")
            assert r_conn.failed is True
            assert r_conn.blocked is False
            assert r_conn.status_code is None
            assert r_conn.failure_text == BlockReason.UPSTREAM_CONNECT_FAILED.value
    finally:
        stop_uvicorn_in_thread(server, thread, site_sockets)
        stop_event.set()
        trap_thread.join(timeout=2.0)
        try:
            trap_sock.close()
        except OSError:
            pass
        assert _get_descendant_browser_pids() == []


# ---------------------------------------------------------------------------
# 4. Secrets isolation test (all tables, all columns, AND raw .db file bytes)
# ---------------------------------------------------------------------------


def test_secrets_never_appear_in_db_tables_or_raw_bytes(
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory, db_path = db_env
    seen_auth_headers: list[str | None] = []
    seen_tokens: list[str | None] = []

    app = FastAPI()

    @app.get("/", response_class=HTMLResponse)
    def secret_page(request: FastAPIRequest) -> HTMLResponse:
        html = """<!DOCTYPE html>
<html>
<head><title>Secrets Page</title></head>
<body>
  <a href="/next?session=xyz&ok=1">Next</a>
  <img src="data:text/plain;base64,SECRET_DATA_URI_BYTES" />
  <script>
    document.cookie = "js_cookie=client_cookie_secret_888; path=/";
    window.__sent = fetch("/api/secret?token=abc123&session=xyz&keep=yes", {
      headers: { "Authorization": "Bearer top_secret_auth_777" }
    });
  </script>
</body>
</html>"""
        resp = HTMLResponse(content=html)
        resp.set_cookie("srv_cookie", "server_cookie_secret_999", path="/")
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
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", port)

    forbidden_secrets = (
        "server_cookie_secret_999",
        "client_cookie_secret_888",
        "top_secret_auth_777",
        "abc123",
        "xyz",
        "SECRET_DATA_URI_BYTES",
    )

    try:
        with factory() as db:
            scan = _create_scan(db, f"http://127.0.0.1:{port}/", max_pages=5, max_depth=1, settle_time_ms=200)
            res = asyncio.run(crawl(scan, db, allowed_port=port))
            assert res.pages_visited == 2
            assert seen_auth_headers == ["Bearer top_secret_auth_777"]
            assert seen_tokens == ["abc123"]

            # Verify the fetch request WAS captured and query params were redacted
            req_rows = db.scalars(select(RequestRecord).where(RequestRecord.scan_id == scan.id)).all()
            api_reqs = [r for r in req_rows if "/api/secret" in r.url]
            assert len(api_reqs) == 1
            assert "token=[REDACTED]" in api_reqs[0].url
            assert "session=[REDACTED]" in api_reqs[0].url
            assert "keep=yes" in api_reqs[0].url

            data_reqs = [r for r in req_rows if r.url.startswith("data:")]
            assert all(r.url == "data:" for r in data_reqs)

            # Search EVERY table and EVERY column in SQLite
            inspector = sa_inspect(db.bind)
            for table_name in inspector.get_table_names():
                cols = [c["name"] for c in inspector.get_columns(table_name)]
                rows = db.execute(text(f'SELECT * FROM "{table_name}"')).fetchall()
                for row in rows:
                    for col_name, val in zip(cols, row):
                        if val is None:
                            continue
                        val_str = str(val)
                        for secret in forbidden_secrets:
                            assert secret not in val_str, (
                                f"Secret {secret!r} leaked into {table_name}.{col_name}: {val_str!r}"
                            )

        # Search raw bytes of the SQLite .db file on disk
        raw_bytes = db_path.read_bytes()
        for secret in forbidden_secrets:
            assert secret.encode("utf-8") not in raw_bytes, (
                f"Secret {secret!r} found in raw SQLite database bytes!"
            )
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        assert _get_descendant_browser_pids() == []


# ---------------------------------------------------------------------------
# 5. Per-page cap (fake cap 5) and popup summary warning (one per page)
# ---------------------------------------------------------------------------


def test_per_page_request_cap_and_popup_warnings_are_single_summary_per_page(
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory, _ = db_env
    popup_urls_loaded: list[str] = []
    app = FastAPI()

    @app.get("/", response_class=HTMLResponse)
    def cap_and_popups() -> HTMLResponse:
        imgs = "".join(f'<img src="/img/{i}.svg" />' for i in range(10))
        return HTMLResponse(
            f"""<!DOCTYPE html>
<html>
<head><title>Cap and Popups</title></head>
<body>
  {imgs}
  <script>
    window.open("/popup-page?n=1", "_blank");
    window.open("/popup-page?n=2", "_blank");
  </script>
</body>
</html>"""
        )

    @app.get("/img/{item_id}.svg")
    def img(item_id: str) -> FastAPIResponse:
        return FastAPIResponse(content=b"<svg/>", media_type="image/svg+xml")

    @app.get("/popup-page", response_class=HTMLResponse)
    def popup_page(n: str = "") -> HTMLResponse:
        popup_urls_loaded.append(n)
        return HTMLResponse("<title>Popup</title><img src='/popup-only.svg' />")

    @app.get("/popup-only.svg")
    def popup_only() -> FastAPIResponse:
        return FastAPIResponse(content=b"<svg/>", media_type="image/svg+xml")

    port, sockets = _bind_dual_loopback()
    server, thread = start_uvicorn_in_thread(app, sockets)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", port)

    try:
        with factory() as db:
            scan = _create_scan(db, f"http://127.0.0.1:{port}/", max_pages=1, max_depth=0, settle_time_ms=250)
            res = asyncio.run(
                crawl(scan, db, allowed_port=port, max_requests_per_page=5, request_batch_size=2)
            )
            assert res.pages_visited == 1

            rows = db.scalars(select(RequestRecord).where(RequestRecord.scan_id == scan.id)).all()
            assert len(rows) == 5
            assert all("/popup-only.svg" not in r.url for r in rows)

            cap_warnings = [w for w in res.warnings if "MAX_REQUESTS_PER_PAGE (5)" in w]
            popup_warnings = [w for w in res.warnings if "popup(s)" in w]
            assert len(cap_warnings) == 1
            assert "additional request(s) were not recorded" in cap_warnings[0]
            assert len(popup_warnings) == 1
            assert "2 popup(s)" in popup_warnings[0]
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        assert _get_descendant_browser_pids() == []


# ---------------------------------------------------------------------------
# 6. Timeout & mid-visit cancel: flush captured requests + UNFINISHED: rows
# ---------------------------------------------------------------------------


def test_timeout_and_cancel_flush_captured_requests_and_mark_unfinished(
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory, _ = db_env
    release_hang = threading.Event()
    app = FastAPI()

    @app.get("/", response_class=HTMLResponse)
    def page_with_hanging_asset() -> HTMLResponse:
        return HTMLResponse(
            """<!DOCTYPE html>
<html>
<head><title>Partial Page</title></head>
<body>
  <img src="/fast.svg" />
  <img src="/hang.svg" />
</body>
</html>"""
        )

    @app.get("/fast.svg")
    def fast_svg() -> FastAPIResponse:
        return FastAPIResponse(content=b"<svg/>", media_type="image/svg+xml")

    @app.get("/hang.svg")
    def hang_svg() -> FastAPIResponse:
        release_hang.wait(timeout=5.0)
        return FastAPIResponse(content=b"<svg/>", media_type="image/svg+xml")

    port, sockets = _bind_dual_loopback()
    server, thread = start_uvicorn_in_thread(app, sockets)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", port)

    try:
        # A. Page timeout
        release_hang.clear()
        with factory() as db:
            scan_to = _create_scan(
                db, f"http://127.0.0.1:{port}/", max_pages=1, max_depth=0, page_timeout_ms=700, settle_time_ms=0
            )
            res_to = asyncio.run(crawl(scan_to, db, allowed_port=port))
            assert res_to.pages_failed == 1
            rows_to = db.scalars(select(RequestRecord).where(RequestRecord.scan_id == scan_to.id)).all()
            fast_row = next(r for r in rows_to if "/fast.svg" in r.url)
            hang_row = next(r for r in rows_to if "/hang.svg" in r.url)
            assert fast_row.status_code == 200
            assert fast_row.failed is False
            assert fast_row.duration_ms is not None

            assert hang_row.failed is False
            assert hang_row.blocked is False
            assert hang_row.duration_ms is None
            assert hang_row.failure_text is not None
            assert hang_row.failure_text.startswith("UNFINISHED:timeout")
        release_hang.set()

        # B. Mid-visit cancel
        release_hang.clear()

        async def _run_cancel() -> str:
            with factory() as db:
                scan_c = _create_scan(
                    db, f"http://127.0.0.1:{port}/", max_pages=1, max_depth=0, page_timeout_ms=5000, settle_time_ms=0
                )
                cancel_event = asyncio.Event()

                async def _trigger_cancel() -> None:
                    await asyncio.sleep(0.45)
                    cancel_event.set()

                trigger = asyncio.create_task(_trigger_cancel())
                try:
                    res_c = await crawl(scan_c, db, cancel_event=cancel_event, allowed_port=port)
                    assert res_c.status == "cancelled"
                    return scan_c.id
                finally:
                    await trigger

        scan_c_id = asyncio.run(_run_cancel())
        release_hang.set()

        with factory() as db:
            rows_c = db.scalars(select(RequestRecord).where(RequestRecord.scan_id == scan_c_id)).all()
            assert any("/fast.svg" in r.url and r.status_code == 200 for r in rows_c)
            hang_c = next(r for r in rows_c if "/hang.svg" in r.url)
            assert hang_c.failed is False
            assert hang_c.blocked is False
            assert hang_c.duration_ms is None
            assert hang_c.failure_text == "UNFINISHED:cancelled"
    finally:
        release_hang.set()
        stop_uvicorn_in_thread(server, thread, sockets)
        assert _get_descendant_browser_pids() == []


# ---------------------------------------------------------------------------
# 7. DB flush failure resilience + clean resource teardown
# ---------------------------------------------------------------------------


def test_db_flush_fails_once_warns_continues_and_cleans_up(
    fixture_server: tuple[str, int],
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_url, fixture_port = fixture_server
    factory, _ = db_env
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    orig_bulk = PageRequestCollector._bulk_insert_records
    calls = 0

    def _fail_once_bulk(self: PageRequestCollector, records) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            # Simulate a DB failure inside the bulk-insert transaction helper
            orig_scalars = self._db.scalars
            self._db.scalars = lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("Simulated DB write failure"))  # type: ignore[method-assign]
            try:
                orig_bulk(self, records)
            finally:
                self._db.scalars = orig_scalars  # type: ignore[method-assign]
            return
        orig_bulk(self, records)

    monkeypatch.setattr(PageRequestCollector, "_bulk_insert_records", _fail_once_bulk)

    captured_proxy_port: list[int] = []
    orig_start = BrowserSession.start

    async def _track_proxy(self: BrowserSession) -> None:
        await orig_start(self)
        assert self.proxy.port is not None
        captured_proxy_port.append(self.proxy.port)

    monkeypatch.setattr(BrowserSession, "start", _track_proxy)

    with factory() as db:
        scan = _create_scan(db, f"{fixture_url}/", max_pages=2, max_depth=1, settle_time_ms=100)
        res = asyncio.run(crawl(scan, db, allowed_port=fixture_port))
        assert res.status == "completed"
        assert res.pages_visited == 2
        assert any("database flush error" in w.lower() for w in res.warnings)
        rows = db.scalars(select(RequestRecord).where(RequestRecord.scan_id == scan.id)).all()
        assert len(rows) > 0

    assert len(captured_proxy_port) == 1
    _assert_port_closed(captured_proxy_port[0])
    assert _get_descendant_browser_pids() == []


# ---------------------------------------------------------------------------
# 8. Live GET /api/scans/{id} returns real requests_captured count
# ---------------------------------------------------------------------------


def test_get_scan_api_reports_real_requests_captured(
    fixture_server: tuple[str, int],
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import requests as http_requests
    from app.db import get_db
    from app.main import create_app

    fixture_url, fixture_port = fixture_server
    factory, _ = db_env
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    app = create_app(start_scans=True)
    app.state.session_factory = factory

    def _override_get_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    api_port, api_sockets = _bind_dual_loopback()
    server, thread = start_uvicorn_in_thread(app, api_sockets)
    base_url = f"http://127.0.0.1:{api_port}"

    try:
        r = http_requests.post(
            f"{base_url}/api/scans",
            json={"url": f"{fixture_url}/", "max_pages": 2, "max_depth": 1, "settle_time_ms": 150},
            timeout=2.0,
        )
        assert r.status_code == 201
        scan_id = r.json()["scan_id"]

        deadline = time.monotonic() + 15.0
        body = None
        while time.monotonic() < deadline:
            poll = http_requests.get(f"{base_url}/api/scans/{scan_id}", timeout=2.0)
            assert poll.status_code == 200
            body = poll.json()
            if body["status"] in {"completed", "failed", "cancelled"}:
                break
            time.sleep(0.1)

        assert body is not None and body["status"] == "completed"
        with factory() as db:
            db_count = len(
                db.scalars(select(RequestRecord).where(RequestRecord.scan_id == scan_id)).all()
            )
        assert db_count >= 13
        assert body["counters"]["requests_captured"] == db_count
        assert body["counters"]["domains"] == 0
    finally:
        stop_uvicorn_in_thread(server, thread, api_sockets)
        assert _get_descendant_browser_pids() == []
