"""Phase 3 Part 2 tests: BrowserSession <-> EgressProxy wiring, safety proofs, and config gate."""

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

import pytest
from fastapi import FastAPI, WebSocket
from fastapi.responses import HTMLResponse, RedirectResponse
from playwright.async_api import Route
from sqlalchemy.orm import sessionmaker

from app.config import (
    ALLOW_PUBLIC_TARGETS,
    PUBLIC_TARGETS_CONFIRM_ENV,
    PUBLIC_TARGETS_CONFIRM_VALUE,
    is_public_targets_enabled,
)
from app.db import create_db_engine, init_db
from app.models import Scan
from app.scanner.browser import CHROMIUM_LAUNCH_ARGS, BrowserSession
from app.scanner.crawler import crawl
from app.scanner.egress_proxy import BlockReason, EgressProxy
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread


def _bind_loopback_ephemeral() -> tuple[int, list[socket.socket]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(128)
    sock.setblocking(False)
    return port, [sock]


def _start_connection_trap() -> tuple[
    int, list[tuple[str, int]], threading.Event, socket.socket, threading.Thread
]:
    """Start a local TCP listener on 127.0.0.1 that records every incoming connection."""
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
    """Return any child/descendant Playwright driver or Chromium processes of this process."""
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
def proxy_test_site() -> Generator[tuple[int, int, list[tuple[str, int]], list[str]], None, None]:
    """Local test server with 302 redirect, link-local JS fetch, WebSocket attempt, and slow route."""
    trap_port, trap_hits, stop_event, trap_sock, trap_thread = _start_connection_trap()
    ws_server_hits: list[str] = []

    app = FastAPI()

    @app.get("/", response_class=HTMLResponse)
    def home() -> HTMLResponse:
        return HTMLResponse("<html><head><title>Proxy Test Home</title></head><body>ok</body></html>")

    @app.get("/redir-to-trap")
    def redir_to_trap() -> RedirectResponse:
        return RedirectResponse(url=f"http://127.0.0.1:{trap_port}/trap", status_code=302)

    @app.get("/js-link-local", response_class=HTMLResponse)
    def js_link_local() -> HTMLResponse:
        return HTMLResponse(
            """<!DOCTYPE html>
<html>
<head><title>Link Local JS Test</title></head>
<body>
  <pre id="result">pending</pre>
  <script>
    window.__linkLocalDone = (async () => {
      try {
        const resp = await fetch("http://169.254.169.254/latest/meta-data/");
        const reason = resp.headers.get("x-proxy-block-reason") || "";
        const outcome = { ok: false, status: resp.status, reason };
        document.getElementById("result").textContent = JSON.stringify(outcome);
        return outcome;
      } catch (err) {
        const outcome = { ok: false, error: String(err) };
        document.getElementById("result").textContent = JSON.stringify(outcome);
        return outcome;
      }
    })();
  </script>
</body>
</html>"""
        )

    @app.get("/js-websocket", response_class=HTMLResponse)
    def js_websocket() -> HTMLResponse:
        return HTMLResponse(
            f"""<!DOCTYPE html>
<html>
<head><title>WebSocket Test</title></head>
<body>
  <script>
    window.__wsAttempt = (targetUrl) => new Promise((resolve) => {{
      let opened = false;
      let resolved = false;
      const finish = (outcome) => {{
        if (!resolved) {{
          resolved = true;
          resolve(outcome);
        }}
      }};
      try {{
        const ws = new WebSocket(targetUrl);
        ws.onopen = () => {{
          opened = true;
          ws.close();
          finish({{ opened: true, closed: false, errored: false }});
        }};
        ws.onerror = () => finish({{ opened, closed: false, errored: true }});
        ws.onclose = (ev) => finish({{ opened, closed: true, code: ev.code }});
      }} catch (err) {{
        finish({{ opened: false, threw: String(err) }});
      }}
      setTimeout(() => finish({{ opened, timedOut: true }}), 2000);
    }});
    window.__wsTrapUrl = "ws://127.0.0.1:{trap_port}/ws";
  </script>
</body>
</html>"""
        )

    @app.websocket("/ws-fixture")
    async def ws_fixture(websocket: WebSocket) -> None:
        ws_server_hits.append("connected")
        await websocket.accept()
        await websocket.close()

    @app.get("/slow", response_class=HTMLResponse)
    def slow() -> HTMLResponse:
        time.sleep(2.5)
        return HTMLResponse("<html><head><title>Slow</title></head><body>done</body></html>")

    site_port, site_sockets = _bind_loopback_ephemeral()
    server, thread = start_uvicorn_in_thread(app, site_sockets)
    try:
        yield site_port, trap_port, trap_hits, ws_server_hits
    finally:
        stop_uvicorn_in_thread(server, thread, site_sockets)
        stop_event.set()
        trap_thread.join(timeout=2.0)
        try:
            trap_sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Config gate tests (ALLOW_PUBLIC_TARGETS)
# ---------------------------------------------------------------------------


def test_allow_public_targets_requires_both_env_vars_and_is_off_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ALLOW_PUBLIC_TARGETS", raising=False)
    monkeypatch.delenv(PUBLIC_TARGETS_CONFIRM_ENV, raising=False)
    assert ALLOW_PUBLIC_TARGETS is False
    assert is_public_targets_enabled() is False

    # Only ALLOW_PUBLIC_TARGETS set -> still False
    monkeypatch.setenv("ALLOW_PUBLIC_TARGETS", "true")
    assert is_public_targets_enabled() is False

    # Only confirmation var set -> still False
    monkeypatch.delenv("ALLOW_PUBLIC_TARGETS", raising=False)
    monkeypatch.setenv(PUBLIC_TARGETS_CONFIRM_ENV, PUBLIC_TARGETS_CONFIRM_VALUE)
    assert is_public_targets_enabled() is False

    # Wrong confirmation value -> still False
    monkeypatch.setenv("ALLOW_PUBLIC_TARGETS", "true")
    monkeypatch.setenv(PUBLIC_TARGETS_CONFIRM_ENV, "wrong")
    assert is_public_targets_enabled() is False

    # Both set -> True
    monkeypatch.setenv("ALLOW_PUBLIC_TARGETS", "true")
    monkeypatch.setenv(PUBLIC_TARGETS_CONFIRM_ENV, PUBLIC_TARGETS_CONFIRM_VALUE)
    assert is_public_targets_enabled() is True


def test_public_targets_flag_does_not_relax_fixture_gate_in_browser_or_crawler(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ALLOW_PUBLIC_TARGETS", "true")
    monkeypatch.setenv(PUBLIC_TARGETS_CONFIRM_ENV, PUBLIC_TARGETS_CONFIRM_VALUE)

    async def _run() -> None:
        async with BrowserSession() as session:
            res = await session.visit("http://10.0.0.1/")
            assert res.ok is False
            assert res.blocked is True
            assert res.navigation_error is not None
            assert "globally" in res.navigation_error.lower() or "fixture" in res.navigation_error.lower()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Proxy-before-browser, route guard without fetch, and per-scan isolation
# ---------------------------------------------------------------------------


def test_browser_refuses_to_launch_when_proxy_is_not_running(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _run() -> None:
        # 1. Injected stopped proxy -> refuses before calling async_playwright()
        stopped_proxy = EgressProxy(allow_localhost=False)
        playwright_called = False

        def _fail_playwright():
            nonlocal playwright_called
            playwright_called = True
            raise AssertionError("Playwright must not start if proxy is not running")

        monkeypatch.setattr("app.scanner.browser.async_playwright", _fail_playwright)

        session1 = BrowserSession(proxy=stopped_proxy)
        with pytest.raises(RuntimeError, match="not running"):
            await session1.start()
        assert playwright_called is False

        # 2. Owned proxy whose start() fails to leave it running -> refuses to launch Chromium
        session2 = BrowserSession()

        async def _noop_start() -> int:
            return 0

        monkeypatch.setattr(session2.proxy, "start", _noop_start)
        with pytest.raises(RuntimeError, match="not running"):
            await session2.start()
        assert playwright_called is False

    asyncio.run(_run())


def test_route_guard_never_calls_fetch_or_fulfill(
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    guard_src = inspect.getsource(BrowserSession._route_guard)
    assert ".fetch(" not in guard_src
    assert ".fulfill(" not in guard_src

    async def _forbid_fetch(self, *args, **kwargs):
        raise AssertionError("Route guard must never call route.fetch()")

    async def _forbid_fulfill(self, *args, **kwargs):
        raise AssertionError("Route guard must never call route.fulfill()")

    monkeypatch.setattr(Route, "fetch", _forbid_fetch)
    monkeypatch.setattr(Route, "fulfill", _forbid_fulfill)

    async def _run() -> None:
        async with BrowserSession(allowed_port=fixture_port, route_guard_enabled=True) as session:
            res = await session.visit(f"{fixture_url}/", settle_time_ms=150)
            assert res.ok is True
            assert len(session.proxy_decisions) >= 7

    asyncio.run(_run())


def test_dev_allow_localhost_off_causes_proxy_to_refuse_fixture_requests(
    proxy_test_site: tuple[int, int, list[tuple[str, int]], list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    site_port, _, _, _ = proxy_test_site
    monkeypatch.delenv("DEV_ALLOW_LOCALHOST", raising=False)

    async def _run(guard_enabled: bool) -> None:
        async with BrowserSession(
            allowed_port=site_port,
            route_guard_enabled=guard_enabled,
        ) as session:
            res = await session.visit(f"http://127.0.0.1:{site_port}/", settle_time_ms=50)
            assert res.ok is False
            assert res.blocked is True
            assert any(
                not d.allowed
                and d.host == "127.0.0.1"
                and d.port == site_port
                and d.reason in {BlockReason.PORT_NOT_ALLOWED.value, BlockReason.NON_GLOBAL_IP.value}
                for d in session.proxy_decisions
            )

    asyncio.run(_run(True))
    asyncio.run(_run(False))


# ---------------------------------------------------------------------------
# Required Real-Browser Safety Proofs (1..6)
# ---------------------------------------------------------------------------


def test_fixture_page_requests_including_loopback_appear_in_proxy_decision_log(
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Requirement 1: Every fixture request (127.0.0.1 and localhost) goes through proxy."""
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    async def _run() -> tuple[BrowserSession, list]:
        async with BrowserSession(allowed_port=fixture_port) as session:
            res = await session.visit(f"{fixture_url}/", settle_time_ms=250)
            assert res.ok is True
            return session, list(session.proxy_decisions)

    session, decisions = asyncio.run(_run())
    # Fixture home loads: /, style.css, app.js, tracker.js (localhost), logo.svg, banner.svg, missing.js, /api/mock-data
    assert len(decisions) >= 8
    assert all(d.allowed is True for d in decisions)
    assert all(d.reason == "ALLOWED" for d in decisions)
    assert all(d.port == fixture_port for d in decisions)
    hosts_seen = {d.host for d in decisions}
    assert "127.0.0.1" in hosts_seen
    assert "localhost" in hosts_seen
    # Decision log remains readable on BrowserSession after close()
    assert session.proxy_decisions == tuple(decisions)
    assert session.proxy_stopped is True


@pytest.mark.parametrize("route_guard_enabled", [False, True])
def test_redirect_to_blocked_local_port_blocked_by_proxy_with_zero_connections(
    proxy_test_site: tuple[int, int, list[tuple[str, int]], list[str]],
    monkeypatch: pytest.MonkeyPatch,
    route_guard_enabled: bool,
) -> None:
    """Requirement 2: 302 redirect to blocked local port gets 403 from proxy & 0 TCP hits."""
    site_port, trap_port, trap_hits, _ = proxy_test_site
    trap_hits.clear()
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", site_port)

    async def _run() -> tuple[bool, list]:
        async with BrowserSession(
            allowed_port=site_port,
            route_guard_enabled=route_guard_enabled,
        ) as session:
            res = await session.visit(
                f"http://127.0.0.1:{site_port}/redir-to-trap",
                settle_time_ms=50,
            )
            return res.blocked, list(session.proxy_decisions)

    blocked, decisions = asyncio.run(_run())
    assert blocked is True
    assert trap_hits == [], f"Expected 0 connections on trap port {trap_port}, got {trap_hits}"
    assert any(
        d.allowed is True and d.host == "127.0.0.1" and d.port == site_port
        for d in decisions
    )
    assert any(
        d.allowed is False
        and d.host == "127.0.0.1"
        and d.port == trap_port
        and d.reason == BlockReason.PORT_NOT_ALLOWED.value
        for d in decisions
    )


@pytest.mark.parametrize("route_guard_enabled", [False, True])
def test_js_link_local_request_refused_with_zero_connections(
    proxy_test_site: tuple[int, int, list[tuple[str, int]], list[str]],
    monkeypatch: pytest.MonkeyPatch,
    route_guard_enabled: bool,
) -> None:
    """Requirement 3: Page JS fetch('http://169.254.169.254/...') is refused by proxy (and guard)."""
    site_port, _, _, _ = proxy_test_site
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", site_port)

    async def _run() -> tuple[dict, list, list[str]]:
        async with BrowserSession(
            allowed_port=site_port,
            route_guard_enabled=route_guard_enabled,
        ) as session:
            assert session._context is not None
            page = await session._context.new_page()
            try:
                await page.goto(
                    f"http://127.0.0.1:{site_port}/js-link-local",
                    wait_until="load",
                    timeout=5000,
                )
                outcome = await page.evaluate("() => window.__linkLocalDone")
            finally:
                await page.close()
            return outcome, list(session.proxy_decisions), list(session.blocked_requests)

    outcome, decisions, route_blocked = asyncio.run(_run())
    assert "error" in outcome
    if not route_guard_enabled:
        assert any(
            not d.allowed
            and d.host == "169.254.169.254"
            and d.port == 80
            and d.reason == BlockReason.NON_GLOBAL_IP.value
            for d in decisions
        )
    else:
        assert any("169.254.169.254" in url for url in route_blocked)


@pytest.mark.parametrize("route_guard_enabled", [False, True])
def test_js_websocket_attempt_fails_and_makes_zero_connections(
    proxy_test_site: tuple[int, int, list[tuple[str, int]], list[str]],
    monkeypatch: pytest.MonkeyPatch,
    route_guard_enabled: bool,
) -> None:
    """Requirement 4: Page JS WebSocket fails both with route guard disabled (proxy blocks) and enabled."""
    site_port, trap_port, trap_hits, ws_server_hits = proxy_test_site
    trap_hits.clear()
    ws_server_hits.clear()
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", site_port)

    async def _run() -> tuple[dict, dict, list, list[str]]:
        async with BrowserSession(
            allowed_port=site_port,
            route_guard_enabled=route_guard_enabled,
        ) as session:
            assert session._context is not None
            page = await session._context.new_page()
            try:
                await page.goto(
                    f"http://127.0.0.1:{site_port}/js-websocket",
                    wait_until="load",
                    timeout=5000,
                )
                trap_res = await page.evaluate(f"() => window.__wsAttempt('ws://127.0.0.1:{trap_port}/ws')")
                fixture_res = await page.evaluate(
                    f"() => window.__wsAttempt('ws://127.0.0.1:{site_port}/ws-fixture')"
                )
            finally:
                await page.close()
            return trap_res, fixture_res, list(session.proxy_decisions), list(session.blocked_requests)

    trap_res, fixture_res, decisions, route_blocked = asyncio.run(_run())
    assert trap_res.get("opened") is False
    assert fixture_res.get("opened") is False
    assert trap_hits == []
    assert ws_server_hits == []

    if not route_guard_enabled:
        assert any(
            not d.allowed
            and d.method == "CONNECT"
            and d.host == "127.0.0.1"
            and d.port == site_port
            and d.reason == BlockReason.PORT_NOT_ALLOWED.value
            for d in decisions
        )
        assert any(
            not d.allowed
            and d.method == "CONNECT"
            and d.host == "127.0.0.1"
            and d.port == trap_port
            and d.reason == BlockReason.PORT_NOT_ALLOWED.value
            for d in decisions
        )
    else:
        assert any(f"ws://127.0.0.1:{trap_port}/ws" in url for url in route_blocked)
        assert any(f"ws://127.0.0.1:{site_port}/ws-fixture" in url for url in route_blocked)


def test_direct_connection_skipping_proxy_fails_and_launch_args_enforce_isolation(
    proxy_test_site: tuple[int, int, list[tuple[str, int]], list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Requirement 5: Required launch flags are present and skipping the proxy fails even when target is live."""
    site_port, _, _, _ = proxy_test_site
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", site_port)

    assert "--proxy-bypass-list=<-loopback>" in CHROMIUM_LAUNCH_ARGS
    assert "--webrtc-ip-handling-policy=disable_non_proxied_udp" in CHROMIUM_LAUNCH_ARGS
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in CHROMIUM_LAUNCH_ARGS
    assert "--disable-quic" in CHROMIUM_LAUNCH_ARGS
    assert "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1" in CHROMIUM_LAUNCH_ARGS

    async def _run() -> None:
        async with BrowserSession(allowed_port=site_port) as session:
            # 1. Works while proxy is running
            ok_res = await session.visit(f"http://127.0.0.1:{site_port}/", settle_time_ms=0)
            assert ok_res.ok is True

            # 2. Stop the proxy while the target server is STILL live and listening:
            #    Chromium must fail with a proxy connection error rather than connecting directly.
            await session.proxy.stop()
            fail_res = await session.visit(f"http://127.0.0.1:{site_port}/", settle_time_ms=0)
            assert fail_res.ok is False
            assert fail_res.navigation_error is not None
            assert "ERR_PROXY_CONNECTION_FAILED" in fail_res.navigation_error

    asyncio.run(_run())


def test_proxy_and_browser_clean_shutdown_on_success_failure_timeout_and_cancel(
    proxy_test_site: tuple[int, int, list[tuple[str, int]], list[str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Requirement 6: Clean shutdown of Chromium and proxy (no processes, no listening port) in all outcomes."""
    site_port, _, _, _ = proxy_test_site
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", site_port)

    # 1. Success
    async def _run_success() -> tuple[BrowserSession, int]:
        async with BrowserSession(allowed_port=site_port) as session:
            assert session.proxy.port is not None
            proxy_port = session.proxy.port
            res = await session.visit(f"http://127.0.0.1:{site_port}/", settle_time_ms=0)
            assert res.ok is True
            return session, proxy_port

    s_ok, p_ok = asyncio.run(_run_success())
    assert s_ok.context_closed and s_ok.browser_closed and s_ok.playwright_stopped and s_ok.proxy_stopped
    assert s_ok.proxy.is_running is False and s_ok.proxy.port is None
    _assert_port_closed(p_ok)
    assert _get_descendant_browser_pids() == []

    # 2. Navigation failure (closed upstream port)
    closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed_sock.bind(("127.0.0.1", 0))
    closed_port = closed_sock.getsockname()[1]
    closed_sock.close()

    async def _run_fail() -> tuple[BrowserSession, int]:
        async with BrowserSession(allowed_port=closed_port) as session:
            assert session.proxy.port is not None
            proxy_port = session.proxy.port
            res = await session.visit(f"http://127.0.0.1:{closed_port}/", settle_time_ms=0)
            assert res.ok is False and res.navigation_error is not None
            return session, proxy_port

    s_fail, p_fail = asyncio.run(_run_fail())
    assert s_fail.proxy_stopped is True and s_fail.proxy.is_running is False and s_fail.proxy.port is None
    _assert_port_closed(p_fail)
    assert _get_descendant_browser_pids() == []

    # 3. Timeout
    async def _run_timeout() -> tuple[BrowserSession, int]:
        async with BrowserSession(allowed_port=site_port) as session:
            assert session.proxy.port is not None
            proxy_port = session.proxy.port
            res = await session.visit(
                f"http://127.0.0.1:{site_port}/slow",
                page_timeout_ms=600,
                settle_time_ms=0,
            )
            assert res.ok is False and res.navigation_error is not None
            return session, proxy_port

    s_to, p_to = asyncio.run(_run_timeout())
    assert s_to.proxy_stopped is True and s_to.proxy.is_running is False and s_to.proxy.port is None
    _assert_port_closed(p_to)
    assert _get_descendant_browser_pids() == []

    # 4. Mid-visit cancel
    async def _run_cancel() -> tuple[BrowserSession, int]:
        session = BrowserSession(allowed_port=site_port)
        await session.start()
        assert session.proxy.port is not None
        proxy_port = session.proxy.port
        try:
            task = asyncio.create_task(
                session.visit(f"http://127.0.0.1:{site_port}/slow", page_timeout_ms=5000, settle_time_ms=0)
            )
            await asyncio.sleep(0.25)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            return session, proxy_port
        finally:
            await session.close()

    s_can, p_can = asyncio.run(_run_cancel())
    assert s_can.context_closed and s_can.browser_closed and s_can.playwright_stopped and s_can.proxy_stopped
    assert s_can.proxy.is_running is False and s_can.proxy.port is None
    _assert_port_closed(p_can)
    assert _get_descendant_browser_pids() == []

    # 5. Two separate crawl runs get distinct EgressProxy instances and decision logs
    engine = create_db_engine(f"sqlite:///{tmp_path / 'per_scan_proxy.db'}")
    init_db(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    created_proxies: list[tuple[int, int | None]] = []
    orig_start = BrowserSession.start

    async def _spy_start(self: BrowserSession) -> None:
        await orig_start(self)
        created_proxies.append((id(self.proxy), self.proxy.port))

    monkeypatch.setattr(BrowserSession, "start", _spy_start)
    try:
        with SessionLocal() as db:
            for _ in range(2):
                scan = Scan(
                    start_url=f"http://127.0.0.1:{site_port}/",
                    status="queued",
                    config_json={"max_pages": 1, "max_depth": 0, "page_timeout_ms": 5000, "settle_time_ms": 0},
                    warnings_json=[],
                    cancel_requested=False,
                )
                db.add(scan)
                db.commit()
                db.refresh(scan)
                res = asyncio.run(crawl(scan, db, allowed_port=site_port))
                assert res.pages_visited == 1
        assert len(created_proxies) == 2
        assert created_proxies[0][0] != created_proxies[1][0]
        assert created_proxies[0][1] != created_proxies[1][1]
    finally:
        engine.dispose()
