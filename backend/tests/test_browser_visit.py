"""Phase 2 Part 2 tests for browser.py single-page visit(), safety gate, and cleanup."""

from __future__ import annotations

import asyncio
import os
import socket
import subprocess
import threading
import time
from collections.abc import Generator

import pytest
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, RedirectResponse
from playwright.async_api import async_playwright

from app.scanner.browser import BrowserSession, PageVisitResult, visit
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread


def _bind_loopback_ephemeral() -> tuple[int, list[socket.socket]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(128)
    sock.setblocking(False)
    return port, [sock]


def _start_connection_trap() -> tuple[int, list[tuple[str, int]], threading.Event, socket.socket, threading.Thread]:
    """Start a tiny TCP listener on an ephemeral port that records every incoming connection."""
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
    """Return any child/descendant Playwright driver or Chromium headless PIDs of this process."""
    out = subprocess.check_output(["ps", "-eo", "pid,ppid,comm"], text=True)
    children_by_ppid: dict[int, list[tuple[int, str]]] = {}
    for line in out.splitlines()[1:]:
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        pid_s, ppid_s, comm = parts
        try:
            pid = int(pid_s)
            ppid = int(ppid_s)
        except ValueError:
            continue
        children_by_ppid.setdefault(ppid, []).append((pid, comm))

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


@pytest.fixture
def redirect_and_trap_env() -> Generator[tuple[int, int, list[tuple[str, int]]], None, None]:
    """Start a test-only redirecting server and a separate connection-recording trap listener."""
    trap_port, trap_hits, stop_event, trap_sock, trap_thread = _start_connection_trap()

    app = FastAPI()

    @app.get("/redir-to-trap")
    def redir_to_trap() -> RedirectResponse:
        return RedirectResponse(url=f"http://127.0.0.1:{trap_port}/trap", status_code=302)

    @app.get("/subresource-to-trap", response_class=HTMLResponse)
    def subresource_to_trap() -> HTMLResponse:
        return HTMLResponse(
            f"<html><head><title>Subresource Test</title></head>"
            f"<body><img src='http://127.0.0.1:{trap_port}/evil.png' /></body></html>"
        )

    @app.get("/secret-links", response_class=HTMLResponse)
    def secret_links() -> HTMLResponse:
        return HTMLResponse(
            "<html><head><title>Secret Links</title></head>"
            "<body><a href='/cb?token=real-secret&next=/ok#frag'>Callback</a></body></html>"
        )

    @app.get("/slow", response_class=HTMLResponse)
    def slow() -> HTMLResponse:
        time.sleep(2.5)
        return HTMLResponse("<html><head><title>Slow</title></head><body>done</body></html>")

    redir_port, redir_sockets = _bind_loopback_ephemeral()
    server, thread = start_uvicorn_in_thread(app, redir_sockets)
    try:
        yield redir_port, trap_port, trap_hits
    finally:
        stop_uvicorn_in_thread(server, thread, redir_sockets)
        stop_event.set()
        trap_thread.join(timeout=2.0)
        try:
            trap_sock.close()
        except OSError:
            pass


def test_visit_fixture_home_page_title_and_links(
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    result: PageVisitResult = asyncio.run(visit(f"{fixture_url}/", settle_time_ms=200))

    assert result.ok is True
    assert result.blocked is False
    assert result.http_error is False
    assert result.navigation_error is None
    assert result.status_code == 200
    assert result.final_url == f"{fixture_url}/"
    assert result.title == "Fixture Home — Internet Archaeologist"
    assert set(result.links) == {
        f"{fixture_url}/",
        f"{fixture_url}/about",
        f"{fixture_url}/blog",
        f"{fixture_url}/contact",
        f"{fixture_url}/old-page",
    }
    assert result.navigation_links == result.links


def test_visit_old_page_follows_redirect_to_redirect_target(
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    result = asyncio.run(visit(f"{fixture_url}/old-page", settle_time_ms=100))

    assert result.ok is True
    assert result.blocked is False
    assert result.http_error is False
    assert result.navigation_error is None
    assert result.status_code == 200
    assert result.requested_url == f"{fixture_url}/old-page"
    assert result.final_url == f"{fixture_url}/redirect-target"
    assert result.title == "Redirect Target — Fixture Site"
    assert f"{fixture_url}/" in result.links
    assert f"{fixture_url}/about" in result.links


def test_visit_404_reports_http_error_separately_from_navigation_failure(
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    result = asyncio.run(visit(f"{fixture_url}/does-not-exist", settle_time_ms=0))

    assert result.status_code == 404
    assert result.http_error is True
    assert result.navigation_error is None
    assert result.blocked is False
    assert result.ok is False
    assert result.final_url == f"{fixture_url}/does-not-exist"


def test_safety_gate_refuses_non_fixture_urls(
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    disallowed_urls = [
        "https://example.com/",
        "http://169.254.169.254/latest/meta-data/",
        f"http://127.0.0.1:{fixture_port + 1}/",
        "file:///etc/passwd",
        f"http://user:pass@127.0.0.1:{fixture_port}/",
    ]
    for target in disallowed_urls:
        result = asyncio.run(visit(target))
        assert result.ok is False
        assert result.blocked is True
        assert result.http_error is False
        assert result.navigation_error is not None
        assert result.final_url is None
        assert result.status_code is None


def test_redirect_to_disallowed_port_blocked_with_zero_connections(
    redirect_and_trap_env: tuple[int, int, list[tuple[str, int]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    redir_port, trap_port, trap_hits = redirect_and_trap_env
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", redir_port)

    result = asyncio.run(visit(f"http://127.0.0.1:{redir_port}/redir-to-trap", settle_time_ms=0))

    assert result.ok is False
    assert result.blocked is True
    assert result.http_error is False
    assert result.navigation_error is not None
    assert trap_hits == [], f"Expected 0 connections to trap port {trap_port}, got {trap_hits}"


def test_subresource_to_disallowed_port_aborted_with_zero_connections(
    redirect_and_trap_env: tuple[int, int, list[tuple[str, int]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    redir_port, trap_port, trap_hits = redirect_and_trap_env
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", redir_port)

    async def _run() -> tuple[PageVisitResult, list[str]]:
        async with BrowserSession(allowed_port=redir_port) as session:
            res = await session.visit(
                f"http://127.0.0.1:{redir_port}/subresource-to-trap",
                settle_time_ms=100,
            )
            return res, list(session.blocked_requests)

    result, blocked_requests = asyncio.run(_run())
    assert result.ok is True
    assert trap_hits == [], f"Expected 0 connections to trap port {trap_port}, got {trap_hits}"
    assert any(f"127.0.0.1:{trap_port}/evil.png" in req for req in blocked_requests)


def test_playwright_route_continue_does_not_intercept_redirect_hops(
    redirect_and_trap_env: tuple[int, int, list[tuple[str, int]]],
) -> None:
    """Prove why route.continue_() alone is insufficient for HTTP 3xx redirect hops."""
    redir_port, trap_port, trap_hits = redirect_and_trap_env
    seen_route_urls: list[str] = []

    async def _probe() -> None:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            try:
                context = await browser.new_context(service_workers="block")

                async def _continue_only(route) -> None:
                    seen_route_urls.append(route.request.url)
                    await route.continue_()

                await context.route("**/*", _continue_only)
                page = await context.new_page()
                try:
                    await page.goto(f"http://127.0.0.1:{redir_port}/redir-to-trap", timeout=3000)
                except Exception:
                    # Trap socket accepts and immediately closes without HTTP response.
                    pass
                finally:
                    await page.close()
                await context.close()
            finally:
                await browser.close()

    asyncio.run(_probe())

    assert f"http://127.0.0.1:{redir_port}/redir-to-trap" in seen_route_urls
    # Evidence of the Playwright route() gap: Chromium did NOT invoke route() on the 302 hop
    # and still opened a TCP connection directly to trap_port.
    assert f"http://127.0.0.1:{trap_port}/trap" not in seen_route_urls
    assert len(trap_hits) >= 1


def test_visit_returns_redacted_links_while_preserving_navigation_links(
    redirect_and_trap_env: tuple[int, int, list[tuple[str, int]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    redir_port, _, _ = redirect_and_trap_env
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", redir_port)

    result = asyncio.run(visit(f"http://127.0.0.1:{redir_port}/secret-links", settle_time_ms=0))

    assert result.ok is True
    assert result.links == (f"http://127.0.0.1:{redir_port}/cb?token=[REDACTED]&next=/ok",)
    assert result.navigation_links == (f"http://127.0.0.1:{redir_port}/cb?token=real-secret&next=/ok",)


def test_cleanup_after_success_navigation_failure_and_timeout(
    fixture_server: tuple[str, int],
    redirect_and_trap_env: tuple[int, int, list[tuple[str, int]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_url, fixture_port = fixture_server
    redir_port, _, _ = redirect_and_trap_env

    # 1. Cleanup after a successful visit
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    async def _run_success() -> tuple[PageVisitResult, BrowserSession]:
        async with BrowserSession(allowed_port=fixture_port) as session:
            res = await session.visit(f"{fixture_url}/", settle_time_ms=50)
            assert session.last_page_closed is True
            return res, session

    ok_res, ok_session = asyncio.run(_run_success())
    assert ok_res.ok is True
    assert ok_session.last_page_closed is True
    assert ok_session.context_closed is True
    assert ok_session.browser_closed is True
    assert ok_session.playwright_stopped is True
    assert _get_descendant_browser_pids() == []

    # 2. Cleanup after a navigation failure (closed local port)
    closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed_sock.bind(("127.0.0.1", 0))
    closed_port = closed_sock.getsockname()[1]
    closed_sock.close()

    async def _run_nav_failure() -> tuple[PageVisitResult, BrowserSession]:
        async with BrowserSession(allowed_port=closed_port) as session:
            res = await session.visit(f"http://127.0.0.1:{closed_port}/", settle_time_ms=0)
            assert session.last_page_closed is True
            return res, session

    fail_res, fail_session = asyncio.run(_run_nav_failure())
    assert fail_res.ok is False
    assert fail_res.blocked is False
    assert fail_res.http_error is False
    assert fail_res.navigation_error is not None
    assert fail_session.last_page_closed is True
    assert fail_session.context_closed is True
    assert fail_session.browser_closed is True
    assert fail_session.playwright_stopped is True
    assert _get_descendant_browser_pids() == []

    # 3. Cleanup after a timeout
    async def _run_timeout() -> tuple[PageVisitResult, BrowserSession]:
        async with BrowserSession(allowed_port=redir_port) as session:
            res = await session.visit(
                f"http://127.0.0.1:{redir_port}/slow",
                page_timeout_ms=1000,
                settle_time_ms=0,
            )
            assert session.last_page_closed is True
            return res, session

    timeout_res, timeout_session = asyncio.run(_run_timeout())
    assert timeout_res.ok is False
    assert timeout_res.blocked is False
    assert timeout_res.http_error is False
    assert timeout_res.navigation_error is not None
    assert "timeout" in timeout_res.navigation_error.lower()
    assert timeout_session.last_page_closed is True
    assert timeout_session.context_closed is True
    assert timeout_session.browser_closed is True
    assert timeout_session.playwright_stopped is True
    assert _get_descendant_browser_pids() == []
