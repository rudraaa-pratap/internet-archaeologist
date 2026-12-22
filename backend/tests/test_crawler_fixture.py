"""Phase 2 Part 3 tests for bounded BFS crawler and SQLite pages persistence."""

from __future__ import annotations

import asyncio
import socket
import time
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.db import create_db_engine, init_db
from app.models import Page, Scan
from app.scanner.browser import BrowserSession
from app.scanner.crawler import CrawlResult, crawl
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread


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


@pytest.fixture
def db_session_factory(tmp_path: Path) -> Generator[sessionmaker[Session], None, None]:
    db_path = tmp_path / "crawler_test.db"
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
    max_pages: int = 20,
    max_depth: int = 2,
    same_origin_only: bool = True,
    page_timeout_ms: int = 10000,
    settle_time_ms: int = 50,
) -> Scan:
    scan = Scan(
        start_url=start_url,
        status="queued",
        config_json={
            "max_pages": max_pages,
            "max_depth": max_depth,
            "same_origin_only": same_origin_only,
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


def test_crawl_fixture_site_visits_all_5_pages_once_and_follows_redirect(
    fixture_server: tuple[str, int],
    db_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    fetched_urls: list[str] = []

    async def _run() -> tuple[CrawlResult, int]:
        with db_session_factory() as db:
            scan = _create_scan(db, f"{fixture_url}/", max_pages=20, max_depth=2, settle_time_ms=100)
            async with BrowserSession(allowed_port=fixture_port) as session:
                orig_visit = session.visit

                async def _tracked_visit(url: str, **kwargs):
                    fetched_urls.append(url)
                    return await orig_visit(url, **kwargs)

                session.visit = _tracked_visit  # type: ignore[method-assign]
                res = await crawl(scan, db, browser_session=session, allowed_port=fixture_port)
                return res, session.pages_created

    result, pages_created = asyncio.run(_run())

    assert result.status == "completed"
    assert result.pages_visited == 5
    assert result.pages_skipped == 0
    assert result.pages_failed == 0
    assert result.pages_queued == 0
    assert pages_created == 5
    assert len(fetched_urls) == 5
    assert len(set(result.distinct_final_urls)) == 5
    assert set(result.distinct_final_urls) == {
        f"{fixture_url}/",
        f"{fixture_url}/about",
        f"{fixture_url}/blog",
        f"{fixture_url}/contact",
        f"{fixture_url}/redirect-target",
    }

    with db_session_factory() as db:
        pages = db.scalars(select(Page).order_by(Page.id)).all()
        assert len(pages) == 5
        assert all(p.status == "visited" for p in pages)
        by_key = {p.norm_key: p for p in pages}
        assert set(by_key.keys()) == {
            f"{fixture_url}/",
            f"{fixture_url}/about",
            f"{fixture_url}/blog",
            f"{fixture_url}/contact",
            f"{fixture_url}/old-page",
        }
        old_page = by_key[f"{fixture_url}/old-page"]
        assert old_page.title == "Redirect Target — Fixture Site"
        assert f"{fixture_url}/about" in old_page.links_json


def test_crawl_reversed_link_order_and_duplicate_redirect_target_never_fetches_twice(
    db_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regardless of link order, all 5 distinct pages are fetched once; direct+redirect target is deduped."""
    app = FastAPI()
    fetch_counts: dict[str, int] = {}

    def _hit(name: str) -> None:
        fetch_counts[name] = fetch_counts.get(name, 0) + 1

    @app.get("/", response_class=HTMLResponse)
    def home() -> HTMLResponse:
        _hit("/")
        return HTMLResponse(
            "<title>Home</title>"
            "<a href='/old-page'>Old</a>"
            "<a href='/contact'>Contact</a>"
            "<a href='/blog'>Blog</a>"
            "<a href='/about'>About</a>"
        )

    @app.get("/about", response_class=HTMLResponse)
    def about() -> HTMLResponse:
        _hit("/about")
        return HTMLResponse("<title>About</title><a href='/'>Home</a><a href='/redirect-target'>Target</a>")

    @app.get("/blog", response_class=HTMLResponse)
    def blog() -> HTMLResponse:
        _hit("/blog")
        return HTMLResponse("<title>Blog</title><a href='/old-page'>Old</a>")

    @app.get("/contact", response_class=HTMLResponse)
    def contact() -> HTMLResponse:
        _hit("/contact")
        return HTMLResponse("<title>Contact</title><a href='/redirect-target'>Target</a>")

    @app.get("/old-page")
    def old_page() -> RedirectResponse:
        _hit("/old-page")
        return RedirectResponse("/redirect-target", status_code=302)

    @app.get("/redirect-target", response_class=HTMLResponse)
    def redirect_target() -> HTMLResponse:
        _hit("/redirect-target")
        return HTMLResponse("<title>Target</title><a href='/'>Home</a>")

    port, sockets = _bind_dual_loopback()
    server, thread = start_uvicorn_in_thread(app, sockets)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", port)
    try:
        with db_session_factory() as db:
            scan = _create_scan(db, f"http://127.0.0.1:{port}/", max_pages=20, max_depth=3, settle_time_ms=0)
            result = asyncio.run(crawl(scan, db, allowed_port=port))

        assert result.pages_visited == 5
        assert len(set(result.distinct_final_urls)) == 5
        assert all(count == 1 for count in fetch_counts.values()), f"Fetched more than once: {fetch_counts}"
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)


def test_crawl_respects_max_pages_and_max_depth_with_warnings_and_queued_rows(
    fixture_server: tuple[str, int],
    db_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    # max_pages=2
    with db_session_factory() as db:
        scan_pages = _create_scan(db, f"{fixture_url}/", max_pages=2, max_depth=2, settle_time_ms=20)
        res_pages = asyncio.run(crawl(scan_pages, db, allowed_port=fixture_port))

        assert res_pages.pages_visited == 2
        assert res_pages.pages_queued == 3
        assert res_pages.stop_reason == "max_pages"
        assert any("max_pages (2)" in w and "3 discovered page(s) left unvisited" in w for w in res_pages.warnings)

        rows = db.scalars(select(Page).where(Page.scan_id == scan_pages.id)).all()
        assert sum(1 for r in rows if r.status == "visited") == 2
        assert sum(1 for r in rows if r.status == "queued") == 3

    # max_depth=0
    with db_session_factory() as db:
        scan_depth = _create_scan(db, f"{fixture_url}/", max_pages=20, max_depth=0, settle_time_ms=20)
        res_depth = asyncio.run(crawl(scan_depth, db, allowed_port=fixture_port))

        assert res_depth.pages_visited == 1
        assert res_depth.pages_queued == 4
        assert res_depth.stop_reason == "max_depth"
        assert any("max_depth (0)" in w and "4 discovered page(s) left unvisited" in w for w in res_depth.warnings)

        rows = db.scalars(select(Page).where(Page.scan_id == scan_depth.id)).all()
        visited_rows = [r for r in rows if r.status == "visited"]
        queued_rows = [r for r in rows if r.status == "queued"]
        assert len(visited_rows) == 1
        assert visited_rows[0].depth == 0
        assert len(visited_rows[0].links_json) == 5
        assert len(queued_rows) == 4
        assert all(r.depth == 1 for r in queued_rows)


def test_crawl_skips_out_of_origin_link_and_out_of_origin_redirect_without_using_budget(
    db_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = FastAPI()

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request) -> HTMLResponse:
        port = request.url.port
        return HTMLResponse(
            f"<title>Home</title>"
            f"<a href='http://localhost:{port}/external'>External</a>"
            f"<a href='/redir-external'>RedirExt</a>"
            f"<a href='/page2'>Page 2</a>"
        )

    @app.get("/redir-external")
    def redir_external(request: Request) -> RedirectResponse:
        port = request.url.port
        return RedirectResponse(f"http://localhost:{port}/external", status_code=302)

    @app.get("/external", response_class=HTMLResponse)
    def external() -> HTMLResponse:
        return HTMLResponse("<title>Third Party</title>")

    @app.get("/page2", response_class=HTMLResponse)
    def page2() -> HTMLResponse:
        return HTMLResponse("<title>Page 2</title>")

    port, sockets = _bind_dual_loopback()
    server, thread = start_uvicorn_in_thread(app, sockets)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", port)
    try:
        with db_session_factory() as db:
            scan = _create_scan(db, f"http://127.0.0.1:{port}/", max_pages=2, max_depth=2, settle_time_ms=0)
            result = asyncio.run(crawl(scan, db, allowed_port=port))

            # Both skipped items (external link + external redirect) must NOT consume max_pages=2.
            assert result.pages_visited == 2
            assert result.pages_skipped == 2

            rows = db.scalars(select(Page).where(Page.scan_id == scan.id)).all()
            status_by_key = {r.norm_key: r.status for r in rows}
            assert status_by_key[f"http://127.0.0.1:{port}/"] == "visited"
            assert status_by_key[f"http://127.0.0.1:{port}/page2"] == "visited"
            assert status_by_key[f"http://localhost:{port}/external"] == "skipped"
            assert status_by_key[f"http://127.0.0.1:{port}/redir-external"] == "skipped"
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)


def test_crawl_marks_exception_page_failed_and_continues(
    fixture_server: tuple[str, int],
    db_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    async def _run() -> CrawlResult:
        with db_session_factory() as db:
            scan = _create_scan(db, f"{fixture_url}/", max_pages=20, max_depth=2, settle_time_ms=20)
            async with BrowserSession(allowed_port=fixture_port) as session:
                orig_visit = session.visit

                async def _failing_about(url: str, **kwargs):
                    if url.endswith("/about"):
                        raise RuntimeError("Simulated page crash")
                    return await orig_visit(url, **kwargs)

                session.visit = _failing_about  # type: ignore[method-assign]
                return await crawl(scan, db, browser_session=session, allowed_port=fixture_port)

    result = asyncio.run(_run())
    assert result.pages_failed == 1
    assert result.pages_visited == 4

    with db_session_factory() as db:
        rows = db.scalars(select(Page)).all()
        by_key = {r.norm_key: r for r in rows}
        assert by_key[f"{fixture_url}/about"].status == "failed"
        assert by_key[f"{fixture_url}/"].status == "visited"
        assert by_key[f"{fixture_url}/blog"].status == "visited"
        assert by_key[f"{fixture_url}/contact"].status == "visited"
        assert by_key[f"{fixture_url}/old-page"].status == "visited"


def test_crawl_enforces_total_timeout_and_caps_page_timeout(
    db_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = FastAPI()

    @app.get("/", response_class=HTMLResponse)
    def home() -> HTMLResponse:
        return HTMLResponse("<title>Fast</title><a href='/slow1'>Slow1</a><a href='/slow2'>Slow2</a>")

    @app.get("/slow1", response_class=HTMLResponse)
    def slow1() -> HTMLResponse:
        time.sleep(2.5)
        return HTMLResponse("<title>Slow1</title>")

    @app.get("/slow2", response_class=HTMLResponse)
    def slow2() -> HTMLResponse:
        time.sleep(2.5)
        return HTMLResponse("<title>Slow2</title>")

    port, sockets = _bind_dual_loopback()
    server, thread = start_uvicorn_in_thread(app, sockets)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", port)
    try:
        t0 = time.monotonic()
        with db_session_factory() as db:
            scan = _create_scan(
                db,
                f"http://127.0.0.1:{port}/",
                max_pages=10,
                max_depth=2,
                page_timeout_ms=10000,
                settle_time_ms=0,
            )
            result = asyncio.run(crawl(scan, db, total_timeout_s=0.7, allowed_port=port))
        elapsed = time.monotonic() - t0

        # Must stop near total_timeout_s (0.7s), nowhere near page_timeout_ms (10s).
        # Include Chromium/proxy teardown overhead in the bound.
        assert elapsed < 4.0
        assert result.stop_reason == "timeout"
        assert result.pages_visited == 1
        assert result.pages_queued >= 1
        assert any("timeout" in w.lower() and "left unvisited" in w for w in result.warnings)
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)


def test_crawl_respects_should_cancel_between_pages(
    fixture_server: tuple[str, int],
    db_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    checks = 0

    def _fake_canceller() -> bool:
        nonlocal checks
        checks += 1
        # Allow start page and 2nd page, then request cancel before the 3rd.
        return checks >= 3

    with db_session_factory() as db:
        scan = _create_scan(db, f"{fixture_url}/", max_pages=20, max_depth=2, settle_time_ms=0)
        result = asyncio.run(crawl(scan, db, should_cancel=_fake_canceller, allowed_port=fixture_port))

        assert result.status == "cancelled"
        assert result.stop_reason == "cancelled"
        assert result.pages_visited == 2
        assert result.pages_queued == 3
        assert any("cancellation" in w.lower() and "3 discovered page(s) left unvisited" in w for w in result.warnings)


def test_crawl_navigates_with_real_url_and_never_stores_secret_token_in_pages(
    db_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = FastAPI()
    received_tokens: list[str | None] = []

    @app.get("/", response_class=HTMLResponse)
    def home() -> HTMLResponse:
        return HTMLResponse("<title>Home</title><a href='/cb?token=abc123&next=/ok#frag'>Callback</a>")

    @app.get("/cb", response_class=HTMLResponse)
    def cb(token: str | None = None) -> HTMLResponse:
        received_tokens.append(token)
        return HTMLResponse("<title>Callback</title>")

    port, sockets = _bind_dual_loopback()
    server, thread = start_uvicorn_in_thread(app, sockets)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", port)
    try:
        with db_session_factory() as db:
            scan = _create_scan(db, f"http://127.0.0.1:{port}/", max_pages=10, max_depth=2, settle_time_ms=0)
            result = asyncio.run(crawl(scan, db, allowed_port=port))

            assert result.pages_visited == 2
            # Browser navigated with the REAL secret token:
            assert received_tokens == ["abc123"]

            # Secret token must NOT appear anywhere in the pages table:
            rows = db.scalars(select(Page).where(Page.scan_id == scan.id)).all()
            for row in rows:
                assert "abc123" not in row.url
                assert "abc123" not in row.norm_key
                assert "abc123" not in (row.title or "")
                for link in row.links_json:
                    assert "abc123" not in link

            cb_row = next(r for r in rows if "/cb" in r.norm_key)
            assert "token=[REDACTED]" in cb_row.url
            assert "token=[REDACTED]" in cb_row.norm_key
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)


def test_crawl_commits_per_page_and_uses_non_blocking_dns(
    fixture_server: tuple[str, int],
    db_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    heartbeat_ticks = 0
    orig_getaddrinfo = socket.getaddrinfo

    def _slow_dns(host, port, *args, **kwargs):
        time.sleep(0.05)
        return orig_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", _slow_dns)

    async def _run() -> CrawlResult:
        nonlocal heartbeat_ticks
        stop_heartbeat = False

        async def _heartbeat() -> None:
            nonlocal heartbeat_ticks
            while not stop_heartbeat:
                heartbeat_ticks += 1
                await asyncio.sleep(0.01)

        hb_task = asyncio.create_task(_heartbeat())
        try:
            with db_session_factory() as db:
                scan = _create_scan(db, f"{fixture_url}/", max_pages=3, max_depth=2, settle_time_ms=0)
                commit_counts = 0
                orig_commit = db.commit

                def _counting_commit() -> None:
                    nonlocal commit_counts
                    commit_counts += 1
                    orig_commit()

                db.commit = _counting_commit  # type: ignore[method-assign]
                res = await crawl(scan, db, allowed_port=fixture_port)
                # At least 1 commit for start + 1 commit per visited page + final commit
                assert commit_counts >= res.pages_visited + 2
                return res
        finally:
            stop_heartbeat = True
            await hb_task

    result = asyncio.run(_run())
    assert result.pages_visited == 3
    assert heartbeat_ticks >= 5


def test_crawl_checks_cancel_event_at_boundary_before_visit(
    fixture_server: tuple[str, int],
    db_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cancel arriving between the between-pages check and visit startup is caught before visit()."""
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    from app.scanner import url_policy as url_policy_mod

    orig_is_safe = url_policy_mod.is_safe_url
    visit_calls: list[str] = []

    async def _run() -> CrawlResult:
        cancel_event = asyncio.Event()
        between_page_checks = 0

        def _should_cancel() -> bool:
            nonlocal between_page_checks
            between_page_checks += 1
            return False

        async def _boundary_is_safe(url: str, **kwargs) -> bool:
            res = await orig_is_safe(url, **kwargs)
            # When validating page #2 right after popping (after between-pages should_cancel),
            # trigger cancel_event right before _visit_cancellable starts session.visit().
            if between_page_checks >= 2 and url.endswith("/about"):
                cancel_event.set()
            return res

        monkeypatch.setattr("app.scanner.url_policy.is_safe_url", _boundary_is_safe)

        with db_session_factory() as db:
            scan = _create_scan(db, f"{fixture_url}/", max_pages=20, max_depth=2, settle_time_ms=0)
            async with BrowserSession(allowed_port=fixture_port) as session:
                orig_visit = session.visit

                async def _tracked_visit(url: str, **kwargs):
                    visit_calls.append(url)
                    return await orig_visit(url, **kwargs)

                session.visit = _tracked_visit  # type: ignore[method-assign]
                return await crawl(
                    scan,
                    db,
                    browser_session=session,
                    should_cancel=_should_cancel,
                    cancel_event=cancel_event,
                    allowed_port=fixture_port,
                )

    result = asyncio.run(_run())
    assert result.status == "cancelled"
    assert result.stop_reason == "cancelled"
    assert result.pages_visited == 1
    assert visit_calls == [f"{fixture_url}/"]
    assert result.pages_queued == 4
