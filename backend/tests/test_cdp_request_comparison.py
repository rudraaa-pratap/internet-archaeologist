"""Phase 3 Part 4 test: compare stored request rows against an independent CDP count.

This test uses a test-only Chrome DevTools Protocol session
(``context.new_cdp_session``), enables the Network domain BEFORE navigation, and
counts ``Network.requestWillBeSent`` events for each of the five fixture pages
in a fresh browser context (so no cache is involved). Redirect hops count
separately in both CDP events and stored request rows.
"""

from __future__ import annotations

import asyncio
import socket
from collections import Counter
from collections.abc import Generator
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from playwright.async_api import async_playwright
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.config import FIXTURE_ALLOWED_HOSTS, SCANNER_USER_AGENT
from app.db import create_db_engine, init_db
from app.models import Page, RequestRecord, Scan
from app.scanner.browser import CHROMIUM_LAUNCH_ARGS
from app.scanner.crawler import crawl
from app.scanner.egress_proxy import EgressProxy

SETTLE_TIME_MS = 400
# Known browser extras that may be fetched automatically by Chromium without
# being referenced by page HTML (and may or may not appear in a given run).
KNOWN_BROWSER_EXTRAS_PATHS = frozenset({"/favicon.ico"})


@pytest.fixture
def db_env(tmp_path: Path) -> Generator[tuple[sessionmaker[Session], Path], None, None]:
    db_path = tmp_path / "cdp_comparison.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    try:
        yield factory, db_path
    finally:
        engine.dispose()


def _assert_port_closed(port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        with pytest.raises(OSError):
            sock.connect(("127.0.0.1", port))


def test_cdp_request_counts_match_stored_rows_for_all_five_fixture_pages(
    fixture_server: tuple[str, int],
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_url, fixture_port = fixture_server
    factory, _ = db_env
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    async def _run() -> None:
        with factory() as db:
            scan = Scan(
                start_url=f"{fixture_url}/",
                status="queued",
                config_json={
                    "max_pages": 20,
                    "max_depth": 2,
                    "same_origin_only": True,
                    "page_timeout_ms": 15000,
                    "settle_time_ms": SETTLE_TIME_MS,
                },
                warnings_json=[],
                cancel_requested=False,
            )
            db.add(scan)
            db.commit()
            db.refresh(scan)
            crawl_result = await crawl(scan, db, allowed_port=fixture_port)
            assert crawl_result.status == "completed"
            assert crawl_result.pages_visited == 5

            pages = db.scalars(
                select(Page).where(Page.scan_id == scan.id).order_by(Page.id)
            ).all()
            page_paths = {urlsplit(page.url).path for page in pages}
            assert page_paths == {"/", "/about", "/blog", "/contact", "/old-page"}

            stored_by_page: dict[str, Counter[tuple[str, str]]] = {}
            for page in pages:
                rows = db.scalars(
                    select(RequestRecord).where(
                        RequestRecord.scan_id == scan.id,
                        RequestRecord.page_id == page.id,
                    )
                ).all()
                counter: Counter[tuple[str, str]] = Counter()
                for row in rows:
                    split = urlsplit(row.url)
                    if split.path in KNOWN_BROWSER_EXTRAS_PATHS:
                        continue
                    counter[(split.hostname or "", split.path)] += 1
                stored_by_page[urlsplit(page.url).path] = counter

            proxy = EgressProxy(
                host="127.0.0.1",
                port=0,
                allow_localhost=None,
                allowed_hosts=FIXTURE_ALLOWED_HOSTS,
                allowed_port=fixture_port,
            )
            await proxy.start()
            proxy_port = proxy.port
            assert proxy_port is not None
            try:
                async with async_playwright() as playwright:
                    browser = await playwright.chromium.launch(
                        headless=True,
                        proxy={"server": proxy.proxy_url},
                        args=list(CHROMIUM_LAUNCH_ARGS),
                    )
                    try:
                        for page_row in pages:
                            stored_counter = stored_by_page[urlsplit(page_row.url).path]
                            # Fresh context per page ensures no HTTP cache is involved.
                            context = await browser.new_context(
                                user_agent=SCANNER_USER_AGENT,
                                service_workers="block",
                                accept_downloads=False,
                                ignore_https_errors=False,
                            )
                            try:
                                cdp_page = await context.new_page()
                                cdp = await context.new_cdp_session(cdp_page)
                                cdp_urls: list[str] = []

                                def _on_request_will_be_sent(params: dict) -> None:
                                    request_info = params.get("request") or {}
                                    url = request_info.get("url")
                                    if isinstance(url, str):
                                        cdp_urls.append(url)

                                cdp.on("Network.requestWillBeSent", _on_request_will_be_sent)
                                # Enable Network BEFORE navigation.
                                await cdp.send("Network.enable")
                                await cdp_page.goto(
                                    page_row.url, wait_until="load", timeout=10000
                                )
                                await asyncio.sleep(SETTLE_TIME_MS / 1000.0)
                            finally:
                                await context.close()

                            cdp_counter: Counter[tuple[str, str]] = Counter()
                            for url in cdp_urls:
                                split = urlsplit(url)
                                if split.path in KNOWN_BROWSER_EXTRAS_PATHS:
                                    continue
                                cdp_counter[(split.hostname or "", split.path)] += 1

                            # Known differences documented next to this assertion:
                            # - Chromium may automatically request /favicon.ico even though no
                            #   fixture page references it; it is excluded from both sides above.
                            # - Redirect hops (/old-page 302 -> /redirect-target 200) are separate
                            #   Network.requestWillBeSent events and separate stored rows, so both
                            #   counters include both hops.
                            # - No other differences are expected: the counts must match exactly.
                            page_path = urlsplit(page_row.url).path
                            assert cdp_counter == stored_counter, (
                                f"CDP vs stored request mismatch for page {page_path}: "
                                f"cdp={dict(cdp_counter)} stored={dict(stored_counter)}"
                            )
                    finally:
                        await browser.close()
                        assert not browser.is_connected()
            finally:
                await proxy.stop()
                assert not proxy.is_running
                if proxy_port is not None:
                    _assert_port_closed(proxy_port)

    asyncio.run(_run())
