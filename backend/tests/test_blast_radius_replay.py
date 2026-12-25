"""Phase 9f tests: isolated replay blast radius, domain blocking, and API."""

from __future__ import annotations

import asyncio
import json
import socket
from collections.abc import Generator
from pathlib import Path

import pytest
import requests
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.analysis.blast_radius_replay import (
    BLAST_RADIUS_REPLAY_BASIS,
    BLAST_RADIUS_REPLAY_LIMITATIONS,
    ReplayPageObservation,
    ReplayRequestObservation,
    build_blast_radius_replay,
)
from app.analysis.graph_builder import rebuild_graph_for_scan
from app.db import create_db_engine, get_db, init_db
from app.main import create_app
from app.models import Domain, Edge, Node, Page, RequestRecord, Scan
from app.scanner import replay as replay_module
from app.scanner.browser import BrowserSession, PageVisitResult
from app.scanner.collectors import PageRequestCollector
from app.scanner.domain_block import (
    host_matches_blocked_domains,
    normalize_blocked_domain,
    normalize_blocked_domains,
    url_matches_blocked_domains,
)
from app.scanner.egress_proxy import BlockReason, EgressProxy
from app.scanner.replay import run_isolated_replay
from scripts.regenerate_golden_graph import (
    GOLDEN_TRACE_PATH,
    load_stored_trace_into_db,
)
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread


def _bind_single_loopback_ephemeral() -> tuple[int, list[socket.socket]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(128)
    sock.setblocking(False)
    return port, [sock]


async def _send_raw_proxy_request(
    proxy_port: int, raw_request: bytes, *, timeout_s: float = 3.0
) -> tuple[int, dict[str, str], bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    try:
        writer.write(raw_request)
        await writer.drain()
        raw_response = await asyncio.wait_for(reader.read(), timeout=timeout_s)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    head_bytes, _, body = raw_response.partition(b"\r\n\r\n")
    lines = head_bytes.decode("latin-1").split("\r\n")
    status_code = int(lines[0].split(" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return status_code, headers, body


def _synthetic_scan() -> tuple[Scan, list[Page], list[RequestRecord]]:
    scan = Scan(
        id="scan-replay-synthetic",
        start_url="http://site.test/",
        status="completed",
        config_json={"same_origin_only": True},
    )
    pages = [
        Page(
            id=11,
            scan_id=scan.id,
            url="http://site.test/page-c",
            norm_key="http://site.test/page-c",
            title="Page C",
            depth=2,
            status="visited",
            links_json=[],
            dom_markers_json={},
        ),
        Page(
            id=10,
            scan_id=scan.id,
            url="http://site.test/",
            norm_key="http://site.test/",
            title="Home",
            depth=0,
            status="visited",
            links_json=[],
            dom_markers_json={"global:React": "present", "not_allowed": "ignored"},
        ),
        Page(
            id=12,
            scan_id=scan.id,
            url="http://site.test/page-b",
            norm_key="http://site.test/page-b",
            title="Page B",
            depth=1,
            status="visited",
            links_json=[],
            dom_markers_json={},
        ),
    ]
    requests = [
        RequestRecord(
            id=30,
            scan_id=scan.id,
            page_id=10,
            url="http://site.test/",
            method="GET",
            resource_type="document",
            status_code=200,
        ),
        RequestRecord(
            id=31,
            scan_id=scan.id,
            page_id=10,
            url="http://cdn.example.com/app.js",
            method="GET",
            resource_type="script",
            status_code=200,
        ),
        RequestRecord(
            id=32,
            scan_id=scan.id,
            page_id=10,
            url="http://localhost:8001/pixel.png",
            method="GET",
            resource_type="image",
            status_code=200,
        ),
        RequestRecord(
            id=33,
            scan_id=scan.id,
            page_id=10,
            url="http://site.test/style.css",
            method="GET",
            resource_type="stylesheet",
            status_code=404,
        ),
        RequestRecord(
            id=34,
            scan_id=scan.id,
            page_id=12,
            url="http://site.test/page-b.js",
            method="GET",
            resource_type="script",
            status_code=200,
        ),
        RequestRecord(
            id=35,
            scan_id=scan.id,
            page_id=11,
            url="http://site.test/page-c",
            method="GET",
            resource_type="document",
            status_code=200,
        ),
    ]
    return scan, pages, requests


def test_domain_block_helpers_normalize_and_match_subdomains_only() -> None:
    assert normalize_blocked_domain(" Example.COM. ") == "example.com"
    assert normalize_blocked_domain("[::1]") == "::1"
    assert normalize_blocked_domain("user@example.com") is None
    assert normalize_blocked_domain("example.com/path") is None
    assert normalize_blocked_domain("bad host") is None
    assert normalize_blocked_domains(
        ["Example.com", "cdn.example.com", "example.com", None, ""]
    ) == ("cdn.example.com", "example.com")

    assert host_matches_blocked_domains("example.com", ["example.com"])
    assert host_matches_blocked_domains("cdn.example.com", ["example.com"])
    assert host_matches_blocked_domains("LOCALHOST", ["localhost"])
    assert not host_matches_blocked_domains("notexample.com", ["example.com"])
    assert not host_matches_blocked_domains("example.com.evil.test", ["example.com"])
    assert url_matches_blocked_domains(
        "http://cdn.example.com/path?x=1", ["example.com"]
    )
    assert not url_matches_blocked_domains(
        "http://notexample.com/path", ["example.com"]
    )


def test_build_blast_radius_replay_errors_missing_resources_and_markers() -> None:
    scan, pages, requests = _synthetic_scan()
    replay_pages = [
        ReplayPageObservation(
            norm_key="http://site.test/",
            outcome="visited",
            status_code=200,
            title="Home",
            dom_markers={},
            requests=(
                ReplayRequestObservation(
                    url="http://site.test/",
                    method="GET",
                    resource_type="document",
                    status_code=200,
                ),
                ReplayRequestObservation(
                    url="http://cdn.example.com/app.js",
                    method="GET",
                    resource_type="script",
                    status_code=None,
                    blocked=True,
                    failure_text="DOMAIN_BLOCKED",
                ),
                ReplayRequestObservation(
                    url="http://site.test/style.css",
                    method="GET",
                    resource_type="stylesheet",
                    status_code=404,
                ),
                ReplayRequestObservation(
                    url="http://new.example.com/new.js",
                    method="GET",
                    resource_type="script",
                    status_code=None,
                    failed=True,
                    failure_text="net::ERR_FAILED",
                ),
            ),
        ),
        ReplayPageObservation(
            norm_key="http://site.test/page-b",
            outcome="skipped",
        ),
        ReplayPageObservation(
            norm_key="http://site.test/page-c",
            outcome="blocked",
            navigation_error="DOMAIN_BLOCKED",
            requests=(
                ReplayRequestObservation(
                    url="http://site.test/page-c",
                    method="GET",
                    resource_type="document",
                    status_code=None,
                    blocked=True,
                    failure_text="DOMAIN_BLOCKED",
                ),
            ),
        ),
    ]

    result = build_blast_radius_replay(
        scan_id=scan.id,
        scan_status=scan.status,
        baseline_pages=pages,
        baseline_requests=requests,
        replay_pages=replay_pages,
        target_domain="example.com",
        hostnames=["cdn.example.com", "example.com"],
        is_first_party=False,
        blocked_domains=["example.com"],
        warnings=("runner warning",),
    )

    assert result.basis == BLAST_RADIUS_REPLAY_BASIS
    assert result.domain == "example.com"
    assert result.hostnames == ("cdn.example.com", "example.com")
    assert result.is_first_party is False
    assert result.limitations == BLAST_RADIUS_REPLAY_LIMITATIONS
    assert result.warnings == ("runner warning",)

    assert result.summary.baseline_pages == 3
    assert result.summary.replayed_pages == 2
    assert result.summary.skipped_pages == 1
    assert result.summary.navigation_errors == 1
    assert result.summary.missing_resources == 2
    assert result.summary.new_errors == 3
    assert result.summary.dom_marker_changes == 1
    assert result.summary.replay_requests == 5
    assert result.summary.replay_blocked_requests == 2
    assert result.summary.replay_failed_requests == 1

    by_key = {page.stable_key: page for page in result.pages}
    home = by_key["page:http://site.test/"]
    assert home.replay_outcome == "visited"
    assert home.markers_compared is True
    assert home.baseline_markers == {"global:React": "present"}
    assert home.replay_markers == {}
    assert home.baseline_resource_count == 3
    assert home.replay_request_count == 4

    page_b = by_key["page:http://site.test/page-b"]
    assert page_b.replay_outcome == "skipped"
    assert page_b.markers_compared is False
    assert page_b.baseline_resource_count == 1
    assert page_b.replay_request_count == 0

    page_c = by_key["page:http://site.test/page-c"]
    assert page_c.replay_outcome == "blocked"
    assert page_c.markers_compared is False
    assert page_c.navigation_error == "DOMAIN_BLOCKED"

    assert len(result.dom_marker_changes) == 1
    change = result.dom_marker_changes[0]
    assert change.page_stable_key == "page:http://site.test/"
    assert change.key == "global:React"
    assert change.baseline == "present"
    assert change.replay is None

    missing = {(item.page_stable_key, item.url): item for item in result.missing_resources}
    assert set(missing) == {
        ("page:http://site.test/", "http://cdn.example.com/app.js"),
        ("page:http://site.test/", "http://localhost:8001/pixel.png"),
    }
    app_js = missing[("page:http://site.test/", "http://cdn.example.com/app.js")]
    assert app_js.reason == "blocked"
    assert app_js.is_blocked_domain is True
    assert app_js.resource_types == ("script",)
    assert app_js.replay_failure_text == "DOMAIN_BLOCKED"
    assert app_js.replay_status_code is None
    assert app_js.baseline_request_count == 1
    assert app_js.stable_key == "resource:http://cdn.example.com/app.js"

    pixel = missing[("page:http://site.test/", "http://localhost:8001/pixel.png")]
    assert pixel.reason == "not_requested"
    assert pixel.is_blocked_domain is False
    assert pixel.resource_types == ("image",)

    errors = {(item.url, item.kind): item for item in result.errors}
    assert set(errors) == {
        ("http://cdn.example.com/app.js", "blocked"),
        ("http://site.test/style.css", "http_error"),
        ("http://new.example.com/new.js", "failed"),
        ("http://site.test/page-c", "blocked"),
    }
    assert errors[("http://cdn.example.com/app.js", "blocked")].new_in_replay is True
    assert errors[("http://site.test/style.css", "http_error")].new_in_replay is False
    assert errors[("http://site.test/style.css", "http_error")].baseline_had_error is True
    assert errors[("http://site.test/page-c", "blocked")].source == "navigation"
    assert errors[("http://site.test/page-c", "blocked")].new_in_replay is True


def test_build_blast_radius_replay_is_deterministic_and_warns_on_missing_observation() -> None:
    scan, pages, requests = _synthetic_scan()
    replay_pages = [
        ReplayPageObservation(
            norm_key="http://site.test/",
            outcome="visited",
            status_code=200,
            title="Home",
            requests=(
                ReplayRequestObservation(
                    url="http://cdn.example.com/app.js",
                    method="GET",
                    resource_type="script",
                    status_code=200,
                ),
                ReplayRequestObservation(
                    url="http://localhost:8001/pixel.png",
                    method="GET",
                    resource_type="image",
                    status_code=200,
                ),
                ReplayRequestObservation(
                    url="http://site.test/style.css",
                    method="GET",
                    resource_type="stylesheet",
                    status_code=404,
                ),
            ),
        ),
        ReplayPageObservation(norm_key="http://site.test/page-b", outcome="visited"),
    ]

    first = build_blast_radius_replay(
        scan_id=scan.id,
        scan_status=scan.status,
        baseline_pages=pages,
        baseline_requests=requests,
        replay_pages=replay_pages,
        target_domain="example.com",
        hostnames=["example.com"],
        is_first_party=False,
        blocked_domains=["example.com"],
    )
    second = build_blast_radius_replay(
        scan_id=scan.id,
        scan_status=scan.status,
        baseline_pages=list(reversed(pages)),
        baseline_requests=list(reversed(requests)),
        replay_pages=list(reversed(replay_pages)),
        target_domain="example.com",
        hostnames=["example.com"],
        is_first_party=False,
        blocked_domains=["example.com"],
    )
    assert first == second
    assert any(
        "No replay observation was captured for http://site.test/page-c" in warning
        for warning in first.warnings
    )
    page_c = next(page for page in first.pages if page.stable_key == "page:http://site.test/page-c")
    assert page_c.replay_outcome == "skipped"
    assert not any(
        item.page_stable_key == "page:http://site.test/page-c"
        for item in first.missing_resources
    )


def test_proxy_domain_block_refuses_http_and_connect_with_zero_connections() -> None:
    async def _run() -> None:
        hits: list[int] = []

        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            hits.append(1)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        assert server.sockets
        listen_port = int(server.sockets[0].getsockname()[1])
        resolver_calls = 0

        async def resolver(host: str, port: int) -> list[tuple]:
            nonlocal resolver_calls
            resolver_calls += 1
            raise AssertionError("Blocked domain must be refused before DNS resolution")

        try:
            async with EgressProxy(
                allow_localhost=True,
                allowed_hosts=("localhost", "cdn.localhost"),
                allowed_port=listen_port,
                blocked_domains=["example.com"],
                resolver=resolver,
            ) as proxy:
                assert proxy.port is not None
                for host in ("example.com", "cdn.example.com", "deep.cdn.example.com"):
                    raw = (
                        f"GET http://{host}:{listen_port}/ HTTP/1.1\r\n"
                        f"Host: {host}:{listen_port}\r\n\r\n"
                    ).encode("ascii")
                    status_code, headers, _ = await _send_raw_proxy_request(
                        proxy.port, raw
                    )
                    assert status_code == 403
                    assert headers["x-proxy-block-reason"] == BlockReason.DOMAIN_BLOCKED.value

                connect_raw = (
                    b"CONNECT cdn.example.com:443 HTTP/1.1\r\n"
                    b"Host: cdn.example.com:443\r\n\r\n"
                )
                c_status, c_headers, _ = await _send_raw_proxy_request(
                    proxy.port, connect_raw
                )
                assert c_status == 403
                assert c_headers["x-proxy-block-reason"] == BlockReason.DOMAIN_BLOCKED.value

                assert resolver_calls == 0
                assert hits == []
                assert len(proxy.decisions) == 4
                assert all(not decision.allowed for decision in proxy.decisions)
                assert all(
                    decision.reason == BlockReason.DOMAIN_BLOCKED.value
                    for decision in proxy.decisions
                )
                assert all(decision.resolved_ip is None for decision in proxy.decisions)
                assert {decision.host for decision in proxy.decisions} == {
                    "example.com",
                    "cdn.example.com",
                    "deep.cdn.example.com",
                }
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(_run())


def test_browser_session_passes_blocked_domains_to_owned_proxy() -> None:
    session = BrowserSession(blocked_domains=["Example.COM", "cdn.example.com"])
    assert session.blocked_domains == ("cdn.example.com", "example.com")
    assert session.proxy.blocked_domains == ("cdn.example.com", "example.com")


@pytest.mark.parametrize("route_guard_enabled", [False, True])
def test_browser_blocks_tracker_domain_and_collector_records_domain_blocked(
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
    route_guard_enabled: bool,
) -> None:
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    async def _run():
        async with BrowserSession(
            allowed_port=fixture_port,
            blocked_domains=["localhost"],
            route_guard_enabled=route_guard_enabled,
        ) as session:
            collector = PageRequestCollector(
                persist=False,
                proxy=session.proxy,
                max_requests_per_page=500,
            )
            result = await session.visit(
                f"{fixture_url}/",
                page_timeout_ms=5000,
                settle_time_ms=150,
                collector=collector,
            )
            return result, collector.snapshot_records(), list(session.proxy_decisions)

    result, records, decisions = asyncio.run(_run())
    assert result.ok is True
    tracker_records = [record for record in records if "tracker.js" in record.url]
    assert len(tracker_records) == 1
    tracker = tracker_records[0]
    assert tracker.blocked is True
    assert tracker.failed is False
    assert tracker.status_code is None
    assert tracker.failure_text == BlockReason.DOMAIN_BLOCKED.value
    assert not any(
        decision.allowed and decision.host == "localhost" for decision in decisions
    )
    if not route_guard_enabled:
        assert any(
            not decision.allowed
            and decision.host == "localhost"
            and decision.reason == BlockReason.DOMAIN_BLOCKED.value
            and decision.resolved_ip is None
            for decision in decisions
        )


class _FakeProxy:
    decisions: tuple = ()


class _FakeSession:
    instances: list["_FakeSession"] = []
    visit_delay: float = 0.0
    fail_visit: bool = False
    robots_response: tuple = (404, None, None)
    dom_markers: dict = {}

    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs
        self.proxy = _FakeProxy()
        self.started = False
        self.closed = False
        self.visited_urls: list[str] = []
        _FakeSession.instances.append(self)

    async def start(self) -> None:
        self.started = True

    async def close(self) -> None:
        self.closed = True

    async def fetch_robots_txt(self, base_url: str, *, timeout_ms: int = 5000):
        return _FakeSession.robots_response

    async def visit(self, url: str, *, page_timeout_ms: int, settle_time_ms: int, collector=None):
        self.visited_urls.append(url)
        if _FakeSession.visit_delay > 0:
            await asyncio.sleep(_FakeSession.visit_delay)
        if _FakeSession.fail_visit:
            raise RuntimeError("simulated visit failure")
        if collector is not None:
            await collector.finalize(unfinished_reason="page_ended")
        return PageVisitResult(
            requested_url=url,
            final_url=url,
            status_code=200,
            title="Fake",
            links=(),
            navigation_links=(),
            ok=True,
            dom_markers=dict(_FakeSession.dom_markers),
        )


def _fake_scan_and_pages() -> tuple[Scan, list[Page]]:
    scan = Scan(
        id="scan-fake",
        start_url="http://example.com/",
        status="completed",
        config_json={
            "same_origin_only": True,
            "page_timeout_ms": 30000,
            "settle_time_ms": 0,
        },
    )
    pages = [
        Page(
            id=1,
            scan_id=scan.id,
            url="http://example.com/",
            norm_key="http://example.com/",
            depth=0,
            status="visited",
            links_json=[],
        ),
        Page(
            id=2,
            scan_id=scan.id,
            url="http://example.com/next",
            norm_key="http://example.com/next",
            depth=1,
            status="visited",
            links_json=[],
        ),
        Page(
            id=3,
            scan_id=scan.id,
            url="http://example.com/?token=[REDACTED]",
            norm_key="http://example.com/?token=[REDACTED]",
            depth=1,
            status="visited",
            links_json=[],
        ),
        Page(
            id=4,
            scan_id=scan.id,
            url="http://example.com/skipped",
            norm_key="http://example.com/skipped",
            depth=1,
            status="skipped",
            links_json=[],
        ),
    ]
    return scan, pages


def test_run_isolated_replay_skips_redacted_pages_and_closes_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _FakeSession.instances = []
    _FakeSession.visit_delay = 0.0
    _FakeSession.fail_visit = False
    _FakeSession.robots_response = (404, None, None)
    _FakeSession.dom_markers = {}
    monkeypatch.setattr(replay_module, "BrowserSession", _FakeSession)
    scan, pages = _fake_scan_and_pages()

    run = asyncio.run(
        run_isolated_replay(
            scan,
            pages,
            blocked_domains=["Example.COM"],
            total_timeout_s=5.0,
            per_host_delay_s=0.0,
        )
    )
    assert len(_FakeSession.instances) == 1
    session = _FakeSession.instances[0]
    assert session.started is True
    assert session.closed is True
    assert session.kwargs["blocked_domains"] == ("example.com",)
    assert session.visited_urls == [
        "http://example.com/",
        "http://example.com/next",
    ]
    outcomes = {obs.norm_key: obs.outcome for obs in run.observations}
    assert outcomes["http://example.com/"] == "visited"
    assert outcomes["http://example.com/next"] == "visited"
    assert outcomes["http://example.com/?token=[REDACTED]"] == "skipped"
    assert "http://example.com/skipped" not in outcomes
    assert any("redacted query values" in warning for warning in run.warnings)


def test_run_isolated_replay_respects_robots_and_cleans_up_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _FakeSession.instances = []
    _FakeSession.visit_delay = 0.0
    _FakeSession.fail_visit = False
    _FakeSession.robots_response = (200, "User-agent: *\nDisallow: /\n", None)
    _FakeSession.dom_markers = {}
    monkeypatch.setattr(replay_module, "BrowserSession", _FakeSession)
    scan, pages = _fake_scan_and_pages()

    run = asyncio.run(
        run_isolated_replay(
            scan,
            pages,
            blocked_domains=["cdn.example.com"],
            total_timeout_s=5.0,
            per_host_delay_s=0.0,
        )
    )
    assert _FakeSession.instances[0].visited_urls == []
    assert _FakeSession.instances[0].closed is True
    assert any("robots.txt disallowed" in warning for warning in run.warnings)
    assert all(
        obs.outcome == "skipped"
        for obs in run.observations
        if obs.norm_key != "http://example.com/?token=[REDACTED]"
    )

    _FakeSession.instances = []
    _FakeSession.fail_visit = True
    _FakeSession.robots_response = (404, None, None)
    failed_run = asyncio.run(
        run_isolated_replay(
            scan,
            pages,
            blocked_domains=["cdn.example.com"],
            total_timeout_s=5.0,
            per_host_delay_s=0.0,
        )
    )
    assert _FakeSession.instances[0].closed is True
    assert any("RuntimeError" in warning for warning in failed_run.warnings)
    assert any(obs.outcome == "failed" for obs in failed_run.observations)


def test_run_isolated_replay_stops_at_total_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _FakeSession.instances = []
    _FakeSession.visit_delay = 0.05
    _FakeSession.fail_visit = False
    _FakeSession.robots_response = (404, None, None)
    _FakeSession.dom_markers = {}
    monkeypatch.setattr(replay_module, "BrowserSession", _FakeSession)
    scan, pages = _fake_scan_and_pages()

    run = asyncio.run(
        run_isolated_replay(
            scan,
            pages,
            blocked_domains=["example.com"],
            total_timeout_s=0.01,
            per_host_delay_s=0.0,
        )
    )
    assert _FakeSession.instances[0].closed is True
    assert len(_FakeSession.instances[0].visited_urls) == 1
    assert any("total replay timeout" in warning for warning in run.warnings)
    outcomes = {obs.norm_key: obs.outcome for obs in run.observations}
    assert outcomes["http://example.com/next"] == "skipped"


def test_run_isolated_replay_captures_only_allowlisted_dom_markers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _FakeSession.instances = []
    _FakeSession.visit_delay = 0.0
    _FakeSession.fail_visit = False
    _FakeSession.robots_response = (404, None, None)
    _FakeSession.dom_markers = {
        "global:React": "present",
        "html_attr:ng-version": "17.0.0",
        "meta_generator": "Example CMS",
        "global:NotAllowed": "present",
        "global:Vue": "not-present",
        "meta_generator_extra": "ignored",
    }
    monkeypatch.setattr(replay_module, "BrowserSession", _FakeSession)
    scan, pages = _fake_scan_and_pages()
    try:
        run = asyncio.run(
            run_isolated_replay(
                scan,
                pages,
                blocked_domains=["cdn.example.com"],
                total_timeout_s=5.0,
                per_host_delay_s=0.0,
            )
        )
    finally:
        _FakeSession.dom_markers = {}

    by_key = {obs.norm_key: obs for obs in run.observations}
    home = by_key["http://example.com/"]
    assert home.dom_markers == {
        "global:React": "present",
        "html_attr:ng-version": "17.0.0",
        "meta_generator": "Example CMS",
    }
    assert by_key["http://example.com/?token=[REDACTED]"].dom_markers == {}

    pages[0].dom_markers_json = {
        "global:React": "present",
        "html_attr:ng-version": "16.0.0",
    }
    result = build_blast_radius_replay(
        scan_id=scan.id,
        scan_status=scan.status,
        baseline_pages=pages,
        baseline_requests=[],
        replay_pages=run.observations,
        target_domain="cdn.example.com",
        hostnames=["cdn.example.com"],
        is_first_party=False,
        blocked_domains=["cdn.example.com"],
    )
    home_result = next(
        page for page in result.pages if page.stable_key == "page:http://example.com/"
    )
    assert home_result.markers_compared is True
    assert home_result.replay_markers == home.dom_markers
    changes = {
        (change.page_stable_key, change.key): (change.baseline, change.replay)
        for change in result.dom_marker_changes
    }
    assert changes[("page:http://example.com/", "html_attr:ng-version")] == (
        "16.0.0",
        "17.0.0",
    )
    assert changes[("page:http://example.com/", "meta_generator")] == (
        None,
        "Example CMS",
    )
    assert ("page:http://example.com/", "global:React") not in changes


@pytest.fixture
def replay_api_env(
    tmp_path: Path,
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[
    tuple[str, sessionmaker[Session], str, object, int], None, None
]:
    fixture_url, fixture_port = fixture_server
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    db_path = tmp_path / "phase9f_replay.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    TestingSessionLocal = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    trace = json.loads(GOLDEN_TRACE_PATH.read_text(encoding="utf-8"))
    with TestingSessionLocal() as db:
        scan = load_stored_trace_into_db(db, trace, port=fixture_port)
        cfg = dict(scan.config_json or {})
        cfg["settle_time_ms"] = 50
        scan.config_json = cfg
        rebuild_graph_for_scan(db, scan)
        db.commit()
        scan_id = scan.id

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
        yield f"http://127.0.0.1:{port}", TestingSessionLocal, scan_id, app, fixture_port
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


def _row_counts(session_factory: sessionmaker[Session]) -> dict[str, int]:
    with session_factory() as db:
        return {
            model.__name__: int(db.scalar(select(func.count()).select_from(model)) or 0)
            for model in (Scan, Page, RequestRecord, Domain, Node, Edge)
        }


def test_replay_api_fixture_blocks_localhost_tracker_without_persisting(
    replay_api_env,
) -> None:
    base_url, session_factory, scan_id, app, _fixture_port = replay_api_env
    before_counts = _row_counts(session_factory)

    resp = requests.post(
        f"{base_url}/api/scans/{scan_id}/blast-radius/replay",
        params={"domain": "localhost"},
        timeout=45,
    )
    assert resp.status_code == 200, resp.text
    payload = resp.json()

    assert payload["scan_id"] == scan_id
    assert payload["status"] == "completed"
    assert payload["domain"] == "localhost"
    assert payload["hostnames"] == ["localhost"]
    assert payload["is_first_party"] is False
    assert payload["basis"] == BLAST_RADIUS_REPLAY_BASIS
    assert payload["limitations"] == BLAST_RADIUS_REPLAY_LIMITATIONS
    assert isinstance(payload["warnings"], list)

    summary = payload["summary"]
    assert summary["baseline_pages"] == 5
    assert summary["replayed_pages"] == 5
    assert summary["skipped_pages"] == 0
    assert summary["navigation_errors"] == 0
    assert summary["missing_resources"] == 5
    assert summary["dom_marker_changes"] == 0
    assert summary["new_errors"] >= 5
    assert summary["replay_blocked_requests"] == 5

    assert len(payload["pages"]) == 5
    assert all(page["replay_outcome"] == "visited" for page in payload["pages"])
    assert all(page["markers_compared"] is True for page in payload["pages"])
    assert all(page["baseline_markers"] == {} for page in payload["pages"])
    assert all(page["replay_markers"] == {} for page in payload["pages"])

    missing = payload["missing_resources"]
    assert len(missing) == 5
    for item in missing:
        assert item["url"].endswith("/third-party/tracker.js")
        assert item["hostname"] == "localhost"
        assert item["resource_types"] == ["script"]
        assert item["is_blocked_domain"] is True
        assert item["reason"] == "blocked"
        assert item["replay_failure_text"] == "DOMAIN_BLOCKED"
        assert item["replay_status_code"] is None
        assert item["baseline_request_count"] == 1

    blocked_errors = [
        item
        for item in payload["errors"]
        if item["kind"] == "blocked" and "tracker.js" in item["url"]
    ]
    assert len(blocked_errors) == 5
    assert all(item["source"] == "request" for item in blocked_errors)
    assert all(item["new_in_replay"] is True for item in blocked_errors)
    assert all(item["failure_text"] == "DOMAIN_BLOCKED" for item in blocked_errors)
    assert all(
        item["kind"] != "blocked" or "tracker.js" in item["url"]
        for item in payload["errors"]
    )

    after_counts = _row_counts(session_factory)
    assert after_counts == before_counts
    assert app.state.scan_coordinator.active_replay is False
    with session_factory() as db:
        scan = db.get(Scan, scan_id)
        assert scan is not None
        assert scan.status == "completed"


def test_replay_api_validation_errors_and_concurrency_guards(
    replay_api_env,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, session_factory, scan_id, app, _fixture_port = replay_api_env

    missing_domain = requests.post(
        f"{base_url}/api/scans/{scan_id}/blast-radius/replay",
        timeout=10,
    )
    assert missing_domain.status_code == 400
    assert missing_domain.json()["error"]["code"] == "DOMAIN_REQUIRED"

    unknown_domain = requests.post(
        f"{base_url}/api/scans/{scan_id}/blast-radius/replay",
        params={"domain": "not-observed.example"},
        timeout=10,
    )
    assert unknown_domain.status_code == 400
    assert unknown_domain.json()["error"]["code"] == "UNKNOWN_DOMAIN"

    unknown_scan = requests.post(
        f"{base_url}/api/scans/missing-scan/blast-radius/replay",
        params={"domain": "localhost"},
        timeout=10,
    )
    assert unknown_scan.status_code == 404
    assert unknown_scan.json()["error"]["code"] == "SCAN_NOT_FOUND"

    with session_factory() as db:
        running = Scan(
            start_url="http://127.0.0.1:8001/",
            status="running",
            config_json={},
        )
        db.add(running)
        db.flush()
        db.add(
            Domain(
                scan_id=running.id,
                hostname="localhost",
                registrable_domain="localhost",
                is_first_party=False,
            )
        )
        db.commit()
        running_id = running.id

    non_terminal = requests.post(
        f"{base_url}/api/scans/{running_id}/blast-radius/replay",
        params={"domain": "localhost"},
        timeout=10,
    )
    assert non_terminal.status_code == 409
    assert non_terminal.json()["error"]["code"] == "SCAN_ACTIVE"

    with session_factory() as db:
        active = db.get(Scan, running_id)
        assert active is not None
        active.status = "completed"
        db.commit()

    with session_factory() as db:
        active_scan = Scan(
            start_url="http://127.0.0.1:8001/",
            status="queued",
            config_json={},
        )
        db.add(active_scan)
        db.commit()
        active_scan_id = active_scan.id

    active_conflict = requests.post(
        f"{base_url}/api/scans/{scan_id}/blast-radius/replay",
        params={"domain": "localhost"},
        timeout=10,
    )
    assert active_conflict.status_code == 409
    assert active_conflict.json()["error"]["code"] == "SCAN_ACTIVE"

    with session_factory() as db:
        active_scan = db.get(Scan, active_scan_id)
        assert active_scan is not None
        active_scan.status = "failed"
        db.commit()

    app.state.scan_coordinator.active_replay = True
    try:
        concurrent = requests.post(
            f"{base_url}/api/scans/{scan_id}/blast-radius/replay",
            params={"domain": "localhost"},
            timeout=10,
        )
    finally:
        app.state.scan_coordinator.active_replay = False
    assert concurrent.status_code == 409
    assert concurrent.json()["error"]["code"] == "REPLAY_ALREADY_RUNNING"

    async def _exploding_replay(*args, **kwargs):
        raise RuntimeError("simulated replay failure")

    monkeypatch.setattr("app.api.results.run_isolated_replay", _exploding_replay)
    failed = requests.post(
        f"{base_url}/api/scans/{scan_id}/blast-radius/replay",
        params={"domain": "localhost"},
        timeout=10,
    )
    assert failed.status_code == 500
    assert failed.json()["error"]["code"] == "REPLAY_FAILED"
    assert app.state.scan_coordinator.active_replay is False
