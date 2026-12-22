"""Phase 8a tests: performance metrics, findings, waterfall API, and export."""

from __future__ import annotations

import socket
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
import requests
from sqlalchemy.orm import Session, sessionmaker

from app.analysis.performance import (
    METRIC_DEFINITIONS,
    PerformanceThresholds,
    build_performance_report,
    classify_request_issue,
)
from app.db import create_db_engine, get_db, init_db
from app.main import create_app
from app.models import Page, RequestRecord, Scan
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread

PERFORMANCE_KEYS = {
    "scan_id",
    "status",
    "available",
    "metric_definitions",
    "thresholds",
    "pages",
    "findings",
}
FINDING_KEYS = {
    "slowest_requests",
    "failures",
    "long_redirect_chains",
    "large_assets",
    "high_request_counts",
}
EVIDENCE_KEYS = {
    "request_id",
    "page_id",
    "url",
    "method",
    "resource_type",
    "status_code",
    "started_ms",
    "duration_ms",
    "size_bytes",
    "failed",
    "blocked",
    "failure_text",
}
SUMMARY_KEYS = {
    "page_id",
    "url",
    "title",
    "depth",
    "status",
    "request_count",
    "failed_count",
    "blocked_count",
    "unfinished_count",
    "http_error_count",
    "total_size_bytes",
    "max_duration_ms",
    "slowest_request_id",
    "largest_request_id",
}
WATERFALL_KEYS = {"scan_id", "status", "page", "timeline_end_ms", "requests"}


def _page(page_id: int, url: str, *, title: str | None = None, status: str = "visited") -> Page:
    return Page(
        id=page_id,
        scan_id="scan-1",
        url=url,
        norm_key=url,
        title=title,
        depth=0,
        status=status,
        links_json=[],
    )


def _request(
    request_id: int,
    page_id: int,
    url: str,
    *,
    resource_type: str = "script",
    status_code: int | None = 200,
    started_ms: float | None = 0.0,
    duration_ms: float | None = 100.0,
    size_bytes: int | None = 500,
    failed: bool = False,
    blocked: bool = False,
    failure_text: str | None = None,
    redirected_from_id: int | None = None,
) -> RequestRecord:
    return RequestRecord(
        id=request_id,
        scan_id="scan-1",
        page_id=page_id,
        url=url,
        method="GET",
        resource_type=resource_type,
        status_code=status_code,
        started_ms=started_ms,
        duration_ms=duration_ms,
        size_bytes=size_bytes,
        failed=failed,
        failure_text=failure_text,
        blocked=blocked,
        redirected_from_id=redirected_from_id,
    )


def test_metric_definitions_are_explicit_about_unavailable_phases() -> None:
    by_key = {item.key: item for item in METRIC_DEFINITIONS}
    assert set(by_key) == {
        "started_ms",
        "duration_ms",
        "size_bytes",
        "wait_ms",
        "download_ms",
        "redirect_hops",
    }
    assert by_key["wait_ms"].available is False
    assert by_key["download_ms"].available is False
    assert "not estimated" in by_key["wait_ms"].description.lower()
    assert "not estimated" in by_key["download_ms"].description.lower()
    for key in ("started_ms", "duration_ms", "size_bytes", "redirect_hops"):
        assert by_key[key].available is True


def test_performance_report_findings_and_page_summaries_are_deterministic() -> None:
    thresholds = PerformanceThresholds(
        slowest_limit=2,
        long_redirect_min_hops=2,
        large_asset_bytes=1000,
        high_request_count_per_page=3,
    )
    pages = [
        _page(2, "https://example.com/second", title="Second"),
        _page(1, "https://example.com/", title="Home"),
    ]
    requests = [
        _request(1, 1, "https://example.com/app.js", started_ms=0, duration_ms=100, size_bytes=500),
        _request(2, 1, "https://example.com/big.js", started_ms=10, duration_ms=900, size_bytes=2000),
        _request(3, 1, "https://example.com/slow.js", started_ms=20, duration_ms=1200, size_bytes=100),
        _request(
            4,
            1,
            "https://example.com/fail.js",
            status_code=None,
            duration_ms=None,
            size_bytes=None,
            failed=True,
            failure_text="net::ERR_CONNECTION_REFUSED",
        ),
        _request(
            5,
            1,
            "https://example.com/blocked.js",
            status_code=None,
            duration_ms=None,
            size_bytes=None,
            blocked=True,
            failure_text="BLOCKED:NON_GLOBAL_IP",
        ),
        _request(
            6,
            1,
            "https://example.com/unfinished.js",
            status_code=None,
            duration_ms=None,
            size_bytes=None,
            failure_text="UNFINISHED:timeout",
        ),
        _request(
            7,
            1,
            "https://example.com/missing.png",
            resource_type="image",
            status_code=404,
            duration_ms=50,
            size_bytes=300,
        ),
        _request(
            8,
            1,
            "https://example.com/start",
            resource_type="document",
            status_code=301,
            started_ms=30,
            duration_ms=10,
            size_bytes=100,
        ),
        _request(
            9,
            1,
            "https://example.com/middle",
            resource_type="document",
            status_code=302,
            started_ms=40,
            duration_ms=10,
            size_bytes=100,
            redirected_from_id=8,
        ),
        _request(
            10,
            1,
            "https://example.com/final",
            resource_type="document",
            status_code=200,
            started_ms=50,
            duration_ms=20,
            size_bytes=100,
            redirected_from_id=9,
        ),
        _request(
            11,
            1,
            "https://example.com/short-start",
            resource_type="document",
            status_code=302,
            duration_ms=5,
            size_bytes=50,
        ),
        _request(
            12,
            1,
            "https://example.com/short-final",
            resource_type="document",
            status_code=200,
            duration_ms=5,
            size_bytes=50,
            redirected_from_id=11,
        ),
        _request(13, 2, "https://example.com/a.js", started_ms=None, duration_ms=None, size_bytes=None),
        _request(14, 2, "https://example.com/b.js", started_ms=5, duration_ms=20, size_bytes=10),
        _request(15, 2, "https://example.com/c.js", started_ms=15, duration_ms=30, size_bytes=10),
    ]

    report = build_performance_report(pages, requests, thresholds=thresholds)
    reversed_report = build_performance_report(
        list(reversed(pages)), list(reversed(requests)), thresholds=thresholds
    )

    assert report == reversed_report
    assert report.thresholds == thresholds
    assert [item.page_id for item in report.pages] == [1, 2]

    home = report.pages[0]
    assert home.request_count == 12
    assert home.failed_count == 1
    assert home.blocked_count == 1
    assert home.unfinished_count == 1
    assert home.http_error_count == 1
    assert home.total_size_bytes == 500 + 2000 + 100 + 300 + 100 + 100 + 100 + 50 + 50
    assert home.max_duration_ms == 1200.0
    assert home.slowest_request_id == 3
    assert home.largest_request_id == 2

    second = report.pages[1]
    assert second.request_count == 3
    assert second.total_size_bytes == 20
    assert second.max_duration_ms == 30.0
    assert second.slowest_request_id == 15
    assert second.largest_request_id == 14

    findings = report.findings
    assert [item.request_id for item in findings.slowest_requests] == [3, 2]
    assert [(item.category, item.evidence.request_id) for item in findings.failures] == [
        ("failed", 4),
        ("blocked", 5),
        ("unfinished", 6),
        ("http_error", 7),
    ]
    assert [item.request_id for item in findings.large_assets] == [2]

    assert len(findings.long_redirect_chains) == 1
    chain = findings.long_redirect_chains[0]
    assert chain.request_ids == (8, 9, 10)
    assert chain.redirect_hops == 2
    assert chain.urls == (
        "https://example.com/start",
        "https://example.com/middle",
        "https://example.com/final",
    )
    assert chain.status_codes == (301, 302, 200)
    assert chain.page_id == 1
    assert chain.start_request_id == 8
    assert chain.final_request_id == 10

    assert [(item.page_id, item.request_count) for item in findings.high_request_counts] == [
        (1, 12),
        (2, 3),
    ]


def test_classify_request_issue_priority_and_redirect_cycle_safety() -> None:
    assert classify_request_issue(_request(1, 1, "https://example.com/")) is None
    assert (
        classify_request_issue(
            _request(
                2,
                1,
                "https://example.com/",
                blocked=True,
                failed=True,
                status_code=500,
                failure_text="BLOCKED:X",
            )
        )
        == "blocked"
    )
    assert (
        classify_request_issue(
            _request(
                3,
                1,
                "https://example.com/",
                failed=True,
                status_code=500,
                failure_text="UNFINISHED:timeout",
            )
        )
        == "failed"
    )

    pages = [_page(1, "https://example.com/")]
    cycle = [
        _request(1, 1, "https://example.com/a", redirected_from_id=2),
        _request(2, 1, "https://example.com/b", redirected_from_id=1),
    ]
    report = build_performance_report(
        pages,
        cycle,
        thresholds=PerformanceThresholds(10, 0, 1000, 10),
    )
    assert report.findings.long_redirect_chains == ()


def _bind_single_loopback_ephemeral() -> tuple[int, list[socket.socket]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(128)
    sock.setblocking(False)
    return port, [sock]


def _seed_scan(db: Session, *, status: str = "completed") -> tuple[str, int, int]:
    scan = Scan(
        start_url="https://example.com/",
        status=status,
        config_json={
            "max_pages": 5,
            "max_depth": 2,
            "same_origin_only": True,
            "page_timeout_ms": 15000,
            "settle_time_ms": 100,
        },
        warnings_json=[],
        cancel_requested=False,
    )
    db.add(scan)
    db.flush()

    page_home = Page(
        scan_id=scan.id,
        url="https://example.com/",
        norm_key="https://example.com/",
        depth=0,
        status="visited",
        title="Home",
        links_json=[],
    )
    page_about = Page(
        scan_id=scan.id,
        url="https://example.com/about",
        norm_key="https://example.com/about",
        depth=1,
        status="visited",
        title="About",
        links_json=[],
    )
    db.add_all([page_home, page_about])
    db.flush()

    chain_one = RequestRecord(
        scan_id=scan.id,
        page_id=page_home.id,
        url="https://example.com/old",
        method="GET",
        resource_type="document",
        status_code=301,
        started_ms=0.0,
        duration_ms=10.0,
        size_bytes=100,
        failed=False,
        blocked=False,
    )
    db.add(chain_one)
    db.flush()
    chain_two = RequestRecord(
        scan_id=scan.id,
        page_id=page_home.id,
        url="https://example.com/mid",
        method="GET",
        resource_type="document",
        status_code=302,
        started_ms=10.0,
        duration_ms=10.0,
        size_bytes=100,
        failed=False,
        blocked=False,
        redirected_from_id=chain_one.id,
    )
    db.add(chain_two)
    db.flush()
    db.add(
        RequestRecord(
            scan_id=scan.id,
            page_id=page_home.id,
            url="https://example.com/target",
            method="GET",
            resource_type="document",
            status_code=200,
            started_ms=20.0,
            duration_ms=30.0,
            size_bytes=100,
            failed=False,
            blocked=False,
            redirected_from_id=chain_two.id,
        )
    )

    db.add(
        RequestRecord(
            scan_id=scan.id,
            page_id=page_home.id,
            url="https://example.com/large.js?token=[REDACTED]",
            method="GET",
            resource_type="script",
            status_code=200,
            started_ms=25.0,
            duration_ms=1500.0,
            size_bytes=300_000,
            failed=False,
            blocked=False,
        )
    )
    db.add(
        RequestRecord(
            scan_id=scan.id,
            page_id=page_home.id,
            url="https://example.com/blocked.js",
            method="GET",
            resource_type="script",
            status_code=None,
            started_ms=30.0,
            duration_ms=None,
            size_bytes=None,
            failed=False,
            blocked=True,
            failure_text="BLOCKED:NON_GLOBAL_IP",
        )
    )
    db.add(
        RequestRecord(
            scan_id=scan.id,
            page_id=page_home.id,
            url="https://example.com/missing.png",
            method="GET",
            resource_type="image",
            status_code=404,
            started_ms=40.0,
            duration_ms=50.0,
            size_bytes=200,
            failed=False,
            blocked=False,
        )
    )
    for index in range(15):
        db.add(
            RequestRecord(
                scan_id=scan.id,
                page_id=page_home.id,
                url=f"https://example.com/asset-{index}.js",
                method="GET",
                resource_type="script",
                status_code=200,
                started_ms=50.0 + index,
                duration_ms=10.0 + index,
                size_bytes=1000 + index,
                failed=False,
                blocked=False,
            )
        )

    db.add(
        RequestRecord(
            scan_id=scan.id,
            page_id=page_about.id,
            url="https://example.com/about.js",
            method="GET",
            resource_type="script",
            status_code=200,
            started_ms=5.0,
            duration_ms=25.0,
            size_bytes=500,
            failed=False,
            blocked=False,
        )
    )
    db.add(
        RequestRecord(
            scan_id=scan.id,
            page_id=page_about.id,
            url="https://example.com/unfinished.js",
            method="GET",
            resource_type="script",
            status_code=None,
            started_ms=None,
            duration_ms=None,
            size_bytes=None,
            failed=False,
            blocked=False,
            failure_text="UNFINISHED:page_ended",
        )
    )
    db.commit()
    return scan.id, page_home.id, page_about.id


@pytest.fixture
def performance_api_env(
    tmp_path: Path,
) -> Generator[tuple[str, sessionmaker[Session], str, int, int], None, None]:
    db_path = tmp_path / "phase8_performance.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    SessionLocal = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    with SessionLocal() as db:
        scan_id, home_id, about_id = _seed_scan(db)

    app = create_app(start_scans=False)
    app.state.session_factory = SessionLocal

    def _override_get_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    port, sockets = _bind_single_loopback_ephemeral()
    server, thread = start_uvicorn_in_thread(app, sockets)
    try:
        yield f"http://127.0.0.1:{port}", SessionLocal, scan_id, home_id, about_id
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


def test_performance_api_returns_definitions_summaries_and_findings(
    performance_api_env: tuple[str, sessionmaker[Session], str, int, int],
) -> None:
    base_url, _, scan_id, home_id, about_id = performance_api_env
    resp = requests.get(f"{base_url}/api/scans/{scan_id}/performance", timeout=2.0)
    assert resp.status_code == 200
    body = resp.json()

    assert set(body) == PERFORMANCE_KEYS
    assert body["scan_id"] == scan_id
    assert body["status"] == "completed"
    assert body["available"] is True
    definitions = {item["key"]: item for item in body["metric_definitions"]}
    assert definitions["wait_ms"]["available"] is False
    assert definitions["download_ms"]["available"] is False
    assert body["thresholds"] == {
        "slowest_limit": 10,
        "long_redirect_min_hops": 2,
        "large_asset_bytes": 262144,
        "high_request_count_per_page": 20,
    }

    assert [item["page_id"] for item in body["pages"]] == [home_id, about_id]
    for summary in body["pages"]:
        assert set(summary) == SUMMARY_KEYS
    home_summary = body["pages"][0]
    assert home_summary["request_count"] == 21
    assert home_summary["blocked_count"] == 1
    assert home_summary["http_error_count"] == 1
    assert home_summary["total_size_bytes"] > 300_000
    assert home_summary["max_duration_ms"] == 1500.0
    about_summary = body["pages"][1]
    assert about_summary["request_count"] == 2
    assert about_summary["unfinished_count"] == 1
    assert about_summary["max_duration_ms"] == 25.0
    assert about_summary["slowest_request_id"] is not None

    findings = body["findings"]
    assert set(findings) == FINDING_KEYS
    assert len(findings["slowest_requests"]) == 10
    assert findings["slowest_requests"][0]["duration_ms"] == 1500.0
    assert findings["slowest_requests"][0]["url"] == "https://example.com/large.js?token=[REDACTED]"
    for item in findings["slowest_requests"]:
        assert set(item) == EVIDENCE_KEYS

    failure_pairs = [(item["category"], item["status_code"]) for item in findings["failures"]]
    assert ("blocked", None) in failure_pairs
    assert ("http_error", 404) in failure_pairs
    assert ("unfinished", None) in failure_pairs
    assert all(set(item) == EVIDENCE_KEYS | {"category"} for item in findings["failures"])

    assert len(findings["large_assets"]) == 1
    assert findings["large_assets"][0]["size_bytes"] == 300_000
    assert len(findings["long_redirect_chains"]) == 1
    chain = findings["long_redirect_chains"][0]
    assert chain["redirect_hops"] == 2
    assert chain["urls"] == [
        "https://example.com/old",
        "https://example.com/mid",
        "https://example.com/target",
    ]
    assert chain["status_codes"] == [301, 302, 200]
    assert findings["high_request_counts"] == [
        {
            "page_id": home_id,
            "url": "https://example.com/",
            "title": "Home",
            "status": "visited",
            "request_count": 21,
        }
    ]


def test_performance_api_unknown_and_non_terminal_scans(
    performance_api_env: tuple[str, sessionmaker[Session], str, int, int],
) -> None:
    base_url, SessionLocal, _, _, _ = performance_api_env

    missing = requests.get(f"{base_url}/api/scans/does-not-exist/performance", timeout=2.0)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "SCAN_NOT_FOUND"

    with SessionLocal() as db:
        queued_id, _, _ = _seed_scan(db, status="queued")

    queued = requests.get(f"{base_url}/api/scans/{queued_id}/performance", timeout=2.0)
    assert queued.status_code == 200
    body = queued.json()
    assert body["available"] is False
    assert body["pages"] == []
    assert body["findings"] == {
        "slowest_requests": [],
        "failures": [],
        "long_redirect_chains": [],
        "large_assets": [],
        "high_request_counts": [],
    }
    assert {item["key"] for item in body["metric_definitions"]} == {
        "started_ms",
        "duration_ms",
        "size_bytes",
        "wait_ms",
        "download_ms",
        "redirect_hops",
    }
    assert body["thresholds"]["large_asset_bytes"] == 262144


def test_waterfall_api_orders_requests_and_validates_page_ownership(
    performance_api_env: tuple[str, sessionmaker[Session], str, int, int],
) -> None:
    base_url, SessionLocal, scan_id, home_id, about_id = performance_api_env

    resp = requests.get(
        f"{base_url}/api/scans/{scan_id}/pages/{home_id}/waterfall", timeout=2.0
    )
    assert resp.status_code == 200
    body = resp.json()
    assert set(body) == WATERFALL_KEYS
    assert body["scan_id"] == scan_id
    assert body["status"] == "completed"
    assert body["page"]["id"] == home_id
    assert body["page"]["url"] == "https://example.com/"
    assert len(body["requests"]) == 21
    started = [item["started_ms"] for item in body["requests"]]
    assert started == sorted(started)
    assert body["requests"][0]["started_ms"] == 0.0
    assert body["requests"][-1]["started_ms"] == 64.0
    assert all(item["page_url"] == "https://example.com/" for item in body["requests"])
    assert body["timeline_end_ms"] == 1525.0

    about = requests.get(
        f"{base_url}/api/scans/{scan_id}/pages/{about_id}/waterfall", timeout=2.0
    ).json()
    assert about["requests"][0]["started_ms"] == 5.0
    assert about["requests"][-1]["started_ms"] is None
    assert about["requests"][-1]["failure_text"] == "UNFINISHED:page_ended"
    assert about["timeline_end_ms"] == 30.0

    missing_page = requests.get(
        f"{base_url}/api/scans/{scan_id}/pages/999999/waterfall", timeout=2.0
    )
    assert missing_page.status_code == 404
    assert missing_page.json()["error"]["code"] == "PAGE_NOT_FOUND"

    missing_scan = requests.get(
        f"{base_url}/api/scans/does-not-exist/pages/{home_id}/waterfall", timeout=2.0
    )
    assert missing_scan.status_code == 404
    assert missing_scan.json()["error"]["code"] == "SCAN_NOT_FOUND"

    with SessionLocal() as db:
        other_scan_id, other_home_id, _ = _seed_scan(db)

    wrong_scan = requests.get(
        f"{base_url}/api/scans/{scan_id}/pages/{other_home_id}/waterfall", timeout=2.0
    )
    assert wrong_scan.status_code == 404
    assert wrong_scan.json()["error"]["code"] == "PAGE_NOT_FOUND"

    # A page with no requests still returns a valid empty waterfall.
    with SessionLocal() as db:
        scan = db.get(Scan, other_scan_id)
        assert scan is not None
        empty_page = Page(
            scan_id=other_scan_id,
            url="https://example.com/empty",
            norm_key="https://example.com/empty",
            depth=1,
            status="visited",
            title="Empty",
            links_json=[],
        )
        db.add(empty_page)
        db.commit()
        empty_id = empty_page.id
    empty = requests.get(
        f"{base_url}/api/scans/{other_scan_id}/pages/{empty_id}/waterfall", timeout=2.0
    )
    assert empty.status_code == 200
    assert empty.json()["requests"] == []
    assert empty.json()["timeline_end_ms"] is None


def test_export_includes_performance_and_updated_limitations(
    performance_api_env: tuple[str, sessionmaker[Session], str, int, int],
) -> None:
    base_url, _, scan_id, _, _ = performance_api_env
    performance = requests.get(
        f"{base_url}/api/scans/{scan_id}/performance", timeout=2.0
    ).json()
    export_resp = requests.get(f"{base_url}/api/scans/{scan_id}/export", timeout=2.0)
    assert export_resp.status_code == 200
    body = export_resp.json()

    assert "performance" in body
    assert body["performance"]["thresholds"] == performance["thresholds"]
    assert body["performance"]["pages"] == performance["pages"]
    assert body["performance"]["findings"] == performance["findings"]
    assert body["performance"]["metric_definitions"] == performance["metric_definitions"]
    limitations = body["limitations"]
    assert "Performance findings and waterfalls" in limitations
    assert "wait/time-to-first-byte" in limitations
    assert "not estimated" in limitations
    assert "Performance waterfalls are not included" not in limitations
