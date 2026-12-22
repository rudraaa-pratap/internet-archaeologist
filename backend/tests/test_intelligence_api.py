"""Phase 7c tests: intelligence results API and export parity."""

from __future__ import annotations

import socket
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
import requests
from sqlalchemy.orm import Session, sessionmaker

from app.analysis.intelligence.builder import rebuild_technology_detections_for_scan
from app.analysis.intelligence.catalog import (
    load_category_catalog,
    load_technology_catalog,
)
from app.db import create_db_engine, get_db, init_db
from app.main import create_app
from app.models import Domain, Page, RequestRecord, Scan
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread

TOP_LEVEL_KEYS = {
    "scan_id",
    "status",
    "technology_catalog_versions",
    "category_catalog_version",
    "technologies",
    "api_patterns",
    "categories",
    "unclassified",
}
TECHNOLOGY_KEYS = {
    "rule_id",
    "rule_version",
    "name",
    "category",
    "description",
    "confidence",
    "interpretation",
    "evidence_total",
    "evidence",
}
EVIDENCE_KEYS = {
    "kind",
    "page_id",
    "request_id",
    "field",
    "observed_value",
    "matched_pattern",
}
API_PATTERN_KEYS = {
    "host",
    "path_pattern",
    "interpretation",
    "request_count",
    "request_ids",
    "methods",
    "page_ids",
    "status_counts",
    "content_types",
    "sample_urls",
    "unique_url_count",
    "duration_ms_count",
    "duration_ms_total",
    "duration_ms_min",
    "duration_ms_max",
}
CATEGORY_KEYS = {
    "category",
    "description",
    "rule_id",
    "rule_version",
    "confidence",
    "interpretation",
    "domains",
    "page_ids",
    "request_count",
}
UNCLASSIFIED_KEYS = {
    "hostname",
    "registrable_domain",
    "page_ids",
    "request_ids",
    "interpretation",
    "note",
}


def _bind_single_loopback_ephemeral() -> tuple[int, list[socket.socket]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(128)
    sock.setblocking(False)
    return port, [sock]


@pytest.fixture
def intelligence_api_env(
    tmp_path: Path,
) -> Generator[tuple[str, sessionmaker[Session], str, int, int], None, None]:
    db_path = tmp_path / "phase7_intelligence.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    SessionLocal = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    with SessionLocal() as db:
        scan = Scan(
            start_url="https://www.example.com/",
            status="completed",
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
            url="https://www.example.com/",
            norm_key="https://www.example.com/",
            depth=0,
            status="visited",
            title="Example Home",
            links_json=["https://www.example.com/about"],
            dom_markers_json={
                "meta_generator": "WordPress 6.4",
                "global:React": "present",
            },
        )
        page_about = Page(
            scan_id=scan.id,
            url="https://www.example.com/about",
            norm_key="https://www.example.com/about",
            depth=1,
            status="visited",
            title="About",
            links_json=[],
            dom_markers_json={},
        )
        db.add_all([page_home, page_about])
        db.flush()

        db.add_all(
            [
                Domain(
                    scan_id=scan.id,
                    hostname="www.example.com",
                    registrable_domain="example.com",
                    is_first_party=True,
                ),
                Domain(
                    scan_id=scan.id,
                    hostname="www.google-analytics.com",
                    registrable_domain="google-analytics.com",
                    is_first_party=False,
                ),
                Domain(
                    scan_id=scan.id,
                    hostname="fonts.gstatic.com",
                    registrable_domain="fonts.gstatic.com",
                    is_first_party=False,
                ),
                Domain(
                    scan_id=scan.id,
                    hostname="api.mystery.example",
                    registrable_domain="mystery.example",
                    is_first_party=False,
                ),
            ]
        )

        db.add_all(
            [
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page_home.id,
                    url="https://www.example.com/",
                    method="GET",
                    resource_type="document",
                    status_code=200,
                    safe_headers_json={
                        "content-type": ["text/html; charset=utf-8"],
                        "server": ["nginx/1.25"],
                        "x-powered-by": ["PHP/8.3"],
                    },
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page_home.id,
                    url="https://www.example.com/static/react.production.min.js",
                    method="GET",
                    resource_type="script",
                    status_code=200,
                    safe_headers_json={
                        "content-type": ["application/javascript"],
                    },
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page_home.id,
                    url="https://www.google-analytics.com/collect?v=1",
                    method="GET",
                    resource_type="fetch",
                    status_code=200,
                    duration_ms=25.0,
                    safe_headers_json={
                        "content-type": ["application/json; charset=utf-8"],
                    },
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page_about.id,
                    url="https://www.google-analytics.com/collect?v=2",
                    method="GET",
                    resource_type="fetch",
                    status_code=200,
                    duration_ms=5.0,
                    safe_headers_json={},
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page_home.id,
                    url="https://fonts.gstatic.com/s/inter.woff2",
                    method="GET",
                    resource_type="font",
                    status_code=200,
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page_home.id,
                    url=(
                        "https://api.mystery.example/api/users/123"
                        "?token=[REDACTED]&lang=en"
                    ),
                    method="GET",
                    resource_type="xhr",
                    status_code=200,
                    duration_ms=10.0,
                    safe_headers_json={"content-type": ["application/json"]},
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page_about.id,
                    url="https://api.mystery.example/api/users/456?lang=fr",
                    method="POST",
                    resource_type="xhr",
                    status_code=404,
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page_home.id,
                    url="https://api.mystery.example/api/users/789",
                    method="GET",
                    resource_type="fetch",
                    status_code=500,
                    duration_ms=20.0,
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page_about.id,
                    url="https://api.mystery.example/api/orders/1",
                    method="GET",
                    resource_type="fetch",
                    status_code=200,
                ),
            ]
        )
        db.flush()
        rebuild_technology_detections_for_scan(db, scan)
        scan_id = scan.id
        page_home_id = page_home.id
        page_about_id = page_about.id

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
        yield (
            f"http://127.0.0.1:{port}",
            SessionLocal,
            scan_id,
            page_home_id,
            page_about_id,
        )
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


def test_intelligence_api_returns_detections_patterns_categories_and_evidence(
    intelligence_api_env: tuple[str, sessionmaker[Session], str, int, int],
) -> None:
    base_url, _, scan_id, page_home_id, page_about_id = intelligence_api_env
    technology_catalog = load_technology_catalog()
    category_catalog = load_category_catalog()
    rule_by_id = {rule.id: rule for rule in technology_catalog.rules}

    resp = requests.get(
        f"{base_url}/api/scans/{scan_id}/intelligence", timeout=2.0
    )
    assert resp.status_code == 200
    body = resp.json()
    assert set(body) == TOP_LEVEL_KEYS
    assert body["scan_id"] == scan_id
    assert body["status"] == "completed"
    assert body["technology_catalog_versions"] == [technology_catalog.version]
    assert body["category_catalog_version"] == category_catalog.version

    technologies = body["technologies"]
    assert [item["name"] for item in technologies] == sorted(
        item["name"] for item in technologies
    )
    by_name = {item["name"]: item for item in technologies}
    assert {"WordPress", "React", "PHP", "Nginx"} <= set(by_name)
    for item in technologies:
        assert set(item) == TECHNOLOGY_KEYS
        assert item["rule_version"] == technology_catalog.version
        assert item["interpretation"] == "inferred"
        assert item["confidence"] in {"high", "medium", "low"}
        assert item["evidence_total"] == len(item["evidence"])
        assert item["evidence_total"] >= 1
        rule = rule_by_id[item["rule_id"]]
        allowed_patterns = {matcher.pattern for matcher in rule.matchers}
        for evidence in item["evidence"]:
            assert set(evidence) == EVIDENCE_KEYS
            assert evidence["matched_pattern"] in allowed_patterns
            assert evidence["page_id"] is not None or evidence["request_id"] is not None

    wordpress = by_name["WordPress"]
    assert wordpress["rule_id"] == "tech-wordpress"
    assert wordpress["evidence"] == [
        {
            "kind": "html_marker",
            "page_id": page_home_id,
            "request_id": None,
            "field": "meta_generator",
            "observed_value": "WordPress 6.4",
            "matched_pattern": "^WordPress(?:\\s|$)",
        }
    ]

    react = by_name["React"]
    assert {item["kind"] for item in react["evidence"]} == {
        "html_marker",
        "script_url",
    }
    assert any(
        item["field"] == "global:React"
        and item["observed_value"] == "present"
        and item["page_id"] == page_home_id
        for item in react["evidence"]
    )
    assert any(
        item["observed_value"] == "/static/react.production.min.js"
        and item["request_id"] is not None
        for item in react["evidence"]
    )

    api_patterns = body["api_patterns"]
    for cluster in api_patterns:
        assert set(cluster) == API_PATTERN_KEYS
        assert cluster["interpretation"] == "inferred"
        assert cluster["request_count"] == len(cluster["request_ids"])
        assert cluster["request_count"] >= len(cluster["sample_urls"])
        assert cluster["unique_url_count"] >= cluster["request_count"]
    assert [(item["host"], item["path_pattern"]) for item in api_patterns] == [
        ("api.mystery.example", "/api/orders/{id}"),
        ("api.mystery.example", "/api/users/{id}"),
        ("www.google-analytics.com", "/collect"),
    ]

    users = api_patterns[1]
    assert users["request_count"] == 3
    assert users["request_ids"] == [6, 7, 8]
    assert users["methods"] == ["GET", "POST"]
    assert users["page_ids"] == [page_home_id, page_about_id]
    assert users["status_counts"] == [
        {"status_code": 200, "count": 1},
        {"status_code": 404, "count": 1},
        {"status_code": 500, "count": 1},
    ]
    assert users["content_types"] == ["application/json"]
    assert users["sample_urls"] == [
        "https://api.mystery.example/api/users/123?token=[REDACTED]&lang=en",
        "https://api.mystery.example/api/users/456?lang=fr",
        "https://api.mystery.example/api/users/789",
    ]
    assert users["unique_url_count"] == 3
    assert users["duration_ms_count"] == 2
    assert users["duration_ms_total"] == 30.0
    assert users["duration_ms_min"] == 10.0
    assert users["duration_ms_max"] == 20.0

    analytics_cluster = api_patterns[2]
    assert analytics_cluster["content_types"] == ["application/json"]
    assert analytics_cluster["page_ids"] == [page_home_id, page_about_id]
    assert analytics_cluster["request_ids"] == [3, 4]

    categories = body["categories"]
    for category in categories:
        assert set(category) == CATEGORY_KEYS
        assert category["rule_version"] == category_catalog.version
        assert category["interpretation"] == "inferred"
        assert category["request_count"] == sum(
            len(domain["request_ids"]) for domain in category["domains"]
        )
    assert [item["category"] for item in categories] == ["analytics", "fonts"]

    analytics = categories[0]
    assert analytics["rule_id"] == "category-analytics"
    assert analytics["page_ids"] == [page_home_id, page_about_id]
    assert analytics["request_count"] == 2
    assert analytics["domains"] == [
        {
            "hostname": "www.google-analytics.com",
            "registrable_domain": "google-analytics.com",
            "matched_domain": "google-analytics.com",
            "page_ids": [page_home_id, page_about_id],
            "request_ids": [3, 4],
        }
    ]

    fonts = categories[1]
    assert fonts["rule_id"] == "category-fonts"
    assert fonts["page_ids"] == [page_home_id]
    assert fonts["domains"][0]["hostname"] == "fonts.gstatic.com"
    assert fonts["domains"][0]["request_ids"] == [5]

    unclassified = body["unclassified"]
    assert len(unclassified) == 1
    assert set(unclassified[0]) == UNCLASSIFIED_KEYS
    assert unclassified[0]["hostname"] == "api.mystery.example"
    assert unclassified[0]["registrable_domain"] == "mystery.example"
    assert unclassified[0]["page_ids"] == [page_home_id, page_about_id]
    assert unclassified[0]["request_ids"] == [6, 7, 8, 9]
    assert unclassified[0]["interpretation"] == "unknown"
    assert "does not establish" in unclassified[0]["note"]

    # Repeated reads are deterministic.
    again = requests.get(
        f"{base_url}/api/scans/{scan_id}/intelligence", timeout=2.0
    ).json()
    assert again == body


def test_intelligence_export_matches_endpoint_payload(
    intelligence_api_env: tuple[str, sessionmaker[Session], str, int, int],
) -> None:
    base_url, _, scan_id, _, _ = intelligence_api_env
    endpoint_body = requests.get(
        f"{base_url}/api/scans/{scan_id}/intelligence", timeout=2.0
    ).json()
    export_body = requests.get(
        f"{base_url}/api/scans/{scan_id}/export", timeout=2.0
    ).json()

    export_intelligence = export_body["intelligence"]
    assert set(export_intelligence) == TOP_LEVEL_KEYS - {"scan_id", "status"}
    expected = {
        key: value
        for key, value in endpoint_body.items()
        if key not in {"scan_id", "status"}
    }
    assert export_intelligence == expected


def test_intelligence_api_empty_scan_and_unknown_scan(
    intelligence_api_env: tuple[str, sessionmaker[Session], str, int, int],
) -> None:
    base_url, SessionLocal, _, _, _ = intelligence_api_env

    missing = requests.get(
        f"{base_url}/api/scans/does-not-exist/intelligence", timeout=2.0
    )
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "SCAN_NOT_FOUND"

    with SessionLocal() as db:
        queued = Scan(
            start_url="https://queued.example/",
            status="queued",
            config_json={},
            warnings_json=[],
            cancel_requested=False,
        )
        db.add(queued)
        db.commit()
        queued_id = queued.id

    resp = requests.get(
        f"{base_url}/api/scans/{queued_id}/intelligence", timeout=2.0
    )
    assert resp.status_code == 200
    assert resp.json() == {
        "scan_id": queued_id,
        "status": "queued",
        "technology_catalog_versions": [],
        "category_catalog_version": load_category_catalog().version,
        "technologies": [],
        "api_patterns": [],
        "categories": [],
        "unclassified": [],
    }


def test_intelligence_handles_malformed_stored_evidence_without_crashing(
    intelligence_api_env: tuple[str, sessionmaker[Session], str, int, int],
) -> None:
    base_url, SessionLocal, scan_id, _, _ = intelligence_api_env
    from app.models import TechnologyDetectionRecord

    with SessionLocal() as db:
        row = db.query(TechnologyDetectionRecord).filter_by(
            scan_id=scan_id, rule_id="tech-wordpress"
        ).one()
        row.evidence_json = [
            "not-a-mapping",
            {
                "kind": "html_marker",
                "page_id": "bad",
                "request_id": True,
                "field": None,
                "observed_value": 5,
                "matched_pattern": None,
            },
        ]
        db.commit()

    resp = requests.get(
        f"{base_url}/api/scans/{scan_id}/intelligence", timeout=2.0
    )
    assert resp.status_code == 200
    wordpress = next(
        item
        for item in resp.json()["technologies"]
        if item["rule_id"] == "tech-wordpress"
    )
    assert wordpress["evidence"] == [
        {
            "kind": "html_marker",
            "page_id": None,
            "request_id": None,
            "field": None,
            "observed_value": "",
            "matched_pattern": "",
        }
    ]
