"""Phase 4 Part 3 tests for /requests and /graph results APIs."""

from __future__ import annotations

import json
import re
import socket
from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import requests
from sqlalchemy.orm import Session, sessionmaker

from app.analysis.graph_builder import NODE_TYPE_ORDER, rebuild_graph_for_scan
from app.db import create_db_engine, get_db, init_db
from app.main import create_app
from app.models import Domain, Page, RequestRecord, Scan
from scripts.regenerate_golden_graph import (
    GOLDEN_GRAPH_PATH,
    GOLDEN_TRACE_PATH,
    load_stored_trace_into_db,
)
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread

GOLDEN_PORT = 8001
OVERVIEW_NODE_TYPES = {"page", "domain"}
OVERVIEW_RELATIONS = {"PAGE_LINKS_TO", "DOMAIN_USED_BY_PAGE"}
NODE_KEYS = {"id", "node_type", "stable_key", "label", "metadata"}
EDGE_KEYS = {
    "id",
    "source_id",
    "target_id",
    "relation",
    "request_id",
    "evidence_page_id",
    "metadata",
}
REQUEST_KEYS = {
    "id",
    "page_id",
    "url",
    "method",
    "resource_type",
    "status_code",
    "started_ms",
    "duration_ms",
    "size_bytes",
    "failed",
    "failure_text",
    "blocked",
    "redirected_from_id",
    "page_url",
    "page_title",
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
def results_api_env(
    tmp_path: Path,
) -> Generator[tuple[str, sessionmaker[Session], str], None, None]:
    db_path = tmp_path / "phase4_results.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    TestingSessionLocal = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    trace = json.loads(GOLDEN_TRACE_PATH.read_text(encoding="utf-8"))
    with TestingSessionLocal() as db:
        scan = load_stored_trace_into_db(db, trace, port=GOLDEN_PORT)
        rebuild_graph_for_scan(db, scan)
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
        yield f"http://127.0.0.1:{port}", TestingSessionLocal, scan_id
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


def _placeholderize(value: Any, port: int = GOLDEN_PORT) -> Any:
    if isinstance(value, str):
        return re.sub(rf":{port}(?=[/?#]|$)", ":<PORT>", value)
    if isinstance(value, list):
        return [_placeholderize(item, port) for item in value]
    if isinstance(value, dict):
        return {key: _placeholderize(item, port) for key, item in value.items()}
    return value


def _canonical_api_graph(body: dict[str, Any]) -> dict[str, Any]:
    nodes_by_id = {node["id"]: node for node in body["nodes"]}
    nodes = [
        {
            "node_type": node["node_type"],
            "stable_key": node["stable_key"],
            "label": node["label"],
            "metadata": node["metadata"],
        }
        for node in sorted(
            body["nodes"],
            key=lambda item: (
                NODE_TYPE_ORDER.get(item["node_type"], 99),
                item["stable_key"],
            ),
        )
    ]
    edges = sorted(
        (
            {
                "source": nodes_by_id[edge["source_id"]]["stable_key"],
                "target": nodes_by_id[edge["target_id"]]["stable_key"],
                "relation": edge["relation"],
                "evidence": "request" if edge["request_id"] is not None else "page",
                "count": int((edge["metadata"] or {}).get("count", 1)),
            }
            for edge in body["edges"]
        ),
        key=lambda item: (item["source"], item["relation"], item["target"]),
    )
    return _placeholderize({"nodes": nodes, "edges": edges})


def _assert_evidence_and_shape(body: dict[str, Any]) -> None:
    assert set(body) == {"scan_id", "status", "view", "domain", "nodes", "edges"}
    node_ids = set()
    for node in body["nodes"]:
        assert set(node) == NODE_KEYS
        assert isinstance(node["metadata"], dict)
        node_ids.add(node["id"])
    assert len(node_ids) == len(body["nodes"])
    edge_ids = set()
    for edge in body["edges"]:
        assert set(edge) == EDGE_KEYS
        assert edge["id"] not in edge_ids
        edge_ids.add(edge["id"])
        assert edge["source_id"] in node_ids and edge["target_id"] in node_ids
        assert (edge["request_id"] is None) != (edge["evidence_page_id"] is None)
        assert isinstance(edge["metadata"], dict)
        assert isinstance(edge["metadata"].get("count"), int)
        assert edge["metadata"]["count"] >= 1


def _seed_custom_scan(SessionLocal: sessionmaker[Session]) -> str:
    with SessionLocal() as db:
        scan = Scan(
            start_url="https://www.example.com/",
            status="completed",
            config_json={
                "max_pages": 5,
                "max_depth": 1,
                "same_origin_only": True,
                "page_timeout_ms": 15000,
                "settle_time_ms": 100,
            },
            warnings_json=[],
            cancel_requested=False,
        )
        db.add(scan)
        db.flush()
        page = Page(
            scan_id=scan.id,
            url="https://www.example.com/",
            norm_key="https://www.example.com/",
            depth=0,
            status="visited",
            title="Example Home",
            links_json=[],
        )
        db.add(page)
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
                    hostname="static.example.com",
                    registrable_domain="example.com",
                    is_first_party=True,
                ),
                Domain(
                    scan_id=scan.id,
                    hostname="api.other.com",
                    registrable_domain="other.com",
                    is_first_party=False,
                ),
            ]
        )
        db.add_all(
            [
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page.id,
                    url="https://www.example.com/",
                    method="GET",
                    resource_type="document",
                    status_code=200,
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page.id,
                    url="https://static.example.com/app.js",
                    method="GET",
                    resource_type="script",
                    status_code=200,
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page.id,
                    url="https://api.other.com/data",
                    method="GET",
                    resource_type="fetch",
                    status_code=200,
                ),
            ]
        )
        db.commit()
        rebuild_graph_for_scan(db, scan)
        return scan.id


def test_requests_pagination_defaults_bounds_and_shape(
    results_api_env: tuple[str, sessionmaker[Session], str],
) -> None:
    base_url, _, scan_id = results_api_env

    resp = requests.get(f"{base_url}/api/scans/{scan_id}/requests", timeout=2.0)
    assert resp.status_code == 200
    body = resp.json()
    assert body["scan_id"] == scan_id
    assert body["total"] == 27
    assert body["limit"] == 100
    assert body["offset"] == 0
    items = body["items"]
    assert len(items) == 27
    assert all(set(item) == REQUEST_KEYS for item in items)
    ids = [item["id"] for item in items]
    assert ids == sorted(ids)
    assert len(set(ids)) == 27

    first = items[0]
    assert first["url"] == "http://127.0.0.1:8001/"
    assert first["page_url"] == "http://127.0.0.1:8001/"
    assert first["page_title"] == "Fixture Home — Internet Archaeologist"
    assert first["method"] == "GET"
    assert first["resource_type"] == "document"
    assert first["status_code"] == 200
    assert first["blocked"] is False and first["failed"] is False

    redirect = next(item for item in items if item["url"].endswith("/old-page"))
    target = next(item for item in items if item["url"].endswith("/redirect-target"))
    assert redirect["status_code"] == 302
    assert target["redirected_from_id"] == redirect["id"]

    page = requests.get(
        f"{base_url}/api/scans/{scan_id}/requests?limit=5&offset=25", timeout=2.0
    ).json()
    assert page["total"] == 27
    assert page["limit"] == 5 and page["offset"] == 25
    assert [item["id"] for item in page["items"]] == ids[25:27]

    beyond = requests.get(
        f"{base_url}/api/scans/{scan_id}/requests?limit=5&offset=27", timeout=2.0
    ).json()
    assert beyond["total"] == 27
    assert beyond["items"] == []

    max_allowed = requests.get(
        f"{base_url}/api/scans/{scan_id}/requests?limit=500", timeout=2.0
    )
    assert max_allowed.status_code == 200
    assert max_allowed.json()["limit"] == 500

    for query in ("limit=0", "limit=501", "offset=-1", "limit=abc"):
        bad = requests.get(
            f"{base_url}/api/scans/{scan_id}/requests?{query}", timeout=2.0
        )
        assert bad.status_code == 400
        assert bad.json()["error"]["code"] == "INVALID_CONFIG"


def test_requests_filters_are_anded_and_cover_hostname_and_registrable_domain(
    results_api_env: tuple[str, sessionmaker[Session], str],
) -> None:
    base_url, SessionLocal, scan_id = results_api_env

    def _get(query: str) -> dict[str, Any]:
        resp = requests.get(
            f"{base_url}/api/scans/{scan_id}/requests?{query}", timeout=2.0
        )
        assert resp.status_code == 200
        return resp.json()

    localhost = _get("domain=localhost")
    assert localhost["total"] == 5
    assert len(localhost["items"]) == 5
    assert all("localhost" in item["url"] for item in localhost["items"])

    first_party = _get("domain=127.0.0.1")
    assert first_party["total"] == 22
    assert all("127.0.0.1" in item["url"] for item in first_party["items"])

    documents = _get("resource_type=document")
    assert documents["total"] == 6
    assert all(item["resource_type"] == "document" for item in documents["items"])

    not_found = _get("status_code=404")
    assert not_found["total"] == 1
    assert not_found["items"][0]["url"].endswith("/static/missing.js")

    ok = _get("status_code=200")
    assert ok["total"] == 25
    assert all(item["status_code"] == 200 for item in ok["items"])

    pages_body = requests.get(f"{base_url}/api/scans/{scan_id}/pages", timeout=2.0).json()
    about_page = next(
        item for item in pages_body["items"] if item["url"].endswith("/about")
    )
    about = _get(f"page_id={about_page['id']}")
    assert about["total"] == 5
    assert all(item["page_id"] == about_page["id"] for item in about["items"])
    assert all(item["page_url"] == about_page["url"] for item in about["items"])

    combined = _get("domain=127.0.0.1&resource_type=script&status_code=200")
    assert combined["total"] == 5
    assert all(
        "127.0.0.1" in item["url"]
        and item["resource_type"] == "script"
        and item["status_code"] == 200
        for item in combined["items"]
    )

    missing = _get("resource_type=script&status_code=404")
    assert missing["total"] == 1
    assert missing["items"][0]["url"].endswith("/static/missing.js")

    about_scripts_ok = _get(
        f"page_id={about_page['id']}&resource_type=script&status_code=200"
    )
    assert about_scripts_ok["total"] == 2
    assert len(about_scripts_ok["items"]) == 2

    no_page = _get("page_id=999999")
    assert no_page["total"] == 0 and no_page["items"] == []

    unknown_scan = requests.get(
        f"{base_url}/api/scans/does-not-exist/requests", timeout=2.0
    )
    assert unknown_scan.status_code == 404
    assert unknown_scan.json()["error"]["code"] == "SCAN_NOT_FOUND"

    # Custom scan supports registrable-domain vs hostname matching.
    custom_id = _seed_custom_scan(SessionLocal)
    for query, expected_total in (
        ("domain=example.com", 2),
        ("domain=www.example.com", 1),
        ("domain=static.example.com", 1),
        ("domain=other.com", 1),
        ("domain=api.other.com", 1),
        ("resource_type=script", 1),
    ):
        body = requests.get(
            f"{base_url}/api/scans/{custom_id}/requests?{query}", timeout=2.0
        ).json()
        assert body["total"] == expected_total, query

    only_www = requests.get(
        f"{base_url}/api/scans/{custom_id}/requests?domain=www.example.com", timeout=2.0
    ).json()
    assert [item["url"] for item in only_www["items"]] == ["https://www.example.com/"]


def test_graph_overview_excludes_resources_and_matches_golden(
    results_api_env: tuple[str, sessionmaker[Session], str],
) -> None:
    base_url, _, scan_id = results_api_env
    golden = json.loads(GOLDEN_GRAPH_PATH.read_text(encoding="utf-8"))

    resp = requests.get(f"{base_url}/api/scans/{scan_id}/graph", timeout=2.0)
    assert resp.status_code == 200
    body = resp.json()
    _assert_evidence_and_shape(body)

    assert body["scan_id"] == scan_id
    assert body["status"] == "completed"
    assert body["view"] == "overview"
    assert body["domain"] is None
    assert len(body["nodes"]) == 7
    assert len(body["edges"]) == 35
    assert all(node["node_type"] in OVERVIEW_NODE_TYPES for node in body["nodes"])
    assert all(node["node_type"] != "resource" for node in body["nodes"])
    assert all(edge["relation"] in OVERVIEW_RELATIONS for edge in body["edges"])

    canonical = _canonical_api_graph(body)
    golden_nodes = [
        node for node in golden["nodes"] if node["node_type"] in OVERVIEW_NODE_TYPES
    ]
    golden_edges = [
        edge for edge in golden["edges"] if edge["relation"] in OVERVIEW_RELATIONS
    ]
    assert canonical == {"nodes": golden_nodes, "edges": golden_edges}


def test_graph_expanded_returns_only_chosen_domain_resources(
    results_api_env: tuple[str, sessionmaker[Session], str],
) -> None:
    base_url, _, scan_id = results_api_env
    golden = json.loads(GOLDEN_GRAPH_PATH.read_text(encoding="utf-8"))

    for hostname, expected_resource_count, expected_edge_count in (
        ("127.0.0.1", 6, 57),
        ("localhost", 1, 41),
    ):
        resp = requests.get(
            f"{base_url}/api/scans/{scan_id}/graph?view=expanded&domain={hostname}",
            timeout=2.0,
        )
        assert resp.status_code == 200
        body = resp.json()
        _assert_evidence_and_shape(body)
        assert body["view"] == "expanded"
        assert body["domain"] == hostname
        assert body["status"] == "completed"

        resources = [node for node in body["nodes"] if node["node_type"] == "resource"]
        assert len(resources) == expected_resource_count
        assert all(node["metadata"]["hostname"] == hostname for node in resources)
        assert len(body["nodes"]) == 7 + expected_resource_count
        assert len(body["edges"]) == expected_edge_count

        canonical = _canonical_api_graph(body)
        resource_keys = {
            _placeholderize(node["stable_key"]) for node in resources
        }
        overview_keys = {
            node["stable_key"]
            for node in golden["nodes"]
            if node["node_type"] in OVERVIEW_NODE_TYPES
        }
        keep_keys = overview_keys | resource_keys
        expected_nodes = [
            node for node in golden["nodes"] if node["stable_key"] in keep_keys
        ]
        expected_edges = [
            edge
            for edge in golden["edges"]
            if edge["source"] in keep_keys and edge["target"] in keep_keys
            and edge["relation"]
            in (OVERVIEW_RELATIONS | {"PAGE_REQUESTED", "RESOURCE_HOSTED_ON"})
        ]
        assert canonical == {"nodes": expected_nodes, "edges": expected_edges}
        if hostname == "localhost":
            assert all("127.0.0.1" not in key for key in resource_keys)
            assert resource_keys == {
                "resource:http://localhost:<PORT>/third-party/tracker.js"
            }


def test_graph_first_party_and_resource_type_filters(
    results_api_env: tuple[str, sessionmaker[Session], str],
) -> None:
    base_url, _, scan_id = results_api_env

    def _graph(query: str) -> dict[str, Any]:
        resp = requests.get(f"{base_url}/api/scans/{scan_id}/graph?{query}", timeout=2.0)
        assert resp.status_code == 200
        body = resp.json()
        _assert_evidence_and_shape(body)
        return body

    first_only = _graph("view=overview&first_party=true")
    assert len(first_only["nodes"]) == 6
    assert {
        node["stable_key"]
        for node in first_only["nodes"]
        if node["node_type"] == "domain"
    } == {"domain:127.0.0.1"}
    assert len(first_only["edges"]) == 30
    assert all(
        node["metadata"]["is_first_party"] is True
        for node in first_only["nodes"]
        if node["node_type"] == "domain"
    )

    third_only = _graph("view=overview&first_party=false")
    assert len(third_only["nodes"]) == 6
    assert {
        node["stable_key"]
        for node in third_only["nodes"]
        if node["node_type"] == "domain"
    } == {"domain:localhost"}
    assert len(third_only["edges"]) == 30
    assert all(
        node["metadata"]["is_first_party"] is False
        for node in third_only["nodes"]
        if node["node_type"] == "domain"
    )

    expanded_third = _graph("view=expanded&domain=localhost&first_party=false")
    resources = [
        node for node in expanded_third["nodes"] if node["node_type"] == "resource"
    ]
    assert len(expanded_third["nodes"]) == 7
    assert len(resources) == 1
    assert resources[0]["stable_key"] == (
        "resource:http://localhost:8001/third-party/tracker.js"
    )
    assert resources[0]["metadata"]["is_first_party"] is False
    assert len(expanded_third["edges"]) == 36

    expanded_first_mismatch = _graph("view=expanded&domain=127.0.0.1&first_party=false")
    assert len(expanded_first_mismatch["nodes"]) == 6
    assert {
        node["stable_key"]
        for node in expanded_first_mismatch["nodes"]
        if node["node_type"] == "domain"
    } == {"domain:localhost"}
    assert not any(
        node["node_type"] == "resource" for node in expanded_first_mismatch["nodes"]
    )
    assert len(expanded_first_mismatch["edges"]) == 30

    scripts = _graph(
        "view=expanded&domain=127.0.0.1&first_party=true&resource_type=script"
    )
    script_resources = [
        node for node in scripts["nodes"] if node["node_type"] == "resource"
    ]
    assert len(script_resources) == 2
    assert {node["metadata"]["norm_key"] for node in script_resources} == {
        "http://127.0.0.1:8001/static/app.js",
        "http://127.0.0.1:8001/static/missing.js",
    }
    assert all("script" in node["metadata"]["resource_types"] for node in script_resources)
    assert len(scripts["nodes"]) == 8
    assert len(scripts["edges"]) == 38

    documents = _graph("view=expanded&domain=127.0.0.1&resource_type=document")
    assert not any(node["node_type"] == "resource" for node in documents["nodes"])
    assert len(documents["nodes"]) == 7
    assert len(documents["edges"]) == 35

    images_on_localhost = _graph(
        "view=expanded&domain=localhost&resource_type=image"
    )
    assert not any(
        node["node_type"] == "resource" for node in images_on_localhost["nodes"]
    )
    assert len(images_on_localhost["nodes"]) == 7
    assert len(images_on_localhost["edges"]) == 35


def test_graph_expanded_accepts_hostname_mapped_to_registrable_domain(
    results_api_env: tuple[str, sessionmaker[Session], str],
) -> None:
    base_url, SessionLocal, _ = results_api_env
    custom_id = _seed_custom_scan(SessionLocal)

    for lookup in ("www.example.com", "example.com"):
        resp = requests.get(
            f"{base_url}/api/scans/{custom_id}/graph?view=expanded&domain={lookup}",
            timeout=2.0,
        )
        assert resp.status_code == 200
        body = resp.json()
        _assert_evidence_and_shape(body)
        assert body["domain"] == "example.com"
        resources = [node for node in body["nodes"] if node["node_type"] == "resource"]
        assert {node["metadata"]["norm_key"] for node in resources} == {
            "https://static.example.com/app.js"
        }
        assert all(
            node["metadata"]["hostname"] == "static.example.com" for node in resources
        )

    unknown = requests.get(
        f"{base_url}/api/scans/{custom_id}/graph?view=expanded&domain=missing.example.com",
        timeout=2.0,
    )
    assert unknown.status_code == 400
    assert unknown.json()["error"]["code"] == "UNKNOWN_DOMAIN"


def test_graph_errors_and_non_terminal_scan(
    results_api_env: tuple[str, sessionmaker[Session], str],
) -> None:
    base_url, SessionLocal, scan_id = results_api_env

    missing = requests.get(f"{base_url}/api/scans/does-not-exist/graph", timeout=2.0)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "SCAN_NOT_FOUND"

    invalid_view = requests.get(
        f"{base_url}/api/scans/{scan_id}/graph?view=full", timeout=2.0
    )
    assert invalid_view.status_code == 400
    assert invalid_view.json()["error"]["code"] == "INVALID_VIEW"

    domain_required = requests.get(
        f"{base_url}/api/scans/{scan_id}/graph?view=expanded", timeout=2.0
    )
    assert domain_required.status_code == 400
    assert domain_required.json()["error"]["code"] == "DOMAIN_REQUIRED"

    blank_domain = requests.get(
        f"{base_url}/api/scans/{scan_id}/graph?view=expanded&domain=", timeout=2.0
    )
    assert blank_domain.status_code == 400
    assert blank_domain.json()["error"]["code"] == "DOMAIN_REQUIRED"

    unknown_domain = requests.get(
        f"{base_url}/api/scans/{scan_id}/graph?view=expanded&domain=unknown.example",
        timeout=2.0,
    )
    assert unknown_domain.status_code == 400
    assert unknown_domain.json()["error"]["code"] == "UNKNOWN_DOMAIN"

    invalid_bool = requests.get(
        f"{base_url}/api/scans/{scan_id}/graph?first_party=maybe", timeout=2.0
    )
    assert invalid_bool.status_code == 400
    assert invalid_bool.json()["error"]["code"] == "INVALID_CONFIG"

    with SessionLocal() as db:
        queued = Scan(
            start_url="http://127.0.0.1:8001/",
            status="queued",
            config_json={
                "max_pages": 5,
                "max_depth": 1,
                "same_origin_only": True,
                "page_timeout_ms": 15000,
                "settle_time_ms": 100,
            },
            warnings_json=[],
            cancel_requested=False,
        )
        db.add(queued)
        db.commit()
        queued_id = queued.id

    queued_graph = requests.get(
        f"{base_url}/api/scans/{queued_id}/graph", timeout=2.0
    )
    assert queued_graph.status_code == 200
    body = queued_graph.json()
    assert body == {
        "scan_id": queued_id,
        "status": "queued",
        "view": "overview",
        "domain": None,
        "nodes": [],
        "edges": [],
    }

    queued_requests = requests.get(
        f"{base_url}/api/scans/{queued_id}/requests", timeout=2.0
    )
    assert queued_requests.status_code == 200
    assert queued_requests.json() == {
        "scan_id": queued_id,
        "total": 0,
        "limit": 100,
        "offset": 0,
        "items": [],
    }


def test_export_fixture_scan_includes_config_environment_graph_and_limitations(
    results_api_env: tuple[str, sessionmaker[Session], str],
) -> None:
    base_url, _, scan_id = results_api_env
    golden = json.loads(GOLDEN_GRAPH_PATH.read_text(encoding="utf-8"))

    resp = requests.get(f"{base_url}/api/scans/{scan_id}/export", timeout=2.0)
    assert resp.status_code == 200
    body = resp.json()

    assert set(body) == {
        "scan",
        "config",
        "environment",
        "limitations",
        "pages",
        "requests",
        "domains",
        "graph",
        "intelligence",
        "performance",
    }
    assert set(body["scan"]) == {
        "id",
        "start_url",
        "status",
        "started_at",
        "finished_at",
        "elapsed_ms",
        "error",
        "cancel_requested",
        "warnings",
    }
    assert body["scan"]["id"] == scan_id
    assert body["scan"]["start_url"] == "http://127.0.0.1:8001/"
    assert body["scan"]["status"] == "completed"
    assert body["scan"]["cancel_requested"] is False
    assert body["scan"]["error"] is None
    assert isinstance(body["scan"]["warnings"], list)
    # The stored golden trace has no timestamps, so elapsed_ms is unavailable.
    assert body["scan"]["elapsed_ms"] is None

    assert set(body["config"]) >= {"max_pages", "max_depth", "same_origin_only"}
    assert body["environment"] is None
    limitations = body["limitations"]
    assert isinstance(limitations, str) and len(limitations) > 40
    for phrase in (
        "Observed-only",
        "inferred interpretations",
        "Only allowlisted response headers and DOM markers are retained",
        "Response bodies",
        "Service workers and WebSockets are blocked",
        "max_pages/max_depth",
    ):
        assert phrase in limitations

    assert len(body["pages"]) == 5
    assert len(body["requests"]) == 27
    assert len(body["domains"]) == 2
    assert [item["id"] for item in body["pages"]] == sorted(
        item["id"] for item in body["pages"]
    )
    assert [item["id"] for item in body["requests"]] == sorted(
        item["id"] for item in body["requests"]
    )
    assert [item["id"] for item in body["domains"]] == sorted(
        item["id"] for item in body["domains"]
    )
    for item in body["pages"]:
        assert set(item) == {
            "id",
            "url",
            "norm_key",
            "title",
            "depth",
            "status",
            "visited_at",
            "links_json",
        }
    for item in body["requests"]:
        assert set(item) == REQUEST_KEYS
    for item in body["domains"]:
        assert set(item) == {
            "id",
            "hostname",
            "registrable_domain",
            "is_first_party",
        }

    graph = body["graph"]
    assert set(graph) == {"nodes", "edges"}
    assert len(graph["nodes"]) == 14
    assert len(graph["edges"]) == 63
    _assert_evidence_and_shape(
        {
            "scan_id": scan_id,
            "status": "completed",
            "view": "expanded",
            "domain": None,
            "nodes": graph["nodes"],
            "edges": graph["edges"],
        }
    )
    canonical = _canonical_api_graph(graph)
    golden_canonical = _placeholderize(
        {"nodes": golden["nodes"], "edges": golden["edges"]}, GOLDEN_PORT
    )
    assert canonical == golden_canonical

    intelligence = body["intelligence"]
    assert set(intelligence) == {
        "technology_catalog_versions",
        "category_catalog_version",
        "technologies",
        "api_patterns",
        "categories",
        "unclassified",
    }
    assert intelligence["technology_catalog_versions"] == []
    assert intelligence["technologies"] == []
    assert len(intelligence["api_patterns"]) == 1
    assert intelligence["api_patterns"][0]["host"] == "127.0.0.1"
    assert intelligence["api_patterns"][0]["path_pattern"] == "/api/mock-data"
    assert intelligence["categories"] == []
    assert [item["hostname"] for item in intelligence["unclassified"]] == ["localhost"]

    unknown = requests.get(
        f"{base_url}/api/scans/does-not-exist/export", timeout=2.0
    )
    assert unknown.status_code == 404
    assert unknown.json()["error"]["code"] == "SCAN_NOT_FOUND"


def test_export_never_leaks_secrets_and_redacts_start_url(
    results_api_env: tuple[str, sessionmaker[Session], str],
) -> None:
    base_url, SessionLocal, _ = results_api_env
    secret = "SUPER_SECRET_LEAK_SENTINEL_42"

    with SessionLocal() as db:
        scan = Scan(
            start_url=f"https://www.example.com/?token={secret}&lang=en",
            status="completed",
            started_at=datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc),
            finished_at=datetime(2026, 1, 1, 12, 0, 1, 500000, tzinfo=timezone.utc),
            config_json={
                "max_pages": 1,
                "max_depth": 0,
                "same_origin_only": True,
                "page_timeout_ms": 15000,
                "settle_time_ms": 100,
            },
            warnings_json=["harmless warning"],
            environment_json={"browser": "chromium", "version": "test"},
            cancel_requested=False,
        )
        db.add(scan)
        db.flush()
        page = Page(
            scan_id=scan.id,
            url=f"https://www.example.com/?token=[REDACTED]&lang=en",
            norm_key="https://www.example.com/?lang=en",
            depth=0,
            status="visited",
            title="Example Home",
            links_json=[
                f"https://www.example.com/next?session=[REDACTED]",
                "http://127.0.0.1:9/blocked",
            ],
        )
        db.add(page)
        db.flush()
        db.add(
            RequestRecord(
                scan_id=scan.id,
                page_id=page.id,
                url=f"https://www.example.com/api?key=[REDACTED]&lang=en",
                method="GET",
                resource_type="fetch",
                status_code=200,
            )
        )
        db.add(
            RequestRecord(
                scan_id=scan.id,
                page_id=page.id,
                url="http://127.0.0.1:9/blocked?token=[REDACTED]",
                method="GET",
                resource_type="xhr",
                status_code=None,
                blocked=True,
                failure_text="ROUTE_GUARD_BLOCKED",
            )
        )
        db.commit()
        scan_id = scan.id

    resp = requests.get(f"{base_url}/api/scans/{scan_id}/export", timeout=2.0)
    assert resp.status_code == 200
    body = resp.json()
    raw_text = json.dumps(body)

    assert secret not in raw_text
    assert body["scan"]["start_url"] == (
        "https://www.example.com/?token=[REDACTED]&lang=en"
    )
    assert body["scan"]["elapsed_ms"] == pytest.approx(1500.0, abs=0.5)
    assert body["scan"]["warnings"] == ["harmless warning"]
    assert body["environment"] == {"browser": "chromium", "version": "test"}
    assert body["pages"][0]["url"] == (
        "https://www.example.com/?token=[REDACTED]&lang=en"
    )
    assert body["requests"][0]["url"] == (
        "https://www.example.com/api?key=[REDACTED]&lang=en"
    )
    assert body["requests"][1]["blocked"] is True
    assert body["requests"][1]["status_code"] is None
    assert body["requests"][1]["failure_text"] == "ROUTE_GUARD_BLOCKED"
    for forbidden_key in ("authorization", "set-cookie", "cookie", "bearer"):
        assert f'"{forbidden_key}"' not in raw_text.lower()
    for row in (body["pages"][0], body["requests"][0], body["requests"][1]):
        assert not any(
            forbidden in key.lower()
            for key in row
            for forbidden in ("authorization", "cookie", "header")
        )

    with SessionLocal() as db:
        queued = Scan(
            start_url=f"https://www.example.com/?auth={secret}",
            status="queued",
            config_json={},
            warnings_json=[],
            cancel_requested=False,
        )
        db.add(queued)
        db.commit()
        queued_id = queued.id

    queued_resp = requests.get(
        f"{base_url}/api/scans/{queued_id}/export", timeout=2.0
    )
    assert queued_resp.status_code == 200
    queued_body = queued_resp.json()
    assert queued_body["scan"]["id"] == queued_id
    assert queued_body["scan"]["status"] == "queued"
    assert queued_body["scan"]["start_url"] == (
        "https://www.example.com/?auth=[REDACTED]"
    )
    assert queued_body["pages"] == []
    assert queued_body["requests"] == []
    assert queued_body["domains"] == []
    assert queued_body["graph"] == {"nodes": [], "edges": []}
    assert queued_body["intelligence"]["technologies"] == []
    assert queued_body["intelligence"]["api_patterns"] == []
    assert queued_body["intelligence"]["categories"] == []
    assert queued_body["intelligence"]["unclassified"] == []
    assert isinstance(queued_body["limitations"], str)
    assert secret not in json.dumps(queued_body)
