"""Phase 9e tests: captured-graph blast-radius estimate (pure builder + API)."""

from __future__ import annotations

import json
import socket
from collections.abc import Generator
from pathlib import Path

import pytest
import requests
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.analysis.blast_radius import (
    BLAST_RADIUS_BASIS,
    BLAST_RADIUS_LIMITATIONS,
    REASON_DOMAIN_USED_BY_PAGE,
    REASON_HOSTED_RESOURCE_REQUESTED,
    build_blast_radius,
)
from app.analysis.graph_builder import rebuild_graph_for_scan
from app.analysis.normalize import normalize
from app.db import create_db_engine, get_db, init_db
from app.main import create_app
from app.models import Domain, Edge, Node, Page, RequestRecord, Scan
from scripts.regenerate_golden_blast_radius import (
    FIXTURE_DOMAINS,
    GOLDEN_BLAST_RADIUS_PATH,
    canonicalize_blast_radius_payload,
)
from scripts.regenerate_golden_graph import (
    CANONICAL_PORT,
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


@pytest.fixture
def blast_api_env(
    tmp_path: Path,
) -> Generator[tuple[str, sessionmaker[Session], str], None, None]:
    db_path = tmp_path / "phase9e_blast.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    TestingSessionLocal = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    trace = json.loads(GOLDEN_TRACE_PATH.read_text(encoding="utf-8"))
    with TestingSessionLocal() as db:
        scan = load_stored_trace_into_db(db, trace, port=CANONICAL_PORT)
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
        yield f"http://127.0.0.1:{port}", TestingSessionLocal, scan_id
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


def _synthetic_scan_fixture():
    scan = Scan(
        id="scan-synthetic",
        start_url="http://example.com/",
        status="completed",
        config_json={},
    )
    pages = [
        Page(
            id=1,
            scan_id=scan.id,
            url="http://example.com/",
            norm_key="http://example.com/",
            title="Home",
            depth=0,
            status="visited",
            links_json=[],
        )
    ]
    requests = [
        RequestRecord(
            id=100,
            scan_id=scan.id,
            page_id=1,
            url="http://example.com/",
            method="GET",
            resource_type="document",
            status_code=200,
        ),
        RequestRecord(
            id=101,
            scan_id=scan.id,
            page_id=1,
            url="http://cdn.example.com/app.js",
            method="GET",
            resource_type="script",
            status_code=200,
        ),
        RequestRecord(
            id=102,
            scan_id=scan.id,
            page_id=1,
            url="http://cdn.example.com/app.css",
            method="GET",
            resource_type="stylesheet",
            status_code=None,
            blocked=True,
        ),
        RequestRecord(
            id=103,
            scan_id=scan.id,
            page_id=1,
            url="http://static.example.com/logo.png",
            method="GET",
            resource_type="image",
            status_code=None,
            failed=True,
        ),
        RequestRecord(
            id=104,
            scan_id=scan.id,
            page_id=1,
            url="http://cdn.example.com/slow.js",
            method="GET",
            resource_type="script",
            status_code=None,
            failure_text="UNFINISHED:timeout",
        ),
        RequestRecord(
            id=105,
            scan_id=scan.id,
            page_id=1,
            url="http://cdn.example.com/unknown.js",
            method="GET",
            resource_type="script",
            status_code=None,
        ),
    ]
    domains = [
        Domain(
            id=1,
            scan_id=scan.id,
            hostname="cdn.example.com",
            registrable_domain="example.com",
            is_first_party=True,
        ),
        Domain(
            id=2,
            scan_id=scan.id,
            hostname="static.example.com",
            registrable_domain="example.com",
            is_first_party=True,
        ),
    ]
    nodes = [
        Node(
            id=10,
            scan_id=scan.id,
            node_type="page",
            stable_key="page:http://example.com/",
            label="Home",
            metadata_json={
                "url": "http://example.com/",
                "norm_key": "http://example.com/",
                "depth": 0,
                "status": "visited",
            },
        ),
        Node(
            id=11,
            scan_id=scan.id,
            node_type="domain",
            stable_key="domain:example.com",
            label="example.com",
            metadata_json={
                "hostnames": ["cdn.example.com", "static.example.com"],
                "is_first_party": True,
            },
        ),
        Node(
            id=12,
            scan_id=scan.id,
            node_type="resource",
            stable_key="resource:http://cdn.example.com/app.js",
            label="http://cdn.example.com/app.js",
            metadata_json={
                "norm_key": "http://cdn.example.com/app.js",
                "url": "http://cdn.example.com/app.js",
                "resource_types": ["script"],
                "hostname": "cdn.example.com",
                "registrable_domain": "example.com",
                "is_first_party": True,
            },
        ),
    ]
    edges = [
        Edge(
            id=20,
            scan_id=scan.id,
            source_id=10,
            target_id=11,
            relation="DOMAIN_USED_BY_PAGE",
            request_id=101,
        ),
        Edge(
            id=21,
            scan_id=scan.id,
            source_id=12,
            target_id=11,
            relation="RESOURCE_HOSTED_ON",
            request_id=101,
        ),
        Edge(
            id=22,
            scan_id=scan.id,
            source_id=10,
            target_id=12,
            relation="PAGE_REQUESTED",
            request_id=101,
        ),
    ]
    return scan, pages, requests, nodes, edges, domains


def test_build_blast_radius_reverse_traversal_reasons_and_status_mix() -> None:
    scan, pages, requests, nodes, edges, domains = _synthetic_scan_fixture()
    result = build_blast_radius(
        scan, pages, requests, nodes, edges, domains, "example.com"
    )

    assert result.domain == "example.com"
    assert result.hostnames == ("cdn.example.com", "example.com", "static.example.com")
    assert result.is_first_party is True
    assert result.estimate is True
    assert result.basis == BLAST_RADIUS_BASIS
    assert result.limitations == BLAST_RADIUS_LIMITATIONS
    assert (result.summary.pages, result.summary.resources) == (1, 1)
    assert result.summary.requests == 6
    assert result.summary.blocked_requests == 1
    assert result.summary.failed_requests == 1

    assert len(result.pages) == 1
    page = result.pages[0]
    assert page.stable_key == "page:http://example.com/"
    assert page.url == "http://example.com/"
    assert page.title == "Home"
    assert page.reasons == (
        REASON_DOMAIN_USED_BY_PAGE,
        REASON_HOSTED_RESOURCE_REQUESTED,
    )
    assert page.request_count == 6
    assert page.status_mix.http_status_counts == ((200, 2),)
    assert page.status_mix.blocked == 1
    assert page.status_mix.failed == 1
    assert page.status_mix.unfinished == 1
    assert page.status_mix.unknown == 1
    assert page.evidence.edge_ids == (20, 22)
    assert page.evidence.request_ids == (101,)

    assert len(result.resources) == 1
    resource = result.resources[0]
    assert resource.norm_key == "http://cdn.example.com/app.js"
    assert resource.resource_types == ("script",)
    assert resource.request_count == 1
    assert resource.status_mix.http_status_counts == ((200, 1),)
    assert resource.requesting_page_node_ids == (10,)
    assert resource.evidence.edge_ids == (21, 22)
    assert resource.evidence.request_ids == (101,)


def test_build_blast_radius_returns_empty_for_missing_domain_node() -> None:
    scan, pages, requests, nodes, edges, domains = _synthetic_scan_fixture()
    result = build_blast_radius(
        scan, pages, requests, nodes, edges, domains, "other.example"
    )
    assert result.domain == "other.example"
    assert result.pages == ()
    assert result.resources == ()
    assert result.summary.pages == 0
    assert result.summary.requests == 0
    assert result.estimate is True


def test_build_blast_radius_is_deterministic_for_input_order() -> None:
    scan, pages, requests, nodes, edges, domains = _synthetic_scan_fixture()
    first = build_blast_radius(
        scan,
        list(reversed(pages)),
        list(reversed(requests)),
        list(reversed(nodes)),
        list(reversed(edges)),
        list(reversed(domains)),
        "example.com",
    )
    second = build_blast_radius(
        scan, pages, requests, nodes, edges, domains, "example.com"
    )
    assert first == second


def test_blast_radius_api_matches_golden_fixture(blast_api_env) -> None:
    base_url, session_factory, scan_id = blast_api_env
    golden = json.loads(GOLDEN_BLAST_RADIUS_PATH.read_text(encoding="utf-8"))

    for domain in FIXTURE_DOMAINS:
        resp = requests.get(
            f"{base_url}/api/scans/{scan_id}/blast-radius",
            params={"domain": domain},
            timeout=5,
        )
        assert resp.status_code == 200
        payload = resp.json()
        with session_factory() as db:
            nodes = db.scalars(
                select(Node).where(Node.scan_id == scan_id).order_by(Node.id.asc())
            ).all()
            edges = db.scalars(
                select(Edge).where(Edge.scan_id == scan_id).order_by(Edge.id.asc())
            ).all()
            requests_rows = db.scalars(
                select(RequestRecord)
                .where(RequestRecord.scan_id == scan_id)
                .order_by(RequestRecord.id.asc())
            ).all()
        canonical = canonicalize_blast_radius_payload(
            payload,
            scan_id=scan_id,
            nodes=nodes,
            edges=edges,
            requests=requests_rows,
            port=CANONICAL_PORT,
        )
        assert canonical == golden[domain]


def test_blast_radius_fixture_expected_counts(blast_api_env) -> None:
    base_url, _session_factory, scan_id = blast_api_env

    first_party = requests.get(
        f"{base_url}/api/scans/{scan_id}/blast-radius",
        params={"domain": "127.0.0.1"},
        timeout=5,
    ).json()
    assert first_party["estimate"] is True
    assert first_party["basis"] == "captured_graph"
    assert first_party["is_first_party"] is True
    assert first_party["summary"] == {
        "pages": 5,
        "resources": 6,
        "requests": 22,
        "blocked_requests": 0,
        "failed_requests": 0,
    }
    assert len(first_party["pages"]) == 5
    assert len(first_party["resources"]) == 6
    assert first_party["limitations"] == BLAST_RADIUS_LIMITATIONS

    third_party = requests.get(
        f"{base_url}/api/scans/{scan_id}/blast-radius",
        params={"domain": "localhost"},
        timeout=5,
    ).json()
    assert third_party["is_first_party"] is False
    assert third_party["summary"] == {
        "pages": 5,
        "resources": 1,
        "requests": 5,
        "blocked_requests": 0,
        "failed_requests": 0,
    }
    assert third_party["resources"][0]["url"] == (
        f"http://localhost:{CANONICAL_PORT}/third-party/tracker.js"
    )


def test_blast_radius_api_resolves_hostname_to_registrable_domain(
    blast_api_env,
) -> None:
    base_url, session_factory, scan_id = blast_api_env
    with session_factory() as db:
        db.add(
            Domain(
                scan_id=scan_id,
                hostname="sub.localhost",
                registrable_domain="localhost",
                is_first_party=False,
            )
        )
        db.commit()

    resp = requests.get(
        f"{base_url}/api/scans/{scan_id}/blast-radius",
        params={"domain": "sub.localhost"},
        timeout=5,
    )
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["domain"] == "localhost"
    assert "sub.localhost" in payload["hostnames"]
    assert payload["summary"]["resources"] == 1


def test_blast_radius_api_reports_blocked_requests(blast_api_env) -> None:
    base_url, session_factory, scan_id = blast_api_env
    with session_factory() as db:
        page = db.scalar(
            select(Page).where(
                Page.scan_id == scan_id,
                Page.norm_key == normalize(f"http://127.0.0.1:{CANONICAL_PORT}/"),
            )
        )
        assert page is not None
        tracker = db.scalar(
            select(RequestRecord).where(
                RequestRecord.scan_id == scan_id,
                RequestRecord.page_id == page.id,
                RequestRecord.url.like("%/third-party/tracker.js"),
            )
        )
        assert tracker is not None
        tracker.blocked = True
        tracker.status_code = None
        db.commit()

    resp = requests.get(
        f"{base_url}/api/scans/{scan_id}/blast-radius",
        params={"domain": "localhost"},
        timeout=5,
    )
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["summary"]["blocked_requests"] == 1
    home = next(item for item in payload["pages"] if item["url"].endswith(":8001/"))
    assert home["status_mix"]["blocked"] == 1
    assert home["status_mix"]["http_status_counts"] == []
    resource = payload["resources"][0]
    assert resource["request_count"] == 5
    assert resource["status_mix"]["blocked"] == 1
    assert resource["status_mix"]["http_status_counts"] == [{"status_code": 200, "count": 4}]


@pytest.mark.parametrize("params", [{}, {"domain": ""}, {"domain": "   "}])
def test_blast_radius_api_requires_domain(blast_api_env, params) -> None:
    base_url, _session_factory, scan_id = blast_api_env
    resp = requests.get(
        f"{base_url}/api/scans/{scan_id}/blast-radius",
        params=params,
        timeout=5,
    )
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "DOMAIN_REQUIRED"


def test_blast_radius_api_unknown_domain_and_scan(blast_api_env) -> None:
    base_url, _session_factory, scan_id = blast_api_env

    unknown_domain = requests.get(
        f"{base_url}/api/scans/{scan_id}/blast-radius",
        params={"domain": "not-observed.example"},
        timeout=5,
    )
    assert unknown_domain.status_code == 400
    assert unknown_domain.json()["error"]["code"] == "UNKNOWN_DOMAIN"

    unknown_scan = requests.get(
        f"{base_url}/api/scans/does-not-exist/blast-radius",
        params={"domain": "localhost"},
        timeout=5,
    )
    assert unknown_scan.status_code == 404
    assert unknown_scan.json()["error"]["code"] == "SCAN_NOT_FOUND"


def test_blast_radius_api_non_terminal_scan_returns_empty_partial_result(
    blast_api_env,
) -> None:
    base_url, session_factory, _scan_id = blast_api_env
    with session_factory() as db:
        scan = Scan(
            start_url="http://example.com/",
            status="running",
            config_json={},
        )
        db.add(scan)
        db.flush()
        db.add(
            Domain(
                scan_id=scan.id,
                hostname="example.com",
                registrable_domain="example.com",
                is_first_party=True,
            )
        )
        db.commit()
        pending_id = scan.id

    resp = requests.get(
        f"{base_url}/api/scans/{pending_id}/blast-radius",
        params={"domain": "example.com"},
        timeout=5,
    )
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["status"] == "running"
    assert payload["domain"] == "example.com"
    assert payload["estimate"] is True
    assert payload["pages"] == []
    assert payload["resources"] == []
    assert payload["summary"] == {
        "pages": 0,
        "resources": 0,
        "requests": 0,
        "blocked_requests": 0,
        "failed_requests": 0,
    }
