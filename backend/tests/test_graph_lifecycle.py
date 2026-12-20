"""Phase 4 Part 2 lifecycle tests: graph build runs before terminal status."""

from __future__ import annotations

import socket
import time
from collections.abc import Generator
from pathlib import Path

import pytest
import requests
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.analysis import graph_builder as graph_builder_module
from app.db import create_db_engine, get_db, init_db
from app.main import create_app
from app.models import Edge, Node, Page, RequestRecord, Scan
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread


def _bind_single_loopback() -> tuple[int, list[socket.socket]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(128)
    sock.setblocking(False)
    return port, [sock]


def _poll_scan_until(
    base_url: str,
    scan_id: str,
    target_statuses: set[str],
    *,
    timeout_s: float = 15.0,
) -> dict:
    deadline = time.monotonic() + timeout_s
    last_body: dict = {}
    while time.monotonic() < deadline:
        resp = requests.get(f"{base_url}/api/scans/{scan_id}", timeout=2.0)
        assert resp.status_code == 200
        last_body = resp.json()
        if last_body["status"] in target_statuses:
            return last_body
        time.sleep(0.02)
    raise AssertionError(
        f"Scan {scan_id} did not reach {target_statuses} within {timeout_s}s; last={last_body}"
    )


@pytest.fixture
def live_api_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[str, sessionmaker[Session], FastAPI], None, None]:
    db_path = tmp_path / "phase4_lifecycle.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    TestingSessionLocal = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    real_getaddrinfo = socket.getaddrinfo

    def _mock_getaddrinfo(host, port, *args, **kwargs):
        if host.lower() == "localhost":
            return [
                (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port or 0))
            ]
        if host in ("127.0.0.1", "::1"):
            return real_getaddrinfo(host, port, *args, **kwargs)
        raise socket.gaierror(f"Mock DNS error for {host}")

    monkeypatch.setattr(socket, "getaddrinfo", _mock_getaddrinfo)
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")

    app = create_app(start_scans=True)
    app.state.session_factory = TestingSessionLocal

    def _override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    port, sockets = _bind_single_loopback()
    server, thread = start_uvicorn_in_thread(app, sockets)
    try:
        yield f"http://127.0.0.1:{port}", TestingSessionLocal, app
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


def _load_graph(db: Session, scan_id: str) -> tuple[dict[str, Node], list[Edge]]:
    nodes = db.scalars(select(Node).where(Node.scan_id == scan_id)).all()
    edges = db.scalars(select(Edge).where(Edge.scan_id == scan_id)).all()
    return {node.stable_key: node for node in nodes}, list(edges)


def _assert_graph_evidence(db: Session, scan_id: str) -> tuple[dict[str, Node], list[Edge]]:
    nodes, edges = _load_graph(db, scan_id)
    assert nodes and edges
    nodes_by_id = {node.id: node for node in nodes.values()}
    page_ids = set(db.scalars(select(Page.id).where(Page.scan_id == scan_id)).all())
    request_ids = set(
        db.scalars(select(RequestRecord.id).where(RequestRecord.scan_id == scan_id)).all()
    )
    for edge in edges:
        assert (edge.request_id is None) != (edge.evidence_page_id is None)
        source = nodes_by_id[edge.source_id]
        target = nodes_by_id[edge.target_id]
        assert source.scan_id == scan_id and target.scan_id == scan_id
        assert isinstance(edge.metadata_json, dict)
        assert isinstance(edge.metadata_json.get("count"), int)
        assert edge.metadata_json["count"] >= 1
        if edge.relation == "PAGE_LINKS_TO":
            assert source.node_type == "page" and target.node_type == "page"
            assert edge.request_id is None
            assert edge.evidence_page_id in page_ids
        else:
            assert edge.evidence_page_id is None
            assert edge.request_id in request_ids
            if edge.relation == "DOMAIN_USED_BY_PAGE":
                assert source.node_type == "page" and target.node_type == "domain"
            elif edge.relation == "PAGE_REQUESTED":
                assert source.node_type == "page" and target.node_type == "resource"
            elif edge.relation == "RESOURCE_HOSTED_ON":
                assert source.node_type == "resource" and target.node_type == "domain"
            else:
                pytest.fail(f"Unexpected relation {edge.relation}")
    return nodes, edges


def test_completed_scan_has_graph_visible_with_terminal_status(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, SessionLocal, app = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    create_resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 20, "max_depth": 2, "settle_time_ms": 150},
        timeout=2.0,
    )
    assert create_resp.status_code == 201
    scan_id = create_resp.json()["scan_id"]

    done = _poll_scan_until(base_url, scan_id, {"completed", "failed", "cancelled"})
    assert done["status"] == "completed"
    assert done["counters"]["pages_visited"] == 5
    assert done["counters"]["domains"] == 2
    assert not any("Graph build" in warning for warning in done["warnings"])

    with SessionLocal() as db:
        nodes, edges = _assert_graph_evidence(db, scan_id)

    page_nodes = [node for node in nodes.values() if node.node_type == "page"]
    domain_keys = {key for key, node in nodes.items() if node.node_type == "domain"}
    resource_keys = {key for key, node in nodes.items() if node.node_type == "resource"}
    assert len(page_nodes) == 5
    assert domain_keys == {"domain:127.0.0.1", "domain:localhost"}
    expected_resources = {
        f"resource:http://127.0.0.1:{fixture_port}/api/mock-data",
        f"resource:http://127.0.0.1:{fixture_port}/static/app.js",
        f"resource:http://127.0.0.1:{fixture_port}/static/banner.svg",
        f"resource:http://127.0.0.1:{fixture_port}/static/logo.svg",
        f"resource:http://127.0.0.1:{fixture_port}/static/missing.js",
        f"resource:http://127.0.0.1:{fixture_port}/static/style.css",
        f"resource:http://localhost:{fixture_port}/third-party/tracker.js",
    }
    assert expected_resources <= resource_keys
    overview_node_count = len(page_nodes) + len(domain_keys)
    assert overview_node_count == 7 < done["counters"]["requests_captured"]
    assert {edge.relation for edge in edges} == {
        "PAGE_LINKS_TO",
        "DOMAIN_USED_BY_PAGE",
        "PAGE_REQUESTED",
        "RESOURCE_HOSTED_ON",
    }
    assert app.state.scan_coordinator.active_scan_id is None


def test_cancelled_scan_builds_partial_graph_before_cancelled_status(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, SessionLocal, app = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    create_resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 5, "max_depth": 2, "settle_time_ms": 4000},
        timeout=2.0,
    )
    assert create_resp.status_code == 201
    scan_id = create_resp.json()["scan_id"]
    _poll_scan_until(base_url, scan_id, {"running"})

    deadline = time.monotonic() + 12.0
    both_hosts_seen = False
    while time.monotonic() < deadline:
        with SessionLocal() as db:
            urls = db.scalars(
                select(RequestRecord.url).where(RequestRecord.scan_id == scan_id)
            ).all()
        if any("127.0.0.1" in url for url in urls) and any("localhost" in url for url in urls):
            both_hosts_seen = True
            break
        time.sleep(0.03)
    assert both_hosts_seen

    cancel_resp = requests.post(f"{base_url}/api/scans/{scan_id}/cancel", timeout=2.0)
    assert cancel_resp.status_code == 200

    done = _poll_scan_until(base_url, scan_id, {"cancelled", "completed", "failed"}, timeout_s=5.0)
    assert done["status"] == "cancelled"
    assert done["counters"]["domains"] == 2
    assert not any("Graph build" in warning for warning in done["warnings"])

    with SessionLocal() as db:
        nodes, _edges = _assert_graph_evidence(db, scan_id)
    assert any(node.node_type == "page" for node in nodes.values())
    assert {key for key, node in nodes.items() if node.node_type == "domain"} == {
        "domain:127.0.0.1",
        "domain:localhost",
    }
    assert any(node.node_type == "resource" for node in nodes.values())
    assert app.state.scan_coordinator.active_scan_id is None


def test_failed_scan_builds_partial_graph_and_graph_failure_is_warning(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, SessionLocal, app = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    async def _partial_crawl_then_crash(scan, db, **kwargs):
        page = Page(
            scan_id=scan.id,
            url=f"{fixture_url}/",
            norm_key=f"{fixture_url}/",
            depth=0,
            status="visited",
            title="Fixture Home",
            links_json=[],
        )
        db.add(page)
        db.flush()
        db.add_all(
            [
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page.id,
                    url=f"{fixture_url}/",
                    method="GET",
                    resource_type="document",
                    status_code=200,
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page.id,
                    url=f"http://localhost:{fixture_port}/third-party/tracker.js",
                    method="GET",
                    resource_type="script",
                    status_code=200,
                ),
            ]
        )
        db.commit()
        raise RuntimeError("original crawler explosion")

    app.state.scan_coordinator.crawl_fn = _partial_crawl_then_crash

    resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0, "settle_time_ms": 0},
        timeout=2.0,
    )
    assert resp.status_code == 201
    scan_id = resp.json()["scan_id"]
    failed = _poll_scan_until(base_url, scan_id, {"failed"})
    assert failed["error"] == "original crawler explosion"
    assert failed["counters"]["domains"] == 2
    assert not any("Graph build" in warning for warning in failed["warnings"])

    with SessionLocal() as db:
        nodes, edges = _assert_graph_evidence(db, scan_id)
        assert {node.node_type for node in nodes.values()} == {"page", "domain", "resource"}
        relations = {edge.relation for edge in edges}
        assert relations == {
            "DOMAIN_USED_BY_PAGE",
            "PAGE_REQUESTED",
            "RESOURCE_HOSTED_ON",
        }
        page_node = next(node for node in nodes.values() if node.node_type == "page")
        tracker_key = f"resource:http://localhost:{fixture_port}/third-party/tracker.js"
        assert tracker_key in nodes
        requested = [
            edge
            for edge in edges
            if edge.relation == "PAGE_REQUESTED"
            and edge.source_id == page_node.id
            and edge.target_id == nodes[tracker_key].id
        ]
        assert len(requested) == 1 and requested[0].metadata_json == {"count": 1}

    # Graph build failure must warn without hiding the original crawler error.
    def _broken_graph_build(db: Session, scan: Scan):
        raise RuntimeError("simulated graph failure")

    with monkeypatch.context() as mp:
        mp.setattr(graph_builder_module, "rebuild_graph_for_scan", _broken_graph_build)
        resp2 = requests.post(
            f"{base_url}/api/scans",
            json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0, "settle_time_ms": 0},
            timeout=2.0,
        )
        assert resp2.status_code == 201
        scan_id2 = resp2.json()["scan_id"]
        failed2 = _poll_scan_until(base_url, scan_id2, {"failed"})
        assert failed2["status"] == "failed"
        assert failed2["error"] == "original crawler explosion"
        assert failed2["counters"]["domains"] == 2
        assert any(
            "Graph build failed" in warning and "simulated graph failure" in warning
            for warning in failed2["warnings"]
        )
        with SessionLocal() as db:
            nodes2, edges2 = _load_graph(db, scan_id2)
            assert nodes2 == {} and edges2 == []
        assert app.state.scan_coordinator.active_scan_id is None


def test_graph_build_timeout_warns_and_does_not_delay_slot_release(
    live_api_env: tuple[str, sessionmaker[Session], FastAPI],
    fixture_server: tuple[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, _, app = live_api_env
    fixture_url, fixture_port = fixture_server
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)
    monkeypatch.setattr("app.config.GRAPH_BUILD_TIMEOUT_S", 0.05)

    async def _fast_crash(scan, db, **kwargs):
        raise RuntimeError("fast original failure")

    def _slow_graph_build(db: Session, scan: Scan):
        time.sleep(0.6)
        return None

    monkeypatch.setattr(graph_builder_module, "rebuild_graph_for_scan", _slow_graph_build)
    app.state.scan_coordinator.crawl_fn = _fast_crash

    started = time.monotonic()
    resp = requests.post(
        f"{base_url}/api/scans",
        json={"url": f"{fixture_url}/", "max_pages": 1, "max_depth": 0, "settle_time_ms": 0},
        timeout=2.0,
    )
    assert resp.status_code == 201
    failed = _poll_scan_until(base_url, resp.json()["scan_id"], {"failed"}, timeout_s=2.0)
    elapsed = time.monotonic() - started

    assert failed["status"] == "failed"
    assert failed["error"] == "fast original failure"
    assert any("Graph build timed out" in warning for warning in failed["warnings"])
    assert elapsed < 0.5, f"Scan slot was delayed by slow graph build ({elapsed:.2f}s)"
    assert app.state.scan_coordinator.active_scan_id is None
