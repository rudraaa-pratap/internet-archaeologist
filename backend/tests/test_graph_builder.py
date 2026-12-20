"""Phase 4 Part 1 tests: offline graph builder nodes, edges, evidence, rebuilds."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Generator
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.analysis import graph_builder as graph_builder_module
from app.analysis.graph_builder import (
    GraphBuildData,
    GraphBuildResult,
    GraphEdgeSpec,
    GraphNodeSpec,
    build_graph_data,
    graph_build_warnings,
    rebuild_graph_for_scan,
)
from app.analysis.normalize import normalize, redact_url
from app.db import create_db_engine, init_db
from app.models import Domain, Edge, Node, Page, RequestRecord, Scan


@pytest.fixture
def db_env(tmp_path: Path) -> Generator[tuple[sessionmaker[Session], Path], None, None]:
    db_path = tmp_path / "graph_builder.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    try:
        yield factory, db_path
    finally:
        engine.dispose()


def _make_scan(
    db: Session,
    start_url: str,
    *,
    same_origin_only: bool = True,
    status: str = "completed",
) -> Scan:
    scan = Scan(
        start_url=start_url,
        status=status,
        config_json={"same_origin_only": same_origin_only},
        warnings_json=[],
        cancel_requested=False,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def _add_page(
    db: Session,
    scan: Scan,
    url: str,
    *,
    depth: int = 0,
    status: str = "visited",
    title: str | None = None,
    links_json: list[str] | None = None,
) -> Page:
    page = Page(
        scan_id=scan.id,
        url=redact_url(url),
        norm_key=normalize(url),
        depth=depth,
        status=status,
        title=title,
        links_json=[redact_url(link) for link in (links_json or [])],
    )
    db.add(page)
    db.commit()
    db.refresh(page)
    return page


def _add_request(
    db: Session,
    scan: Scan,
    page: Page,
    url: str,
    *,
    method: str = "GET",
    resource_type: str = "script",
    status_code: int | None = 200,
    failed: bool = False,
    blocked: bool = False,
    failure_text: str | None = None,
) -> RequestRecord:
    req = RequestRecord(
        scan_id=scan.id,
        page_id=page.id,
        url=redact_url(url),
        method=method,
        resource_type=resource_type,
        status_code=status_code,
        failed=failed,
        blocked=blocked,
        failure_text=failure_text,
    )
    db.add(req)
    db.commit()
    db.refresh(req)
    return req


def _add_domain(
    db: Session,
    scan: Scan,
    hostname: str,
    *,
    registrable_domain: str | None = None,
    is_first_party: bool = False,
) -> Domain:
    row = Domain(
        scan_id=scan.id,
        hostname=hostname,
        registrable_domain=registrable_domain or hostname,
        is_first_party=is_first_party,
    )
    db.add(row)
    db.commit()
    return row


def _load_graph(db: Session, scan_id: str) -> tuple[dict[str, Node], dict[tuple[str, str, str], Edge]]:
    nodes = db.scalars(select(Node).where(Node.scan_id == scan_id)).all()
    edges = db.scalars(select(Edge).where(Edge.scan_id == scan_id)).all()
    nodes_by_key = {node.stable_key: node for node in nodes}
    id_to_key = {node.id: node.stable_key for node in nodes}
    edges_by_triple = {
        (id_to_key[edge.source_id], edge.relation, id_to_key[edge.target_id]): edge
        for edge in edges
    }
    return nodes_by_key, edges_by_triple


def _assert_evidence_integrity(db: Session, scan_id: str) -> None:
    nodes = {
        node.id: node
        for node in db.scalars(select(Node).where(Node.scan_id == scan_id)).all()
    }
    requests = {
        req.id: req
        for req in db.scalars(select(RequestRecord).where(RequestRecord.scan_id == scan_id)).all()
    }
    pages = {
        page.id: page for page in db.scalars(select(Page).where(Page.scan_id == scan_id)).all()
    }
    edges = db.scalars(select(Edge).where(Edge.scan_id == scan_id)).all()
    assert edges
    for edge in edges:
        # Exactly one evidence column must be populated.
        assert (edge.request_id is None) != (edge.evidence_page_id is None)
        assert edge.source_id in nodes and edge.target_id in nodes
        assert nodes[edge.source_id].scan_id == scan_id
        assert nodes[edge.target_id].scan_id == scan_id
        assert isinstance(edge.metadata_json, dict)
        assert isinstance(edge.metadata_json.get("count"), int)
        assert edge.metadata_json["count"] >= 1
        if edge.relation == "PAGE_LINKS_TO":
            assert edge.request_id is None
            assert edge.evidence_page_id in pages
            assert pages[edge.evidence_page_id].scan_id == scan_id
        else:
            assert edge.evidence_page_id is None
            assert edge.request_id in requests
            assert requests[edge.request_id].scan_id == scan_id


def test_build_creates_nodes_all_four_edge_types_and_evidence(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    factory, _ = db_env
    with factory() as db:
        scan = _make_scan(db, "https://www.example.co.uk/start")
        home = _add_page(
            db,
            scan,
            "https://www.example.co.uk/start",
            title="Home",
            links_json=[
                "https://www.example.co.uk/about#team",
                "https://external.org/page",
            ],
        )
        about = _add_page(
            db, scan, "https://www.example.co.uk/about", depth=1, status="queued"
        )
        _add_page(
            db, scan, "https://external.org/page", depth=1, status="skipped"
        )
        _add_domain(
            db, scan, "www.example.co.uk", registrable_domain="example.co.uk", is_first_party=True
        )
        _add_domain(
            db, scan, "api.example.co.uk", registrable_domain="example.co.uk", is_first_party=True
        )
        _add_domain(
            db,
            scan,
            "cdn.thirdparty.com",
            registrable_domain="thirdparty.com",
            is_first_party=False,
        )

        r_doc = _add_request(
            db, scan, home, "https://www.example.co.uk/start", resource_type="document"
        )
        r_app1 = _add_request(
            db, scan, home, "https://www.example.co.uk/static/app.js", resource_type="script"
        )
        r_app2 = _add_request(
            db, scan, home, "https://www.example.co.uk/static/app.js", resource_type="script"
        )
        r_api = _add_request(
            db, scan, home, "https://api.example.co.uk/v1/data", resource_type="fetch"
        )
        _add_request(
            db, scan, home, "data:", resource_type="image", status_code=None
        )
        r_lib = _add_request(
            db, scan, about, "https://cdn.thirdparty.com/lib.js", resource_type="script"
        )
        r_ad = _add_request(
            db,
            scan,
            about,
            "https://cdn.thirdparty.com/ad.png",
            resource_type="image",
            status_code=None,
            blocked=True,
            failure_text="NON_GLOBAL_IP",
        )
        r_fail = _add_request(
            db,
            scan,
            about,
            "https://cdn.thirdparty.com/fail.js",
            resource_type="script",
            status_code=None,
            failed=True,
            failure_text="UPSTREAM_CONNECT_FAILED",
        )

        result = rebuild_graph_for_scan(db, scan)
        nodes, edges = _load_graph(db, scan.id)

        assert result.node_count == 9 == len(nodes)
        assert result.edge_count == 13 == len(edges)

        page_home_key = f"page:{normalize('https://www.example.co.uk/start')}"
        page_about_key = f"page:{normalize('https://www.example.co.uk/about')}"
        domain_example_key = "domain:example.co.uk"
        domain_third_key = "domain:thirdparty.com"
        app_key = f"resource:{normalize('https://www.example.co.uk/static/app.js')}"
        api_key = f"resource:{normalize('https://api.example.co.uk/v1/data')}"
        lib_key = f"resource:{normalize('https://cdn.thirdparty.com/lib.js')}"
        ad_key = f"resource:{normalize('https://cdn.thirdparty.com/ad.png')}"
        fail_key = f"resource:{normalize('https://cdn.thirdparty.com/fail.js')}"

        assert set(nodes) == {
            page_home_key,
            page_about_key,
            domain_example_key,
            domain_third_key,
            app_key,
            api_key,
            lib_key,
            ad_key,
            fail_key,
        }
        assert all("external.org" not in key for key in nodes)
        assert all("data:" not in key for key in nodes)
        assert all(node.node_type != "resource" or "start" not in node.stable_key for node in nodes.values())

        home_node = nodes[page_home_key]
        assert home_node.node_type == "page"
        assert home_node.label == "Home"
        assert home_node.metadata_json == {
            "url": "https://www.example.co.uk/start",
            "norm_key": "https://www.example.co.uk/start",
            "depth": 0,
            "status": "visited",
        }

        about_node = nodes[page_about_key]
        assert about_node.node_type == "page"
        assert about_node.label == "https://www.example.co.uk/about"
        assert about_node.metadata_json["status"] == "queued"

        example_node = nodes[domain_example_key]
        assert example_node.node_type == "domain"
        assert example_node.label == "example.co.uk"
        assert example_node.metadata_json == {
            "hostnames": ["api.example.co.uk", "www.example.co.uk"],
            "is_first_party": True,
        }

        third_node = nodes[domain_third_key]
        assert third_node.metadata_json == {
            "hostnames": ["cdn.thirdparty.com"],
            "is_first_party": False,
        }

        assert nodes[app_key].node_type == "resource"
        assert nodes[app_key].label == "https://www.example.co.uk/static/app.js"
        assert nodes[app_key].metadata_json == {
            "norm_key": "https://www.example.co.uk/static/app.js",
            "url": "https://www.example.co.uk/static/app.js",
            "resource_types": ["script"],
            "hostname": "www.example.co.uk",
            "registrable_domain": "example.co.uk",
            "is_first_party": True,
        }
        assert nodes[lib_key].metadata_json["is_first_party"] is False
        assert nodes[ad_key].metadata_json["resource_types"] == ["image"]
        assert nodes[fail_key].metadata_json["resource_types"] == ["script"]

        links_edge = edges[(page_home_key, "PAGE_LINKS_TO", page_about_key)]
        assert links_edge.metadata_json == {"count": 1}
        assert links_edge.request_id is None
        assert links_edge.evidence_page_id == home.id

        def _req_edge(source: str, relation: str, target: str, count: int, sample_id: int) -> None:
            edge = edges[(source, relation, target)]
            assert edge.metadata_json == {"count": count}
            assert edge.evidence_page_id is None
            assert edge.request_id == sample_id

        _req_edge(page_home_key, "DOMAIN_USED_BY_PAGE", domain_example_key, 4, r_doc.id)
        _req_edge(page_about_key, "DOMAIN_USED_BY_PAGE", domain_third_key, 3, r_lib.id)
        _req_edge(page_home_key, "PAGE_REQUESTED", app_key, 2, r_app1.id)
        _req_edge(page_home_key, "PAGE_REQUESTED", api_key, 1, r_api.id)
        _req_edge(page_about_key, "PAGE_REQUESTED", lib_key, 1, r_lib.id)
        _req_edge(page_about_key, "PAGE_REQUESTED", ad_key, 1, r_ad.id)
        _req_edge(page_about_key, "PAGE_REQUESTED", fail_key, 1, r_fail.id)
        _req_edge(app_key, "RESOURCE_HOSTED_ON", domain_example_key, 2, r_app1.id)
        _req_edge(api_key, "RESOURCE_HOSTED_ON", domain_example_key, 1, r_api.id)
        _req_edge(lib_key, "RESOURCE_HOSTED_ON", domain_third_key, 1, r_lib.id)
        _req_edge(ad_key, "RESOURCE_HOSTED_ON", domain_third_key, 1, r_ad.id)
        _req_edge(fail_key, "RESOURCE_HOSTED_ON", domain_third_key, 1, r_fail.id)

        _assert_evidence_integrity(db, scan.id)


def test_domain_grouping_subdomains_and_hostname_fallback(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    factory, _ = db_env
    with factory() as db:
        scan = _make_scan(db, "https://www.example.co.uk/")
        page = _add_page(db, scan, "https://www.example.co.uk/", title="Home")
        _add_domain(
            db, scan, "www.example.co.uk", registrable_domain="example.co.uk", is_first_party=True
        )
        _add_domain(
            db,
            scan,
            "static.example.co.uk",
            registrable_domain="example.co.uk",
            is_first_party=True,
        )
        _add_domain(
            db, scan, "cdn.other.com", registrable_domain="other.com", is_first_party=False
        )
        _add_domain(db, scan, "localhost", registrable_domain="localhost", is_first_party=False)

        _add_request(
            db, scan, page, "https://www.example.co.uk/", resource_type="document"
        )
        _add_request(db, scan, page, "https://static.example.co.uk/app.js")
        _add_request(db, scan, page, "https://cdn.other.com/x.js")
        _add_request(db, scan, page, "https://unlisted.internal.test/z.js")
        _add_request(db, scan, page, "http://localhost:8001/tracker.js")

        rebuild_graph_for_scan(db, scan)
        nodes, _edges = _load_graph(db, scan.id)

        assert nodes["domain:example.co.uk"].metadata_json == {
            "hostnames": ["static.example.co.uk", "www.example.co.uk"],
            "is_first_party": True,
        }
        assert nodes["domain:other.com"].metadata_json == {
            "hostnames": ["cdn.other.com"],
            "is_first_party": False,
        }
        # Missing domains row falls back to hostname and is third-party.
        assert nodes["domain:unlisted.internal.test"].metadata_json == {
            "hostnames": ["unlisted.internal.test"],
            "is_first_party": False,
        }
        assert nodes["domain:localhost"].metadata_json == {
            "hostnames": ["localhost"],
            "is_first_party": False,
        }

        # If the start host itself has no domains row, hostname fallback still marks it first-party.
        scan2 = _make_scan(db, "http://127.0.0.1:8001/")
        page2 = _add_page(db, scan2, "http://127.0.0.1:8001/", title="Fixture")
        _add_request(db, scan2, page2, "http://127.0.0.1:8001/static/app.js")
        rebuild_graph_for_scan(db, scan2)
        nodes2, _ = _load_graph(db, scan2.id)
        assert nodes2["domain:127.0.0.1"].metadata_json == {
            "hostnames": ["127.0.0.1"],
            "is_first_party": True,
        }
        _assert_evidence_integrity(db, scan2.id)


def test_resource_normalization_dedup_metadata_and_redaction(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    factory, _ = db_env
    with factory() as db:
        scan = _make_scan(db, "https://www.example.com/")
        page = _add_page(db, scan, "https://www.example.com/", title="Home")
        _add_domain(
            db, scan, "www.example.com", registrable_domain="example.com", is_first_party=True
        )

        r1 = _add_request(
            db,
            scan,
            page,
            "https://WWW.Example.com:443/app.js?b=2&a=1&utm_source=ads",
            resource_type="script",
        )
        _add_request(
            db,
            scan,
            page,
            "https://www.example.com/app.js?a=1&b=2&fbclid=xyz",
            resource_type="xhr",
        )
        _add_request(
            db,
            scan,
            page,
            "https://www.example.com/api?token=supersecret&x=1",
            resource_type="fetch",
        )

        rebuild_graph_for_scan(db, scan)
        nodes, edges = _load_graph(db, scan.id)

        app_key = "resource:https://www.example.com/app.js?a=1&b=2"
        assert app_key in nodes
        app_node = nodes[app_key]
        assert app_node.label == "https://www.example.com/app.js?a=1&b=2"
        assert app_node.metadata_json == {
            "norm_key": "https://www.example.com/app.js?a=1&b=2",
            "url": redact_url("https://WWW.Example.com:443/app.js?b=2&a=1&utm_source=ads"),
            "resource_types": ["script", "xhr"],
            "hostname": "www.example.com",
            "registrable_domain": "example.com",
            "is_first_party": True,
        }

        app_requested = edges[
            (f"page:{normalize('https://www.example.com/')}", "PAGE_REQUESTED", app_key)
        ]
        assert app_requested.metadata_json == {"count": 2}
        assert app_requested.request_id == r1.id
        hosted = edges[(app_key, "RESOURCE_HOSTED_ON", "domain:example.com")]
        assert hosted.metadata_json == {"count": 2}
        assert hosted.request_id == r1.id

        api_key = "resource:https://www.example.com/api?token=[REDACTED]&x=1"
        assert api_key in nodes
        assert "supersecret" not in api_key
        assert "supersecret" not in str(nodes[api_key].metadata_json)
        assert nodes[api_key].metadata_json["resource_types"] == ["fetch"]

        _assert_evidence_integrity(db, scan.id)


def test_document_and_special_scheme_requests_create_no_resources(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    factory, _ = db_env
    with factory() as db:
        scan = _make_scan(db, "http://127.0.0.1:8001/")
        page = _add_page(db, scan, "http://127.0.0.1:8001/", title="Fixture")
        _add_domain(
            db, scan, "127.0.0.1", registrable_domain="127.0.0.1", is_first_party=True
        )

        r_doc = _add_request(
            db, scan, page, "http://127.0.0.1:8001/", resource_type="document", status_code=200
        )
        _add_request(
            db,
            scan,
            page,
            "http://127.0.0.1:8001/redirect-target",
            resource_type="document",
            status_code=302,
        )
        _add_request(db, scan, page, "data:", resource_type="image", status_code=None)
        _add_request(db, scan, page, "blob:", resource_type="script", status_code=None)
        _add_request(db, scan, page, "about:", resource_type="document", status_code=None)
        _add_request(db, scan, page, "not a url", resource_type="script", status_code=None)
        _add_request(db, scan, page, "http://", resource_type="script", status_code=None)
        _add_request(db, scan, page, "javascript:alert(1)", resource_type="script", status_code=None)

        rebuild_graph_for_scan(db, scan)
        nodes, edges = _load_graph(db, scan.id)

        assert {key for key in nodes if key.startswith("resource:")} == set()
        assert set(nodes) == {
            f"page:{normalize('http://127.0.0.1:8001/')}",
            "domain:127.0.0.1",
        }
        assert list(edges) == [
            (
                f"page:{normalize('http://127.0.0.1:8001/')}",
                "DOMAIN_USED_BY_PAGE",
                "domain:127.0.0.1",
            )
        ]
        edge = edges[
            (f"page:{normalize('http://127.0.0.1:8001/')}", "DOMAIN_USED_BY_PAGE", "domain:127.0.0.1")
        ]
        assert edge.metadata_json == {"count": 2}
        assert edge.request_id == r_doc.id
        assert edge.evidence_page_id is None
        _assert_evidence_integrity(db, scan.id)


def test_page_links_only_internal_existing_targets_with_page_evidence(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    factory, _ = db_env
    with factory() as db:
        scan = _make_scan(db, "https://www.example.co.uk/")
        home = _add_page(
            db,
            scan,
            "https://www.example.co.uk/",
            title="Home",
            links_json=[
                "https://www.example.co.uk/about#team",
                "https://www.example.co.uk/about",
                "https://external.org/out",
                "https://www.example.co.uk/missing",
                "mailto:someone@example.com",
            ],
        )
        about = _add_page(
            db, scan, "https://www.example.co.uk/about", depth=1, status="queued"
        )
        _add_page(db, scan, "https://external.org/out", depth=1, status="skipped")

        rebuild_graph_for_scan(db, scan)
        nodes, edges = _load_graph(db, scan.id)

        home_key = f"page:{normalize('https://www.example.co.uk/')}"
        about_key = f"page:{normalize('https://www.example.co.uk/about')}"
        assert set(nodes) == {home_key, about_key}
        assert list(edges) == [(home_key, "PAGE_LINKS_TO", about_key)]
        edge = edges[(home_key, "PAGE_LINKS_TO", about_key)]
        assert edge.metadata_json == {"count": 2}
        assert edge.request_id is None
        assert edge.evidence_page_id == home.id
        _assert_evidence_integrity(db, scan.id)


def test_rebuild_is_idempotent_replaces_stale_rows_and_preserves_other_scans(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    factory, _ = db_env
    with factory() as db:
        scan = _make_scan(db, "http://127.0.0.1:8001/")
        page = _add_page(db, scan, "http://127.0.0.1:8001/", title="Fixture")
        _add_domain(
            db, scan, "127.0.0.1", registrable_domain="127.0.0.1", is_first_party=True
        )
        req = _add_request(db, scan, page, "http://127.0.0.1:8001/static/app.js")

        first = rebuild_graph_for_scan(db, scan)
        first_nodes, first_edges = _load_graph(db, scan.id)

        # Inject stale rows that a rebuild must replace.
        stale_node = Node(
            scan_id=scan.id,
            node_type="domain",
            stable_key="domain:stale.example",
            label="stale.example",
            metadata_json={},
        )
        db.add(stale_node)
        db.flush()
        db.add(
            Edge(
                scan_id=scan.id,
                source_id=stale_node.id,
                target_id=stale_node.id,
                relation="DOMAIN_USED_BY_PAGE",
                request_id=req.id,
                evidence_page_id=None,
                metadata_json={"count": 9},
            )
        )
        db.commit()

        second = rebuild_graph_for_scan(db, scan)
        second_nodes, second_edges = _load_graph(db, scan.id)
        assert first.node_count == second.node_count == len(second_nodes)
        assert first.edge_count == second.edge_count == len(second_edges)
        assert set(first_nodes) == set(second_nodes)
        assert set(first_edges) == set(second_edges)
        assert "domain:stale.example" not in second_nodes

        # A second scan is untouched by rebuilding the first.
        scan2 = _make_scan(db, "https://www.example.com/")
        page2 = _add_page(db, scan2, "https://www.example.com/", title="Other")
        _add_domain(
            db, scan2, "www.example.com", registrable_domain="example.com", is_first_party=True
        )
        _add_request(db, scan2, page2, "https://www.example.com/app.js")
        rebuild_graph_for_scan(db, scan2)
        scan2_nodes_before, scan2_edges_before = _load_graph(db, scan2.id)

        rebuild_graph_for_scan(db, scan)
        scan2_nodes_after, scan2_edges_after = _load_graph(db, scan2.id)
        assert set(scan2_nodes_before) == set(scan2_nodes_after)
        assert set(scan2_edges_before) == set(scan2_edges_after)
        assert len(scan2_nodes_after) == 3
        assert len(scan2_edges_after) == 3


def test_rebuild_rolls_back_on_failure(
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory, _ = db_env
    with factory() as db:
        scan = _make_scan(db, "http://127.0.0.1:8001/")
        page = _add_page(db, scan, "http://127.0.0.1:8001/", title="Fixture")
        _add_domain(
            db, scan, "127.0.0.1", registrable_domain="127.0.0.1", is_first_party=True
        )
        req = _add_request(db, scan, page, "http://127.0.0.1:8001/static/app.js")
        rebuild_graph_for_scan(db, scan)
        before_nodes, before_edges = _load_graph(db, scan.id)

        def _broken_build(scan_arg, pages, requests, domains):
            return GraphBuildData(
                nodes=(GraphNodeSpec("page", "page:broken", "Broken", {}),),
                edges=(
                    GraphEdgeSpec(
                        source_key="page:broken",
                        target_key="page:missing",
                        relation="PAGE_REQUESTED",
                        request_id=req.id,
                        evidence_page_id=None,
                        metadata={"count": 1},
                    ),
                ),
            )

        monkeypatch.setattr(graph_builder_module, "build_graph_data", _broken_build)
        with pytest.raises(KeyError):
            rebuild_graph_for_scan(db, scan)

        after_nodes, after_edges = _load_graph(db, scan.id)
        assert set(after_nodes) == set(before_nodes)
        assert set(after_edges) == set(before_edges)
        assert "page:broken" not in after_nodes


def test_graph_build_warnings_success_failure_and_timeout(
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory, _ = db_env
    with factory() as db:
        scan = _make_scan(db, "http://127.0.0.1:8001/")
        page = _add_page(db, scan, "http://127.0.0.1:8001/", title="Fixture")
        _add_domain(
            db, scan, "127.0.0.1", registrable_domain="127.0.0.1", is_first_party=True
        )
        _add_request(db, scan, page, "http://127.0.0.1:8001/static/app.js")
        engine = db.get_bind()

        assert asyncio.run(graph_build_warnings(engine, scan.id)) == []
        assert asyncio.run(graph_build_warnings(engine, "missing-scan-id")) == []
        with factory() as check_db:
            assert len(_load_graph(check_db, scan.id)[0]) == 3

        def _exploding_rebuild(db_arg, scan_arg):
            raise RuntimeError("simulated graph failure")

        monkeypatch.setattr(
            graph_builder_module, "rebuild_graph_for_scan", _exploding_rebuild
        )
        warnings = asyncio.run(graph_build_warnings(engine, scan.id))
        assert warnings == ["Graph build failed: RuntimeError: simulated graph failure"]

        def _slow_rebuild(db_arg, scan_arg):
            time.sleep(0.25)
            return GraphBuildResult(node_count=0, edge_count=0)

        monkeypatch.setattr(graph_builder_module, "rebuild_graph_for_scan", _slow_rebuild)
        warnings = asyncio.run(graph_build_warnings(engine, scan.id, timeout_s=0.05))
        assert warnings == [
            "Graph build timed out after 0.05s; graph may be missing or stale."
        ]
        # Let the background worker finish before the engine fixture disposes.
        time.sleep(0.3)
