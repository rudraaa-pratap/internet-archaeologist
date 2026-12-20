"""Phase 4 Part 2 golden graph tests derived from the stored fixture trace."""

from __future__ import annotations

import json
from collections.abc import Generator
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.analysis.graph_builder import rebuild_graph_for_scan
from app.db import create_db_engine, init_db
from app.models import Edge, Node, Page, RequestRecord
from scripts import regenerate_golden_graph as golden_graph_module
from scripts.regenerate_golden_graph import (
    GOLDEN_GRAPH_PATH,
    GOLDEN_TRACE_PATH,
    CANONICAL_PORT,
    canonical_graph,
    generate_graph_trace,
    load_stored_trace_into_db,
    main as regenerate_main,
)


@pytest.fixture
def db_env(tmp_path: Path) -> Generator[tuple[sessionmaker[Session], Path], None, None]:
    db_path = tmp_path / "golden_graph_test.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    try:
        yield factory, db_path
    finally:
        engine.dispose()


def test_golden_graph_generated_from_stored_trace_matches_file() -> None:
    assert GOLDEN_GRAPH_PATH.is_file(), f"Missing golden graph file: {GOLDEN_GRAPH_PATH}"
    stored = json.loads(GOLDEN_GRAPH_PATH.read_text(encoding="utf-8"))
    generated = generate_graph_trace(GOLDEN_TRACE_PATH)
    assert generated == stored
    text = GOLDEN_GRAPH_PATH.read_text(encoding="utf-8")
    assert f":{CANONICAL_PORT}" not in text
    assert "<PORT>" in text
    assert "request_id" not in text and "evidence_page_id" not in text
    assert "duration_ms" not in text and "started_ms" not in text and "size_bytes" not in text


def test_golden_graph_matches_from_stored_trace_at_another_port(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    factory, _ = db_env
    golden = json.loads(GOLDEN_GRAPH_PATH.read_text(encoding="utf-8"))
    trace = json.loads(GOLDEN_TRACE_PATH.read_text(encoding="utf-8"))

    with factory() as db:
        scan = load_stored_trace_into_db(db, trace, port=4321)
        rebuild_graph_for_scan(db, scan)
        canonical = canonical_graph(db, scan.id, port=4321)

    assert canonical == golden

    node_types = [node["node_type"] for node in golden["nodes"]]
    assert node_types.count("page") == 5
    assert node_types.count("domain") == 2
    assert node_types.count("resource") == 7
    overview_nodes = [node for node in golden["nodes"] if node["node_type"] in ("page", "domain")]
    assert len(overview_nodes) == 7
    assert len(trace["requests"]) == 27
    assert len(overview_nodes) < len(trace["requests"])

    relations = [edge["relation"] for edge in golden["edges"]]
    assert relations.count("PAGE_LINKS_TO") == 25
    assert relations.count("DOMAIN_USED_BY_PAGE") == 10
    assert relations.count("PAGE_REQUESTED") == 21
    assert relations.count("RESOURCE_HOSTED_ON") == 7
    assert all(edge["evidence"] in ("request", "page") for edge in golden["edges"])

    resources = [node for node in golden["nodes"] if node["node_type"] == "resource"]
    assert sum(1 for node in resources if node["metadata"]["hostname"] == "127.0.0.1") == 6
    assert sum(1 for node in resources if node["metadata"]["hostname"] == "localhost") == 1
    assert not any("document" in node["metadata"]["resource_types"] for node in resources)
    assert not any(
        node["stable_key"].endswith(("data:", "blob:", "about:")) for node in golden["nodes"]
    )
    assert all("<PORT>" in node["stable_key"] for node in resources)


def test_stored_trace_graph_edges_have_exactly_one_valid_evidence(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    factory, _ = db_env
    trace = json.loads(GOLDEN_TRACE_PATH.read_text(encoding="utf-8"))
    with factory() as db:
        scan = load_stored_trace_into_db(db, trace)
        rebuild_graph_for_scan(db, scan)

        nodes = {node.id: node for node in db.scalars(select(Node).where(Node.scan_id == scan.id)).all()}
        requests = {
            req.id: req
            for req in db.scalars(select(RequestRecord).where(RequestRecord.scan_id == scan.id)).all()
        }
        pages = {
            page.id: page
            for page in db.scalars(select(Page).where(Page.scan_id == scan.id)).all()
        }
        edges = db.scalars(select(Edge).where(Edge.scan_id == scan.id)).all()

    assert len(edges) == 63
    for edge in edges:
        assert (edge.request_id is None) != (edge.evidence_page_id is None)
        source, target = nodes[edge.source_id], nodes[edge.target_id]
        assert source.scan_id == scan.id and target.scan_id == scan.id
        assert isinstance(edge.metadata_json.get("count"), int)
        assert edge.metadata_json["count"] >= 1
        if edge.relation == "PAGE_LINKS_TO":
            assert source.node_type == "page" and target.node_type == "page"
            assert edge.request_id is None
            assert edge.evidence_page_id in pages
        else:
            assert edge.evidence_page_id is None
            assert edge.request_id in requests
            assert requests[edge.request_id].page_id == source.id or source.node_type == "resource"
            if edge.relation == "DOMAIN_USED_BY_PAGE":
                assert source.node_type == "page" and target.node_type == "domain"
            elif edge.relation == "PAGE_REQUESTED":
                assert source.node_type == "page" and target.node_type == "resource"
            elif edge.relation == "RESOURCE_HOSTED_ON":
                assert source.node_type == "resource" and target.node_type == "domain"
            else:
                pytest.fail(f"Unexpected relation {edge.relation}")


def test_regenerate_graph_script_rewrites_only_with_confirm(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output_path = tmp_path / "golden_graph_copy.json"
    original = '{"sentinel": "old"}\n'
    output_path.write_text(original, encoding="utf-8")
    new_graph = {"nodes": [{"stable_key": "domain:example.test"}], "edges": []}

    monkeypatch.setattr(golden_graph_module, "generate_graph_trace", lambda: new_graph)

    rc = regenerate_main(["--output", str(output_path)])
    assert rc != 0
    assert output_path.read_text(encoding="utf-8") == original

    rc_confirm = regenerate_main(["--output", str(output_path), "--confirm"])
    assert rc_confirm == 0
    assert json.loads(output_path.read_text(encoding="utf-8")) == new_graph
