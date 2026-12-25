#!/usr/bin/env python3
"""Build/regenerate the deterministic Phase 9e golden blast-radius fixture.

Seeds the stored fixture trace, rebuilds its graph, runs the captured-graph
blast-radius estimate for both fixture domains, and canonicalizes scan IDs,
row IDs, and the fixture port to stable placeholders. No browser is launched.

Usage:
    python regenerate_golden_blast_radius.py            # show diff/status only
    python regenerate_golden_blast_radius.py --confirm  # rewrite the golden file
"""

from __future__ import annotations

import argparse
import copy
import difflib
import json
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from sqlalchemy import select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.analysis.blast_radius import build_blast_radius  # noqa: E402
from app.analysis.graph_builder import rebuild_graph_for_scan  # noqa: E402
from app.api.results import _blast_radius_response, _load_scan_snapshot  # noqa: E402
from app.db import create_db_engine, init_db  # noqa: E402
from app.models import Edge, Node, RequestRecord  # noqa: E402
from scripts.regenerate_golden_graph import (  # noqa: E402
    CANONICAL_PORT,
    GOLDEN_TRACE_PATH,
    _placeholderize,
    load_stored_trace_into_db,
)

GOLDEN_BLAST_RADIUS_PATH = BACKEND_ROOT / "tests" / "golden" / "fixture_blast_radius.json"
SCAN_ID_PLACEHOLDER = "<SCAN_ID>"
FIXTURE_DOMAINS = ("127.0.0.1", "localhost")


def canonicalize_blast_radius_payload(
    payload: dict[str, Any],
    *,
    scan_id: str,
    nodes: Sequence[Node],
    edges: Sequence[Edge],
    requests: Sequence[RequestRecord],
    port: int = CANONICAL_PORT,
) -> dict[str, Any]:
    """Replace scan/row IDs and the fixture port with deterministic placeholders."""
    canonical = copy.deepcopy(payload)
    canonical["scan_id"] = SCAN_ID_PLACEHOLDER

    node_key_by_id = {node.id: node.stable_key for node in nodes}
    edge_key_by_id = {
        edge.id: (
            f"{node_key_by_id.get(edge.source_id, '?')}|{edge.relation}|"
            f"{node_key_by_id.get(edge.target_id, '?')}"
        )
        for edge in edges
    }
    request_key_by_id = {
        req.id: f"{req.method} {req.resource_type} {req.url}" for req in requests
    }

    def canonical_evidence(evidence: dict[str, Any]) -> dict[str, Any]:
        return {
            "edge_ids": sorted(
                edge_key_by_id.get(edge_id, f"?{edge_id}")
                for edge_id in evidence.get("edge_ids", [])
            ),
            "request_ids": sorted(
                request_key_by_id.get(request_id, f"?{request_id}")
                for request_id in evidence.get("request_ids", [])
            ),
        }

    for item in canonical.get("pages", []):
        item.pop("node_id", None)
        if isinstance(item.get("evidence"), dict):
            item["evidence"] = canonical_evidence(item["evidence"])

    for item in canonical.get("resources", []):
        item.pop("node_id", None)
        page_ids = item.get("requesting_page_node_ids", [])
        item["requesting_page_node_ids"] = sorted(
            node_key_by_id.get(node_id, f"?{node_id}") for node_id in page_ids
        )
        if isinstance(item.get("evidence"), dict):
            item["evidence"] = canonical_evidence(item["evidence"])

    return _placeholderize(canonical, port)


def generate_blast_radius_trace(
    trace_path: Path = GOLDEN_TRACE_PATH,
) -> dict[str, Any]:
    """Seed the fixture scan, rebuild its graph, and return canonical results per domain."""
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    results: dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as tmp_dir:
        engine = create_db_engine(f"sqlite:///{Path(tmp_dir) / 'golden_blast_radius.db'}")
        try:
            init_db(engine)
            with Session(
                bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
            ) as db:
                scan = load_stored_trace_into_db(db, trace, port=CANONICAL_PORT)
                rebuild_graph_for_scan(db, scan)
                snapshot = _load_scan_snapshot(db, scan)
                nodes = db.scalars(
                    select(Node).where(Node.scan_id == scan.id).order_by(Node.id.asc())
                ).all()
                edges = db.scalars(
                    select(Edge).where(Edge.scan_id == scan.id).order_by(Edge.id.asc())
                ).all()
                for domain in FIXTURE_DOMAINS:
                    result = build_blast_radius(
                        snapshot.scan,
                        snapshot.pages,
                        snapshot.requests,
                        nodes,
                        edges,
                        snapshot.domains,
                        domain,
                    )
                    payload = _blast_radius_response(result).model_dump(mode="json")
                    results[domain] = canonicalize_blast_radius_payload(
                        payload,
                        scan_id=scan.id,
                        nodes=nodes,
                        edges=edges,
                        requests=snapshot.requests,
                        port=CANONICAL_PORT,
                    )
                return results
        finally:
            engine.dispose()


def format_golden_blast_radius(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Regenerate backend/tests/golden/fixture_blast_radius.json."
    )
    parser.add_argument(
        "--confirm",
        action="store_true",
        help="Actually rewrite the golden file (required to overwrite differing content).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=GOLDEN_BLAST_RADIUS_PATH,
        help=f"Golden blast-radius file path (default: {GOLDEN_BLAST_RADIUS_PATH})",
    )
    args = parser.parse_args(argv)

    payload = generate_blast_radius_trace()
    serialized = format_golden_blast_radius(payload)
    output: Path = args.output
    existing = output.read_text(encoding="utf-8") if output.exists() else None

    if existing == serialized:
        print(f"Golden blast radius matches {output}")
        return 0

    if not args.confirm:
        old_lines = (existing or "").splitlines(keepends=True)
        new_lines = serialized.splitlines(keepends=True)
        diff = "".join(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=str(output) + " (existing)",
                tofile=str(output) + " (fresh build)",
            )
        )
        print(diff)
        print(
            f"Refusing to rewrite {output} without --confirm; "
            "re-run with --confirm to update it.",
            file=sys.stderr,
        )
        return 2

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(serialized, encoding="utf-8")
    print(f"Wrote golden blast radius to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
