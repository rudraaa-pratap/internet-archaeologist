#!/usr/bin/env python3
"""Build/regenerate the deterministic Phase 4 golden graph from the stored fixture trace.

The golden graph is derived purely from ``tests/golden/fixture_requests.json``
(pages with links, requests, domains) — no browser is launched and no live site
is contacted. It is id-free: nodes are referenced by ``stable_key`` and edges
record only source/target stable keys, relation, evidence kind, and count.
The fixture port is replaced with ``<PORT>``.

Usage:
    python regenerate_golden_graph.py            # show diff/status only
    python regenerate_golden_graph.py --confirm  # rewrite the golden file
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

BACKEND_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = BACKEND_ROOT.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from sqlalchemy import select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.analysis.graph_builder import (  # noqa: E402
    NODE_TYPE_ORDER,
    rebuild_graph_for_scan,
)
from app.analysis.normalize import normalize, redact_url  # noqa: E402
from app.db import create_db_engine, init_db  # noqa: E402
from app.models import Domain, Edge, Node, Page, RequestRecord, Scan  # noqa: E402
from scripts.regenerate_golden_trace import (  # noqa: E402
    GOLDEN_MAX_DEPTH,
    GOLDEN_MAX_PAGES,
    GOLDEN_SETTLE_TIME_MS,
)

GOLDEN_TRACE_PATH = BACKEND_ROOT / "tests" / "golden" / "fixture_requests.json"
GOLDEN_GRAPH_PATH = BACKEND_ROOT / "tests" / "golden" / "fixture_graph.json"
CANONICAL_PORT = 8001
PORT_PLACEHOLDER = "<PORT>"


def _replace_port(value: str, port: int) -> str:
    return re.sub(rf":{re.escape(str(port))}(?=[/?#]|$)", f":{PORT_PLACEHOLDER}", value)


def _fill_port(value: str, port: int) -> str:
    return value.replace(PORT_PLACEHOLDER, str(port))


def _placeholderize(value: Any, port: int) -> Any:
    """Recursively replace the fixture port with ``<PORT>`` inside canonical output."""
    if isinstance(value, str):
        return _replace_port(value, port)
    if isinstance(value, list):
        return [_placeholderize(item, port) for item in value]
    if isinstance(value, dict):
        return {key: _placeholderize(item, port) for key, item in value.items()}
    return value


def load_stored_trace_into_db(
    db: Session,
    trace: dict[str, Any],
    *,
    port: int = CANONICAL_PORT,
) -> Scan:
    """Persist the stored fixture trace (pages/links/requests/domains) into a scan."""
    pages_data = trace.get("pages") or []
    start_path = next(
        (page["url_path"] for page in pages_data if page.get("depth") == 0),
        "/",
    )
    scan = Scan(
        start_url=_fill_port(f"http://127.0.0.1:{PORT_PLACEHOLDER}{start_path}", port),
        status="completed",
        config_json={
            "max_pages": GOLDEN_MAX_PAGES,
            "max_depth": GOLDEN_MAX_DEPTH,
            "same_origin_only": True,
            "page_timeout_ms": 15000,
            "settle_time_ms": GOLDEN_SETTLE_TIME_MS,
        },
        warnings_json=[],
        cancel_requested=False,
    )
    db.add(scan)
    db.flush()

    pages_by_path: dict[str, Page] = {}
    for index, item in enumerate(pages_data):
        url = _fill_port(f"http://127.0.0.1:{PORT_PLACEHOLDER}{item['url_path']}", port)
        links = [
            redact_url(_fill_port(link, port))
            for link in (item.get("links") or [])
            if isinstance(link, str)
        ]
        page = Page(
            scan_id=scan.id,
            url=redact_url(url),
            norm_key=normalize(url),
            depth=item["depth"],
            status=item["status"],
            title=item.get("title"),
            links_json=links,
        )
        db.add(page)
        db.flush()
        pages_by_path.setdefault(item["url_path"], page)

    requests_data = trace.get("requests") or []
    request_rows: list[RequestRecord] = []
    for item in requests_data:
        page = pages_by_path[item["page_path"]]
        url = _fill_port(item["url"], port)
        row = RequestRecord(
            scan_id=scan.id,
            page_id=page.id,
            url=redact_url(url),
            method=item["method"],
            resource_type=item["resource_type"],
            status_code=item.get("status_code"),
            failed=bool(item.get("failed", False)),
            blocked=bool(item.get("blocked", False)),
            failure_text=None,
        )
        db.add(row)
        db.flush()
        request_rows.append(row)

    for index, item in enumerate(requests_data):
        parent_index = item.get("redirected_from")
        if parent_index is not None:
            request_rows[index].redirected_from_id = request_rows[parent_index].id

    for item in trace.get("domains") or []:
        db.add(
            Domain(
                scan_id=scan.id,
                hostname=item["hostname"],
                registrable_domain=item["registrable_domain"],
                is_first_party=bool(item["is_first_party"]),
            )
        )

    db.commit()
    db.refresh(scan)
    return scan


def canonical_graph(db: Session, scan_id: str, *, port: int = CANONICAL_PORT) -> dict[str, Any]:
    """Return an id-free, deterministic graph representation for comparison/storage."""
    node_rows = db.scalars(select(Node).where(Node.scan_id == scan_id)).all()
    edge_rows = db.scalars(select(Edge).where(Edge.scan_id == scan_id)).all()

    node_rows_sorted = sorted(
        node_rows,
        key=lambda node: (NODE_TYPE_ORDER.get(node.node_type, 99), node.stable_key),
    )
    key_by_id = {node.id: node.stable_key for node in node_rows_sorted}

    nodes_payload = [
        {
            "node_type": node.node_type,
            "stable_key": node.stable_key,
            "label": node.label,
            "metadata": dict(node.metadata_json or {}),
        }
        for node in node_rows_sorted
    ]
    edges_payload = sorted(
        (
            {
                "source": key_by_id[edge.source_id],
                "target": key_by_id[edge.target_id],
                "relation": edge.relation,
                "evidence": "request" if edge.request_id is not None else "page",
                "count": int((edge.metadata_json or {}).get("count", 1)),
            }
            for edge in edge_rows
        ),
        key=lambda item: (item["source"], item["relation"], item["target"]),
    )
    return _placeholderize({"nodes": nodes_payload, "edges": edges_payload}, port)


def generate_graph_trace(trace_path: Path = GOLDEN_TRACE_PATH) -> dict[str, Any]:
    """Seed a temp DB from the stored fixture trace, build the graph, and return it."""
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as tmp_dir:
        engine = create_db_engine(f"sqlite:///{Path(tmp_dir) / 'golden_graph.db'}")
        try:
            init_db(engine)
            with Session(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False) as db:
                scan = load_stored_trace_into_db(db, trace, port=CANONICAL_PORT)
                rebuild_graph_for_scan(db, scan)
                return canonical_graph(db, scan.id, port=CANONICAL_PORT)
        finally:
            engine.dispose()


def format_golden_graph(trace: dict[str, Any]) -> str:
    return json.dumps(trace, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Regenerate backend/tests/golden/fixture_graph.json from the stored fixture trace."
    )
    parser.add_argument(
        "--confirm",
        action="store_true",
        help="Actually rewrite the golden file (required to overwrite differing content).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=GOLDEN_GRAPH_PATH,
        help=f"Golden graph file path (default: {GOLDEN_GRAPH_PATH})",
    )
    args = parser.parse_args(argv)

    trace = generate_graph_trace()
    serialized = format_golden_graph(trace)
    output: Path = args.output
    existing = output.read_text(encoding="utf-8") if output.exists() else None

    if existing == serialized:
        print(f"Golden graph matches {output}")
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
    print(f"Wrote golden graph to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
