#!/usr/bin/env python3
"""Build/regenerate the deterministic Phase 9c golden comparison fixture.

Derives a baseline snapshot from ``tests/golden/fixture_requests.json`` and a
candidate snapshot with explicit, deterministic differences (an added page and
stylesheet, a removed page, a swapped third-party script, and a 404->200 status
change on an existing asset). No browser is launched and no live site is
contacted. Scan IDs and the fixture port are canonicalized to placeholders.

Usage:
    python regenerate_golden_comparison.py            # show diff/status only
    python regenerate_golden_comparison.py --confirm  # rewrite the golden file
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

from sqlalchemy.orm import Session  # noqa: E402

from app.analysis.comparison import build_scan_comparison  # noqa: E402
from app.api.results import _load_scan_snapshot, _scan_comparison_response  # noqa: E402
from app.db import create_db_engine, init_db  # noqa: E402
from scripts.regenerate_golden_graph import (  # noqa: E402
    CANONICAL_PORT,
    GOLDEN_TRACE_PATH,
    _placeholderize,
    load_stored_trace_into_db,
)

GOLDEN_COMPARISON_PATH = BACKEND_ROOT / "tests" / "golden" / "fixture_comparison.json"
BASE_SCAN_PLACEHOLDER = "<BASE_SCAN_ID>"
CANDIDATE_SCAN_PLACEHOLDER = "<CANDIDATE_SCAN_ID>"
GOLDEN_ENVIRONMENT = {
    "browser": "chromium",
    "browser_version": "131.0.0.0",
    "region": "fixture-lab",
    "scanner_user_agent": "InternetArchaeologist/0.1 (golden-fixture)",
    "python_version": "3.13.0",
    "timestamp": "2026-01-01T00:00:00+00:00",
}


def build_candidate_trace(base_trace: dict[str, Any]) -> dict[str, Any]:
    """Return a deterministic candidate fixture trace with known differences."""
    candidate = copy.deepcopy(base_trace)

    # Remove /contact and add /changelog in pages.
    pages = [p for p in candidate["pages"] if p["url_path"] != "/contact"]
    for page in pages:
        links = [
            link
            for link in page.get("links", [])
            if not link.endswith("/contact")
        ]
        if page["url_path"] == "/":
            links.append(f"http://127.0.0.1:{CANONICAL_PORT}/changelog")
        page["links"] = links

    pages.append(
        {
            "url_path": "/changelog",
            "depth": 1,
            "status": "visited",
            "title": "Changelog — Fixture Site",
            "links": [f"http://127.0.0.1:{CANONICAL_PORT}/"],
        }
    )
    candidate["pages"] = pages

    # Update requests:
    # - drop /contact requests
    # - fix /static/missing.js on "/" from 404 -> 200
    # - replace /third-party/tracker.js on "/" with /third-party/analytics.js
    # - add /changelog document + /static/changelog.css requests
    requests: list[dict[str, Any]] = []
    index_map: dict[int, int] = {}
    for old_index, item in enumerate(candidate["requests"]):
        if item["page_path"] == "/contact":
            continue
        updated = copy.deepcopy(item)
        if updated["page_path"] == "/" and updated["url"].endswith("/static/missing.js"):
            updated["status_code"] = 200
        if updated["url"].endswith("/third-party/tracker.js"):
            if updated["page_path"] == "/":
                updated["url"] = f"http://localhost:{CANONICAL_PORT}/third-party/analytics.js"
            else:
                continue
        new_index = len(requests)
        index_map[old_index] = new_index
        requests.append(updated)

    for item in requests:
        parent = item.get("redirected_from")
        if parent is not None:
            item["redirected_from"] = index_map.get(parent)

    requests.extend(
        [
            {
                "page_path": "/changelog",
                "url": f"http://127.0.0.1:{CANONICAL_PORT}/changelog",
                "method": "GET",
                "resource_type": "document",
                "status_code": 200,
                "blocked": False,
                "failed": False,
                "redirected_from": None,
            },
            {
                "page_path": "/changelog",
                "url": f"http://127.0.0.1:{CANONICAL_PORT}/static/changelog.css",
                "method": "GET",
                "resource_type": "stylesheet",
                "status_code": 200,
                "blocked": False,
                "failed": False,
                "redirected_from": None,
            },
        ]
    )
    candidate["requests"] = requests
    return candidate


def canonicalize_comparison_payload(
    payload: dict[str, Any],
    *,
    base_scan_id: str,
    candidate_scan_id: str,
    port: int = CANONICAL_PORT,
) -> dict[str, Any]:
    """Replace scan IDs and fixture port with deterministic placeholders."""
    canonical = copy.deepcopy(payload)
    canonical["base_scan_id"] = BASE_SCAN_PLACEHOLDER
    canonical["candidate_scan_id"] = CANDIDATE_SCAN_PLACEHOLDER
    return _placeholderize(canonical, port)


def generate_comparison_trace(trace_path: Path = GOLDEN_TRACE_PATH) -> dict[str, Any]:
    """Seed two fixture scans in SQLite, compare them, and return canonical JSON."""
    base_trace = json.loads(trace_path.read_text(encoding="utf-8"))
    candidate_trace = build_candidate_trace(base_trace)

    with tempfile.TemporaryDirectory() as tmp_dir:
        engine = create_db_engine(f"sqlite:///{Path(tmp_dir) / 'golden_compare.db'}")
        try:
            init_db(engine)
            with Session(
                bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
            ) as db:
                base_scan = load_stored_trace_into_db(
                    db, base_trace, port=CANONICAL_PORT
                )
                candidate_scan = load_stored_trace_into_db(
                    db, candidate_trace, port=CANONICAL_PORT
                )
                base_scan.environment_json = dict(GOLDEN_ENVIRONMENT)
                candidate_scan.environment_json = dict(GOLDEN_ENVIRONMENT)
                db.commit()
                db.refresh(base_scan)
                db.refresh(candidate_scan)

                comparison = build_scan_comparison(
                    _load_scan_snapshot(db, base_scan),
                    _load_scan_snapshot(db, candidate_scan),
                )
                response_dict = _scan_comparison_response(comparison).model_dump(
                    mode="json"
                )
                return canonicalize_comparison_payload(
                    response_dict,
                    base_scan_id=base_scan.id,
                    candidate_scan_id=candidate_scan.id,
                    port=CANONICAL_PORT,
                )
        finally:
            engine.dispose()


def format_golden_comparison(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Regenerate backend/tests/golden/fixture_comparison.json."
    )
    parser.add_argument(
        "--confirm",
        action="store_true",
        help="Actually rewrite the golden file (required to overwrite differing content).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=GOLDEN_COMPARISON_PATH,
        help=f"Golden comparison file path (default: {GOLDEN_COMPARISON_PATH})",
    )
    args = parser.parse_args(argv)

    payload = generate_comparison_trace()
    serialized = format_golden_comparison(payload)
    output: Path = args.output
    existing = output.read_text(encoding="utf-8") if output.exists() else None

    if existing == serialized:
        print(f"Golden comparison matches {output}")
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
    print(f"Wrote golden comparison to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
