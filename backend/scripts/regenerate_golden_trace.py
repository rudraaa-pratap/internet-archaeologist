#!/usr/bin/env python3
"""Build/regenerate the deterministic Phase 4 golden trace for one fixture crawl.

The golden trace deliberately contains no database ids, timestamps, timings,
or size_bytes values. The fixture port is replaced with ``<PORT>`` and requests
are sorted by (page path, url, method, resource_type) because concurrent
browser requests have no stable capture order. Known browser extras such as
``/favicon.ico`` are excluded.

Usage:
    python regenerate_golden_trace.py            # show diff/status only
    python regenerate_golden_trace.py --confirm  # rewrite the golden file
"""

from __future__ import annotations

import argparse
import asyncio
import difflib
import importlib.util
import json
import os
import re
import socket
import sys
import tempfile
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

BACKEND_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = BACKEND_ROOT.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import uvicorn  # noqa: E402
from sqlalchemy import select  # noqa: E402
from sqlalchemy.orm import Session, sessionmaker  # noqa: E402

from app.db import create_db_engine, init_db  # noqa: E402
from app.models import Domain, Page, RequestRecord, Scan  # noqa: E402
from app.scanner.crawler import crawl  # noqa: E402

GOLDEN_PATH = BACKEND_ROOT / "tests" / "golden" / "fixture_requests.json"
FIXTURE_SERVER_PATH = REPO_ROOT / "fixtures" / "test-site" / "server.py"
KNOWN_BROWSER_EXTRAS_PATHS = frozenset({"/favicon.ico"})
GOLDEN_MAX_PAGES = 20
GOLDEN_MAX_DEPTH = 2
GOLDEN_SETTLE_TIME_MS = 400
GOLDEN_START_PATH = "/"


def _replace_port(url: str, port: int) -> str:
    return re.sub(rf":{re.escape(str(port))}(?=[/?#]|$)", ":<PORT>", url)


def build_golden_trace(db: Session, scan_id: str, fixture_port: int) -> dict[str, Any]:
    """Build the deterministic golden-trace dict for a stored scan."""
    page_rows = db.scalars(select(Page).where(Page.scan_id == scan_id)).all()
    page_path_by_id = {page.id: urlsplit(page.url).path for page in page_rows}
    pages_payload = [
        {
            "url_path": urlsplit(page.url).path,
            "depth": page.depth,
            "status": page.status,
            "title": page.title,
            "links": [
                _replace_port(link, fixture_port) for link in (page.links_json or [])
            ],
        }
        for page in sorted(page_rows, key=lambda p: (urlsplit(p.url).path, p.depth, p.url))
    ]

    request_rows = db.scalars(
        select(RequestRecord).where(RequestRecord.scan_id == scan_id)
    ).all()
    filtered: list[tuple[RequestRecord, str, str]] = []
    for req in request_rows:
        req_path = urlsplit(req.url).path
        if req_path in KNOWN_BROWSER_EXTRAS_PATHS:
            continue
        page_path = page_path_by_id.get(req.page_id, "")
        filtered.append((req, page_path, _replace_port(req.url, fixture_port)))

    # Concurrent requests have no stable capture order: sort deterministically.
    filtered.sort(
        key=lambda item: (
            item[1],
            item[2],
            item[0].method or "",
            item[0].resource_type or "",
        )
    )
    index_by_db_id = {req.id: idx for idx, (req, _page_path, _url) in enumerate(filtered)}
    requests_payload: list[dict[str, Any]] = []
    for req, page_path, safe_url in filtered:
        parent_index: int | None = None
        if req.redirected_from_id is not None:
            parent_index = index_by_db_id.get(req.redirected_from_id)
        requests_payload.append(
            {
                "page_path": page_path,
                "url": safe_url,
                "method": req.method,
                "resource_type": req.resource_type,
                "status_code": req.status_code,
                "blocked": bool(req.blocked),
                "failed": bool(req.failed),
                "redirected_from": parent_index,
            }
        )

    domain_rows = db.scalars(
        select(Domain).where(Domain.scan_id == scan_id).order_by(Domain.hostname)
    ).all()
    domains_payload = [
        {
            "hostname": row.hostname,
            "registrable_domain": row.registrable_domain,
            "is_first_party": bool(row.is_first_party),
        }
        for row in domain_rows
    ]

    return {
        "pages": pages_payload,
        "requests": requests_payload,
        "domains": domains_payload,
    }


def format_golden_trace(trace: dict[str, Any]) -> str:
    return json.dumps(trace, indent=2, ensure_ascii=False) + "\n"


def _load_fixture_module():
    spec = importlib.util.spec_from_file_location("fixture_server_for_golden", FIXTURE_SERVER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _bind_dual_loopback_ephemeral() -> tuple[int, list[socket.socket]]:
    for _ in range(20):
        sock_v4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock_v4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock_v4.bind(("127.0.0.1", 0))
        port = sock_v4.getsockname()[1]

        sock_v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock_v6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock_v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        try:
            sock_v6.bind(("::1", port))
        except OSError:
            sock_v4.close()
            sock_v6.close()
            continue
        sock_v4.listen(128)
        sock_v4.setblocking(False)
        sock_v6.listen(128)
        sock_v6.setblocking(False)
        return port, [sock_v4, sock_v6]
    raise RuntimeError("Could not allocate an ephemeral port on both 127.0.0.1 and ::1")


def _start_fixture_server():
    mod = _load_fixture_module()
    port, sockets = _bind_dual_loopback_ephemeral()
    app = mod.create_fixture_app(default_port=port)
    config = uvicorn.Config(app, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=lambda: server.run(sockets=sockets), daemon=True)
    thread.start()
    deadline = time.monotonic() + 5.0
    while not server.started and time.monotonic() < deadline:
        if not thread.is_alive():
            raise RuntimeError("Fixture server exited before starting.")
        time.sleep(0.02)
    if not server.started:
        server.should_exit = True
        thread.join(timeout=2.0)
        raise RuntimeError("Timed out waiting for fixture server to start.")
    return server, thread, sockets, port


def _stop_fixture_server(server, thread, sockets: list[socket.socket]) -> None:
    server.should_exit = True
    thread.join(timeout=5.0)
    for sock in sockets:
        try:
            sock.close()
        except OSError:
            pass


def generate_trace() -> dict[str, Any]:
    """Run one full deterministic fixture crawl and return its golden trace."""
    server, thread, sockets, port = _start_fixture_server()
    old_dev_allow = os.environ.get("DEV_ALLOW_LOCALHOST")
    os.environ["DEV_ALLOW_LOCALHOST"] = "true"
    with tempfile.TemporaryDirectory() as tmp_dir:
        db_path = Path(tmp_dir) / "golden.db"
        engine = create_db_engine(f"sqlite:///{db_path}")
        try:
            init_db(engine)
            SessionFactory = sessionmaker(
                bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
            )
            with SessionFactory() as db:
                scan = Scan(
                    start_url=f"http://127.0.0.1:{port}{GOLDEN_START_PATH}",
                    status="queued",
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
                db.commit()
                db.refresh(scan)
                result = asyncio.run(crawl(scan, db, allowed_port=port))
                if result.status != "completed" or result.pages_visited != 5:
                    raise RuntimeError(
                        f"Unexpected fixture crawl result: status={result.status} "
                        f"pages_visited={result.pages_visited} warnings={result.warnings}"
                    )
                return build_golden_trace(db, scan.id, port)
        finally:
            engine.dispose()
            _stop_fixture_server(server, thread, sockets)
            if old_dev_allow is None:
                os.environ.pop("DEV_ALLOW_LOCALHOST", None)
            else:
                os.environ["DEV_ALLOW_LOCALHOST"] = old_dev_allow


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Regenerate backend/tests/golden/fixture_requests.json from a fixture crawl."
    )
    parser.add_argument(
        "--confirm",
        action="store_true",
        help="Actually rewrite the golden file (required to overwrite differing content).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=GOLDEN_PATH,
        help=f"Golden file path (default: {GOLDEN_PATH})",
    )
    args = parser.parse_args(argv)

    trace = generate_trace()
    serialized = format_golden_trace(trace)
    output: Path = args.output
    existing = output.read_text(encoding="utf-8") if output.exists() else None

    if existing == serialized:
        print(f"Golden trace matches {output}")
        return 0

    if not args.confirm:
        old_lines = (existing or "").splitlines(keepends=True)
        new_lines = serialized.splitlines(keepends=True)
        diff = "".join(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=str(output) + " (existing)",
                tofile=str(output) + " (fresh crawl)",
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
    print(f"Wrote golden trace to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
