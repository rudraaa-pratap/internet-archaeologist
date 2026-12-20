"""Phase 3 Part 4 golden trace test for one full deterministic fixture crawl.

Golden trace note: Chromium can issue automatic browser extras such as
/favicon.ico even when no fixture page links them; those known browser extras
are excluded from both the stored golden file and the fresh crawl comparison
(see KNOWN_BROWSER_EXTRAS_PATHS in scripts/regenerate_golden_trace.py).
"""

from __future__ import annotations

import asyncio
import difflib
import json
from collections.abc import Generator
from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

from app.db import create_db_engine, init_db
from app.models import Scan
from app.scanner.crawler import crawl
from scripts import regenerate_golden_trace as golden_module
from scripts.regenerate_golden_trace import (
    GOLDEN_PATH,
    build_golden_trace,
    format_golden_trace,
)


@pytest.fixture
def db_env(tmp_path: Path) -> Generator[tuple[sessionmaker[Session], Path], None, None]:
    db_path = tmp_path / "golden_trace_test.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    try:
        yield factory, db_path
    finally:
        engine.dispose()


def test_fresh_fixture_crawl_matches_golden_trace(
    fixture_server: tuple[str, int],
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_url, fixture_port = fixture_server
    factory, _ = db_env
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    monkeypatch.setattr("app.scanner.url_policy.FIXTURE_ALLOWED_PORT", fixture_port)

    assert GOLDEN_PATH.is_file(), f"Missing golden trace file: {GOLDEN_PATH}"

    with factory() as db:
        scan = Scan(
            start_url=f"{fixture_url}/",
            status="queued",
            config_json={
                "max_pages": golden_module.GOLDEN_MAX_PAGES,
                "max_depth": golden_module.GOLDEN_MAX_DEPTH,
                "same_origin_only": True,
                "page_timeout_ms": 15000,
                "settle_time_ms": golden_module.GOLDEN_SETTLE_TIME_MS,
            },
            warnings_json=[],
            cancel_requested=False,
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)
        res = asyncio.run(crawl(scan, db, allowed_port=fixture_port))
        assert res.status == "completed"
        assert res.pages_visited == 5
        trace = build_golden_trace(db, scan.id, fixture_port)

    golden = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    assert trace["pages"] and trace["requests"] and trace["domains"]
    assert [p["url_path"] for p in trace["pages"]] == ["/", "/about", "/blog", "/contact", "/old-page"]
    if trace != golden:
        diff = "".join(
            difflib.unified_diff(
                format_golden_trace(golden).splitlines(keepends=True),
                format_golden_trace(trace).splitlines(keepends=True),
                fromfile=str(GOLDEN_PATH),
                tofile="fresh crawl trace",
            )
        )
        pytest.fail("Fresh fixture crawl differs from golden trace:\n" + diff)


def test_regenerate_script_rewrites_only_with_confirm(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output_path = tmp_path / "golden_copy.json"
    original = '{"sentinel": "old"}\n'
    output_path.write_text(original, encoding="utf-8")
    new_trace = {"pages": [], "requests": [], "domains": [{"hostname": "example.test"}]}

    monkeypatch.setattr(golden_module, "generate_trace", lambda: new_trace)

    # Without --confirm: existing file must not be rewritten.
    rc = golden_module.main(["--output", str(output_path)])
    assert rc != 0
    assert output_path.read_text(encoding="utf-8") == original

    # With --confirm: file is rewritten with the freshly generated trace.
    rc_confirm = golden_module.main(["--output", str(output_path), "--confirm"])
    assert rc_confirm == 0
    assert json.loads(output_path.read_text(encoding="utf-8")) == new_trace
