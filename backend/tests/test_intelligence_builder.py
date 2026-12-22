"""Phase 7b tests: derived technology detection persistence and lifecycle bounds."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Generator
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.analysis.intelligence import builder as builder_module
from app.analysis.intelligence.builder import (
    build_technologies_for_scan_bounded,
    intelligence_build_warnings,
    rebuild_technology_detections_for_scan,
)
from app.analysis.intelligence.catalog import (
    RuleCatalogError,
    load_technology_catalog,
)
from app.db import create_db_engine, init_db
from app.models import Page, RequestRecord, Scan, TechnologyDetectionRecord


@pytest.fixture
def db_env(tmp_path: Path) -> Generator[tuple[sessionmaker[Session], Path], None, None]:
    db_path = tmp_path / "intelligence_builder.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    try:
        yield factory, db_path
    finally:
        engine.dispose()


def _seed_scan(factory: sessionmaker[Session]) -> tuple[str, int]:
    with factory() as db:
        scan = Scan(
            start_url="https://site.test/",
            status="completed",
            config_json={},
            warnings_json=[],
            cancel_requested=False,
        )
        db.add(scan)
        db.flush()
        page = Page(
            scan_id=scan.id,
            url="https://site.test/",
            norm_key="https://site.test/",
            depth=0,
            status="visited",
            title="Test",
            links_json=[],
            dom_markers_json={
                "meta_generator": "WordPress 6.4",
                "global:React": "present",
            },
        )
        db.add(page)
        db.flush()
        db.add_all(
            [
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page.id,
                    url="https://site.test/",
                    method="GET",
                    resource_type="document",
                    status_code=200,
                    safe_headers_json={
                        "x-powered-by": ["PHP/8.3"],
                        "server": ["nginx/1.25"],
                    },
                ),
                RequestRecord(
                    scan_id=scan.id,
                    page_id=page.id,
                    url="https://site.test/static/react.production.min.js",
                    method="GET",
                    resource_type="script",
                    status_code=200,
                    safe_headers_json={},
                ),
            ]
        )
        db.commit()
        return scan.id, page.id


def test_rebuild_technology_detections_persists_evidence_and_is_idempotent(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    factory, _ = db_env
    scan_id, page_id = _seed_scan(factory)
    catalog = load_technology_catalog()

    with factory() as db:
        scan = db.get(Scan, scan_id)
        assert scan is not None
        result = rebuild_technology_detections_for_scan(db, scan)
        assert result.catalog_version == catalog.version
        assert result.detection_count >= 4

        rows = db.scalars(
            select(TechnologyDetectionRecord)
            .where(TechnologyDetectionRecord.scan_id == scan_id)
            .order_by(TechnologyDetectionRecord.name)
        ).all()
        assert [row.name for row in rows] == sorted(row.name for row in rows)
        names = {row.name for row in rows}
        assert {"WordPress", "React", "PHP", "Nginx"} <= names

        for row in rows:
            assert row.rule_version == catalog.version
            assert row.interpretation == "inferred"
            assert row.confidence in {"high", "medium", "low"}
            assert row.evidence_total >= len(row.evidence_json) >= 1
            assert isinstance(row.description, str)
            for item in row.evidence_json:
                assert set(item) == {
                    "kind",
                    "page_id",
                    "request_id",
                    "field",
                    "observed_value",
                    "matched_pattern",
                }
                assert item["kind"] in {
                    "script_url",
                    "asset_path",
                    "response_header",
                    "html_marker",
                    "domain",
                }

        wordpress = next(row for row in rows if row.name == "WordPress")
        assert wordpress.rule_id == "tech-wordpress"
        assert wordpress.evidence_total == 1
        assert wordpress.evidence_json[0]["kind"] == "html_marker"
        assert wordpress.evidence_json[0]["page_id"] == page_id
        assert wordpress.evidence_json[0]["request_id"] is None
        assert wordpress.evidence_json[0]["observed_value"] == "WordPress 6.4"

        react = next(row for row in rows if row.name == "React")
        assert {item["kind"] for item in react.evidence_json} == {
            "script_url",
            "html_marker",
        }
        php = next(row for row in rows if row.name == "PHP")
        assert php.evidence_json[0]["field"] == "x-powered-by"
        assert php.evidence_json[0]["observed_value"] == "PHP/8.3"

        # Rebuilding replaces rows rather than duplicating them.
        rebuild_technology_detections_for_scan(db, scan)
        second_rows = db.scalars(
            select(TechnologyDetectionRecord).where(
                TechnologyDetectionRecord.scan_id == scan_id
            )
        ).all()
        assert len(second_rows) == len(rows)
        assert {row.rule_id for row in second_rows} == {row.rule_id for row in rows}

        # Updating stored observations changes the derived rows on the next rebuild.
        page = db.get(Page, page_id)
        assert page is not None
        page.dom_markers_json = {}
        for req in db.scalars(select(RequestRecord).where(RequestRecord.scan_id == scan_id)).all():
            req.safe_headers_json = {}
        db.commit()
        rebuild_technology_detections_for_scan(db, scan)
        final_names = {
            row.name
            for row in db.scalars(
                select(TechnologyDetectionRecord).where(
                    TechnologyDetectionRecord.scan_id == scan_id
                )
            ).all()
        }
        assert final_names == {"React"}


def test_rebuild_technology_detections_keeps_existing_rows_if_catalog_fails(
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory, _ = db_env
    scan_id, _ = _seed_scan(factory)

    with factory() as db:
        scan = db.get(Scan, scan_id)
        assert scan is not None
        rebuild_technology_detections_for_scan(db, scan)
        before = db.scalars(
            select(TechnologyDetectionRecord).where(
                TechnologyDetectionRecord.scan_id == scan_id
            )
        ).all()
        before_ids = {row.id for row in before}
        assert before_ids

        def _raise_catalog_error():
            raise RuleCatalogError("invalid catalog")

        monkeypatch.setattr(builder_module, "load_technology_catalog", _raise_catalog_error)
        with pytest.raises(RuleCatalogError, match="invalid catalog"):
            rebuild_technology_detections_for_scan(db, scan)

        after = db.scalars(
            select(TechnologyDetectionRecord).where(
                TechnologyDetectionRecord.scan_id == scan_id
            )
        ).all()
        assert {row.id for row in after} == before_ids


def test_bounded_build_and_warning_helpers(
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory, db_path = db_env
    scan_id, _ = _seed_scan(factory)

    engine = create_db_engine(f"sqlite:///{db_path}")
    try:
        result = asyncio.run(build_technologies_for_scan_bounded(engine, scan_id))
        assert result is not None
        assert result.detection_count >= 4

        assert asyncio.run(build_technologies_for_scan_bounded(engine, "missing-scan")) is None
        assert asyncio.run(intelligence_build_warnings(engine, scan_id)) == []

        def _slow_worker(engine_arg, scan_id_arg):
            time.sleep(0.2)
            return None

        monkeypatch.setattr(builder_module, "_rebuild_worker", _slow_worker)
        timeout_warnings = asyncio.run(
            intelligence_build_warnings(engine, scan_id, timeout_s=0.01)
        )
        assert timeout_warnings
        assert "Intelligence build timed out after 0.01s" in timeout_warnings[0]

        async def _failed_build(engine_arg, scan_id_arg, *, timeout_s=None):
            raise RuntimeError("simulated intelligence failure")

        monkeypatch.setattr(
            builder_module, "build_technologies_for_scan_bounded", _failed_build
        )
        failure_warnings = asyncio.run(
            intelligence_build_warnings(engine, scan_id, timeout_s=1.0)
        )
        assert failure_warnings == [
            "Intelligence build failed: RuntimeError: simulated intelligence failure"
        ]

        async def _catalog_build(engine_arg, scan_id_arg, *, timeout_s=None):
            raise RuleCatalogError("bad rule file")

        monkeypatch.setattr(
            builder_module, "build_technologies_for_scan_bounded", _catalog_build
        )
        catalog_warnings = asyncio.run(
            intelligence_build_warnings(engine, scan_id, timeout_s=1.0)
        )
        assert catalog_warnings == [
            "Intelligence build failed: RuleCatalogError: bad rule file"
        ]
    finally:
        engine.dispose()


def test_build_warning_helper_never_raises_on_thread_catalog_error(
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory, db_path = db_env
    scan_id, _ = _seed_scan(factory)
    engine = create_db_engine(f"sqlite:///{db_path}")

    def _broken_catalog():
        raise RuleCatalogError("thread catalog failure")

    monkeypatch.setattr(builder_module, "load_technology_catalog", _broken_catalog)
    try:
        warnings = asyncio.run(intelligence_build_warnings(engine, scan_id, timeout_s=2.0))
        assert len(warnings) == 1
        assert "Intelligence build failed" in warnings[0]
        assert "RuleCatalogError" in warnings[0]
    finally:
        engine.dispose()
