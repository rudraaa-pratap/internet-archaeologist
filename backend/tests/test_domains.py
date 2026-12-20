"""Phase 3 Part 4 tests: offline domain extraction, rebuild semantics, and schema upgrade."""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Generator
from pathlib import Path

import pytest
from sqlalchemy import inspect as sa_inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.analysis import domains as domains_module
from app.analysis.domains import (
    DOMAIN_FALLBACK_WARNING,
    domain_build_warnings,
    rebuild_domains_for_scan,
)
from app.db import create_db_engine, init_db
from app.models import Domain, Page, RequestRecord, Scan


@pytest.fixture
def db_env(tmp_path: Path) -> Generator[tuple[sessionmaker[Session], Path], None, None]:
    db_path = tmp_path / "domains.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    try:
        yield factory, db_path
    finally:
        engine.dispose()


def _make_scan(db: Session, start_url: str) -> Scan:
    scan = Scan(
        start_url=start_url,
        status="completed",
        config_json={},
        warnings_json=[],
        cancel_requested=False,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def _add_request(db: Session, scan: Scan, page: Page, url: str) -> RequestRecord:
    req = RequestRecord(
        scan_id=scan.id,
        page_id=page.id,
        url=url,
        method="GET",
        resource_type="other",
    )
    db.add(req)
    db.commit()
    return req


def test_init_db_upgrades_old_database_with_domains_unique_index(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "old_archaeologist.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    try:
        init_db(engine)
        # Simulate an older database file created before the unique index existed.
        with engine.begin() as conn:
            conn.execute(text("DROP INDEX uq_domains_scan_hostname"))
        inspector = sa_inspect(engine)
        assert "uq_domains_scan_hostname" not in {
            idx["name"] for idx in inspector.get_indexes("domains")
        }

        SessionFactory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
        with SessionFactory() as db:
            scan = _make_scan(db, "http://127.0.0.1:8001/")
            db.add(
                Domain(
                    scan_id=scan.id,
                    hostname="127.0.0.1",
                    registrable_domain="127.0.0.1",
                    is_first_party=True,
                )
            )
            db.commit()
            scan_id = scan.id

        # Upgrade in place: CREATE UNIQUE INDEX IF NOT EXISTS, no table deletion.
        init_db(engine)
        inspector = sa_inspect(engine)
        indexes = {idx["name"]: idx for idx in inspector.get_indexes("domains")}
        assert "uq_domains_scan_hostname" in indexes
        index = indexes["uq_domains_scan_hostname"]
        assert index["unique"] in (1, True)
        assert index["column_names"] == ["scan_id", "hostname"]

        with SessionFactory() as db:
            existing = db.scalars(select(Domain).where(Domain.scan_id == scan_id)).all()
            assert [(d.hostname, d.registrable_domain, d.is_first_party) for d in existing] == [
                ("127.0.0.1", "127.0.0.1", True)
            ]
            db.add(
                Domain(
                    scan_id=scan_id,
                    hostname="127.0.0.1",
                    registrable_domain="127.0.0.1",
                    is_first_party=True,
                )
            )
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()
    finally:
        engine.dispose()


def test_rebuild_domains_extracts_registrable_domains_first_party_and_skips_special_schemes(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    factory, _ = db_env
    with factory() as db:
        scan = _make_scan(db, "https://www.example.co.uk/start")
        page = Page(
            scan_id=scan.id,
            url="https://www.example.co.uk/start",
            norm_key="https://www.example.co.uk/start",
            depth=0,
            status="visited",
            links_json=[],
        )
        db.add(page)
        db.commit()
        db.refresh(page)

        for url in (
            "https://www.example.co.uk/start",
            "https://static.example.co.uk/app.js",
            "https://cdn.other.com/x.js",
            "http://127.0.0.1:8001/asset",
            "http://localhost:8001/third-party/tracker.js",
            "http://intranet/secret",
            "data:",
            "blob:",
            "about:",
        ):
            _add_request(db, scan, page, url)

        result = rebuild_domains_for_scan(db, scan)
        assert result.fallback_used is False
        assert result.warning is None
        assert result.hostnames == (
            "127.0.0.1",
            "cdn.other.com",
            "intranet",
            "localhost",
            "static.example.co.uk",
            "www.example.co.uk",
        )

        rows = db.scalars(
            select(Domain).where(Domain.scan_id == scan.id).order_by(Domain.hostname)
        ).all()
        observed = {
            row.hostname: (row.registrable_domain, row.is_first_party) for row in rows
        }
        assert observed == {
            "127.0.0.1": ("127.0.0.1", False),
            "cdn.other.com": ("other.com", False),
            "intranet": ("intranet", False),
            "localhost": ("localhost", False),
            "static.example.co.uk": ("example.co.uk", True),
            "www.example.co.uk": ("example.co.uk", True),
        }

        # Data: / blob: / about: URLs never create domain rows.
        assert not any(row.hostname in {"", "data:", "blob:", "about:"} for row in rows)


def test_rebuild_domains_is_idempotent_and_replaces_previous_rows(
    db_env: tuple[sessionmaker[Session], Path],
) -> None:
    factory, _ = db_env
    with factory() as db:
        scan = _make_scan(db, "http://127.0.0.1:8001/")
        page = Page(
            scan_id=scan.id,
            url="http://127.0.0.1:8001/",
            norm_key="http://127.0.0.1:8001/",
            depth=0,
            status="visited",
            links_json=[],
        )
        db.add(page)
        db.commit()
        db.refresh(page)
        _add_request(db, scan, page, "http://127.0.0.1:8001/")
        _add_request(db, scan, page, "http://localhost:8001/third-party/tracker.js")

        first = rebuild_domains_for_scan(db, scan)
        second = rebuild_domains_for_scan(db, scan)
        assert first.hostnames == ("127.0.0.1", "localhost")
        assert second.hostnames == ("127.0.0.1", "localhost")
        rows = db.scalars(select(Domain).where(Domain.scan_id == scan.id)).all()
        assert len(rows) == 2
        by_host = {row.hostname: row for row in rows}
        assert by_host["127.0.0.1"].is_first_party is True
        assert by_host["localhost"].is_first_party is False

        # Adding a new observed host and rebuilding replaces the derived rows.
        _add_request(db, scan, page, "https://api.other.org/data")
        third = rebuild_domains_for_scan(db, scan)
        assert third.hostnames == ("127.0.0.1", "api.other.org", "localhost")
        rows = db.scalars(select(Domain).where(Domain.scan_id == scan.id)).all()
        assert sorted(row.hostname for row in rows) == ["127.0.0.1", "api.other.org", "localhost"]


def test_domain_extraction_never_uses_socket_layer(
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory, _ = db_env
    with factory() as db:
        scan = _make_scan(db, "https://www.example.co.uk/")
        page = Page(
            scan_id=scan.id,
            url="https://www.example.co.uk/",
            norm_key="https://www.example.co.uk/",
            depth=0,
            status="visited",
            links_json=[],
        )
        db.add(page)
        db.commit()
        db.refresh(page)
        _add_request(db, scan, page, "https://www.example.co.uk/")
        _add_request(db, scan, page, "https://cdn.other.com/app.js")

        socket_calls: list[str] = []

        def _forbidden(name: str):
            def _raise(*_args, **_kwargs):
                socket_calls.append(name)
                raise AssertionError(f"Domain extraction attempted network/socket access ({name})")

            return _raise

        monkeypatch.setattr(socket, "socket", _forbidden("socket"))
        monkeypatch.setattr(socket, "create_connection", _forbidden("create_connection"))
        monkeypatch.setattr(socket, "getaddrinfo", _forbidden("getaddrinfo"))
        monkeypatch.setattr(socket, "socketpair", _forbidden("socketpair"))

        result = rebuild_domains_for_scan(db, scan)
        assert socket_calls == [], f"Socket layer was used: {socket_calls}"
        assert result.fallback_used is False
        assert result.hostnames == ("cdn.other.com", "www.example.co.uk")
        rows = {
            row.hostname: row.registrable_domain
            for row in db.scalars(select(Domain).where(Domain.scan_id == scan.id)).all()
        }
        assert rows == {
            "cdn.other.com": "other.com",
            "www.example.co.uk": "example.co.uk",
        }


def test_domain_extraction_falls_back_to_hostname_when_snapshot_missing(
    db_env: tuple[sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory, _ = db_env
    with factory() as db:
        scan = _make_scan(db, "https://www.example.co.uk/")
        page = Page(
            scan_id=scan.id,
            url="https://www.example.co.uk/",
            norm_key="https://www.example.co.uk/",
            depth=0,
            status="visited",
            links_json=[],
        )
        db.add(page)
        db.commit()
        db.refresh(page)
        _add_request(db, scan, page, "https://www.example.co.uk/")
        _add_request(db, scan, page, "https://cdn.other.com/app.js")

        def _missing_snapshot() -> object:
            raise RuntimeError("bundled snapshot missing")

        monkeypatch.setattr(domains_module, "_create_offline_extractor", _missing_snapshot)

        result = rebuild_domains_for_scan(db, scan)
        assert result.fallback_used is True
        assert result.warning == DOMAIN_FALLBACK_WARNING
        rows = {
            row.hostname: (row.registrable_domain, row.is_first_party)
            for row in db.scalars(select(Domain).where(Domain.scan_id == scan.id)).all()
        }
        assert rows == {
            "cdn.other.com": ("cdn.other.com", False),
            "www.example.co.uk": ("www.example.co.uk", True),
        }

        warnings = asyncio.run(domain_build_warnings(db.get_bind(), scan.id))
        assert warnings == [DOMAIN_FALLBACK_WARNING]
        assert scan.warnings_json == []
