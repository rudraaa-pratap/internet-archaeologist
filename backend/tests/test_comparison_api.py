"""Phase 9c tests for GET /api/scans/{scan_id}/compare and golden comparison fixture."""

from __future__ import annotations

import json
import socket
from collections.abc import Generator
from pathlib import Path

import pytest
import requests
from sqlalchemy.orm import Session, sessionmaker

from app.analysis.comparison import (
    COMPARISON_LIMITATIONS,
    CONFIG_WARNING_CODE,
    ENVIRONMENT_WARNING_CODE,
    POSSIBLE_TRUNCATION_CODE,
    ROBOTS_EXCLUSION_CODE,
    SCAN_NOT_COMPLETED_CODE,
    START_ORIGIN_MISMATCH_CODE,
)
from app.db import create_db_engine, get_db, init_db
from app.main import create_app
from app.models import Domain, Page, RequestRecord, Scan
from scripts.regenerate_golden_comparison import (
    GOLDEN_COMPARISON_PATH,
    GOLDEN_ENVIRONMENT,
    build_candidate_trace,
    canonicalize_comparison_payload,
)
from scripts.regenerate_golden_graph import (
    CANONICAL_PORT,
    GOLDEN_TRACE_PATH,
    load_stored_trace_into_db,
)
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread


def _bind_single_loopback_ephemeral() -> tuple[int, list[socket.socket]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(128)
    sock.setblocking(False)
    return port, [sock]


@pytest.fixture
def compare_api_env(
    tmp_path: Path,
) -> Generator[tuple[str, sessionmaker[Session], str, str], None, None]:
    db_path = tmp_path / "phase9c_compare.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    TestingSessionLocal = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    base_trace = json.loads(GOLDEN_TRACE_PATH.read_text(encoding="utf-8"))
    candidate_trace = build_candidate_trace(base_trace)

    with TestingSessionLocal() as db:
        base_scan = load_stored_trace_into_db(db, base_trace, port=CANONICAL_PORT)
        candidate_scan = load_stored_trace_into_db(
            db, candidate_trace, port=CANONICAL_PORT
        )
        base_scan.environment_json = dict(GOLDEN_ENVIRONMENT)
        candidate_scan.environment_json = dict(GOLDEN_ENVIRONMENT)
        db.commit()
        base_scan_id = base_scan.id
        candidate_scan_id = candidate_scan.id

    app = create_app(start_scans=False)
    app.state.session_factory = TestingSessionLocal

    def _override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    port, sockets = _bind_single_loopback_ephemeral()
    server, thread = start_uvicorn_in_thread(app, sockets)
    try:
        yield f"http://127.0.0.1:{port}", TestingSessionLocal, base_scan_id, candidate_scan_id
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()


def test_compare_api_matches_golden_fixture(compare_api_env) -> None:
    base_url, _session_factory, base_scan_id, candidate_scan_id = compare_api_env

    resp = requests.get(
        f"{base_url}/api/scans/{candidate_scan_id}/compare",
        params={"base_scan_id": base_scan_id},
        timeout=5,
    )
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["base_scan_id"] == base_scan_id
    assert payload["candidate_scan_id"] == candidate_scan_id
    assert payload["comparable"] is True
    assert payload["warnings"] == []
    assert payload["limitations"] == COMPARISON_LIMITATIONS

    golden = json.loads(GOLDEN_COMPARISON_PATH.read_text(encoding="utf-8"))
    canonical = canonicalize_comparison_payload(
        payload,
        base_scan_id=base_scan_id,
        candidate_scan_id=candidate_scan_id,
        port=CANONICAL_PORT,
    )
    assert canonical == golden


def test_compare_api_self_comparison_has_no_diffs(compare_api_env) -> None:
    base_url, _session_factory, base_scan_id, _candidate_scan_id = compare_api_env

    resp = requests.get(
        f"{base_url}/api/scans/{base_scan_id}/compare",
        params={"base_scan_id": base_scan_id},
        timeout=5,
    )
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["comparable"] is True
    assert payload["warnings"] == []
    for section_key in ("pages", "domains", "resources"):
        assert payload["summary"][section_key]["added"] == 0
        assert payload["summary"][section_key]["removed"] == 0
        assert payload["summary"][section_key]["changed"] == 0
        assert payload[section_key]["added"] == []
        assert payload[section_key]["removed"] == []
        assert all(item["changes"] == [] for item in payload[section_key]["retained"])


@pytest.mark.parametrize("query_params", [{}, {"base_scan_id": ""}, {"base_scan_id": "   "}])
def test_compare_api_requires_base_scan_id(compare_api_env, query_params) -> None:
    base_url, _session_factory, _base_scan_id, candidate_scan_id = compare_api_env

    resp = requests.get(
        f"{base_url}/api/scans/{candidate_scan_id}/compare",
        params=query_params,
        timeout=5,
    )
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "BASE_SCAN_REQUIRED"


def test_compare_api_returns_404_for_unknown_scans(compare_api_env) -> None:
    base_url, _session_factory, base_scan_id, candidate_scan_id = compare_api_env

    missing_candidate = requests.get(
        f"{base_url}/api/scans/does-not-exist/compare",
        params={"base_scan_id": base_scan_id},
        timeout=5,
    )
    assert missing_candidate.status_code == 404
    assert missing_candidate.json()["error"]["code"] == "SCAN_NOT_FOUND"

    missing_base = requests.get(
        f"{base_url}/api/scans/{candidate_scan_id}/compare",
        params={"base_scan_id": "does-not-exist"},
        timeout=5,
    )
    assert missing_base.status_code == 404
    assert missing_base.json()["error"]["code"] == "SCAN_NOT_FOUND"


def test_compare_api_surfaces_comparability_warnings_and_redacts_urls(
    compare_api_env,
) -> None:
    base_url, session_factory, _base_scan_id, _candidate_scan_id = compare_api_env

    with session_factory() as db:
        scan_a = Scan(
            start_url="http://alpha.example/",
            status="completed",
            config_json={
                "max_pages": 1,
                "max_depth": 1,
                "same_origin_only": True,
                "page_timeout_ms": 15000,
                "settle_time_ms": 0,
            },
            warnings_json=["robots.txt disallowed http://alpha.example/private"],
            environment_json={
                **GOLDEN_ENVIRONMENT,
                "region": "us-east",
            },
            cancel_requested=False,
        )
        scan_b = Scan(
            start_url="http://beta.example/",
            status="cancelled",
            config_json={
                "max_pages": 10,
                "max_depth": 2,
                "same_origin_only": True,
                "page_timeout_ms": 15000,
                "settle_time_ms": 0,
            },
            warnings_json=[],
            environment_json={
                **GOLDEN_ENVIRONMENT,
                "region": "eu-west",
            },
            cancel_requested=True,
        )
        db.add_all([scan_a, scan_b])
        db.flush()

        page_a = Page(
            scan_id=scan_a.id,
            url="http://alpha.example/?token=supersecretvalue",
            norm_key="http://alpha.example/?token=[REDACTED]",
            depth=0,
            status="visited",
            title="Alpha",
            links_json=[],
        )
        page_b = Page(
            scan_id=scan_b.id,
            url="http://beta.example/?api_key=leakme",
            norm_key="http://beta.example/?api_key=[REDACTED]",
            depth=0,
            status="visited",
            title="Beta",
            links_json=[],
        )
        db.add_all([page_a, page_b])
        db.flush()

        db.add_all(
            [
                RequestRecord(
                    scan_id=scan_a.id,
                    page_id=page_a.id,
                    url="http://alpha.example/app.js?auth=secret123",
                    method="GET",
                    resource_type="script",
                    status_code=200,
                    failed=False,
                    blocked=False,
                ),
                RequestRecord(
                    scan_id=scan_b.id,
                    page_id=page_b.id,
                    url="http://beta.example/app.js?session=xyz999",
                    method="GET",
                    resource_type="script",
                    status_code=503,
                    failed=False,
                    blocked=False,
                ),
                Domain(
                    scan_id=scan_a.id,
                    hostname="alpha.example",
                    registrable_domain="alpha.example",
                    is_first_party=True,
                ),
                Domain(
                    scan_id=scan_b.id,
                    hostname="beta.example",
                    registrable_domain="beta.example",
                    is_first_party=True,
                ),
            ]
        )
        db.commit()
        scan_a_id = scan_a.id
        scan_b_id = scan_b.id

    resp = requests.get(
        f"{base_url}/api/scans/{scan_b_id}/compare",
        params={"base_scan_id": scan_a_id},
        timeout=5,
    )
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["comparable"] is False
    codes = {warning["code"] for warning in payload["warnings"]}
    assert {
        START_ORIGIN_MISMATCH_CODE,
        CONFIG_WARNING_CODE,
        ENVIRONMENT_WARNING_CODE,
        SCAN_NOT_COMPLETED_CODE,
        ROBOTS_EXCLUSION_CODE,
        POSSIBLE_TRUNCATION_CODE,
    }.issubset(codes)

    # Differences are never suppressed by warnings.
    assert payload["summary"]["pages"]["added"] == 1
    assert payload["summary"]["pages"]["removed"] == 1
    assert payload["summary"]["domains"]["added"] == 1
    assert payload["summary"]["domains"]["removed"] == 1

    serialized = json.dumps(payload)
    assert "supersecretvalue" not in serialized
    assert "leakme" not in serialized
    assert "secret123" not in serialized
    assert "xyz999" not in serialized
    assert "[REDACTED]" in serialized
