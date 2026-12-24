"""Phase 9b tests for the pure deterministic scan comparison engine."""

from __future__ import annotations

from app.analysis.comparison import (
    COMPARISON_LIMITATIONS,
    CONFIG_WARNING_CODE,
    ENVIRONMENT_WARNING_CODE,
    POSSIBLE_TRUNCATION_CODE,
    ROBOTS_EXCLUSION_CODE,
    SCAN_NOT_COMPLETED_CODE,
    START_ORIGIN_MISMATCH_CODE,
    START_URL_MISMATCH_CODE,
    ScanSnapshot,
    build_scan_comparison,
)
from app.models import Domain, Page, RequestRecord, Scan

DEFAULT_CONFIG = {
    "max_pages": 20,
    "max_depth": 3,
    "same_origin_only": True,
    "page_timeout_ms": 15000,
    "settle_time_ms": 0,
}
DEFAULT_ENV = {
    "browser": "chromium",
    "browser_version": "123.0.0",
    "scanner_user_agent": "InternetArchaeologist/test",
    "python_version": "3.13.0",
    "region": "lab",
    "timestamp": "2026-01-01T00:00:00+00:00",
}
_UNSET = object()


def _scan(
    scan_id: str,
    *,
    start_url: str = "http://example.com/",
    status: str = "completed",
    config: dict | None = None,
    warnings: list | None = None,
    environment: object = _UNSET,
) -> Scan:
    return Scan(
        id=scan_id,
        start_url=start_url,
        status=status,
        config_json=DEFAULT_CONFIG if config is None else config,
        warnings_json=[] if warnings is None else warnings,
        environment_json=DEFAULT_ENV if environment is _UNSET else environment,
        cancel_requested=False,
    )


def _page(
    page_id: int,
    url: str,
    *,
    norm_key: str | None = None,
    title: str | None = None,
    depth: int = 0,
    status: str = "visited",
) -> Page:
    return Page(
        id=page_id,
        scan_id="ignored",
        url=url,
        norm_key=url if norm_key is None else norm_key,
        title=title,
        depth=depth,
        status=status,
        links_json=[],
    )


def _req(
    request_id: int,
    page_id: int,
    url: str,
    *,
    resource_type: str = "script",
    status_code: int | None = 200,
    method: str = "GET",
    failed: bool = False,
    blocked: bool = False,
    failure_text: str | None = None,
) -> RequestRecord:
    return RequestRecord(
        id=request_id,
        scan_id="ignored",
        page_id=page_id,
        url=url,
        method=method,
        resource_type=resource_type,
        status_code=status_code,
        failed=failed,
        blocked=blocked,
        failure_text=failure_text,
    )


def _domain(
    domain_id: int, hostname: str, registrable: str, first_party: bool
) -> Domain:
    return Domain(
        id=domain_id,
        scan_id="ignored",
        hostname=hostname,
        registrable_domain=registrable,
        is_first_party=first_party,
    )


def _keys(items) -> list[str]:
    return [item.stable_key for item in items]


def _retained(section):
    return {item.base.stable_key: item for item in section.retained}


def _change_map(retained_item) -> dict[str, tuple[object, object, int | None]]:
    return {
        change.attribute: (change.base, change.candidate, change.delta)
        for change in retained_item.changes
    }


def _known_diff_snapshots() -> tuple[ScanSnapshot, ScanSnapshot]:
    base = ScanSnapshot(
        scan=_scan("base-1"),
        pages=[
            _page(1, "http://example.com/", title="Home", depth=0),
            _page(2, "http://example.com/about", title="About", depth=1),
            _page(3, "http://example.com/old", title="Old", depth=1),
            # Out-of-origin page row must be excluded, matching graph-building rules.
            _page(4, "http://other.example/out", title="Out", depth=1),
        ],
        requests=[
            _req(1, 1, "http://example.com/", resource_type="document", status_code=200),
            _req(2, 1, "http://example.com/app.js", status_code=200),
            _req(3, 1, "http://example.com/style.css", resource_type="stylesheet"),
            _req(4, 1, "http://base-tracker.test/t.js", status_code=200),
            _req(5, 2, "http://example.com/about", resource_type="document", status_code=200),
            _req(6, 3, "http://example.com/old", resource_type="document", status_code=200),
            _req(7, 4, "http://other.example/x.js", status_code=200),
        ],
        domains=[
            _domain(1, "example.com", "example.com", True),
            _domain(2, "cdn.example.com", "example.com", True),
        ],
    )
    candidate = ScanSnapshot(
        scan=_scan("cand-1"),
        pages=[
            _page(11, "http://example.com/", title="Home updated", depth=0),
            _page(12, "http://example.com/about", title="About", depth=1),
            _page(13, "http://example.com/contact", title="Contact", depth=1),
        ],
        requests=[
            _req(21, 11, "http://example.com/", resource_type="document", status_code=200),
            _req(22, 11, "http://example.com/app.js", status_code=200, method="GET"),
            _req(23, 11, "http://example.com/app.js", status_code=201, method="POST"),
            _req(24, 11, "http://cdn.example.com/new.js", status_code=200),
            _req(25, 11, "http://fonts.example.net/f.css", resource_type="stylesheet"),
            _req(26, 11, "http://localhost/track", resource_type="xhr", blocked=True, status_code=None),
            _req(27, 12, "http://example.com/about", resource_type="document", status_code=200),
            _req(28, 13, "http://example.com/contact", resource_type="document", status_code=200),
        ],
        domains=[
            _domain(11, "example.com", "example.com", True),
            _domain(12, "cdn.example.com", "example.com", True),
        ],
    )
    return base, candidate


def test_comparable_and_deterministic_for_identical_snapshots() -> None:
    snapshot = ScanSnapshot(
        scan=_scan("same-1"),
        pages=[_page(1, "http://example.com/", title="Home")],
        requests=[
            _req(1, 1, "http://example.com/", resource_type="document"),
            _req(2, 1, "http://example.com/app.js"),
        ],
        domains=[_domain(1, "example.com", "example.com", True)],
    )
    result = build_scan_comparison(snapshot, snapshot)
    assert result.base_scan_id == "same-1"
    assert result.candidate_scan_id == "same-1"
    assert result.comparable is True
    assert result.warnings == ()
    assert result.summary.pages.added == 0
    assert result.summary.pages.removed == 0
    assert result.summary.pages.retained == 1
    assert result.summary.pages.changed == 0
    assert result.summary.domains.retained == 1
    assert result.summary.domains.changed == 0
    assert result.summary.resources.retained == 1
    assert result.summary.resources.changed == 0
    assert all(item.changes == () for item in result.pages.retained)
    assert result.limitations == COMPARISON_LIMITATIONS
    assert "do not establish that the site changed" in result.limitations


def test_known_differences_report_exact_added_removed_and_retained_changes() -> None:
    base, candidate = _known_diff_snapshots()
    result = build_scan_comparison(base, candidate)

    assert result.comparable is True
    assert result.warnings == ()
    assert result.summary.pages.added == 1
    assert result.summary.pages.removed == 1
    assert result.summary.pages.retained == 2
    assert result.summary.pages.changed == 1

    # The out-of-origin base page row is excluded from both sides.
    assert _keys(result.pages.added) == ["page:http://example.com/contact"]
    assert _keys(result.pages.removed) == ["page:http://example.com/old"]
    assert _keys([item.base for item in result.pages.retained]) == [
        "page:http://example.com/",
        "page:http://example.com/about",
    ]

    retained_pages = _retained(result.pages)
    home = retained_pages["page:http://example.com/"]
    changes = _change_map(home)
    assert changes["title"] == ("Home", "Home updated", None)
    assert changes["request_count"] == (4, 6, 2)
    assert "status_mix.http.200" not in changes
    assert changes["status_mix.http.201"] == (0, 1, 1)
    assert changes["status_mix.blocked"] == (0, 1, 1)
    assert changes["resource_count"] == (3, 4, 1)
    assert changes["resource_types"] == (
        ("script", "stylesheet"),
        ("script", "stylesheet", "xhr"),
        None,
    )
    assert "depth" not in changes and "status" not in changes and "url" not in changes
    assert retained_pages["page:http://example.com/about"].changes == ()

    assert _keys(result.domains.added) == [
        "domain:fonts.example.net",
        "domain:localhost",
    ]
    assert _keys(result.domains.removed) == ["domain:base-tracker.test"]
    domain_changes = _retained(result.domains)
    example_changes = _change_map(domain_changes["domain:example.com"])
    assert example_changes["hostnames"] == (
        ("example.com",),
        ("cdn.example.com", "example.com"),
        None,
    )
    assert example_changes["request_count"] == (5, 6, 1)
    assert example_changes["status_mix.http.201"] == (0, 1, 1)
    assert "is_first_party" not in example_changes
    assert domain_changes["domain:example.com"].candidate.is_first_party is True
    added_domains = {item.stable_key: item for item in result.domains.added}
    assert added_domains["domain:localhost"].is_first_party is False
    assert added_domains["domain:fonts.example.net"].is_first_party is False

    assert _keys(result.resources.added) == [
        "resource:http://cdn.example.com/new.js",
        "resource:http://fonts.example.net/f.css",
        "resource:http://localhost/track",
    ]
    assert _keys(result.resources.removed) == [
        "resource:http://base-tracker.test/t.js",
        "resource:http://example.com/style.css",
    ]
    resources = _retained(result.resources)
    assert set(resources) == {"resource:http://example.com/app.js"}
    app_changes = _change_map(resources["resource:http://example.com/app.js"])
    assert app_changes["request_count"] == (1, 2, 1)
    assert app_changes["methods"] == (("GET",), ("GET", "POST"), None)
    assert app_changes["status_mix.http.201"] == (0, 1, 1)
    assert "is_first_party" not in app_changes
    resource_added = {item.stable_key: item for item in result.resources.added}
    assert resource_added["resource:http://localhost/track"].status_mix.blocked == 1
    assert resource_added["resource:http://localhost/track"].status_mix.http_status_counts == ()
    assert resource_added["resource:http://cdn.example.com/new.js"].registrable_domain == "example.com"

    # Summary changed counts reflect retained entries with at least one change.
    assert result.summary.domains.added == 2
    assert result.summary.domains.removed == 1
    assert result.summary.domains.retained == 1
    assert result.summary.domains.changed == 1
    assert result.summary.resources.added == 3
    assert result.summary.resources.removed == 2
    assert result.summary.resources.retained == 1
    assert result.summary.resources.changed == 1


def test_status_mix_buckets_document_exclusion_and_non_http_urls() -> None:
    snapshot = ScanSnapshot(
        scan=_scan("mix-1"),
        pages=[_page(1, "http://example.com/", title="Home")],
        requests=[
            _req(1, 1, "http://example.com/", resource_type="document", status_code=200),
            _req(2, 1, "http://example.com/a.js", status_code=204),
            _req(3, 1, "http://example.com/b.js", status_code=403, blocked=True),
            _req(
                4,
                1,
                "http://example.com/c.js",
                status_code=500,
                failed=True,
                failure_text="net::ERR_FAILED",
            ),
            _req(
                5,
                1,
                "http://example.com/d.js",
                status_code=None,
                failure_text="UNFINISHED:timeout",
            ),
            _req(6, 1, "http://example.com/e.js", status_code=None),
        ],
    )
    result = build_scan_comparison(snapshot, snapshot)
    home = result.pages.retained[0].base
    assert home.request_count == 6
    assert home.status_mix.http_status_counts == ((200, 1), (204, 1))
    assert home.status_mix.blocked == 1
    assert home.status_mix.failed == 1
    assert home.status_mix.unfinished == 1
    assert home.status_mix.unknown == 1
    # Document request is not a resource; a.js..e.js are 5 resources.
    assert home.resource_count == 5
    domain = result.domains.retained[0].base
    assert domain.request_count == 6
    assert domain.stable_key == "domain:example.com"
    assert domain.is_first_party is True


def test_data_blob_about_urls_count_for_pages_but_not_domains_or_resources() -> None:
    snapshot = ScanSnapshot(
        scan=_scan("schemes-1"),
        pages=[_page(1, "http://example.com/")],
        requests=[
            _req(1, 1, "http://example.com/", resource_type="document"),
            _req(2, 1, "data:text/javascript,abc", status_code=200),
            _req(3, 1, "blob:http://example.com/1234", status_code=200),
            _req(4, 1, "about:blank", resource_type="document", status_code=None),
        ],
    )
    result = build_scan_comparison(snapshot, snapshot)
    home = result.pages.retained[0].base
    assert home.request_count == 4
    assert home.status_mix.http_status_counts == ((200, 3),)
    assert home.status_mix.unknown == 1
    assert home.resource_count == 0
    assert result.resources.retained == ()
    assert _keys([item.base for item in result.domains.retained]) == [
        "domain:example.com"
    ]
    assert result.domains.retained[0].base.request_count == 1


def test_redaction_and_malformed_urls_never_leak_secrets() -> None:
    secret = "COMPARISON_SECRET_SENTINEL_9B"
    snapshot = ScanSnapshot(
        scan=_scan("secret-1", start_url=f"http://example.com/?token={secret}"),
        pages=[
            _page(
                1,
                f"http://example.com/?token={secret}",
                norm_key="http://example.com/?token=%5BREDACTED%5D",
                title="Home",
            )
        ],
        requests=[
            _req(1, 1, f"http://example.com/app.js?token={secret}"),
            _req(2, 1, "http://example.com/app.js?token=OTHER_SECRET"),
            _req(3, 1, "not a url", resource_type="script"),
        ],
    )
    result = build_scan_comparison(snapshot, snapshot)
    rendered = repr(result)
    assert secret not in rendered
    assert "[REDACTED]" in rendered
    home = result.pages.retained[0].base
    assert home.url == "http://example.com/?token=[REDACTED]"
    assert _keys([item.base for item in result.resources.retained]) == [
        "resource:http://example.com/app.js?token=[REDACTED]",
    ]


def test_resource_keys_normalize_tracking_params_and_keep_distinct_queries() -> None:
    base = ScanSnapshot(
        scan=_scan("base-q"),
        pages=[_page(1, "http://example.com/")],
        requests=[
            _req(1, 1, "http://example.com/app.js?utm_source=a"),
            _req(2, 1, "http://example.com/app.js?v=1"),
        ],
    )
    candidate = ScanSnapshot(
        scan=_scan("cand-q"),
        pages=[_page(1, "http://example.com/")],
        requests=[
            _req(1, 1, "http://example.com/app.js?utm_source=b"),
            _req(2, 1, "http://example.com/app.js?v=2"),
        ],
    )
    result = build_scan_comparison(base, candidate)
    assert _keys([item.base for item in result.resources.retained]) == [
        "resource:http://example.com/app.js",
    ]
    assert _keys(result.resources.removed) == [
        "resource:http://example.com/app.js?v=1",
    ]
    assert _keys(result.resources.added) == [
        "resource:http://example.com/app.js?v=2",
    ]
    assert result.resources.retained[0].changes == ()


def test_comparison_is_deterministic_regardless_of_input_row_order() -> None:
    base, candidate = _known_diff_snapshots()
    normal = build_scan_comparison(base, candidate)
    reversed_base = ScanSnapshot(
        scan=base.scan,
        pages=list(reversed(base.pages)),
        requests=list(reversed(base.requests)),
        domains=list(reversed(base.domains)),
    )
    reversed_candidate = ScanSnapshot(
        scan=candidate.scan,
        pages=list(reversed(candidate.pages)),
        requests=list(reversed(candidate.requests)),
        domains=list(reversed(candidate.domains)),
    )
    assert build_scan_comparison(reversed_base, reversed_candidate) == normal
    assert build_scan_comparison(base, candidate) == normal


def test_scope_config_and_start_url_warnings() -> None:
    # Different origin emits only the origin warning, not URL mismatch too.
    base_origin = ScanSnapshot(scan=_scan("b", start_url="http://example.com/"))
    candidate_origin = ScanSnapshot(scan=_scan("c", start_url="https://example.com/"))
    result = build_scan_comparison(base_origin, candidate_origin)
    assert result.comparable is False
    assert [w.code for w in result.warnings] == [START_ORIGIN_MISMATCH_CODE]
    assert result.warnings[0].field == "start_url"

    # Same origin, different page: START_URL_MISMATCH.
    candidate_path = ScanSnapshot(scan=_scan("c", start_url="http://example.com/other"))
    result = build_scan_comparison(base_origin, candidate_path)
    assert [w.code for w in result.warnings] == [START_URL_MISMATCH_CODE]

    # Tracking-only query differences normalize to the same start URL.
    base_utm = ScanSnapshot(
        scan=_scan("b", start_url="http://example.com/?utm_source=a")
    )
    candidate_utm = ScanSnapshot(
        scan=_scan("c", start_url="http://example.com/?utm_source=b")
    )
    result = build_scan_comparison(base_utm, candidate_utm)
    assert result.warnings == ()
    assert result.comparable is True

    # Config differences warn per field with sorted field names.
    base_config = dict(DEFAULT_CONFIG)
    candidate_config = {**DEFAULT_CONFIG, "max_pages": 50, "settle_time_ms": 500}
    candidate_config_snapshot = ScanSnapshot(
        scan=_scan("c", config=candidate_config)
    )
    result = build_scan_comparison(base_origin, candidate_config_snapshot)
    config_warnings = [
        warning for warning in result.warnings if warning.code == CONFIG_WARNING_CODE
    ]
    assert [warning.field for warning in config_warnings] == [
        "config.max_pages",
        "config.settle_time_ms",
    ]
    assert "20" in config_warnings[0].message
    assert "50" in config_warnings[0].message
    assert "500" in config_warnings[1].message
    assert result.comparable is False


def test_environment_status_robots_and_truncation_warnings() -> None:
    base = ScanSnapshot(scan=_scan("b"))
    candidate_env = {**DEFAULT_ENV, "browser_version": "124.0.0", "region": "other"}
    result = build_scan_comparison(
        base, ScanSnapshot(scan=_scan("c", environment=candidate_env))
    )
    assert [w.field for w in result.warnings] == [
        "environment.browser_version",
        "environment.region",
    ]
    assert all(w.code == ENVIRONMENT_WARNING_CODE for w in result.warnings)
    assert "124.0.0" in result.warnings[0].message

    # One missing environment produces one warning; both missing produce none.
    one_missing = build_scan_comparison(
        base, ScanSnapshot(scan=_scan("c", environment=None))
    )
    assert len(one_missing.warnings) == 1
    assert one_missing.warnings[0].field == "environment"
    assert [w.code for w in one_missing.warnings] == [ENVIRONMENT_WARNING_CODE]
    both_missing = build_scan_comparison(
        ScanSnapshot(scan=_scan("b", environment=None)),
        ScanSnapshot(scan=_scan("c", environment=None)),
    )
    assert both_missing.warnings == ()
    assert both_missing.comparable is True

    # Non-completed scans warn for each side but differences are still computed.
    base_cancelled = ScanSnapshot(
        scan=_scan("b", status="cancelled"),
        pages=[_page(1, "http://example.com/", title="Home")],
    )
    candidate_failed = ScanSnapshot(scan=_scan("c", status="failed"))
    result = build_scan_comparison(base_cancelled, candidate_failed)
    status_warnings = [
        warning for warning in result.warnings if warning.code == SCAN_NOT_COMPLETED_CODE
    ]
    assert [warning.field for warning in status_warnings] == [
        "base.status",
        "candidate.status",
    ]
    assert "cancelled" in status_warnings[0].message
    assert "failed" in status_warnings[1].message
    assert result.summary.pages.removed == 1
    assert result.comparable is False

    # Robots disallow warnings are surfaced once per scan; unrelated warnings are ignored.
    base_robots = ScanSnapshot(
        scan=_scan(
            "b",
            warnings=[
                "robots.txt disallowed http://example.com/private; page skipped.",
                "robots.txt disallowed http://example.com/other; page skipped.",
                "robots.txt check failed for http://example.com/; continuing.",
            ],
        )
    )
    candidate_unrelated = ScanSnapshot(
        scan=_scan("c", warnings=["some unrelated scan warning"])
    )
    result = build_scan_comparison(base_robots, candidate_unrelated)
    robots = [w for w in result.warnings if w.code == ROBOTS_EXCLUSION_CODE]
    assert len(robots) == 1
    assert robots[0].field == "base.warnings"
    assert "Baseline" in robots[0].message

    # Visited pages reaching max_pages warn; skipped pages do not count as visited.
    truncated_config = {**DEFAULT_CONFIG, "max_pages": 2}
    base_truncated = ScanSnapshot(
        scan=_scan("b", config=truncated_config),
        pages=[
            _page(1, "http://example.com/", status="visited"),
            _page(2, "http://example.com/two", status="visited"),
            _page(3, "http://example.com/three", status="skipped"),
        ],
    )
    result = build_scan_comparison(
        base_truncated,
        ScanSnapshot(scan=_scan("c", config=truncated_config)),
    )
    truncation = [
        warning for warning in result.warnings if warning.code == POSSIBLE_TRUNCATION_CODE
    ]
    assert len(truncation) == 1
    assert truncation[0].field == "base.config.max_pages"
    assert "visited 2 page(s)" in truncation[0].message
    assert "max_pages=2" in truncation[0].message
