"""Phase 7a tests: rule-based technology fingerprint detection with evidence."""

from __future__ import annotations

import re
from types import SimpleNamespace

import pytest

from app.analysis.intelligence.catalog import (
    TechnologyCatalog,
    TechnologyMatcher,
    TechnologyRule,
    load_technology_catalog,
)
from app.analysis.intelligence.technologies import detect_technologies


def _matcher(
    kind: str,
    pattern: str,
    *,
    header: str | None = None,
    key: str | None = None,
) -> TechnologyMatcher:
    return TechnologyMatcher(
        kind=kind,
        pattern=pattern,
        regex=re.compile(pattern),
        header=header,
        key=key,
    )


def _rule(
    rule_id: str,
    *matchers: TechnologyMatcher,
    name: str | None = None,
    category: str = "Testing",
    confidence: str = "high",
    description: str = "",
) -> TechnologyRule:
    return TechnologyRule(
        id=rule_id,
        name=name or rule_id,
        category=category,
        confidence=confidence,
        matchers=tuple(matchers),
        description=description,
    )


def _catalog(*rules: TechnologyRule, version: str = "test-1.0") -> TechnologyCatalog:
    return TechnologyCatalog(version=version, rules=tuple(rules))


def _page(page_id: int) -> SimpleNamespace:
    return SimpleNamespace(id=page_id, url=f"https://site.test/p{page_id}")


def _req(
    req_id: int,
    url: str,
    *,
    page_id: int = 1,
    resource_type: str = "script",
    method: str = "GET",
    status_code: int | None = 200,
    duration_ms: float | None = 10.0,
) -> SimpleNamespace:
    return SimpleNamespace(
        id=req_id,
        page_id=page_id,
        url=url,
        method=method,
        resource_type=resource_type,
        status_code=status_code,
        duration_ms=duration_ms,
        failed=False,
        blocked=False,
    )


def test_script_url_and_asset_path_matchers_respect_resource_types() -> None:
    catalog = _catalog(
        _rule(
            "tech-example",
            _matcher("script_url", r"(?:^|/)example(?:\.min)?\.js$"),
            name="Example",
            category="JavaScript library",
            confidence="medium",
            description="Example script",
        ),
        _rule(
            "tech-assets",
            _matcher("asset_path", r"^/wp-content/"),
            name="Asset Rule",
        ),
    )
    requests = [
        _req(1, "https://site.test/static/example.min.js", resource_type="script"),
        _req(2, "https://site.test/static/example.min.js", resource_type="document"),
        _req(3, "https://site.test/wp-content/logo.png", resource_type="image", page_id=2),
        _req(4, "https://site.test/wp-content/page", resource_type="document"),
    ]
    detections = detect_technologies([_page(1), _page(2)], requests, catalog)
    by_id = {detection.rule_id: detection for detection in detections}
    assert set(by_id) == {"tech-example", "tech-assets"}

    example = by_id["tech-example"]
    assert example.interpretation == "inferred"
    assert example.rule_version == "test-1.0"
    assert example.confidence == "medium"
    assert example.description == "Example script"
    assert example.evidence_total == 1
    assert example.evidence[0].kind == "script_url"
    assert example.evidence[0].request_id == 1
    assert example.evidence[0].page_id == 1
    assert example.evidence[0].observed_value == "/static/example.min.js"

    assets = by_id["tech-assets"]
    assert [item.request_id for item in assets.evidence] == [3]
    assert assets.evidence[0].kind == "asset_path"
    assert assets.evidence[0].observed_value == "/wp-content/logo.png"


def test_domain_matcher_matches_hostname_only() -> None:
    catalog = _catalog(_rule("tech-hosted", _matcher("domain", r"(^|\.)shopify\.com$")))
    requests = [
        _req(1, "https://cdn.shopify.com/s/files/app.js", resource_type="script"),
        _req(2, "https://shopify.com.evil.test/app.js", resource_type="script"),
        _req(3, "data:text/javascript,shopify.com", resource_type="script"),
    ]
    detections = detect_technologies([_page(1)], requests, catalog)
    assert len(detections) == 1
    assert [item.request_id for item in detections[0].evidence] == [1]
    assert detections[0].evidence[0].observed_value == "cdn.shopify.com"


def test_response_header_matcher_is_case_insensitive_and_scoped_to_request_id() -> None:
    catalog = _catalog(
        _rule(
            "tech-express",
            _matcher("response_header", r"^Express$", header="x-powered-by"),
            name="Express",
        ),
        _rule(
            "tech-php",
            _matcher("response_header", r"^PHP(?:/|$)", header="x-powered-by"),
            name="PHP",
        ),
    )
    requests = [
        _req(10, "https://site.test/", resource_type="document"),
        _req(11, "https://site.test/api", resource_type="fetch", page_id=2),
    ]
    headers = {
        10: {"X-Powered-By": "Express"},
        11: {"x-powered-by": ["PHP/8.3", "ignored"]},
    }
    detections = detect_technologies([_page(1), _page(2)], requests, catalog, headers_by_request=headers)
    by_id = {item.rule_id: item for item in detections}
    assert set(by_id) == {"tech-express", "tech-php"}
    express = by_id["tech-express"]
    assert express.evidence[0].kind == "response_header"
    assert express.evidence[0].field == "x-powered-by"
    assert express.evidence[0].request_id == 10
    assert express.evidence[0].page_id == 1
    assert express.evidence[0].observed_value == "Express"
    php = by_id["tech-php"]
    assert php.evidence[0].request_id == 11
    assert php.evidence[0].observed_value == "PHP/8.3"


def test_html_marker_matcher_supports_scalar_and_list_values() -> None:
    catalog = _catalog(
        _rule(
            "tech-wordpress",
            _matcher("html_marker", r"^WordPress(?:\s|$)", key="meta_generator"),
            name="WordPress",
        ),
        _rule(
            "tech-react",
            _matcher("html_marker", r"^present$", key="global:React"),
            name="React",
        ),
    )
    pages = [_page(5), _page(6)]
    markers = {
        5: {"meta_generator": "WordPress 6.4", "global:React": "false"},
        6: {"meta_generator": ["Joomla", "WordPress 6.5"], "global:React": "present"},
    }
    detections = detect_technologies(pages, [], catalog, markers_by_page=markers)
    by_id = {item.rule_id: item for item in detections}
    wordpress = by_id["tech-wordpress"]
    assert [(item.page_id, item.field, item.observed_value) for item in wordpress.evidence] == [
        (5, "meta_generator", "WordPress 6.4"),
        (6, "meta_generator", "WordPress 6.5"),
    ]
    assert wordpress.evidence[0].request_id is None
    assert wordpress.evidence[0].kind == "html_marker"
    react = by_id["tech-react"]
    assert [item.page_id for item in react.evidence] == [6]
    assert react.evidence[0].observed_value == "present"


def test_detections_are_sorted_deduplicated_and_capped_with_total() -> None:
    catalog = _catalog(
        _rule(
            "tech-zeta",
            _matcher("script_url", r"(?:^|/)app\.js$"),
            _matcher("script_url", r"\.js$"),
            name="zeta",
        ),
        _rule("tech-alpha", _matcher("script_url", r"\.js$"), name="Alpha"),
    )
    requests = [_req(index, f"https://site.test/v{index}/app.js") for index in range(1, 6)]
    detections = detect_technologies(
        [_page(1)], list(reversed(requests)), catalog, max_evidence_per_detection=2
    )
    assert [item.name for item in detections] == ["Alpha", "zeta"]
    zeta = detections[1]
    assert zeta.evidence_total == 5
    assert len(zeta.evidence) == 2
    assert [item.request_id for item in zeta.evidence] == [1, 2]
    # Matching requests are deduplicated per observed fact even when several matchers match.
    alpha = detections[0]
    assert alpha.evidence_total == 5
    assert len(alpha.evidence) == 2
    assert [item.request_id for item in alpha.evidence] == [1, 2]


def test_no_matches_returns_empty_and_missing_observations_are_safe() -> None:
    catalog = _catalog(
        _rule("tech-header", _matcher("response_header", r"x", header="server")),
        _rule("tech-marker", _matcher("html_marker", r"x", key="meta_generator")),
    )
    assert detect_technologies([], [], catalog) == ()
    requests = [_req(1, "https://site.test/app.js")]
    assert detect_technologies([_page(1)], requests, _catalog(_rule("tech-domain", _matcher("domain", r"never\.test")))) == ()
    # Unmatched request IDs and non-mapping observations are ignored.
    catalog = _catalog(_rule("tech-header", _matcher("response_header", r".+", header="server")))
    assert detect_technologies([_page(1)], requests, catalog, headers_by_request={999: {"server": "nginx"}}) == ()
    assert detect_technologies([_page(1)], requests, catalog, headers_by_request={"bad": {"server": "nginx"}}) == ()
    assert detect_technologies([_page(1)], requests, catalog, headers_by_request={1: "bad"}) == ()


def test_long_values_are_bounded_in_evidence() -> None:
    catalog = _catalog(
        _rule("tech-header", _matcher("response_header", r".+", header="server")),
        _rule("tech-path", _matcher("asset_path", r"^/static/")),
    )
    long_header = "A" * 900
    long_path = "/static/" + "b" * 900
    requests = [_req(1, f"https://site.test{long_path}", resource_type="image")]
    detections = detect_technologies(
        [_page(1)], requests, catalog, headers_by_request={1: {"server": long_header}}
    )
    by_id = {item.rule_id: item for item in detections}
    assert len(by_id["tech-header"].evidence[0].observed_value) == 512
    assert len(by_id["tech-path"].evidence[0].observed_value) == 512


def test_invalid_evidence_cap_raises() -> None:
    with pytest.raises(ValueError, match="at least 1"):
        detect_technologies([], [], _catalog(), max_evidence_per_detection=0)


def test_default_catalog_detects_wordpress_and_react() -> None:
    catalog = load_technology_catalog()
    pages = [_page(1)]
    requests = [
        _req(1, "https://site.test/", resource_type="document"),
        _req(2, "https://site.test/wp-content/themes/x/app.js", resource_type="script"),
        _req(3, "https://site.test/static/react.production.min.js", resource_type="script"),
    ]
    detections = detect_technologies(
        pages,
        requests,
        catalog,
        markers_by_page={1: {"meta_generator": "WordPress 6.4"}},
        headers_by_request={1: {"Server": "nginx/1.25", "X-Powered-By": "PHP/8.3"}},
    )
    names = {item.name for item in detections}
    assert {"WordPress", "React", "Nginx", "PHP"} <= names
    wordpress = next(item for item in detections if item.name == "WordPress")
    assert wordpress.rule_version == catalog.version
    assert wordpress.interpretation == "inferred"
    assert {item.kind for item in wordpress.evidence} == {"asset_path", "html_marker"}
