"""Phase 7a tests: curated third-party category classification and evidence."""

from __future__ import annotations

from types import SimpleNamespace

from app.analysis.intelligence.catalog import (
    CategoryCatalog,
    CategoryRule,
    load_category_catalog,
)
from app.analysis.intelligence.categories import (
    UNCLASSIFIED_NOTE,
    classify_third_party_categories,
)


def _scan(start_url: str = "https://site.test/") -> SimpleNamespace:
    return SimpleNamespace(start_url=start_url)


def _domain(hostname: str, *, registrable: str | None = None, first_party: bool = False) -> SimpleNamespace:
    return SimpleNamespace(
        id=1,
        hostname=hostname,
        registrable_domain=registrable or hostname,
        is_first_party=first_party,
    )


def _req(
    req_id: int,
    url: str,
    *,
    page_id: int = 1,
    resource_type: str = "script",
) -> SimpleNamespace:
    return SimpleNamespace(
        id=req_id,
        page_id=page_id,
        url=url,
        resource_type=resource_type,
    )


def _catalog(*rules: CategoryRule, version: str = "cat-1.0") -> CategoryCatalog:
    return CategoryCatalog(version=version, rules=tuple(rules))


def _rule(
    rule_id: str,
    category: str,
    *domains: str,
    confidence: str = "medium",
    description: str = "",
) -> CategoryRule:
    return CategoryRule(
        id=rule_id,
        category=category,
        confidence=confidence,
        domains=tuple(domains),
        description=description,
    )


def test_first_party_requests_are_never_classified_or_listed_as_third_party() -> None:
    domains = [
        _domain("site.test", first_party=True),
        _domain("sub.site.test", registrable="site.test", first_party=True),
    ]
    requests = [
        _req(1, "https://site.test/app.js"),
        _req(2, "https://sub.site.test/app.js"),
    ]
    result = classify_third_party_categories(
        _scan(), requests, domains, _catalog(_rule("cat-x", "analytics", "site.test"))
    )
    assert result.categories == ()
    assert result.unclassified == ()


def test_missing_domain_rows_fall_back_to_start_host_as_first_party() -> None:
    requests = [
        _req(1, "https://site.test/app.js"),
        _req(2, "https://unlisted.example/widget.js"),
    ]
    result = classify_third_party_categories(_scan(), requests, [], _catalog())
    assert result.categories == ()
    assert [item.hostname for item in result.unclassified] == ["unlisted.example"]


def test_classification_groups_domains_and_pages_with_exact_evidence() -> None:
    catalog = _catalog(
        _rule(
            "cat-analytics",
            "analytics",
            "google-analytics.com",
            "mixpanel.com",
            confidence="high",
            description="Analytics services",
        ),
        _rule("cat-fonts", "fonts", "fonts.gstatic.com"),
    )
    domains = [
        _domain("site.test", first_party=True),
        _domain("www.google-analytics.com", registrable="google-analytics.com"),
        _domain("api.mixpanel.com", registrable="mixpanel.com"),
        _domain("fonts.gstatic.com"),
        _domain("mystery.example"),
    ]
    requests = [
        _req(5, "https://fonts.gstatic.com/s/inter.woff2", page_id=2, resource_type="font"),
        _req(1, "https://www.google-analytics.com/collect?v=1", page_id=1, resource_type="fetch"),
        _req(3, "https://www.google-analytics.com/collect?v=2", page_id=2, resource_type="fetch"),
        _req(2, "https://api.mixpanel.com/track", page_id=1, resource_type="xhr"),
        _req(4, "https://mystery.example/script.js", page_id=2),
        _req(6, "https://mystery.example/script.js", page_id=1),
        _req(7, "https://site.test/static/app.js", page_id=1),
        _req(8, "data:text/javascript,hello", page_id=1),
    ]
    result = classify_third_party_categories(_scan(), list(reversed(requests)), domains, catalog)
    assert result.catalog_version == "cat-1.0"
    assert [category.category for category in result.categories] == ["analytics", "fonts"]

    analytics = result.categories[0]
    assert analytics.rule_id == "cat-analytics"
    assert analytics.rule_version == "cat-1.0"
    assert analytics.confidence == "high"
    assert analytics.description == "Analytics services"
    assert analytics.interpretation == "inferred"
    assert analytics.page_ids == (1, 2)
    assert analytics.request_count == 3
    assert [item.hostname for item in analytics.domains] == [
        "api.mixpanel.com",
        "www.google-analytics.com",
    ]
    mixpanel = analytics.domains[0]
    assert mixpanel.registrable_domain == "mixpanel.com"
    assert mixpanel.matched_domain == "mixpanel.com"
    assert mixpanel.page_ids == (1,)
    assert mixpanel.request_ids == (2,)
    ga = analytics.domains[1]
    assert ga.registrable_domain == "google-analytics.com"
    assert ga.matched_domain == "google-analytics.com"
    assert ga.page_ids == (1, 2)
    assert ga.request_ids == (1, 3)

    fonts = result.categories[1]
    assert fonts.request_count == 1
    assert fonts.page_ids == (2,)
    assert fonts.domains[0].matched_domain == "fonts.gstatic.com"

    assert len(result.unclassified) == 1
    unknown = result.unclassified[0]
    assert unknown.hostname == "mystery.example"
    assert unknown.interpretation == "unknown"
    assert unknown.note == UNCLASSIFIED_NOTE
    assert unknown.page_ids == (1, 2)
    assert unknown.request_ids == (4, 6)


def test_explicit_first_party_domain_is_not_classified_even_if_curated() -> None:
    domains = [_domain("google-analytics.com", first_party=True)]
    requests = [_req(1, "https://google-analytics.com/collect")]
    result = classify_third_party_categories(
        _scan(),
        requests,
        domains,
        _catalog(_rule("cat-analytics", "analytics", "google-analytics.com")),
    )
    assert result.categories == ()
    assert result.unclassified == ()


def test_longest_suffix_within_rule_is_recorded() -> None:
    catalog = _catalog(
        _rule("cat-analytics", "analytics", "example.test", "cdn.example.test")
    )
    domains = [_domain("cdn.example.test")]
    requests = [_req(1, "https://cdn.example.test/app.js")]
    result = classify_third_party_categories(_scan(), requests, domains, catalog)
    assert result.categories[0].domains[0].matched_domain == "cdn.example.test"


def test_subdomain_of_start_registrable_is_first_party_when_row_missing() -> None:
    # Start row exists with registrable site.test; unlisted host site.test is skipped.
    domains = [_domain("site.test", registrable="site.test", first_party=True)]
    requests = [_req(1, "https://site.test/collect")]
    result = classify_third_party_categories(
        _scan(), requests, domains, _catalog(_rule("cat-x", "analytics", "site.test"))
    )
    assert result.categories == ()


def test_default_category_catalog_classifies_realistic_domains() -> None:
    catalog = load_category_catalog()
    domains = [
        _domain("site.test", first_party=True),
        _domain("stats.g.doubleclick.net", registrable="doubleclick.net"),
        _domain("www.googletagmanager.com", registrable="googletagmanager.com"),
        _domain("cdn.unclassified.test"),
    ]
    requests = [
        _req(1, "https://stats.g.doubleclick.net/pixel", resource_type="image"),
        _req(2, "https://www.googletagmanager.com/gtm.js"),
        _req(3, "https://cdn.unclassified.test/lib.js"),
    ]
    result = classify_third_party_categories(_scan(), requests, domains, catalog)
    by_category = {category.category: category for category in result.categories}
    assert set(by_category) == {"advertising", "tag_manager"}
    assert by_category["advertising"].domains[0].matched_domain == "doubleclick.net"
    assert by_category["tag_manager"].domains[0].matched_domain == "googletagmanager.com"
    assert [item.hostname for item in result.unclassified] == ["cdn.unclassified.test"]
