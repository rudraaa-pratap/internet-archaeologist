"""Phase 7a tests: versioned technology/category rule catalog loading and validation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.analysis.intelligence.catalog import (
    RuleCatalogError,
    load_category_catalog,
    load_technology_catalog,
)


def _write_json(path: Path, payload: object) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _minimal_technology_rule(**overrides: object) -> dict[str, object]:
    rule: dict[str, object] = {
        "id": "tech-example",
        "name": "Example",
        "category": "Testing",
        "confidence": "medium",
        "matchers": [{"kind": "script_url", "pattern": r"(^|/)example\.js$"}],
    }
    rule.update(overrides)
    return rule


def _minimal_category_rule(**overrides: object) -> dict[str, object]:
    rule: dict[str, object] = {
        "id": "category-example",
        "category": "analytics",
        "confidence": "medium",
        "domains": ["example-analytics.test"],
    }
    rule.update(overrides)
    return rule


def test_default_technology_catalog_loads_with_version_and_curated_rules() -> None:
    catalog = load_technology_catalog()
    assert catalog.version == "1.0.0"
    assert len(catalog.rules) >= 10
    ids = [rule.id for rule in catalog.rules]
    assert len(ids) == len(set(ids))
    assert {"tech-react", "tech-wordpress", "tech-cloudflare", "tech-nginx"} <= set(ids)
    kinds = {matcher.kind for rule in catalog.rules for matcher in rule.matchers}
    assert kinds == {"script_url", "asset_path", "response_header", "html_marker"}
    for rule in catalog.rules:
        assert rule.confidence in {"high", "medium", "low"}
        assert rule.matchers


def test_default_category_catalog_loads_with_curated_categories() -> None:
    catalog = load_category_catalog()
    assert catalog.version == "1.0.0"
    assert len(catalog.rules) >= 7
    categories = {rule.category for rule in catalog.rules}
    assert {
        "analytics",
        "advertising",
        "tag_manager",
        "fonts",
        "support",
        "video",
        "error_monitoring",
        "social",
    } <= categories
    ids = [rule.id for rule in catalog.rules]
    assert len(ids) == len(set(ids))
    all_domains = [domain for rule in catalog.rules for domain in rule.domains]
    assert len(all_domains) == len(set(all_domains))


def test_technology_catalog_accepts_valid_custom_file(tmp_path: Path) -> None:
    path = _write_json(
        tmp_path / "tech.json",
        {"version": "test-2", "rules": [_minimal_technology_rule(description="Note")]},
    )
    catalog = load_technology_catalog(path)
    assert catalog.version == "test-2"
    assert catalog.source_path == str(path)
    rule = catalog.rules[0]
    assert rule.description == "Note"
    assert rule.matchers[0].regex.search("/static/example.js") is not None


def test_category_catalog_accepts_valid_custom_file(tmp_path: Path) -> None:
    path = _write_json(
        tmp_path / "categories.json",
        {"version": "cat-2", "rules": [_minimal_category_rule(description="Note")]},
    )
    catalog = load_category_catalog(path)
    assert catalog.version == "cat-2"
    assert catalog.source_path == str(path)
    assert catalog.rules[0].domains == ("example-analytics.test",)
    assert catalog.rules[0].description == "Note"


@pytest.mark.parametrize(
    "payload, match",
    [
        ("not-json", "Invalid JSON"),
        ("[]", "JSON object"),
    ],
)
def test_catalog_rejects_malformed_json(tmp_path: Path, payload: str, match: str) -> None:
    path = tmp_path / "bad.json"
    path.write_text(payload, encoding="utf-8")
    with pytest.raises(RuleCatalogError, match=match):
        load_technology_catalog(path)
    with pytest.raises(RuleCatalogError, match=match):
        load_category_catalog(path)


def test_catalog_missing_file_raises() -> None:
    with pytest.raises(RuleCatalogError, match="Unable to read"):
        load_technology_catalog("/definitely/missing/technologies.json")
    with pytest.raises(RuleCatalogError, match="Unable to read"):
        load_category_catalog("/definitely/missing/categories.json")


def test_technology_catalog_rejects_missing_version_and_rules(tmp_path: Path) -> None:
    path = _write_json(tmp_path / "bad.json", {"rules": []})
    with pytest.raises(RuleCatalogError, match="version"):
        load_technology_catalog(path)

    path = _write_json(tmp_path / "bad2.json", {"version": "1", "rules": "nope"})
    with pytest.raises(RuleCatalogError, match="'rules' must be a list"):
        load_technology_catalog(path)


def test_technology_catalog_rejects_duplicate_rule_id(tmp_path: Path) -> None:
    path = _write_json(
        tmp_path / "dup.json",
        {
            "version": "1",
            "rules": [_minimal_technology_rule(), _minimal_technology_rule(name="Other")],
        },
    )
    with pytest.raises(RuleCatalogError, match="Duplicate technology rule id"):
        load_technology_catalog(path)


@pytest.mark.parametrize(
    "matcher, match",
    [
        ({"kind": "mystery", "pattern": "x"}, "kind 'mystery'"),
        ({"kind": "script_url", "pattern": "("}, "not a valid regex"),
        ({"kind": "script_url", "pattern": "a" * 600}, "maximum pattern length"),
        ({"kind": "script_url", "pattern": ""}, "non-empty string"),
        ({"kind": "response_header", "pattern": "x"}, "header must be"),
        ({"kind": "html_marker", "pattern": "x"}, "key must be"),
    ],
)
def test_technology_catalog_rejects_invalid_matchers(
    tmp_path: Path, matcher: dict[str, object], match: str
) -> None:
    path = _write_json(
        tmp_path / "bad-matcher.json",
        {
            "version": "1",
            "rules": [_minimal_technology_rule(matchers=[matcher])],
        },
    )
    with pytest.raises(RuleCatalogError, match=match):
        load_technology_catalog(path)


def test_technology_catalog_rejects_invalid_confidence_and_empty_matchers(tmp_path: Path) -> None:
    path = _write_json(
        tmp_path / "bad-confidence.json",
        {"version": "1", "rules": [_minimal_technology_rule(confidence="certain")]},
    )
    with pytest.raises(RuleCatalogError, match="confidence 'certain'"):
        load_technology_catalog(path)

    path = _write_json(
        tmp_path / "no-matchers.json",
        {"version": "1", "rules": [_minimal_technology_rule(matchers=[])]},
    )
    with pytest.raises(RuleCatalogError, match="non-empty list"):
        load_technology_catalog(path)


def test_category_catalog_rejects_duplicate_ids_categories_and_domains(tmp_path: Path) -> None:
    path = _write_json(
        tmp_path / "dup-id.json",
        {
            "version": "1",
            "rules": [
                _minimal_category_rule(),
                _minimal_category_rule(category="advertising", domains=["other.test"]),
            ],
        },
    )
    with pytest.raises(RuleCatalogError, match="Duplicate category rule id"):
        load_category_catalog(path)

    path = _write_json(
        tmp_path / "dup-category.json",
        {
            "version": "1",
            "rules": [
                _minimal_category_rule(),
                _minimal_category_rule(id="category-two", domains=["other.test"]),
            ],
        },
    )
    with pytest.raises(RuleCatalogError, match="Duplicate category"):
        load_category_catalog(path)

    path = _write_json(
        tmp_path / "dup-domain.json",
        {
            "version": "1",
            "rules": [
                _minimal_category_rule(),
                _minimal_category_rule(
                    id="category-two",
                    category="advertising",
                    domains=["example-analytics.test"],
                ),
            ],
        },
    )
    with pytest.raises(RuleCatalogError, match="listed in both"):
        load_category_catalog(path)


@pytest.mark.parametrize(
    "domains, match",
    [
        ([], "non-empty list"),
        (["https://example.com"], "not a valid hostname suffix"),
        (["bad domain"], "not a valid hostname suffix"),
        ([123], "non-empty string"),
    ],
)
def test_category_catalog_rejects_invalid_domains(
    tmp_path: Path, domains: list[object], match: str
) -> None:
    path = _write_json(
        tmp_path / "bad-domains.json",
        {"version": "1", "rules": [_minimal_category_rule(domains=domains)]},
    )
    with pytest.raises(RuleCatalogError, match=match):
        load_category_catalog(path)


def test_category_catalog_rejects_invalid_confidence(tmp_path: Path) -> None:
    path = _write_json(
        tmp_path / "bad-confidence.json",
        {"version": "1", "rules": [_minimal_category_rule(confidence="sure")]},
    )
    with pytest.raises(RuleCatalogError, match="confidence 'sure'"):
        load_category_catalog(path)
