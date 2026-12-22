"""Versioned JSON rule catalogs for offline Phase 7 intelligence analysis.

The catalogs are local, trusted, non-executable data files. Loading validates every
rule strictly and compiles regex patterns once; invalid files raise ``RuleCatalogError``
so callers can record a scan warning instead of crashing.

No catalog loader performs network access and no rule executes browser code.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from typing import Any

RULES_DIR = Path(__file__).resolve().parent / "rules"
TECHNOLOGY_RULES_PATH = RULES_DIR / "technologies.v1.json"
CATEGORY_RULES_PATH = RULES_DIR / "categories.v1.json"

TECHNOLOGY_MATCHER_KINDS = frozenset(
    {"script_url", "asset_path", "response_header", "html_marker", "domain"}
)
CONFIDENCE_LEVELS = frozenset({"high", "medium", "low"})
MAX_RULE_COUNT = 200
MAX_PATTERN_LENGTH = 512

_DOMAIN_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$"
)


class RuleCatalogError(ValueError):
    """Raised when a Phase 7 rule catalog is missing, malformed, or invalid."""


@dataclass(frozen=True)
class TechnologyMatcher:
    kind: str
    pattern: str
    regex: re.Pattern[str] = field(repr=False, compare=False)
    header: str | None = None
    key: str | None = None


@dataclass(frozen=True)
class TechnologyRule:
    id: str
    name: str
    category: str
    confidence: str
    matchers: tuple[TechnologyMatcher, ...]
    description: str = ""


@dataclass(frozen=True)
class TechnologyCatalog:
    version: str
    rules: tuple[TechnologyRule, ...]
    source_path: str | None = None


@dataclass(frozen=True)
class CategoryRule:
    id: str
    category: str
    confidence: str
    domains: tuple[str, ...]
    description: str = ""


@dataclass(frozen=True)
class CategoryCatalog:
    version: str
    rules: tuple[CategoryRule, ...]
    source_path: str | None = None


def _require_non_empty_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RuleCatalogError(f"{label} must be a non-empty string.")
    return value.strip()


def _optional_description(obj: dict[str, Any], label: str) -> str:
    description = obj.get("description", "")
    if not isinstance(description, str):
        raise RuleCatalogError(f"{label}.description must be a string.")
    return description.strip()


def _load_json_object(path: Path) -> dict[str, Any]:
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuleCatalogError(f"Unable to read rule file '{path}': {exc}") from exc
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise RuleCatalogError(f"Invalid JSON in rule file '{path}': {exc}") from exc
    if not isinstance(data, dict):
        raise RuleCatalogError(f"Rule file '{path}' must contain a JSON object.")
    return data


def _compile_pattern(pattern: Any, label: str) -> tuple[str, re.Pattern[str]]:
    text = _require_non_empty_str(pattern, label)
    if len(text) > MAX_PATTERN_LENGTH:
        raise RuleCatalogError(
            f"{label} exceeds maximum pattern length ({MAX_PATTERN_LENGTH})."
        )
    try:
        compiled = re.compile(text)
    except re.error as exc:
        raise RuleCatalogError(f"{label} is not a valid regex: {exc}") from exc
    return text, compiled


def _parse_technology_matcher(
    raw: Any,
    label: str,
) -> TechnologyMatcher:
    if not isinstance(raw, dict):
        raise RuleCatalogError(f"{label} must be an object.")
    kind = _require_non_empty_str(raw.get("kind"), f"{label}.kind")
    if kind not in TECHNOLOGY_MATCHER_KINDS:
        raise RuleCatalogError(
            f"{label}.kind '{kind}' is not one of {sorted(TECHNOLOGY_MATCHER_KINDS)}."
        )
    pattern_text, compiled = _compile_pattern(raw.get("pattern"), f"{label}.pattern")

    header: str | None = None
    key: str | None = None
    if kind == "response_header":
        header = _require_non_empty_str(raw.get("header"), f"{label}.header").lower()
    if kind == "html_marker":
        key = _require_non_empty_str(raw.get("key"), f"{label}.key")

    return TechnologyMatcher(
        kind=kind,
        pattern=pattern_text,
        regex=compiled,
        header=header,
        key=key,
    )


def load_technology_catalog(path: Path | str | None = None) -> TechnologyCatalog:
    """Load and validate a versioned technology fingerprint catalog."""
    catalog_path = Path(path) if path is not None else TECHNOLOGY_RULES_PATH
    data = _load_json_object(catalog_path)
    version = _require_non_empty_str(data.get("version"), "technology catalog version")
    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list):
        raise RuleCatalogError("technology catalog 'rules' must be a list.")
    if len(raw_rules) > MAX_RULE_COUNT:
        raise RuleCatalogError(
            f"technology catalog has too many rules (max {MAX_RULE_COUNT})."
        )

    rules: list[TechnologyRule] = []
    seen_ids: set[str] = set()
    for index, raw_rule in enumerate(raw_rules):
        label = f"technology rules[{index}]"
        if not isinstance(raw_rule, dict):
            raise RuleCatalogError(f"{label} must be an object.")
        rule_id = _require_non_empty_str(raw_rule.get("id"), f"{label}.id")
        if rule_id in seen_ids:
            raise RuleCatalogError(f"Duplicate technology rule id '{rule_id}'.")
        seen_ids.add(rule_id)

        name = _require_non_empty_str(raw_rule.get("name"), f"{label}.name")
        category = _require_non_empty_str(raw_rule.get("category"), f"{label}.category")
        confidence = _require_non_empty_str(
            raw_rule.get("confidence"), f"{label}.confidence"
        )
        if confidence not in CONFIDENCE_LEVELS:
            raise RuleCatalogError(
                f"{label}.confidence '{confidence}' is not one of "
                f"{sorted(CONFIDENCE_LEVELS)}."
            )
        raw_matchers = raw_rule.get("matchers")
        if not isinstance(raw_matchers, list) or not raw_matchers:
            raise RuleCatalogError(f"{label}.matchers must be a non-empty list.")

        matchers = tuple(
            _parse_technology_matcher(raw_matcher, f"{label}.matchers[{matcher_index}]")
            for matcher_index, raw_matcher in enumerate(raw_matchers)
        )
        rules.append(
            TechnologyRule(
                id=rule_id,
                name=name,
                category=category,
                confidence=confidence,
                matchers=matchers,
                description=_optional_description(raw_rule, label),
            )
        )

    return TechnologyCatalog(version=version, rules=tuple(rules), source_path=str(catalog_path))


def _parse_domain(value: Any, label: str) -> str:
    domain = _require_non_empty_str(value, label).lower().rstrip(".")
    if not domain or not _DOMAIN_LABEL_RE.fullmatch(domain):
        raise RuleCatalogError(f"{label} '{value}' is not a valid hostname suffix.")
    return domain


def load_category_catalog(path: Path | str | None = None) -> CategoryCatalog:
    """Load and validate a versioned third-party category catalog."""
    catalog_path = Path(path) if path is not None else CATEGORY_RULES_PATH
    data = _load_json_object(catalog_path)
    version = _require_non_empty_str(data.get("version"), "category catalog version")
    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list):
        raise RuleCatalogError("category catalog 'rules' must be a list.")
    if len(raw_rules) > MAX_RULE_COUNT:
        raise RuleCatalogError(
            f"category catalog has too many rules (max {MAX_RULE_COUNT})."
        )

    rules: list[CategoryRule] = []
    seen_ids: set[str] = set()
    seen_categories: set[str] = set()
    seen_domains: dict[str, str] = {}
    for index, raw_rule in enumerate(raw_rules):
        label = f"category rules[{index}]"
        if not isinstance(raw_rule, dict):
            raise RuleCatalogError(f"{label} must be an object.")
        rule_id = _require_non_empty_str(raw_rule.get("id"), f"{label}.id")
        if rule_id in seen_ids:
            raise RuleCatalogError(f"Duplicate category rule id '{rule_id}'.")
        seen_ids.add(rule_id)

        category = _require_non_empty_str(raw_rule.get("category"), f"{label}.category")
        if category in seen_categories:
            raise RuleCatalogError(f"Duplicate category '{category}'.")
        seen_categories.add(category)

        confidence = _require_non_empty_str(
            raw_rule.get("confidence"), f"{label}.confidence"
        )
        if confidence not in CONFIDENCE_LEVELS:
            raise RuleCatalogError(
                f"{label}.confidence '{confidence}' is not one of "
                f"{sorted(CONFIDENCE_LEVELS)}."
            )
        raw_domains = raw_rule.get("domains")
        if not isinstance(raw_domains, list) or not raw_domains:
            raise RuleCatalogError(f"{label}.domains must be a non-empty list.")

        domains: list[str] = []
        for domain_index, raw_domain in enumerate(raw_domains):
            domain = _parse_domain(raw_domain, f"{label}.domains[{domain_index}]")
            existing_rule = seen_domains.get(domain)
            if existing_rule is not None:
                raise RuleCatalogError(
                    f"Domain '{domain}' is listed in both '{existing_rule}' and '{rule_id}'."
                )
            seen_domains[domain] = rule_id
            domains.append(domain)

        rules.append(
            CategoryRule(
                id=rule_id,
                category=category,
                confidence=confidence,
                domains=tuple(domains),
                description=_optional_description(raw_rule, label),
            )
        )

    return CategoryCatalog(version=version, rules=tuple(rules), source_path=str(catalog_path))
