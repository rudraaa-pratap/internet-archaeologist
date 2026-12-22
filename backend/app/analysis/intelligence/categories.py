"""Curated third-party service category classification (Phase 7 Part 3).

Classifications are **inferred** solely from an observed request hostname matching a
curated domain suffix in the versioned category catalog. They describe contact with a
service commonly associated with a category and never claim that personal data was
transmitted or that a service is safe or unsafe. Unmatched third-party domains are
reported with the ``unknown`` interpretation and an explicit note that the scan does
not establish their purpose.

Only non-first-party hosts from stored ``domains``/``requests`` rows are classified.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from app.analysis.intelligence.catalog import CategoryCatalog, CategoryRule
from app.analysis.intelligence.common import http_url_parts
from app.models import Domain, RequestRecord, Scan

INTERPRETATION_INFERRED = "inferred"
INTERPRETATION_UNKNOWN = "unknown"
UNCLASSIFIED_NOTE = (
    "No category rule matched this observed third-party domain; "
    "the scan does not establish the service's purpose."
)


@dataclass(frozen=True)
class CategoryDomainEvidence:
    hostname: str
    registrable_domain: str
    matched_domain: str
    page_ids: tuple[int, ...]
    request_ids: tuple[int, ...]


@dataclass(frozen=True)
class ThirdPartyCategory:
    category: str
    description: str
    rule_id: str
    rule_version: str
    confidence: str
    interpretation: str
    domains: tuple[CategoryDomainEvidence, ...]
    page_ids: tuple[int, ...]
    request_count: int


@dataclass(frozen=True)
class UnclassifiedThirdPartyDomain:
    hostname: str
    registrable_domain: str
    page_ids: tuple[int, ...]
    request_ids: tuple[int, ...]
    interpretation: str
    note: str


@dataclass(frozen=True)
class ThirdPartyCategoryResult:
    catalog_version: str
    categories: tuple[ThirdPartyCategory, ...]
    unclassified: tuple[UnclassifiedThirdPartyDomain, ...]


@dataclass
class _ContactAccumulator:
    hostname: str
    registrable_domain: str
    page_ids: set[int]
    request_ids: set[int]


def _normalized_host(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip().lower().rstrip(".")


def _matching_domain(hostname: str, rule: CategoryRule) -> str | None:
    matches = [
        domain
        for domain in rule.domains
        if hostname == domain or hostname.endswith(f".{domain}")
    ]
    if not matches:
        return None
    return max(matches, key=len)


def classify_third_party_categories(
    scan: Scan,
    requests: Sequence[RequestRecord],
    domains: Sequence[Domain],
    catalog: CategoryCatalog,
) -> ThirdPartyCategoryResult:
    """Classify observed third-party domains into curated categories with evidence."""
    domain_rows: dict[str, tuple[str, bool]] = {}
    for row in sorted(
        domains,
        key=lambda item: (
            _normalized_host(getattr(item, "hostname", None)),
            getattr(item, "id", None) or 0,
        ),
    ):
        hostname = _normalized_host(getattr(row, "hostname", None))
        if not hostname:
            continue
        registrable = _normalized_host(getattr(row, "registrable_domain", None)) or hostname
        domain_rows[hostname] = (registrable, bool(getattr(row, "is_first_party", False)))

    start_parts = http_url_parts(getattr(scan, "start_url", None))
    start_host = start_parts[0] if start_parts is not None else None
    start_row = domain_rows.get(start_host) if start_host is not None else None
    start_registrable = start_row[0] if start_row is not None else start_host

    contacts: dict[str, _ContactAccumulator] = {}
    for req in sorted(requests, key=lambda item: (item.id is None, item.id or 0)):
        parts = http_url_parts(getattr(req, "url", None))
        if parts is None:
            continue
        hostname, _path = parts
        row = domain_rows.get(hostname)
        if row is not None:
            registrable, is_first_party = row
        else:
            registrable = hostname
            is_first_party = bool(
                start_host is not None
                and (hostname == start_host or hostname == start_registrable)
            )
        if is_first_party:
            continue

        contact = contacts.get(hostname)
        if contact is None:
            contact = _ContactAccumulator(
                hostname=hostname,
                registrable_domain=registrable,
                page_ids=set(),
                request_ids=set(),
            )
            contacts[hostname] = contact
        page_id = getattr(req, "page_id", None)
        if isinstance(page_id, int) and not isinstance(page_id, bool):
            contact.page_ids.add(page_id)
        request_id = getattr(req, "id", None)
        if isinstance(request_id, int) and not isinstance(request_id, bool):
            contact.request_ids.add(request_id)

    category_evidence: dict[str, list[CategoryDomainEvidence]] = {}
    rule_by_category: dict[str, CategoryRule] = {}
    unclassified: list[UnclassifiedThirdPartyDomain] = []

    for hostname in sorted(contacts):
        contact = contacts[hostname]
        matched_rule: CategoryRule | None = None
        matched_domain: str | None = None
        for rule in catalog.rules:
            domain_match = _matching_domain(hostname, rule)
            if domain_match is not None:
                matched_rule = rule
                matched_domain = domain_match
                break

        if matched_rule is None or matched_domain is None:
            unclassified.append(
                UnclassifiedThirdPartyDomain(
                    hostname=hostname,
                    registrable_domain=contact.registrable_domain,
                    page_ids=tuple(sorted(contact.page_ids)),
                    request_ids=tuple(sorted(contact.request_ids)),
                    interpretation=INTERPRETATION_UNKNOWN,
                    note=UNCLASSIFIED_NOTE,
                )
            )
            continue

        rule_by_category[matched_rule.category] = matched_rule
        category_evidence.setdefault(matched_rule.category, []).append(
            CategoryDomainEvidence(
                hostname=hostname,
                registrable_domain=contact.registrable_domain,
                matched_domain=matched_domain,
                page_ids=tuple(sorted(contact.page_ids)),
                request_ids=tuple(sorted(contact.request_ids)),
            )
        )

    categories: list[ThirdPartyCategory] = []
    for category in sorted(category_evidence, key=lambda value: value.casefold()):
        rule = rule_by_category[category]
        domains_evidence = tuple(
            sorted(category_evidence[category], key=lambda item: item.hostname)
        )
        all_page_ids = sorted(
            {page_id for item in domains_evidence for page_id in item.page_ids}
        )
        categories.append(
            ThirdPartyCategory(
                category=rule.category,
                description=rule.description,
                rule_id=rule.id,
                rule_version=catalog.version,
                confidence=rule.confidence,
                interpretation=INTERPRETATION_INFERRED,
                domains=domains_evidence,
                page_ids=tuple(all_page_ids),
                request_count=sum(len(item.request_ids) for item in domains_evidence),
            )
        )

    return ThirdPartyCategoryResult(
        catalog_version=catalog.version,
        categories=tuple(categories),
        unclassified=tuple(sorted(unclassified, key=lambda item: item.hostname)),
    )
