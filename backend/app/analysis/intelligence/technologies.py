"""Rule-based technology fingerprint detection (Phase 7 Part 1).

Detections are always **inferred** interpretations of stored observations. Every
detection carries its rule ID, catalog version, confidence, and the exact observed
values/row IDs that triggered each matcher. No network calls, browser execution, or
database access occur here.

Observation conventions supplied by the capture layer (Phase 7b):
- ``headers_by_request[request_id]`` maps safe allowlisted response header names to
  string values (lookup is case-insensitive).
- ``markers_by_page[page_id]`` maps marker keys to values. Recommended keys are
  ``meta_generator`` (meta generator content), ``html_attr:<attribute-name>``, and
  ``global:<global-name>`` with the value ``"present"`` when detected.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from app.analysis.intelligence.catalog import (
    RuleCatalogError,
    TechnologyCatalog,
    TechnologyMatcher,
)
from app.analysis.intelligence.common import (
    clip_observed_value,
    http_url_parts,
    match_value,
    normalize_observation_map,
)
from app.models import Page, RequestRecord

INTERPRETATION_INFERRED = "inferred"
MAX_EVIDENCE_PER_DETECTION = 50


@dataclass(frozen=True)
class TechnologyEvidence:
    kind: str
    page_id: int | None
    request_id: int | None
    field: str | None
    observed_value: str
    matched_pattern: str


@dataclass(frozen=True)
class TechnologyDetection:
    name: str
    category: str
    description: str
    rule_id: str
    rule_version: str
    confidence: str
    interpretation: str
    evidence: tuple[TechnologyEvidence, ...]
    evidence_total: int


def _row_sort_key(row: Any) -> tuple[bool, int]:
    row_id = getattr(row, "id", None)
    return (not isinstance(row_id, int), row_id if isinstance(row_id, int) else 0)


def _evidence_sort_key(item: TechnologyEvidence) -> tuple[Any, ...]:
    return (
        item.kind,
        item.page_id is None,
        item.page_id if item.page_id is not None else 0,
        item.request_id is None,
        item.request_id if item.request_id is not None else 0,
        item.field or "",
        item.observed_value,
        item.matched_pattern,
    )


def _evidence_identity(item: TechnologyEvidence) -> tuple[Any, ...]:
    # Keep one evidence entry per observed fact per rule; the first matching
    # matcher in catalog order supplies matched_pattern.
    return (
        item.kind,
        item.page_id,
        item.request_id,
        item.field,
        item.observed_value,
    )


def _request_resource_type(req: RequestRecord) -> str:
    resource_type = getattr(req, "resource_type", "")
    return resource_type.strip().lower() if isinstance(resource_type, str) else ""


def _collect_matcher_evidence(
    matcher: TechnologyMatcher,
    *,
    pages: Sequence[Page],
    requests: Sequence[RequestRecord],
    headers_by_request: dict[int, dict[str, tuple[str, ...]]],
    markers_by_page: dict[int, dict[str, tuple[str, ...]]],
) -> list[TechnologyEvidence]:
    evidence: list[TechnologyEvidence] = []
    compiled = matcher.regex

    if matcher.kind in {"script_url", "asset_path", "domain"}:
        for req in requests:
            parts = http_url_parts(getattr(req, "url", None))
            if parts is None:
                continue
            host, path = parts
            resource_type = _request_resource_type(req)

            if matcher.kind == "script_url":
                if resource_type != "script":
                    continue
                target = path
            elif matcher.kind == "asset_path":
                if resource_type == "document":
                    continue
                target = path
            else:  # domain
                target = host

            if compiled.search(match_value(target)) is None:
                continue
            evidence.append(
                TechnologyEvidence(
                    kind=matcher.kind,
                    page_id=getattr(req, "page_id", None),
                    request_id=getattr(req, "id", None),
                    field=None,
                    observed_value=clip_observed_value(target),
                    matched_pattern=matcher.pattern,
                )
            )
        return evidence

    if matcher.kind == "response_header":
        if matcher.header is None:
            raise RuleCatalogError(
                f"Response header matcher is missing a header name: {matcher.pattern!r}."
            )
        for req in requests:
            request_id = getattr(req, "id", None)
            if not isinstance(request_id, int):
                continue
            fields = headers_by_request.get(request_id)
            if not fields:
                continue
            values = fields.get(matcher.header)
            if not values:
                continue
            for value in values:
                if compiled.search(match_value(value)) is None:
                    continue
                evidence.append(
                    TechnologyEvidence(
                        kind="response_header",
                        page_id=getattr(req, "page_id", None),
                        request_id=request_id,
                        field=matcher.header,
                        observed_value=clip_observed_value(value),
                        matched_pattern=matcher.pattern,
                    )
                )
        return evidence

    if matcher.kind == "html_marker":
        if matcher.key is None:
            raise RuleCatalogError(
                f"HTML marker matcher is missing a marker key: {matcher.pattern!r}."
            )
        for page in pages:
            page_id = getattr(page, "id", None)
            if not isinstance(page_id, int):
                continue
            fields = markers_by_page.get(page_id)
            if not fields:
                continue
            values = fields.get(matcher.key)
            if not values:
                continue
            for value in values:
                if compiled.search(match_value(value)) is None:
                    continue
                evidence.append(
                    TechnologyEvidence(
                        kind="html_marker",
                        page_id=page_id,
                        request_id=None,
                        field=matcher.key,
                        observed_value=clip_observed_value(value),
                        matched_pattern=matcher.pattern,
                    )
                )
        return evidence

    raise RuleCatalogError(f"Unsupported technology matcher kind '{matcher.kind}'.")


def detect_technologies(
    pages: Sequence[Page],
    requests: Sequence[RequestRecord],
    catalog: TechnologyCatalog,
    *,
    headers_by_request: Mapping[int, Mapping[str, Any]] | None = None,
    markers_by_page: Mapping[int, Mapping[str, Any]] | None = None,
    max_evidence_per_detection: int = MAX_EVIDENCE_PER_DETECTION,
) -> tuple[TechnologyDetection, ...]:
    """Detect technologies from stored observations using a validated catalog.

    ``headers_by_request`` maps request IDs to safe allowlisted response header
    values and ``markers_by_page`` maps page IDs to safe DOM marker values. Both are
    optional so older scans without captured metadata can still match URL/domain rules.
    """
    if max_evidence_per_detection < 1:
        raise ValueError("max_evidence_per_detection must be at least 1.")

    sorted_pages = tuple(sorted(pages, key=_row_sort_key))
    sorted_requests = tuple(sorted(requests, key=_row_sort_key))
    normalized_headers = normalize_observation_map(headers_by_request)
    normalized_markers = normalize_observation_map(markers_by_page)
    header_fields = {
        request_id: {field.lower(): values for field, values in fields.items()}
        for request_id, fields in normalized_headers.items()
    }

    detections: list[TechnologyDetection] = []
    for rule in catalog.rules:
        unique_evidence: dict[tuple[Any, ...], TechnologyEvidence] = {}
        for matcher in rule.matchers:
            for item in _collect_matcher_evidence(
                matcher,
                pages=sorted_pages,
                requests=sorted_requests,
                headers_by_request=header_fields,
                markers_by_page=normalized_markers,
            ):
                unique_evidence.setdefault(_evidence_identity(item), item)

        if not unique_evidence:
            continue
        ordered = tuple(sorted(unique_evidence.values(), key=_evidence_sort_key))
        detections.append(
            TechnologyDetection(
                name=rule.name,
                category=rule.category,
                description=rule.description,
                rule_id=rule.id,
                rule_version=catalog.version,
                confidence=rule.confidence,
                interpretation=INTERPRETATION_INFERRED,
                evidence=ordered[:max_evidence_per_detection],
                evidence_total=len(ordered),
            )
        )

    detections.sort(key=lambda detection: (detection.name.casefold(), detection.rule_id))
    return tuple(detections)
