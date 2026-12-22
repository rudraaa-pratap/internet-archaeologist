"""Allowlisted capture helpers for Phase 7 intelligence observations.

Only a small, explicit set of non-sensitive response headers and DOM markers is kept.
The allowlists are intentionally narrow so cookies, authentication headers, arbitrary
response headers, page body text, and unknown DOM attributes are never stored.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

# Keep in sync with the ``response_header`` matchers in the versioned technology
# catalog (plus ``content-type``, used by API pattern clustering).
SAFE_RESPONSE_HEADER_NAMES = frozenset(
    {
        "cf-ray",
        "content-type",
        "server",
        "x-aspnet-version",
        "x-drupal-cache",
        "x-generator",
        "x-powered-by",
        "x-shopify-stage",
        "x-vercel-id",
    }
)
MAX_SAFE_HEADER_VALUES = 4
MAX_SAFE_HEADER_VALUE_LENGTH = 512

# Keep in sync with the ``html_marker`` matchers in the versioned technology
# catalog. Only these named root attributes and browser globals are inspected.
DOM_MARKER_ATTRIBUTES = ("data-reactroot", "ng-version")
DOM_MARKER_GLOBALS = ("React", "Vue", "jQuery", "__NEXT_DATA__", "__NUXT__", "Shopify")
MAX_DOM_MARKER_VALUE_LENGTH = 512
# Literal markers that the database secret scanner treats as leaked credentials.
# Never persist observations containing these even if a scanned site sends them in
# an otherwise allowlisted header or puts them in a DOM marker.
_FORBIDDEN_PERSISTED_LITERALS = ("bearer ", "authorization", "set-cookie")
_META_GENERATOR_KEY = "meta_generator"
_DOM_MARKER_KEYS = frozenset(
    {
        _META_GENERATOR_KEY,
        *(f"html_attr:{name}" for name in DOM_MARKER_ATTRIBUTES),
        *(f"global:{name}" for name in DOM_MARKER_GLOBALS),
    }
)


def _contains_forbidden_literal(value: str) -> bool:
    lowered = value.lower()
    return any(literal in lowered for literal in _FORBIDDEN_PERSISTED_LITERALS)


def _iter_header_values(raw_value: Any) -> tuple[Any, ...]:
    if isinstance(raw_value, (list, tuple)):
        return tuple(raw_value)
    if isinstance(raw_value, set):
        return tuple(sorted(raw_value, key=lambda item: str(item)))
    return (raw_value,)


def extract_safe_response_headers(headers: Any) -> dict[str, list[str]]:
    """Return only allowlisted response headers, normalized and bounded.

    Header names are lowercased and sorted; values are clipped to
    ``MAX_SAFE_HEADER_VALUE_LENGTH`` and at most ``MAX_SAFE_HEADER_VALUES`` distinct
    values are retained per header. Non-string values and sensitive/disallowed
    headers are dropped entirely.
    """
    if not isinstance(headers, Mapping):
        return {}

    collected: dict[str, list[str]] = {}
    for raw_name, raw_value in headers.items():
        if not isinstance(raw_name, str):
            continue
        name = raw_name.strip().lower()
        if name not in SAFE_RESPONSE_HEADER_NAMES:
            continue

        values = collected.setdefault(name, [])
        for raw in _iter_header_values(raw_value):
            if len(values) >= MAX_SAFE_HEADER_VALUES:
                break
            if not isinstance(raw, str):
                continue
            value = raw.strip()[:MAX_SAFE_HEADER_VALUE_LENGTH]
            if not value or value in values or _contains_forbidden_literal(value):
                continue
            values.append(value)
        if not values:
            collected.pop(name, None)

    return {name: collected[name] for name in sorted(collected)}


def sanitize_dom_markers(raw: Any) -> dict[str, str]:
    """Keep only allowlisted DOM marker keys with bounded string values."""
    if not isinstance(raw, Mapping):
        return {}

    markers: dict[str, str] = {}
    for raw_key, raw_value in raw.items():
        if not isinstance(raw_key, str) or raw_key not in _DOM_MARKER_KEYS:
            continue
        if not isinstance(raw_value, str):
            continue
        if raw_key.startswith("global:") and raw_value != "present":
            continue
        value = raw_value[:MAX_DOM_MARKER_VALUE_LENGTH]
        if raw_key == _META_GENERATOR_KEY and not value.strip():
            continue
        if _contains_forbidden_literal(value):
            continue
        markers[raw_key] = value

    return {key: markers[key] for key in sorted(markers)}
