"""Small shared helpers for pure Phase 7 intelligence analysis modules."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

ALLOWED_SCHEMES = ("http", "https")
MAX_OBSERVED_VALUE_LENGTH = 512
MAX_MATCH_VALUE_LENGTH = 2048
MAX_OBSERVATION_VALUES = 64


def http_url_parts(url: Any) -> tuple[str, str] | None:
    """Return ``(lowercase_hostname, path)`` for an http(s) URL, or ``None``."""
    if not isinstance(url, str):
        return None
    stripped = url.strip()
    if not stripped:
        return None
    try:
        parsed = urlsplit(stripped)
    except ValueError:
        return None
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        return None
    hostname = parsed.hostname
    if not hostname:
        return None
    host = hostname.lower().rstrip(".")
    if not host:
        return None
    return host, parsed.path or "/"


def clip_observed_value(value: str, max_length: int = MAX_OBSERVED_VALUE_LENGTH) -> str:
    """Bound an untrusted observation value kept in evidence."""
    if len(value) <= max_length:
        return value
    return value[:max_length]


def match_value(value: str) -> str:
    """Bound a value before applying a rule regex."""
    if len(value) <= MAX_MATCH_VALUE_LENGTH:
        return value
    return value[:MAX_MATCH_VALUE_LENGTH]


def coerce_observation_values(raw: Any) -> tuple[str, ...]:
    """Normalize a stored header/marker value into deterministic strings.

    Accepts strings, booleans, numbers, and flat lists/tuples/sets. Nested
    mappings and unsupported objects are ignored rather than stringified.
    """
    values: list[str] = []

    def _visit(item: Any) -> None:
        if len(values) >= MAX_OBSERVATION_VALUES:
            return
        if item is None:
            return
        if isinstance(item, bool):
            values.append("true" if item else "false")
            return
        if isinstance(item, str):
            values.append(item)
            return
        if isinstance(item, (int, float)):
            values.append(str(item))
            return
        if isinstance(item, (list, tuple)):
            for entry in item:
                _visit(entry)
            return
        if isinstance(item, (set, frozenset)):
            for entry in sorted(item, key=lambda entry: str(entry)):
                _visit(entry)

    _visit(raw)
    return tuple(values)


def normalize_observation_map(
    raw_map: Mapping[int, Mapping[str, Any]] | None,
) -> dict[int, dict[str, tuple[str, ...]]]:
    """Normalize ``{row_id: {field: value}}`` observations without touching the DB."""
    normalized: dict[int, dict[str, tuple[str, ...]]] = {}
    if not isinstance(raw_map, Mapping):
        return normalized
    for row_id, fields in raw_map.items():
        if not isinstance(row_id, int) or isinstance(row_id, bool):
            continue
        if not isinstance(fields, Mapping):
            continue
        field_values: dict[str, tuple[str, ...]] = {}
        for raw_field, raw_value in fields.items():
            if not isinstance(raw_field, str):
                continue
            field = raw_field.strip()
            if not field:
                continue
            values = coerce_observation_values(raw_value)
            if values:
                field_values[field] = values
        if field_values:
            normalized[row_id] = field_values
    return normalized
