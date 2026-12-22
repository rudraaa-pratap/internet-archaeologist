"""API pattern clustering for observed XHR/fetch requests (Phase 7 Part 2).

Clusters requests by host and a normalized path pattern:
- decimal path segments -> ``{id}``
- UUID path segments -> ``{uuid}``
- long hexadecimal path segments (8+ chars) -> ``{hex}``

Original stored (already redacted) URLs are retained as evidence. Query strings never
participate in clustering. A cluster is a derived grouping, so it is labeled
``inferred``; the original URLs remain the observed evidence.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import re
from typing import Any

from app.analysis.intelligence.common import http_url_parts
from app.models import RequestRecord

API_RESOURCE_TYPES = frozenset({"xhr", "fetch"})
INTERPRETATION_INFERRED = "inferred"
MAX_SAMPLE_URLS = 20

_DIGITS_RE = re.compile(r"^\d+$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]{8,}$")
_MULTI_SLASH_RE = re.compile(r"/{2,}")


@dataclass(frozen=True)
class ApiPatternCluster:
    host: str
    path_pattern: str
    interpretation: str
    request_count: int
    request_ids: tuple[int, ...]
    methods: tuple[str, ...]
    page_ids: tuple[int, ...]
    status_counts: tuple[tuple[int | None, int], ...]
    content_types: tuple[str, ...]
    sample_urls: tuple[str, ...]
    unique_url_count: int
    duration_ms_count: int
    duration_ms_total: float | None
    duration_ms_min: float | None
    duration_ms_max: float | None


@dataclass
class _ClusterAccumulator:
    host: str
    path_pattern: str
    request_count: int = 0
    request_ids: list[int] = field(default_factory=list)
    methods: set[str] = field(default_factory=set)
    page_ids: set[int] = field(default_factory=set)
    status_counts: dict[int | None, int] = field(default_factory=dict)
    content_types: set[str] = field(default_factory=set)
    sample_urls: list[str] = field(default_factory=list)
    unique_urls: set[str] = field(default_factory=set)
    durations: list[float] = field(default_factory=list)


def normalize_api_path(path: str) -> str:
    """Return a deterministic API path pattern with variable segments replaced."""
    if not isinstance(path, str):
        return "/"
    cleaned = path.strip()
    if not cleaned:
        return "/"
    if not cleaned.startswith("/"):
        cleaned = f"/{cleaned}"
    cleaned = _MULTI_SLASH_RE.sub("/", cleaned)
    if len(cleaned) > 1:
        cleaned = cleaned.rstrip("/") or "/"
    if cleaned == "/":
        return "/"

    segments = cleaned.split("/")[1:]
    normalized: list[str] = []
    for segment in segments:
        if _DIGITS_RE.fullmatch(segment):
            normalized.append("{id}")
        elif _UUID_RE.fullmatch(segment):
            normalized.append("{uuid}")
        elif _HEX_RE.fullmatch(segment):
            normalized.append("{hex}")
        else:
            normalized.append(segment)
    return "/" + "/".join(normalized)


def _normalize_content_type(value: Any) -> str | None:
    if isinstance(value, str):
        media_type = value.split(";", 1)[0].strip().lower()
        return media_type or None
    if isinstance(value, (list, tuple)):
        for entry in value:
            normalized = _normalize_content_type(entry)
            if normalized is not None:
                return normalized
    return None


def _request_sort_key(req: Any) -> tuple[bool, int]:
    req_id = getattr(req, "id", None)
    return (not isinstance(req_id, int), req_id if isinstance(req_id, int) else 0)


def _resource_type(req: RequestRecord) -> str:
    value = getattr(req, "resource_type", "")
    return value.strip().lower() if isinstance(value, str) else ""


def cluster_api_requests(
    requests: Sequence[RequestRecord],
    *,
    content_types_by_request: Mapping[int, Any] | None = None,
) -> tuple[ApiPatternCluster, ...]:
    """Group observed XHR/fetch requests by host + normalized path pattern."""
    content_types = content_types_by_request if isinstance(content_types_by_request, Mapping) else {}
    accumulators: dict[tuple[str, str], _ClusterAccumulator] = {}

    for req in sorted(requests, key=_request_sort_key):
        if _resource_type(req) not in API_RESOURCE_TYPES:
            continue
        url = getattr(req, "url", None)
        parts = http_url_parts(url)
        if parts is None:
            continue
        host, path = parts
        pattern = normalize_api_path(path)
        key = (host, pattern)
        accumulator = accumulators.get(key)
        if accumulator is None:
            accumulator = _ClusterAccumulator(host=host, path_pattern=pattern)
            accumulators[key] = accumulator

        accumulator.request_count += 1
        request_id = getattr(req, "id", None)
        if isinstance(request_id, int):
            accumulator.request_ids.append(request_id)
            raw_content_type = content_types.get(request_id)
            normalized_content_type = _normalize_content_type(raw_content_type)
            if normalized_content_type is not None:
                accumulator.content_types.add(normalized_content_type)

        method = getattr(req, "method", "")
        if isinstance(method, str) and method.strip():
            accumulator.methods.add(method.strip().upper())

        page_id = getattr(req, "page_id", None)
        if isinstance(page_id, int):
            accumulator.page_ids.add(page_id)

        status_code = getattr(req, "status_code", None)
        normalized_status = status_code if isinstance(status_code, int) and not isinstance(status_code, bool) else None
        accumulator.status_counts[normalized_status] = (
            accumulator.status_counts.get(normalized_status, 0) + 1
        )

        url_text = str(url)
        if url_text not in accumulator.unique_urls:
            accumulator.unique_urls.add(url_text)
            if len(accumulator.sample_urls) < MAX_SAMPLE_URLS:
                accumulator.sample_urls.append(url_text)

        duration = getattr(req, "duration_ms", None)
        if isinstance(duration, (int, float)) and not isinstance(duration, bool):
            accumulator.durations.append(float(duration))

    clusters: list[ApiPatternCluster] = []
    for key in sorted(accumulators):
        acc = accumulators[key]
        durations = acc.durations
        status_counts = tuple(
            sorted(
                acc.status_counts.items(),
                key=lambda item: (item[0] is None, item[0] if item[0] is not None else 0),
            )
        )
        clusters.append(
            ApiPatternCluster(
                host=acc.host,
                path_pattern=acc.path_pattern,
                interpretation=INTERPRETATION_INFERRED,
                request_count=acc.request_count,
                request_ids=tuple(sorted(acc.request_ids)),
                methods=tuple(sorted(acc.methods)),
                page_ids=tuple(sorted(acc.page_ids)),
                status_counts=status_counts,
                content_types=tuple(sorted(acc.content_types)),
                sample_urls=tuple(acc.sample_urls),
                unique_url_count=len(acc.unique_urls),
                duration_ms_count=len(durations),
                duration_ms_total=sum(durations) if durations else None,
                duration_ms_min=min(durations) if durations else None,
                duration_ms_max=max(durations) if durations else None,
            )
        )
    return tuple(clusters)
