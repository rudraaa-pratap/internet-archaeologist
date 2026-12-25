"""Pydantic request/response schemas and server-side limit clamping."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt

from app.config import (
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_PAGES,
    DEFAULT_PAGE_TIMEOUT_MS,
    DEFAULT_SETTLE_TIME_MS,
    MAX_DEPTH_CAP,
    MAX_PAGES_CAP,
    MIN_DEPTH,
    MIN_PAGE_TIMEOUT_MS,
    MIN_PAGES,
    MIN_SETTLE_TIME_MS,
    PAGE_TIMEOUT_MS_CAP,
    SETTLE_TIME_MS_CAP,
)


class ScanRequest(BaseModel):
    """Input payload for POST /api/scans."""

    model_config = ConfigDict(extra="forbid")

    url: str = Field(..., min_length=1)
    max_pages: StrictInt = DEFAULT_MAX_PAGES
    max_depth: StrictInt = DEFAULT_MAX_DEPTH
    same_origin_only: StrictBool = True
    page_timeout_ms: StrictInt = DEFAULT_PAGE_TIMEOUT_MS
    settle_time_ms: StrictInt = DEFAULT_SETTLE_TIME_MS


def _clamp_field(name: str, value: int, minimum: int, cap: int, warnings: list[str]) -> int:
    if value < minimum:
        warnings.append(f"{name} clamped from {value} to {minimum} (minimum {minimum})")
        return minimum
    if value > cap:
        warnings.append(f"{name} clamped from {value} to {cap} (server cap {cap})")
        return cap
    return value


def clamp_scan_config(req: ScanRequest) -> tuple[dict[str, Any], list[str]]:
    """Clamp numeric scan limits to hard server-side bounds and emit warnings."""
    warnings: list[str] = []
    config = {
        "max_pages": _clamp_field("max_pages", req.max_pages, MIN_PAGES, MAX_PAGES_CAP, warnings),
        "max_depth": _clamp_field("max_depth", req.max_depth, MIN_DEPTH, MAX_DEPTH_CAP, warnings),
        "same_origin_only": bool(req.same_origin_only),
        "page_timeout_ms": _clamp_field(
            "page_timeout_ms",
            req.page_timeout_ms,
            MIN_PAGE_TIMEOUT_MS,
            PAGE_TIMEOUT_MS_CAP,
            warnings,
        ),
        "settle_time_ms": _clamp_field(
            "settle_time_ms",
            req.settle_time_ms,
            MIN_SETTLE_TIME_MS,
            SETTLE_TIME_MS_CAP,
            warnings,
        ),
    }
    return config, warnings


class ErrorDetail(BaseModel):
    code: str
    message: str


class ErrorResponse(BaseModel):
    error: ErrorDetail


class ScanConfigOut(BaseModel):
    max_pages: int
    max_depth: int
    same_origin_only: bool
    page_timeout_ms: int
    settle_time_ms: int


class ScanCreateResponse(BaseModel):
    scan_id: str
    status: str
    start_url: str
    config: ScanConfigOut
    warnings: list[str]


class ScanCountersOut(BaseModel):
    pages_visited: int
    requests_captured: int
    domains: int
    blocked_requests: int
    failed_requests: int


class ScanStatusResponse(BaseModel):
    scan_id: str
    start_url: str
    status: str
    started_at: datetime | None
    finished_at: datetime | None
    elapsed_ms: float | None
    counters: ScanCountersOut
    config: ScanConfigOut
    warnings: list[str]
    cancel_requested: bool
    error: str | None


class ScanHistoryItemOut(BaseModel):
    scan_id: str
    start_url: str
    status: str
    started_at: datetime | None
    finished_at: datetime | None
    elapsed_ms: float | None
    error: str | None
    warnings_count: int
    config: dict[str, Any]
    counters: ScanCountersOut
    environment: dict[str, Any] | None


class ScanHistoryResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[ScanHistoryItemOut]


class ScanCancelResponse(BaseModel):
    scan_id: str
    status: str
    cancel_requested: bool


class ScanDeleteResponse(BaseModel):
    scan_id: str
    deleted: bool


class PageOut(BaseModel):
    id: int
    url: str
    norm_key: str
    title: str | None
    depth: int
    status: str
    visited_at: datetime | None
    links_json: list[str]


class ScanPagesResponse(BaseModel):
    scan_id: str
    total: int
    limit: int
    offset: int
    items: list[PageOut]


class RequestOut(BaseModel):
    id: int
    page_id: int
    url: str
    method: str
    resource_type: str
    status_code: int | None
    started_ms: float | None
    duration_ms: float | None
    size_bytes: int | None
    failed: bool
    failure_text: str | None
    blocked: bool
    redirected_from_id: int | None
    page_url: str
    page_title: str | None


class ScanRequestsResponse(BaseModel):
    scan_id: str
    total: int
    limit: int
    offset: int
    items: list[RequestOut]


class GraphNodeOut(BaseModel):
    id: int
    node_type: str
    stable_key: str
    label: str
    metadata: dict[str, Any]


class GraphEdgeOut(BaseModel):
    id: int
    source_id: int
    target_id: int
    relation: str
    request_id: int | None
    evidence_page_id: int | None
    metadata: dict[str, Any]


class ScanGraphResponse(BaseModel):
    scan_id: str
    status: str
    view: str
    domain: str | None
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]


class DomainOut(BaseModel):
    id: int
    hostname: str
    registrable_domain: str
    is_first_party: bool


class ExportScanMetaOut(BaseModel):
    id: str
    start_url: str
    status: str
    started_at: datetime | None
    finished_at: datetime | None
    elapsed_ms: float | None
    error: str | None
    cancel_requested: bool
    warnings: list[str]


class ExportGraphOut(BaseModel):
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]


class TechnologyEvidenceOut(BaseModel):
    kind: str
    page_id: int | None
    request_id: int | None
    field: str | None
    observed_value: str
    matched_pattern: str


class TechnologyDetectionOut(BaseModel):
    rule_id: str
    rule_version: str
    name: str
    category: str
    description: str
    confidence: str
    interpretation: str
    evidence_total: int
    evidence: list[TechnologyEvidenceOut]


class ApiStatusCountOut(BaseModel):
    status_code: int | None
    count: int


class ApiPatternClusterOut(BaseModel):
    host: str
    path_pattern: str
    interpretation: str
    request_count: int
    request_ids: list[int]
    methods: list[str]
    page_ids: list[int]
    status_counts: list[ApiStatusCountOut]
    content_types: list[str]
    sample_urls: list[str]
    unique_url_count: int
    duration_ms_count: int
    duration_ms_total: float | None
    duration_ms_min: float | None
    duration_ms_max: float | None


class CategoryDomainEvidenceOut(BaseModel):
    hostname: str
    registrable_domain: str
    matched_domain: str
    page_ids: list[int]
    request_ids: list[int]


class ThirdPartyCategoryOut(BaseModel):
    category: str
    description: str
    rule_id: str
    rule_version: str
    confidence: str
    interpretation: str
    domains: list[CategoryDomainEvidenceOut]
    page_ids: list[int]
    request_count: int


class UnclassifiedThirdPartyDomainOut(BaseModel):
    hostname: str
    registrable_domain: str
    page_ids: list[int]
    request_ids: list[int]
    interpretation: str
    note: str


class ExportIntelligenceOut(BaseModel):
    technology_catalog_versions: list[str]
    category_catalog_version: str
    technologies: list[TechnologyDetectionOut]
    api_patterns: list[ApiPatternClusterOut]
    categories: list[ThirdPartyCategoryOut]
    unclassified: list[UnclassifiedThirdPartyDomainOut]


class ScanIntelligenceResponse(ExportIntelligenceOut):
    scan_id: str
    status: str


class PerformanceMetricDefinitionOut(BaseModel):
    key: str
    label: str
    unit: str
    available: bool
    description: str


class PerformanceThresholdsOut(BaseModel):
    slowest_limit: int
    long_redirect_min_hops: int
    large_asset_bytes: int
    high_request_count_per_page: int


class PerformanceRequestEvidenceOut(BaseModel):
    request_id: int
    page_id: int
    url: str
    method: str
    resource_type: str
    status_code: int | None
    started_ms: float | None
    duration_ms: float | None
    size_bytes: int | None
    failed: bool
    blocked: bool
    failure_text: str | None


class PerformanceFailureOut(PerformanceRequestEvidenceOut):
    category: str


class PerformanceRedirectChainOut(BaseModel):
    request_ids: list[int]
    redirect_hops: int
    urls: list[str]
    status_codes: list[int | None]
    page_id: int
    start_request_id: int
    final_request_id: int


class PerformanceHighRequestCountOut(BaseModel):
    page_id: int
    url: str
    title: str | None
    status: str
    request_count: int


class PerformanceFindingsOut(BaseModel):
    slowest_requests: list[PerformanceRequestEvidenceOut]
    failures: list[PerformanceFailureOut]
    long_redirect_chains: list[PerformanceRedirectChainOut]
    large_assets: list[PerformanceRequestEvidenceOut]
    high_request_counts: list[PerformanceHighRequestCountOut]


class PagePerformanceSummaryOut(BaseModel):
    page_id: int
    url: str
    title: str | None
    depth: int
    status: str
    request_count: int
    failed_count: int
    blocked_count: int
    unfinished_count: int
    http_error_count: int
    total_size_bytes: int
    max_duration_ms: float | None
    slowest_request_id: int | None
    largest_request_id: int | None


class ExportPerformanceOut(BaseModel):
    metric_definitions: list[PerformanceMetricDefinitionOut]
    thresholds: PerformanceThresholdsOut
    pages: list[PagePerformanceSummaryOut]
    findings: PerformanceFindingsOut


class ScanPerformanceResponse(ExportPerformanceOut):
    scan_id: str
    status: str
    available: bool


class PageWaterfallResponse(BaseModel):
    scan_id: str
    status: str
    page: PageOut
    timeline_end_ms: float | None
    requests: list[RequestOut]


class ScanExportResponse(BaseModel):
    scan: ExportScanMetaOut
    config: dict[str, Any]
    environment: dict[str, Any] | None
    limitations: str
    pages: list[PageOut]
    requests: list[RequestOut]
    domains: list[DomainOut]
    graph: ExportGraphOut
    intelligence: ExportIntelligenceOut
    performance: ExportPerformanceOut


class StatusMixHttpCountOut(BaseModel):
    status_code: int
    count: int


class StatusMixOut(BaseModel):
    http_status_counts: list[StatusMixHttpCountOut]
    blocked: int
    failed: int
    unfinished: int
    unknown: int


class PageAttributesOut(BaseModel):
    stable_key: str
    url: str
    title: str | None
    depth: int
    status: str
    request_count: int
    status_mix: StatusMixOut
    resource_count: int
    resource_types: list[str]


class DomainAttributesOut(BaseModel):
    stable_key: str
    registrable_domain: str
    hostnames: list[str]
    is_first_party: bool
    request_count: int
    status_mix: StatusMixOut


class ResourceAttributesOut(BaseModel):
    stable_key: str
    norm_key: str
    hostname: str
    registrable_domain: str
    is_first_party: bool
    resource_types: list[str]
    methods: list[str]
    request_count: int
    status_mix: StatusMixOut


class AttributeChangeOut(BaseModel):
    attribute: str
    base: Any
    candidate: Any
    delta: int | None = None


class ComparabilityWarningOut(BaseModel):
    code: str
    field: str
    message: str


class RetainedPageOut(BaseModel):
    base: PageAttributesOut
    candidate: PageAttributesOut
    changes: list[AttributeChangeOut]


class RetainedDomainOut(BaseModel):
    base: DomainAttributesOut
    candidate: DomainAttributesOut
    changes: list[AttributeChangeOut]


class RetainedResourceOut(BaseModel):
    base: ResourceAttributesOut
    candidate: ResourceAttributesOut
    changes: list[AttributeChangeOut]


class PageComparisonSectionOut(BaseModel):
    added: list[PageAttributesOut]
    removed: list[PageAttributesOut]
    retained: list[RetainedPageOut]


class DomainComparisonSectionOut(BaseModel):
    added: list[DomainAttributesOut]
    removed: list[DomainAttributesOut]
    retained: list[RetainedDomainOut]


class ResourceComparisonSectionOut(BaseModel):
    added: list[ResourceAttributesOut]
    removed: list[ResourceAttributesOut]
    retained: list[RetainedResourceOut]


class EntityDiffCountsOut(BaseModel):
    added: int
    removed: int
    retained: int
    changed: int


class ComparisonSummaryOut(BaseModel):
    pages: EntityDiffCountsOut
    domains: EntityDiffCountsOut
    resources: EntityDiffCountsOut


class ScanComparisonResponse(BaseModel):
    base_scan_id: str
    candidate_scan_id: str
    comparable: bool
    warnings: list[ComparabilityWarningOut]
    summary: ComparisonSummaryOut
    pages: PageComparisonSectionOut
    domains: DomainComparisonSectionOut
    resources: ResourceComparisonSectionOut
    limitations: str


class BlastRadiusEvidenceOut(BaseModel):
    edge_ids: list[int]
    request_ids: list[int]


class BlastRadiusPageOut(BaseModel):
    node_id: int
    stable_key: str
    url: str
    title: str | None
    depth: int | None
    page_status: str | None
    reasons: list[str]
    request_count: int
    status_mix: StatusMixOut
    evidence: BlastRadiusEvidenceOut


class BlastRadiusResourceOut(BaseModel):
    node_id: int
    stable_key: str
    url: str
    norm_key: str
    hostname: str
    resource_types: list[str]
    is_first_party: bool
    request_count: int
    status_mix: StatusMixOut
    requesting_page_node_ids: list[int]
    evidence: BlastRadiusEvidenceOut


class BlastRadiusSummaryOut(BaseModel):
    pages: int
    resources: int
    requests: int
    blocked_requests: int
    failed_requests: int


class ScanBlastRadiusResponse(BaseModel):
    scan_id: str
    status: str
    domain: str
    hostnames: list[str]
    is_first_party: bool
    estimate: bool
    basis: str
    summary: BlastRadiusSummaryOut
    pages: list[BlastRadiusPageOut]
    resources: list[BlastRadiusResourceOut]
    limitations: str


class BlastRadiusReplayPageOut(BaseModel):
    stable_key: str
    url: str
    baseline_status: str
    baseline_title: str | None
    replay_outcome: str
    replay_status_code: int | None
    replay_title: str | None
    navigation_error: str | None
    baseline_markers: dict[str, str]
    replay_markers: dict[str, str]
    markers_compared: bool
    baseline_resource_count: int
    replay_request_count: int


class BlastRadiusReplayErrorOut(BaseModel):
    page_stable_key: str
    page_url: str
    source: str
    kind: str
    url: str
    resource_type: str | None
    status_code: int | None
    failure_text: str | None
    baseline_had_error: bool
    new_in_replay: bool


class BlastRadiusReplayMissingResourceOut(BaseModel):
    page_stable_key: str
    page_url: str
    stable_key: str
    url: str
    norm_key: str
    hostname: str
    resource_types: list[str]
    is_blocked_domain: bool
    baseline_request_count: int
    reason: str
    replay_status_code: int | None
    replay_failure_text: str | None


class BlastRadiusReplayMarkerChangeOut(BaseModel):
    page_stable_key: str
    page_url: str
    key: str
    baseline: str | None
    replay: str | None


class BlastRadiusReplaySummaryOut(BaseModel):
    baseline_pages: int
    replayed_pages: int
    skipped_pages: int
    navigation_errors: int
    missing_resources: int
    new_errors: int
    dom_marker_changes: int
    replay_requests: int
    replay_blocked_requests: int
    replay_failed_requests: int


class ScanBlastRadiusReplayResponse(BaseModel):
    scan_id: str
    status: str
    domain: str
    hostnames: list[str]
    is_first_party: bool
    basis: str
    summary: BlastRadiusReplaySummaryOut
    pages: list[BlastRadiusReplayPageOut]
    errors: list[BlastRadiusReplayErrorOut]
    missing_resources: list[BlastRadiusReplayMissingResourceOut]
    dom_marker_changes: list[BlastRadiusReplayMarkerChangeOut]
    warnings: list[str]
    limitations: str
