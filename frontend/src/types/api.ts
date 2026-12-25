/**
 * Hand-written request/response types for the API routes used by the frontend.
 *
 * Sources:
 * - backend/app/schemas.py
 * - Error status/code behavior and clamping warnings:
 *   backend/app/api/scans.py, backend/app/main.py, backend/app/scanner/url_policy.py
 *
 * The OpenAPI document advertises 422 validation responses, but the running
 * backend converts validation failures to HTTP 400 with the ErrorResponse shape.
 */

export type ScanStatus = 'queued' | 'running' | 'completed' | 'cancelled' | 'failed';

export interface ErrorDetail {
  code: string;
  message: string;
}

export interface ErrorResponse {
  error: ErrorDetail;
}

/** Mirror of backend ScanRequest (`POST /api/scans`). */
export interface ScanRequest {
  url: string;
  max_pages?: number;
  max_depth?: number;
  same_origin_only?: boolean;
  page_timeout_ms?: number;
  settle_time_ms?: number;
}

/** Mirror of backend ScanConfigOut. */
export interface ScanConfig {
  max_pages: number;
  max_depth: number;
  same_origin_only: boolean;
  page_timeout_ms: number;
  settle_time_ms: number;
}

/** Mirror of backend ScanCreateResponse (`201` from `POST /api/scans`). */
export interface ScanCreateResponse {
  scan_id: string;
  status: ScanStatus;
  start_url: string;
  config: ScanConfig;
  warnings: string[];
}

/** Mirror of backend ScanCountersOut. */
export interface ScanCounters {
  pages_visited: number;
  requests_captured: number;
  domains: number;
  blocked_requests: number;
  failed_requests: number;
}

/** Mirror of backend ScanStatusResponse (`GET /api/scans/{scan_id}`). */
export interface ScanStatusResponse {
  scan_id: string;
  start_url: string;
  status: ScanStatus;
  started_at: string | null;
  finished_at: string | null;
  elapsed_ms: number | null;
  counters: ScanCounters;
  config: ScanConfig;
  warnings: string[];
  cancel_requested: boolean;
  error: string | null;
}

/** Mirror of backend ScanCancelResponse (`POST /api/scans/{scan_id}/cancel`). */
export interface ScanCancelResponse {
  scan_id: string;
  status: ScanStatus;
  cancel_requested: boolean;
}

/** Mirror of backend ScanDeleteResponse (`DELETE /api/scans/{scan_id}`). */
export interface ScanDeleteResponse {
  scan_id: string;
  deleted: boolean;
}

export type GraphView = 'overview' | 'expanded';

export type GraphNodeType = 'page' | 'domain' | 'resource';

export type GraphEdgeRelation =
  | 'PAGE_LINKS_TO'
  | 'DOMAIN_USED_BY_PAGE'
  | 'PAGE_REQUESTED'
  | 'RESOURCE_HOSTED_ON';

/** Known metadata fields emitted by backend/app/analysis/graph_builder.py. */
export interface GraphNodeMetadata {
  url?: string;
  norm_key?: string;
  depth?: number;
  status?: string;
  hostnames?: string[];
  is_first_party?: boolean;
  resource_types?: string[];
  hostname?: string;
  registrable_domain?: string;
  [key: string]: unknown;
}

/** Known metadata fields emitted on graph edges. */
export interface GraphEdgeMetadata {
  count?: number;
  [key: string]: unknown;
}

/** Mirror of backend GraphNodeOut. */
export interface GraphNode {
  id: number;
  node_type: GraphNodeType;
  stable_key: string;
  label: string;
  metadata: GraphNodeMetadata;
}

/** Mirror of backend GraphEdgeOut. */
export interface GraphEdge {
  id: number;
  source_id: number;
  target_id: number;
  relation: GraphEdgeRelation;
  request_id: number | null;
  evidence_page_id: number | null;
  metadata: GraphEdgeMetadata;
}

/** Mirror of backend ScanGraphResponse (`GET /api/scans/{scan_id}/graph`). */
export interface ScanGraphResponse {
  scan_id: string;
  status: ScanStatus;
  view: GraphView;
  domain: string | null;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

/** One typed event inside an SSE scan batch (Phase 8c/8d). */
export interface ScanStatusStreamEvent {
  type: 'scan_status';
  data: ScanStatusResponse;
}

export interface ScanGraphStreamEvent {
  type: 'graph';
  data: ScanGraphResponse;
}

export type ScanStreamEvent = ScanStatusStreamEvent | ScanGraphStreamEvent;

/** Mirror of backend SSE batch payload (`GET /api/scans/{scan_id}/events`). */
export interface ScanEventBatch {
  scan_id: string;
  seq: number;
  events: ScanStreamEvent[];
}

/** Mirror of backend RequestOut. */
export interface CapturedRequest {
  id: number;
  page_id: number;
  url: string;
  method: string;
  resource_type: string;
  status_code: number | null;
  started_ms: number | null;
  duration_ms: number | null;
  size_bytes: number | null;
  failed: boolean;
  failure_text: string | null;
  blocked: boolean;
  redirected_from_id: number | null;
  page_url: string;
  page_title: string | null;
}

/** Mirror of backend ScanRequestsResponse (`GET /api/scans/{scan_id}/requests`). */
export interface ScanRequestsResponse {
  scan_id: string;
  total: number;
  limit: number;
  offset: number;
  items: CapturedRequest[];
}

/** Mirror of backend PageOut. */
export interface ScanPage {
  id: number;
  url: string;
  norm_key: string;
  title: string | null;
  depth: number;
  status: string;
  visited_at: string | null;
  links_json: string[];
}

/** Mirror of backend ScanPagesResponse (`GET /api/scans/{scan_id}/pages`). */
export interface ScanPagesResponse {
  scan_id: string;
  total: number;
  limit: number;
  offset: number;
  items: ScanPage[];
}

/** Mirror of backend DomainOut. */
export interface ExportDomain {
  id: number;
  hostname: string;
  registrable_domain: string;
  is_first_party: boolean;
}

/** Mirror of backend ExportGraphOut. */
export interface ExportGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

/** Mirror of backend ExportScanMetaOut. */
export interface ExportScanMeta {
  id: string;
  start_url: string;
  status: ScanStatus;
  started_at: string | null;
  finished_at: string | null;
  elapsed_ms: number | null;
  error: string | null;
  cancel_requested: boolean;
  warnings: string[];
}

/** Mirror of backend TechnologyEvidenceOut. */
export interface TechnologyEvidence {
  kind: string;
  page_id: number | null;
  request_id: number | null;
  field: string | null;
  observed_value: string;
  matched_pattern: string;
}

/** Mirror of backend TechnologyDetectionOut. */
export interface TechnologyDetection {
  rule_id: string;
  rule_version: string;
  name: string;
  category: string;
  description: string;
  confidence: string;
  interpretation: string;
  evidence_total: number;
  evidence: TechnologyEvidence[];
}

/** Mirror of backend ApiStatusCountOut. */
export interface ApiStatusCount {
  status_code: number | null;
  count: number;
}

/** Mirror of backend ApiPatternClusterOut. */
export interface ApiPatternCluster {
  host: string;
  path_pattern: string;
  interpretation: string;
  request_count: number;
  request_ids: number[];
  methods: string[];
  page_ids: number[];
  status_counts: ApiStatusCount[];
  content_types: string[];
  sample_urls: string[];
  unique_url_count: number;
  duration_ms_count: number;
  duration_ms_total: number | null;
  duration_ms_min: number | null;
  duration_ms_max: number | null;
}

/** Mirror of backend CategoryDomainEvidenceOut. */
export interface CategoryDomainEvidence {
  hostname: string;
  registrable_domain: string;
  matched_domain: string;
  page_ids: number[];
  request_ids: number[];
}

/** Mirror of backend ThirdPartyCategoryOut. */
export interface ThirdPartyCategory {
  category: string;
  description: string;
  rule_id: string;
  rule_version: string;
  confidence: string;
  interpretation: string;
  domains: CategoryDomainEvidence[];
  page_ids: number[];
  request_count: number;
}

/** Mirror of backend UnclassifiedThirdPartyDomainOut. */
export interface UnclassifiedThirdPartyDomain {
  hostname: string;
  registrable_domain: string;
  page_ids: number[];
  request_ids: number[];
  interpretation: string;
  note: string;
}

/** Mirror of backend ExportIntelligenceOut. */
export interface ExportIntelligence {
  technology_catalog_versions: string[];
  category_catalog_version: string;
  technologies: TechnologyDetection[];
  api_patterns: ApiPatternCluster[];
  categories: ThirdPartyCategory[];
  unclassified: UnclassifiedThirdPartyDomain[];
}

/** Mirror of backend ScanIntelligenceResponse (`GET /api/scans/{scan_id}/intelligence`). */
export interface ScanIntelligenceResponse extends ExportIntelligence {
  scan_id: string;
  status: ScanStatus;
}

export interface PerformanceMetricDefinition {
  key: string;
  label: string;
  unit: string;
  available: boolean;
  description: string;
}

export interface PerformanceThresholds {
  slowest_limit: number;
  long_redirect_min_hops: number;
  large_asset_bytes: number;
  high_request_count_per_page: number;
}

export interface PerformanceRequestEvidence {
  request_id: number;
  page_id: number;
  url: string;
  method: string;
  resource_type: string;
  status_code: number | null;
  started_ms: number | null;
  duration_ms: number | null;
  size_bytes: number | null;
  failed: boolean;
  blocked: boolean;
  failure_text: string | null;
}

export interface PerformanceFailure extends PerformanceRequestEvidence {
  category: string;
}

export interface PerformanceRedirectChain {
  request_ids: number[];
  redirect_hops: number;
  urls: string[];
  status_codes: Array<number | null>;
  page_id: number;
  start_request_id: number;
  final_request_id: number;
}

export interface PerformanceHighRequestCount {
  page_id: number;
  url: string;
  title: string | null;
  status: string;
  request_count: number;
}

export interface PerformanceFindings {
  slowest_requests: PerformanceRequestEvidence[];
  failures: PerformanceFailure[];
  long_redirect_chains: PerformanceRedirectChain[];
  large_assets: PerformanceRequestEvidence[];
  high_request_counts: PerformanceHighRequestCount[];
}

export interface PagePerformanceSummary {
  page_id: number;
  url: string;
  title: string | null;
  depth: number;
  status: string;
  request_count: number;
  failed_count: number;
  blocked_count: number;
  unfinished_count: number;
  http_error_count: number;
  total_size_bytes: number;
  max_duration_ms: number | null;
  slowest_request_id: number | null;
  largest_request_id: number | null;
}

export interface ExportPerformance {
  metric_definitions: PerformanceMetricDefinition[];
  thresholds: PerformanceThresholds;
  pages: PagePerformanceSummary[];
  findings: PerformanceFindings;
}

/** Mirror of backend ScanPerformanceResponse (`GET /api/scans/{scan_id}/performance`). */
export interface ScanPerformanceResponse extends ExportPerformance {
  scan_id: string;
  status: ScanStatus;
  available: boolean;
}

/** Mirror of backend PageWaterfallResponse (`GET /api/scans/{scan_id}/pages/{page_id}/waterfall`). */
export interface PageWaterfallResponse {
  scan_id: string;
  status: ScanStatus;
  page: ScanPage;
  timeline_end_ms: number | null;
  requests: CapturedRequest[];
}

/** Mirror of backend ScanExportResponse (`GET /api/scans/{scan_id}/export`). */
export interface ScanExportResponse {
  scan: ExportScanMeta;
  config: Record<string, unknown>;
  environment: Record<string, unknown> | null;
  limitations: string;
  pages: ScanPage[];
  requests: CapturedRequest[];
  domains: ExportDomain[];
  graph: ExportGraph;
  intelligence: ExportIntelligence;
  performance: ExportPerformance;
}

/** Mirror of backend ScanHistoryItemOut (`GET /api/scans`). */
export interface ScanHistoryItem {
  scan_id: string;
  start_url: string;
  status: ScanStatus;
  started_at: string | null;
  finished_at: string | null;
  elapsed_ms: number | null;
  error: string | null;
  warnings_count: number;
  config: Record<string, unknown>;
  counters: ScanCounters;
  environment: Record<string, unknown> | null;
}

/** Mirror of backend ScanHistoryResponse (`GET /api/scans`). */
export interface ScanHistoryResponse {
  total: number;
  limit: number;
  offset: number;
  items: ScanHistoryItem[];
}

export interface StatusMixHttpCount {
  status_code: number;
  count: number;
}

export interface StatusMix {
  http_status_counts: StatusMixHttpCount[];
  blocked: number;
  failed: number;
  unfinished: number;
  unknown: number;
}

export interface PageAttributes {
  stable_key: string;
  url: string;
  title: string | null;
  depth: number;
  status: string;
  request_count: number;
  status_mix: StatusMix;
  resource_count: number;
  resource_types: string[];
}

export interface DomainAttributes {
  stable_key: string;
  registrable_domain: string;
  hostnames: string[];
  is_first_party: boolean;
  request_count: number;
  status_mix: StatusMix;
}

export interface ResourceAttributes {
  stable_key: string;
  norm_key: string;
  hostname: string;
  registrable_domain: string;
  is_first_party: boolean;
  resource_types: string[];
  methods: string[];
  request_count: number;
  status_mix: StatusMix;
}

export interface AttributeChange {
  attribute: string;
  base: unknown;
  candidate: unknown;
  delta: number | null;
}

export interface ComparabilityWarning {
  code: string;
  field: string;
  message: string;
}

export interface RetainedEntity<T> {
  base: T;
  candidate: T;
  changes: AttributeChange[];
}

export interface ComparisonSection<T> {
  added: T[];
  removed: T[];
  retained: Array<RetainedEntity<T>>;
}

export interface EntityDiffCounts {
  added: number;
  removed: number;
  retained: number;
  changed: number;
}

export interface ComparisonSummary {
  pages: EntityDiffCounts;
  domains: EntityDiffCounts;
  resources: EntityDiffCounts;
}

/** Mirror of backend ScanComparisonResponse (`GET /api/scans/{scan_id}/compare`). */
export interface ScanComparisonResponse {
  base_scan_id: string;
  candidate_scan_id: string;
  comparable: boolean;
  warnings: ComparabilityWarning[];
  summary: ComparisonSummary;
  pages: ComparisonSection<PageAttributes>;
  domains: ComparisonSection<DomainAttributes>;
  resources: ComparisonSection<ResourceAttributes>;
  limitations: string;
}

/** Mirror of backend BlastRadiusEvidenceOut. */
export interface BlastRadiusEvidence {
  edge_ids: number[];
  request_ids: number[];
}

/** Mirror of backend BlastRadiusPageOut. */
export interface BlastRadiusPage {
  node_id: number;
  stable_key: string;
  url: string;
  title: string | null;
  depth: number | null;
  page_status: string | null;
  reasons: string[];
  request_count: number;
  status_mix: StatusMix;
  evidence: BlastRadiusEvidence;
}

/** Mirror of backend BlastRadiusResourceOut. */
export interface BlastRadiusResource {
  node_id: number;
  stable_key: string;
  url: string;
  norm_key: string;
  hostname: string;
  resource_types: string[];
  is_first_party: boolean;
  request_count: number;
  status_mix: StatusMix;
  requesting_page_node_ids: number[];
  evidence: BlastRadiusEvidence;
}

/** Mirror of backend BlastRadiusSummaryOut. */
export interface BlastRadiusSummary {
  pages: number;
  resources: number;
  requests: number;
  blocked_requests: number;
  failed_requests: number;
}

/** Mirror of backend ScanBlastRadiusResponse (`GET /api/scans/{scan_id}/blast-radius`). */
export interface ScanBlastRadiusResponse {
  scan_id: string;
  status: ScanStatus;
  domain: string;
  hostnames: string[];
  is_first_party: boolean;
  estimate: boolean;
  basis: string;
  summary: BlastRadiusSummary;
  pages: BlastRadiusPage[];
  resources: BlastRadiusResource[];
  limitations: string;
}

/** Mirror of backend BlastRadiusReplayPageOut. */
export interface BlastRadiusReplayPage {
  stable_key: string;
  url: string;
  baseline_status: string;
  baseline_title: string | null;
  replay_outcome: string;
  replay_status_code: number | null;
  replay_title: string | null;
  navigation_error: string | null;
  baseline_markers: Record<string, string>;
  replay_markers: Record<string, string>;
  markers_compared: boolean;
  baseline_resource_count: number;
  replay_request_count: number;
}

/** Mirror of backend BlastRadiusReplayErrorOut. */
export interface BlastRadiusReplayError {
  page_stable_key: string;
  page_url: string;
  source: string;
  kind: string;
  url: string;
  resource_type: string | null;
  status_code: number | null;
  failure_text: string | null;
  baseline_had_error: boolean;
  new_in_replay: boolean;
}

/** Mirror of backend BlastRadiusReplayMissingResourceOut. */
export interface BlastRadiusReplayMissingResource {
  page_stable_key: string;
  page_url: string;
  stable_key: string;
  url: string;
  norm_key: string;
  hostname: string;
  resource_types: string[];
  is_blocked_domain: boolean;
  baseline_request_count: number;
  reason: string;
  replay_status_code: number | null;
  replay_failure_text: string | null;
}

/** Mirror of backend BlastRadiusReplayMarkerChangeOut. */
export interface BlastRadiusReplayMarkerChange {
  page_stable_key: string;
  page_url: string;
  key: string;
  baseline: string | null;
  replay: string | null;
}

/** Mirror of backend BlastRadiusReplaySummaryOut. */
export interface BlastRadiusReplaySummary {
  baseline_pages: number;
  replayed_pages: number;
  skipped_pages: number;
  navigation_errors: number;
  missing_resources: number;
  new_errors: number;
  dom_marker_changes: number;
  replay_requests: number;
  replay_blocked_requests: number;
  replay_failed_requests: number;
}

/** Mirror of backend ScanBlastRadiusReplayResponse (`POST /api/scans/{scan_id}/blast-radius/replay`). */
export interface ScanBlastRadiusReplayResponse {
  scan_id: string;
  status: ScanStatus;
  domain: string;
  hostnames: string[];
  is_first_party: boolean;
  basis: string;
  summary: BlastRadiusReplaySummary;
  pages: BlastRadiusReplayPage[];
  errors: BlastRadiusReplayError[];
  missing_resources: BlastRadiusReplayMissingResource[];
  dom_marker_changes: BlastRadiusReplayMarkerChange[];
  warnings: string[];
  limitations: string;
}
