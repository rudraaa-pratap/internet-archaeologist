import type {
  ApiPatternCluster,
  ApiStatusCount,
  CapturedRequest,
  ScanPage,
  TechnologyEvidence,
} from '../types/api';

export type InterpretationTone = 'observed' | 'inferred' | 'unknown';

const CATEGORY_LABELS = new Map<string, string>([
  ['analytics', 'Analytics'],
  ['advertising', 'Advertising'],
  ['tag_manager', 'Tag manager'],
  ['fonts', 'Fonts'],
  ['support', 'Support'],
  ['video', 'Video'],
  ['error_monitoring', 'Error monitoring'],
  ['social', 'Social'],
]);

const EVIDENCE_KIND_LABELS = new Map<string, string>([
  ['script_url', 'Script URL'],
  ['asset_path', 'Asset path'],
  ['html_marker', 'HTML marker'],
  ['response_header', 'Response header'],
  ['domain', 'Domain'],
]);

export function interpretationTone(raw: string): InterpretationTone {
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'observed') {
    return 'observed';
  }
  if (normalized === 'inferred') {
    return 'inferred';
  }
  return 'unknown';
}

export function interpretationLabel(raw: string): string {
  const tone = interpretationTone(raw);
  if (tone === 'observed') {
    return 'Observed';
  }
  if (tone === 'inferred') {
    return 'Inferred';
  }
  return 'Unknown';
}

export function categoryDisplayName(category: string): string {
  const trimmed = category.trim();
  if (trimmed.length === 0) {
    return 'Unknown category';
  }
  return CATEGORY_LABELS.get(trimmed.toLowerCase()) ?? trimmed;
}

export function evidenceKindLabel(kind: string): string {
  const trimmed = kind.trim();
  if (trimmed.length === 0) {
    return 'Evidence';
  }
  return EVIDENCE_KIND_LABELS.get(trimmed.toLowerCase()) ?? trimmed;
}

export function confidenceLabel(confidence: string): string {
  const trimmed = confidence.trim();
  if (trimmed.length === 0) {
    return '—';
  }
  const lower = trimmed.toLowerCase();
  if (lower === 'high' || lower === 'medium' || lower === 'low') {
    return lower.charAt(0).toUpperCase() + lower.slice(1);
  }
  return trimmed;
}

export function formatPageIds(pageIds: number[]): string {
  if (pageIds.length === 0) {
    return 'None recorded';
  }
  return pageIds.map((pageId) => `Page #${pageId}`).join(', ');
}

export function formatRequestIds(requestIds: number[]): string {
  if (requestIds.length === 0) {
    return 'None recorded';
  }
  return requestIds.map((requestId) => `#${requestId}`).join(', ');
}

export function formatStatusCounts(statusCounts: ApiStatusCount[]): string {
  if (statusCounts.length === 0) {
    return 'No status recorded';
  }
  return statusCounts
    .map((item) =>
      item.status_code === null ? `no status ×${item.count}` : `${item.status_code} ×${item.count}`,
    )
    .join(', ');
}

export function formatClusterMethods(methods: string[]): string {
  const cleaned = methods.map((method) => method.trim()).filter((method) => method.length > 0);
  return cleaned.length > 0 ? cleaned.join(', ') : '—';
}

export function formatClusterContentTypes(contentTypes: string[]): string {
  const cleaned = contentTypes
    .map((contentType) => contentType.trim())
    .filter((contentType) => contentType.length > 0);
  return cleaned.length > 0 ? cleaned.join(', ') : '—';
}

export function clusterTitle(cluster: ApiPatternCluster): string {
  const host = cluster.host.trim();
  const path = cluster.path_pattern.trim();
  if (host.length === 0 && path.length === 0) {
    return 'API pattern';
  }
  return `${host}${path}`;
}

export function pageReference(pages: ScanPage[], pageId: number): string {
  const page = pages.find((item) => item.id === pageId);
  if (page === undefined) {
    return `Page #${pageId} (not found in this scan export)`;
  }
  const title = page.title?.trim();
  if (title !== undefined && title.length > 0) {
    return `Page #${pageId} · ${title}`;
  }
  return `Page #${pageId} · ${page.url}`;
}

export function requestReference(requests: CapturedRequest[], requestId: number): string {
  const request = requests.find((item) => item.id === requestId);
  if (request === undefined) {
    return `Request #${requestId} (not found in this scan export)`;
  }
  return `Request #${requestId} · ${request.method} ${request.url}`;
}

export function describeTechnologyEvidence(evidence: TechnologyEvidence): string {
  const parts: string[] = [evidenceKindLabel(evidence.kind)];
  const field = evidence.field?.trim();
  if (field !== undefined && field.length > 0) {
    parts.push(`field ${field}`);
  }
  return parts.join(' · ');
}
