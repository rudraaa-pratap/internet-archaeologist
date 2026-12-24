import type {
  AttributeChange,
  EntityDiffCounts,
  ScanHistoryItem,
  StatusMix,
} from '../types/api';

const ATTRIBUTE_LABELS: Record<string, string> = {
  url: 'URL',
  title: 'Title',
  depth: 'Depth',
  status: 'Page status',
  request_count: 'Requests',
  resource_count: 'Resources',
  resource_types: 'Resource types',
  hostnames: 'Hostnames',
  hostname: 'Hostname',
  registrable_domain: 'Registrable domain',
  is_first_party: 'Party',
  methods: 'Methods',
  'status_mix.blocked': 'Blocked requests',
  'status_mix.failed': 'Failed requests',
  'status_mix.unfinished': 'Unfinished requests',
  'status_mix.unknown': 'Unknown-status requests',
};

const WARNING_CODE_LABELS: Record<string, string> = {
  START_ORIGIN_MISMATCH: 'Different origin',
  START_URL_MISMATCH: 'Different start URL',
  CONFIG_MISMATCH: 'Config differs',
  ENVIRONMENT_MISMATCH: 'Environment differs',
  SCAN_NOT_COMPLETED: 'Incomplete scan',
  ROBOTS_EXCLUSION: 'robots.txt exclusion',
  POSSIBLE_TRUNCATION: 'Possible truncation',
};

export function attributeLabel(attribute: string): string {
  if (attribute in ATTRIBUTE_LABELS) {
    return ATTRIBUTE_LABELS[attribute];
  }
  if (attribute.startsWith('status_mix.http.')) {
    const code = attribute.slice('status_mix.http.'.length);
    return `HTTP ${code}`;
  }
  return attribute;
}

export function formatAttributeValue(value: unknown, attribute?: string): string {
  if (value === null || value === undefined) {
    return 'None';
  }
  if (typeof value === 'boolean') {
    if (attribute === 'is_first_party') {
      return value ? 'First-party' : 'Third-party';
    }
    return value ? 'Yes' : 'No';
  }
  if (typeof value === 'number' || typeof value === 'string') {
    return String(value);
  }
  if (Array.isArray(value)) {
    if (value.length === 0) {
      return 'None';
    }
    return value.map((item) => formatAttributeValue(item)).join(', ');
  }
  return JSON.stringify(value);
}

export function formatDelta(delta: number | null): string | null {
  if (delta === null) {
    return null;
  }
  if (delta > 0) {
    return `+${delta}`;
  }
  return String(delta);
}

export function formatChangeLine(change: AttributeChange): string {
  const deltaText = formatDelta(change.delta);
  const suffix = deltaText !== null ? ` (${deltaText})` : '';
  return `${formatAttributeValue(change.base, change.attribute)} → ${formatAttributeValue(
    change.candidate,
    change.attribute,
  )}${suffix}`;
}

export function formatStatusMixSummary(mix: StatusMix): string {
  const parts: string[] = [];
  for (const item of mix.http_status_counts) {
    parts.push(`${item.status_code} ×${item.count}`);
  }
  if (mix.blocked > 0) {
    parts.push(`blocked ×${mix.blocked}`);
  }
  if (mix.failed > 0) {
    parts.push(`failed ×${mix.failed}`);
  }
  if (mix.unfinished > 0) {
    parts.push(`unfinished ×${mix.unfinished}`);
  }
  if (mix.unknown > 0) {
    parts.push(`unknown ×${mix.unknown}`);
  }
  return parts.length > 0 ? parts.join(' · ') : 'No requests';
}

export function warningCodeLabel(code: string): string {
  return WARNING_CODE_LABELS[code] ?? code;
}

export function sectionCountLabel(counts: EntityDiffCounts): string {
  return `+${counts.added} added · -${counts.removed} removed · ${counts.changed} changed (${counts.retained} retained)`;
}

export function baselineOptionLabel(item: ScanHistoryItem): string {
  const region =
    item.environment !== null && typeof item.environment.region === 'string'
      ? item.environment.region
      : 'unspecified';
  const shortId = item.scan_id.length > 12 ? `${item.scan_id.slice(0, 8)}…` : item.scan_id;
  return `${item.start_url} · ${item.status} · ${item.counters.pages_visited}p · ${region} (${shortId})`;
}

export function pickDefaultBaselineId(
  items: ScanHistoryItem[],
  activeScanId: string | null,
  activeStartUrl: string | null,
): string | null {
  const candidates = items.filter((item) => item.scan_id !== activeScanId);
  if (candidates.length === 0) {
    return null;
  }
  if (activeStartUrl !== null) {
    const sameUrl = candidates.find(
      (item) => item.start_url === activeStartUrl && item.status === 'completed',
    );
    if (sameUrl !== undefined) {
      return sameUrl.scan_id;
    }
    const anySameUrl = candidates.find((item) => item.start_url === activeStartUrl);
    if (anySameUrl !== undefined) {
      return anySameUrl.scan_id;
    }
  }
  return candidates[0]?.scan_id ?? null;
}
