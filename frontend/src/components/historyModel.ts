import type { ScanCounters, ScanHistoryItem, ScanStatus } from '../types/api';
import { isTerminalStatus } from './polling';

export function historyStatusBadgeClass(status: ScanStatus): string {
  switch (status) {
    case 'completed':
      return 'border-emerald-200 bg-emerald-50 text-emerald-800';
    case 'running':
    case 'queued':
      return 'border-sky-200 bg-sky-50 text-sky-800';
    case 'cancelled':
      return 'border-amber-200 bg-amber-50 text-amber-800';
    case 'failed':
      return 'border-rose-200 bg-rose-50 text-rose-800';
  }
}

export function canDeleteHistoryItem(item: ScanHistoryItem): boolean {
  return isTerminalStatus(item.status);
}

export function historyCountersSummary(counters: ScanCounters): string {
  const parts = [
    `${counters.pages_visited} page${counters.pages_visited === 1 ? '' : 's'}`,
    `${counters.requests_captured} request${counters.requests_captured === 1 ? '' : 's'}`,
    `${counters.domains} domain${counters.domains === 1 ? '' : 's'}`,
  ];
  if (counters.blocked_requests > 0) {
    parts.push(`${counters.blocked_requests} blocked`);
  }
  if (counters.failed_requests > 0) {
    parts.push(`${counters.failed_requests} failed`);
  }
  return parts.join(' · ');
}

export function historyEnvironmentSummary(
  environment: Record<string, unknown> | null,
): string {
  if (environment === null) {
    return 'Environment not recorded';
  }
  const region =
    typeof environment.region === 'string' && environment.region.trim().length > 0
      ? environment.region.trim()
      : 'unspecified';
  const browser =
    typeof environment.browser === 'string' && environment.browser.trim().length > 0
      ? environment.browser.trim()
      : null;
  const version =
    typeof environment.browser_version === 'string' &&
    environment.browser_version.trim().length > 0
      ? environment.browser_version.trim()
      : null;
  const browserPart =
    browser !== null && version !== null
      ? `${browser} ${version}`
      : version !== null
        ? version
        : browser !== null
          ? browser
          : 'no browser';
  return `Region: ${region} · ${browserPart}`;
}

export function historyConfigSummary(config: Record<string, unknown>): string {
  const maxPages =
    typeof config.max_pages === 'number' ? String(config.max_pages) : '?';
  const maxDepth =
    typeof config.max_depth === 'number' ? String(config.max_depth) : '?';
  return `max ${maxPages} pages · depth ${maxDepth}`;
}

export function historyTimestampSummary(item: ScanHistoryItem): string {
  const raw = item.finished_at ?? item.started_at;
  if (raw === null || raw.trim().length === 0) {
    return 'Not started';
  }
  return raw;
}

export function historyPaginationSummary(
  total: number,
  offset: number,
  count: number,
): string {
  if (total === 0 || count === 0) {
    return '0 stored scans';
  }
  const start = offset + 1;
  const end = offset + count;
  return `Showing ${start}–${end} of ${total}`;
}
