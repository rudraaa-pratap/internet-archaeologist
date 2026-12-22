import type {
  CapturedRequest,
  PagePerformanceSummary,
  PerformanceRedirectChain,
  PerformanceRequestEvidence,
  PerformanceThresholds,
} from '../types/api';
import {
  formatRequestBytes,
  formatRequestMs,
  requestStatusTone,
  type RequestStatusTone,
} from './requestTableModel';

const FAILURE_CATEGORY_LABELS = new Map<string, string>([
  ['blocked', 'Blocked'],
  ['failed', 'Failed'],
  ['unfinished', 'Unfinished'],
  ['http_error', 'HTTP error'],
]);

export function failureCategoryLabel(category: string): string {
  const trimmed = category.trim();
  if (trimmed.length === 0) {
    return 'Failure';
  }
  return FAILURE_CATEGORY_LABELS.get(trimmed.toLowerCase()) ?? trimmed;
}

export function metricAvailabilityLabel(available: boolean): string {
  return available ? 'Available' : 'Unavailable';
}

export function thresholdsSummary(thresholds: PerformanceThresholds): string {
  return [
    `Top ${thresholds.slowest_limit} slowest`,
    `≥${thresholds.long_redirect_min_hops} redirect hops`,
    `≥${formatRequestBytes(thresholds.large_asset_bytes)} assets`,
    `≥${thresholds.high_request_count_per_page} requests/page`,
  ].join(' · ');
}

export function performanceRequestStatusLabel(
  evidence: Pick<PerformanceRequestEvidence, 'blocked' | 'failed' | 'status_code'>,
): string {
  if (evidence.blocked) {
    return 'Blocked';
  }
  if (evidence.failed) {
    return 'Failed';
  }
  if (evidence.status_code !== null) {
    return String(evidence.status_code);
  }
  return 'Unfinished';
}

export function pageSummaryTitle(page: PagePerformanceSummary): string {
  const title = page.title?.trim();
  return title !== undefined && title.length > 0 ? title : page.url;
}

export function redirectChainRequestIds(chain: PerformanceRedirectChain): string {
  return chain.request_ids.map((requestId) => `#${requestId}`).join(' → ');
}

export interface WaterfallBarGeometry {
  left: string;
  width: string;
}

export function waterfallBarGeometry(
  request: Pick<CapturedRequest, 'started_ms' | 'duration_ms'>,
  timelineEndMs: number | null,
): WaterfallBarGeometry | null {
  if (timelineEndMs === null || !Number.isFinite(timelineEndMs) || timelineEndMs <= 0) {
    return null;
  }
  if (
    request.started_ms === null ||
    request.duration_ms === null ||
    !Number.isFinite(request.started_ms) ||
    !Number.isFinite(request.duration_ms)
  ) {
    return null;
  }
  const start = Math.max(0, request.started_ms);
  const duration = Math.max(0, request.duration_ms);
  const leftPercent = Math.min(100, (start / timelineEndMs) * 100);
  if (leftPercent >= 100) {
    return { left: '100%', width: '0%' };
  }
  const rawWidthPercent = (duration / timelineEndMs) * 100;
  const widthPercent = Math.min(
    100 - leftPercent,
    Math.max(0.75, rawWidthPercent),
  );
  return {
    left: `${leftPercent}%`,
    width: `${widthPercent}%`,
  };
}

export function waterfallTimingLabel(
  request: Pick<CapturedRequest, 'started_ms' | 'duration_ms'>,
): string {
  if (request.started_ms === null && request.duration_ms === null) {
    return 'Timing unavailable';
  }
  return `Start ${formatRequestMs(request.started_ms)} · Duration ${formatRequestMs(request.duration_ms)}`;
}

export function waterfallBarTone(request: CapturedRequest): RequestStatusTone {
  return requestStatusTone(request);
}
