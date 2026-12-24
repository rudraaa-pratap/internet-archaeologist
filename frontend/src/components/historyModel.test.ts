import { describe, expect, it } from 'vitest';
import type { ScanHistoryItem } from '../types/api';
import {
  canDeleteHistoryItem,
  historyConfigSummary,
  historyCountersSummary,
  historyEnvironmentSummary,
  historyPaginationSummary,
  historyStatusBadgeClass,
  historyTimestampSummary,
} from './historyModel';

function makeItem(overrides: Partial<ScanHistoryItem> = {}): ScanHistoryItem {
  return {
    scan_id: 'scan-1',
    start_url: 'http://127.0.0.1:8001/',
    status: 'completed',
    started_at: '2026-01-01T00:00:00Z',
    finished_at: '2026-01-01T00:00:05Z',
    elapsed_ms: 5000,
    error: null,
    warnings_count: 0,
    config: { max_pages: 20, max_depth: 2 },
    counters: {
      pages_visited: 5,
      requests_captured: 27,
      domains: 2,
      blocked_requests: 0,
      failed_requests: 0,
    },
    environment: {
      region: 'lab',
      browser: 'chromium',
      browser_version: '131.0',
    },
    ...overrides,
  };
}

describe('historyModel', () => {
  it('computes deletability and badge tones for scan statuses', () => {
    expect(canDeleteHistoryItem(makeItem({ status: 'completed' }))).toBe(true);
    expect(canDeleteHistoryItem(makeItem({ status: 'cancelled' }))).toBe(true);
    expect(canDeleteHistoryItem(makeItem({ status: 'failed' }))).toBe(true);
    expect(canDeleteHistoryItem(makeItem({ status: 'running' }))).toBe(false);
    expect(canDeleteHistoryItem(makeItem({ status: 'queued' }))).toBe(false);

    expect(historyStatusBadgeClass('completed')).toContain('emerald');
    expect(historyStatusBadgeClass('running')).toContain('sky');
    expect(historyStatusBadgeClass('cancelled')).toContain('amber');
    expect(historyStatusBadgeClass('failed')).toContain('rose');
  });

  it('formats counters, environment, config, timestamps, and pagination', () => {
    expect(
      historyCountersSummary({
        pages_visited: 1,
        requests_captured: 1,
        domains: 1,
        blocked_requests: 2,
        failed_requests: 3,
      }),
    ).toBe('1 page · 1 request · 1 domain · 2 blocked · 3 failed');

    expect(
      historyEnvironmentSummary({
        region: 'us-east',
        browser: 'chromium',
        browser_version: '131.0',
      }),
    ).toBe('Region: us-east · chromium 131.0');
    expect(historyEnvironmentSummary({ region: ' ', browser: null })).toBe(
      'Region: unspecified · no browser',
    );
    expect(historyEnvironmentSummary(null)).toBe('Environment not recorded');

    expect(historyConfigSummary({ max_pages: 15, max_depth: 3 })).toBe(
      'max 15 pages · depth 3',
    );
    expect(historyConfigSummary({})).toBe('max ? pages · depth ?');

    expect(historyTimestampSummary(makeItem())).toBe('2026-01-01T00:00:05Z');
    expect(
      historyTimestampSummary(makeItem({ finished_at: null, started_at: null })),
    ).toBe('Not started');

    expect(historyPaginationSummary(0, 0, 0)).toBe('0 stored scans');
    expect(historyPaginationSummary(25, 10, 10)).toBe('Showing 11–20 of 25');
  });
});
