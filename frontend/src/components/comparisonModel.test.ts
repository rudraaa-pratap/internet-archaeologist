import { describe, expect, it } from 'vitest';
import type { ScanHistoryItem, StatusMix } from '../types/api';
import {
  attributeLabel,
  baselineOptionLabel,
  formatAttributeValue,
  formatChangeLine,
  formatDelta,
  formatStatusMixSummary,
  pickDefaultBaselineId,
  sectionCountLabel,
  warningCodeLabel,
} from './comparisonModel';

function makeHistoryItem(overrides: Partial<ScanHistoryItem> = {}): ScanHistoryItem {
  return {
    scan_id: 'scan-base-123456',
    start_url: 'http://127.0.0.1:8001/',
    status: 'completed',
    started_at: '2026-01-01T00:00:00Z',
    finished_at: '2026-01-01T00:00:05Z',
    elapsed_ms: 5000,
    error: null,
    warnings_count: 0,
    config: { max_pages: 20 },
    counters: {
      pages_visited: 5,
      requests_captured: 27,
      domains: 2,
      blocked_requests: 0,
      failed_requests: 0,
    },
    environment: { region: 'lab' },
    ...overrides,
  };
}

describe('comparisonModel', () => {
  it('formats attribute labels, values, and deltas', () => {
    expect(attributeLabel('request_count')).toBe('Requests');
    expect(attributeLabel('status_mix.http.404')).toBe('HTTP 404');
    expect(attributeLabel('custom_attr')).toBe('custom_attr');

    expect(formatAttributeValue(null)).toBe('None');
    expect(formatAttributeValue(true, 'is_first_party')).toBe('First-party');
    expect(formatAttributeValue(false, 'is_first_party')).toBe('Third-party');
    expect(formatAttributeValue(['script', 'stylesheet'])).toBe('script, stylesheet');
    expect(formatAttributeValue([])).toBe('None');

    expect(formatDelta(null)).toBeNull();
    expect(formatDelta(3)).toBe('+3');
    expect(formatDelta(-2)).toBe('-2');
    expect(formatDelta(0)).toBe('0');

    expect(
      formatChangeLine({
        attribute: 'request_count',
        base: 5,
        candidate: 8,
        delta: 3,
      }),
    ).toBe('5 → 8 (+3)');
  });

  it('formats status mixes, warnings, and summary counts', () => {
    const mix: StatusMix = {
      http_status_counts: [
        { status_code: 200, count: 4 },
        { status_code: 404, count: 1 },
      ],
      blocked: 1,
      failed: 2,
      unfinished: 0,
      unknown: 1,
    };
    expect(formatStatusMixSummary(mix)).toBe(
      '200 ×4 · 404 ×1 · blocked ×1 · failed ×2 · unknown ×1',
    );
    expect(
      formatStatusMixSummary({
        http_status_counts: [],
        blocked: 0,
        failed: 0,
        unfinished: 0,
        unknown: 0,
      }),
    ).toBe('No requests');

    expect(warningCodeLabel('CONFIG_MISMATCH')).toBe('Config differs');
    expect(warningCodeLabel('OTHER_CODE')).toBe('OTHER_CODE');
    expect(
      sectionCountLabel({ added: 1, removed: 2, retained: 4, changed: 3 }),
    ).toBe('+1 added · -2 removed · 3 changed (4 retained)');
  });

  it('formats baseline option labels and picks best default baseline', () => {
    const item = makeHistoryItem();
    expect(baselineOptionLabel(item)).toBe(
      'http://127.0.0.1:8001/ · completed · 5p · lab (scan-bas…)',
    );

    const items = [
      makeHistoryItem({ scan_id: 'active-scan', start_url: 'http://127.0.0.1:8001/' }),
      makeHistoryItem({
        scan_id: 'other-origin',
        start_url: 'http://example.com/',
        status: 'completed',
      }),
      makeHistoryItem({
        scan_id: 'same-origin-failed',
        start_url: 'http://127.0.0.1:8001/',
        status: 'failed',
      }),
      makeHistoryItem({
        scan_id: 'same-origin-completed',
        start_url: 'http://127.0.0.1:8001/',
        status: 'completed',
      }),
    ];
    expect(
      pickDefaultBaselineId(items, 'active-scan', 'http://127.0.0.1:8001/'),
    ).toBe('same-origin-completed');
    expect(pickDefaultBaselineId([items[0]], 'active-scan', 'http://127.0.0.1:8001/')).toBeNull();
  });
});
