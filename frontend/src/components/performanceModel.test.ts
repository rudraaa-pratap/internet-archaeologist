import { describe, expect, it } from 'vitest';
import type { CapturedRequest, PagePerformanceSummary } from '../types/api';
import {
  failureCategoryLabel,
  metricAvailabilityLabel,
  pageSummaryTitle,
  performanceRequestStatusLabel,
  redirectChainRequestIds,
  thresholdsSummary,
  waterfallBarGeometry,
  waterfallBarTone,
  waterfallTimingLabel,
} from './performanceModel';

function makeRequest(overrides: Partial<CapturedRequest> = {}): CapturedRequest {
  return {
    id: 1,
    page_id: 1,
    url: 'http://127.0.0.1:8001/',
    method: 'GET',
    resource_type: 'document',
    status_code: 200,
    started_ms: 0,
    duration_ms: 25,
    size_bytes: 512,
    failed: false,
    failure_text: null,
    blocked: false,
    redirected_from_id: null,
    page_url: 'http://127.0.0.1:8001/',
    page_title: 'Home',
    ...overrides,
  };
}

function makeSummary(overrides: Partial<PagePerformanceSummary> = {}): PagePerformanceSummary {
  return {
    page_id: 1,
    url: 'http://127.0.0.1:8001/',
    title: 'Home',
    depth: 0,
    status: 'visited',
    request_count: 2,
    failed_count: 0,
    blocked_count: 0,
    unfinished_count: 0,
    http_error_count: 0,
    total_size_bytes: 100,
    max_duration_ms: 25,
    slowest_request_id: 1,
    largest_request_id: 1,
    ...overrides,
  };
}

describe('performance model helpers', () => {
  it('labels failure categories and metric availability safely', () => {
    expect(failureCategoryLabel('blocked')).toBe('Blocked');
    expect(failureCategoryLabel(' FAILED ')).toBe('Failed');
    expect(failureCategoryLabel('unfinished')).toBe('Unfinished');
    expect(failureCategoryLabel('http_error')).toBe('HTTP error');
    expect(failureCategoryLabel('custom')).toBe('custom');
    expect(failureCategoryLabel('   ')).toBe('Failure');
    expect(metricAvailabilityLabel(true)).toBe('Available');
    expect(metricAvailabilityLabel(false)).toBe('Unavailable');
  });

  it('summarizes thresholds with formatted sizes', () => {
    expect(
      thresholdsSummary({
        slowest_limit: 10,
        long_redirect_min_hops: 2,
        large_asset_bytes: 262144,
        high_request_count_per_page: 20,
      }),
    ).toBe('Top 10 slowest · ≥2 redirect hops · ≥256.0 KB assets · ≥20 requests/page');
  });

  it('labels request status for evidence items', () => {
    expect(performanceRequestStatusLabel({ blocked: true, failed: false, status_code: 500 })).toBe(
      'Blocked',
    );
    expect(performanceRequestStatusLabel({ blocked: false, failed: true, status_code: null })).toBe(
      'Failed',
    );
    expect(performanceRequestStatusLabel({ blocked: false, failed: false, status_code: 404 })).toBe(
      '404',
    );
    expect(
      performanceRequestStatusLabel({ blocked: false, failed: false, status_code: null }),
    ).toBe('Unfinished');
  });

  it('falls back to page URL for summary titles and formats redirect chains', () => {
    expect(pageSummaryTitle(makeSummary({ title: '  About  ' }))).toBe('About');
    expect(pageSummaryTitle(makeSummary({ title: '   ' }))).toBe('http://127.0.0.1:8001/');
    expect(pageSummaryTitle(makeSummary({ title: null }))).toBe('http://127.0.0.1:8001/');
    expect(
      redirectChainRequestIds({
        request_ids: [3, 4, 5],
        redirect_hops: 2,
        urls: ['a', 'b', 'c'],
        status_codes: [301, 302, 200],
        page_id: 1,
        start_request_id: 3,
        final_request_id: 5,
      }),
    ).toBe('#3 → #4 → #5');
  });

  it('computes bounded waterfall bar geometry only for timed requests', () => {
    expect(waterfallBarGeometry(makeRequest({ started_ms: 0, duration_ms: 0 }), null)).toBeNull();
    expect(waterfallBarGeometry(makeRequest({ started_ms: 0, duration_ms: 0 }), 0)).toBeNull();
    expect(
      waterfallBarGeometry(makeRequest({ started_ms: null, duration_ms: 10 }), 100),
    ).toBeNull();
    expect(
      waterfallBarGeometry(makeRequest({ started_ms: 10, duration_ms: null }), 100),
    ).toBeNull();
    expect(
      waterfallBarGeometry(makeRequest({ started_ms: Number.NaN, duration_ms: 10 }), 100),
    ).toBeNull();
    expect(waterfallBarGeometry(makeRequest({ started_ms: 0, duration_ms: 25 }), 100)).toEqual({
      left: '0%',
      width: '25%',
    });
    expect(waterfallBarGeometry(makeRequest({ started_ms: 50, duration_ms: 10 }), 100)).toEqual({
      left: '50%',
      width: '10%',
    });
    expect(waterfallBarGeometry(makeRequest({ started_ms: 99, duration_ms: 5 }), 100)).toEqual({
      left: '99%',
      width: '1%',
    });
    expect(waterfallBarGeometry(makeRequest({ started_ms: 0, duration_ms: 0.01 }), 100)).toEqual({
      left: '0%',
      width: '0.75%',
    });
    expect(waterfallBarGeometry(makeRequest({ started_ms: 120, duration_ms: 10 }), 100)).toEqual({
      left: '100%',
      width: '0%',
    });
    expect(waterfallBarGeometry(makeRequest({ started_ms: -5, duration_ms: 10 }), 100)).toEqual({
      left: '0%',
      width: '10%',
    });
  });

  it('formats waterfall timing labels and tones', () => {
    expect(waterfallTimingLabel(makeRequest({ started_ms: null, duration_ms: null }))).toBe(
      'Timing unavailable',
    );
    expect(waterfallTimingLabel(makeRequest({ started_ms: 5, duration_ms: null }))).toBe(
      'Start 5 ms · Duration —',
    );
    expect(waterfallTimingLabel(makeRequest({ started_ms: 1500, duration_ms: 2500 }))).toBe(
      'Start 1.50 s · Duration 2.50 s',
    );
    expect(waterfallBarTone(makeRequest({ status_code: 200 }))).toBe('ok');
    expect(waterfallBarTone(makeRequest({ status_code: null, blocked: true }))).toBe('blocked');
    expect(waterfallBarTone(makeRequest({ status_code: null, failed: true }))).toBe('failed');
    expect(waterfallBarTone(makeRequest({ status_code: 500 }))).toBe('server');
  });
});
