import { describe, expect, it } from 'vitest';
import type { CapturedRequest, ScanPage } from '../types/api';
import {
  formatRequestBytes,
  formatRequestMs,
  pageOptionLabel,
  requestPageTitle,
  requestStatusDetail,
  requestStatusLabel,
  requestStatusTone,
  summarizeRequestPage,
} from './requestTableModel';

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

function makePage(overrides: Partial<ScanPage> = {}): ScanPage {
  return {
    id: 1,
    url: 'http://127.0.0.1:8001/',
    norm_key: 'http://127.0.0.1:8001/',
    title: 'Home',
    depth: 0,
    status: 'visited',
    visited_at: null,
    links_json: [],
    ...overrides,
  };
}

describe('request table helpers', () => {
  it('labels status codes and special request states', () => {
    expect(requestStatusLabel(makeRequest({ status_code: 200 }))).toBe('200');
    expect(requestStatusLabel(makeRequest({ status_code: null, failed: true }))).toBe('Failed');
    expect(requestStatusLabel(makeRequest({ status_code: null, blocked: true }))).toBe('Blocked');
    expect(
      requestStatusLabel(
        makeRequest({ status_code: null, failed: true, blocked: true }),
      ),
    ).toBe('Blocked');
    expect(requestStatusLabel(makeRequest({ status_code: null }))).toBe('Unfinished');
  });

  it('returns trimmed failure details or null when empty', () => {
    expect(requestStatusDetail(makeRequest({ failure_text: '  net::ERR_FAILED \n' }))).toBe(
      'net::ERR_FAILED',
    );
    expect(requestStatusDetail(makeRequest({ failure_text: '   ' }))).toBeNull();
    expect(requestStatusDetail(makeRequest({ failure_text: null }))).toBeNull();
  });

  it('maps request status tones', () => {
    expect(requestStatusTone(makeRequest({ blocked: true }))).toBe('blocked');
    expect(requestStatusTone(makeRequest({ status_code: null, failed: true }))).toBe('failed');
    expect(requestStatusTone(makeRequest({ status_code: null }))).toBe('pending');
    expect(requestStatusTone(makeRequest({ status_code: 204 }))).toBe('ok');
    expect(requestStatusTone(makeRequest({ status_code: 302 }))).toBe('redirect');
    expect(requestStatusTone(makeRequest({ status_code: 404 }))).toBe('client');
    expect(requestStatusTone(makeRequest({ status_code: 503 }))).toBe('server');
    expect(requestStatusTone(makeRequest({ status_code: 101 }))).toBe('pending');
  });

  it('falls back to the page url when no title is available', () => {
    expect(requestPageTitle(makeRequest({ page_title: '  About  ' }))).toBe('About');
    expect(requestPageTitle(makeRequest({ page_title: '   ', page_url: 'http://example.test/a' }))).toBe(
      'http://example.test/a',
    );
    expect(requestPageTitle(makeRequest({ page_title: null, page_url: 'http://example.test/a' }))).toBe(
      'http://example.test/a',
    );
  });

  it('formats page option labels with id and fallback title', () => {
    expect(pageOptionLabel(makePage({ id: 3, title: 'About' }))).toBe('About (#3)');
    expect(pageOptionLabel(makePage({ id: 4, title: '  ' }))).toBe(
      'http://127.0.0.1:8001/ (#4)',
    );
    expect(pageOptionLabel(makePage({ id: 5, title: null }))).toBe(
      'http://127.0.0.1:8001/ (#5)',
    );
  });

  it('formats millisecond values', () => {
    expect(formatRequestMs(null)).toBe('—');
    expect(formatRequestMs(Number.NaN)).toBe('—');
    expect(formatRequestMs(-12)).toBe('0 ms');
    expect(formatRequestMs(0)).toBe('0 ms');
    expect(formatRequestMs(12.6)).toBe('13 ms');
    expect(formatRequestMs(999)).toBe('999 ms');
    expect(formatRequestMs(1000)).toBe('1.00 s');
    expect(formatRequestMs(1540)).toBe('1.54 s');
  });

  it('formats byte values', () => {
    expect(formatRequestBytes(null)).toBe('—');
    expect(formatRequestBytes(Number.POSITIVE_INFINITY)).toBe('—');
    expect(formatRequestBytes(-5)).toBe('0 B');
    expect(formatRequestBytes(0)).toBe('0 B');
    expect(formatRequestBytes(512)).toBe('512 B');
    expect(formatRequestBytes(1024)).toBe('1.0 KB');
    expect(formatRequestBytes(1536)).toBe('1.5 KB');
    expect(formatRequestBytes(1024 * 1024)).toBe('1.0 MB');
    expect(formatRequestBytes(1.5 * 1024 * 1024)).toBe('1.5 MB');
  });

  it('summarizes pagination ranges and button availability', () => {
    expect(summarizeRequestPage(27, 25, 0, 25)).toEqual({
      page: 1,
      pageCount: 2,
      firstItem: 1,
      lastItem: 25,
      hasPrevious: false,
      hasNext: true,
    });
    expect(summarizeRequestPage(27, 25, 25, 2)).toEqual({
      page: 2,
      pageCount: 2,
      firstItem: 26,
      lastItem: 27,
      hasPrevious: true,
      hasNext: false,
    });
    expect(summarizeRequestPage(0, 25, 0, 0)).toEqual({
      page: 1,
      pageCount: 1,
      firstItem: 0,
      lastItem: 0,
      hasPrevious: false,
      hasNext: false,
    });
    expect(summarizeRequestPage(0, 25, 25, 0)).toMatchObject({
      page: 2,
      pageCount: 1,
      hasPrevious: true,
      hasNext: false,
    });
  });
});
