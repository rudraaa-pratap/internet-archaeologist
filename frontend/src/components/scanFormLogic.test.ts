import { describe, expect, it } from 'vitest';
import { formatElapsed } from './format';
import { isActiveStatus, isTerminalStatus, POLL_INTERVAL_MS, statusLabel } from './polling';
import {
  defaultScanFormValues,
  SCAN_LIMITS,
  validateScanForm,
  type ScanFormValues,
} from './scanFormLogic';

function formValues(overrides: Partial<ScanFormValues> = {}): ScanFormValues {
  return {
    ...defaultScanFormValues(),
    url: 'http://127.0.0.1:8001/',
    ...overrides,
  };
}

describe('scan form logic', () => {
  it('uses the server defaults and exposes the hard caps', () => {
    const defaults = defaultScanFormValues();
    expect(defaults.maxPages).toBe('20');
    expect(defaults.maxDepth).toBe('2');
    expect(SCAN_LIMITS.maxPages).toBe(50);
    expect(SCAN_LIMITS.maxDepth).toBe(3);
  });

  it('accepts a valid form and trims the URL', () => {
    const result = validateScanForm(formValues({ url: '  http://127.0.0.1:8001/  ' }));
    expect(result.ok).toBe(true);
    expect(result.request).toEqual({
      url: 'http://127.0.0.1:8001/',
      max_pages: 20,
      max_depth: 2,
    });
    expect(result.errors).toEqual({});
  });

  it('requires a URL', () => {
    const result = validateScanForm(formValues({ url: '   ' }));
    expect(result.ok).toBe(false);
    expect(result.request).toBeNull();
    expect(result.errors.url).toBe('Enter a URL to scan.');
  });

  it('rejects non-integer numeric fields', () => {
    const result = validateScanForm(formValues({ maxPages: 'many', maxDepth: '1.5' }));
    expect(result.ok).toBe(false);
    expect(result.request).toBeNull();
    expect(result.errors.maxPages).toBe('Max pages must be a whole number.');
    expect(result.errors.maxDepth).toBe('Max depth must be a whole number.');
  });

  it('passes out-of-range integers through so the server clamps them', () => {
    const result = validateScanForm(formValues({ maxPages: '999', maxDepth: '9' }));
    expect(result.ok).toBe(true);
    expect(result.request).toEqual({
      url: 'http://127.0.0.1:8001/',
      max_pages: 999,
      max_depth: 9,
    });
  });

  it('passes below-minimum integers through for server clamping', () => {
    const result = validateScanForm(formValues({ maxPages: '0', maxDepth: '-2' }));
    expect(result.ok).toBe(true);
    expect(result.request).toMatchObject({ max_pages: 0, max_depth: -2 });
  });
});

describe('formatElapsed', () => {
  it('handles missing, short, and minute-long elapsed times', () => {
    expect(formatElapsed(null)).toBe('Not started');
    expect(formatElapsed(0)).toBe('0.0 s');
    expect(formatElapsed(1500)).toBe('1.5 s');
    expect(formatElapsed(65000)).toBe('1m 05s');
  });
});

describe('polling helpers', () => {
  it('uses a 1.5 second interval', () => {
    expect(POLL_INTERVAL_MS).toBe(1500);
  });

  it('identifies terminal and active statuses', () => {
    expect(isTerminalStatus('completed')).toBe(true);
    expect(isTerminalStatus('cancelled')).toBe(true);
    expect(isTerminalStatus('failed')).toBe(true);
    expect(isTerminalStatus('queued')).toBe(false);
    expect(isTerminalStatus('running')).toBe(false);

    expect(isActiveStatus('queued')).toBe(true);
    expect(isActiveStatus('running')).toBe(true);
    expect(isActiveStatus('completed')).toBe(false);
    expect(isActiveStatus('cancelled')).toBe(false);
    expect(isActiveStatus('failed')).toBe(false);
  });

  it('labels every status', () => {
    expect(statusLabel('queued')).toBe('Queued');
    expect(statusLabel('running')).toBe('Running');
    expect(statusLabel('completed')).toBe('Completed');
    expect(statusLabel('cancelled')).toBe('Cancelled');
    expect(statusLabel('failed')).toBe('Failed');
  });
});
