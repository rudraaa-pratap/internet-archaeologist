import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ScanComparisonResponse, ScanHistoryResponse } from '../types/api';
import { ComparisonPanel } from './ComparisonPanel';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeComparison(
  overrides: Partial<ScanComparisonResponse> = {},
): ScanComparisonResponse {
  return {
    base_scan_id: 'scan-base',
    candidate_scan_id: 'scan-candidate',
    comparable: true,
    warnings: [],
    summary: {
      pages: { added: 1, removed: 1, retained: 1, changed: 1 },
      domains: { added: 0, removed: 0, retained: 2, changed: 1 },
      resources: { added: 1, removed: 1, retained: 1, changed: 0 },
    },
    pages: {
      added: [
        {
          stable_key: 'page:http://127.0.0.1:8001/changelog',
          url: 'http://127.0.0.1:8001/changelog',
          title: 'Changelog',
          depth: 1,
          status: 'visited',
          request_count: 2,
          status_mix: {
            http_status_counts: [{ status_code: 200, count: 2 }],
            blocked: 0,
            failed: 0,
            unfinished: 0,
            unknown: 0,
          },
          resource_count: 1,
          resource_types: ['stylesheet'],
        },
      ],
      removed: [
        {
          stable_key: 'page:http://127.0.0.1:8001/contact',
          url: 'http://127.0.0.1:8001/contact',
          title: 'Contact',
          depth: 1,
          status: 'visited',
          request_count: 1,
          status_mix: {
            http_status_counts: [{ status_code: 200, count: 1 }],
            blocked: 0,
            failed: 0,
            unfinished: 0,
            unknown: 0,
          },
          resource_count: 0,
          resource_types: [],
        },
      ],
      retained: [
        {
          base: {
            stable_key: 'page:http://127.0.0.1:8001/',
            url: 'http://127.0.0.1:8001/',
            title: 'Home',
            depth: 0,
            status: 'visited',
            request_count: 4,
            status_mix: {
              http_status_counts: [
                { status_code: 200, count: 3 },
                { status_code: 404, count: 1 },
              ],
              blocked: 0,
              failed: 0,
              unfinished: 0,
              unknown: 0,
            },
            resource_count: 3,
            resource_types: ['script'],
          },
          candidate: {
            stable_key: 'page:http://127.0.0.1:8001/',
            url: 'http://127.0.0.1:8001/',
            title: 'Home',
            depth: 0,
            status: 'visited',
            request_count: 5,
            status_mix: {
              http_status_counts: [{ status_code: 200, count: 5 }],
              blocked: 0,
              failed: 0,
              unfinished: 0,
              unknown: 0,
            },
            resource_count: 4,
            resource_types: ['script', 'stylesheet'],
          },
          changes: [
            { attribute: 'request_count', base: 4, candidate: 5, delta: 1 },
            { attribute: 'status_mix.http.404', base: 1, candidate: 0, delta: -1 },
          ],
        },
      ],
    },
    domains: {
      added: [],
      removed: [],
      retained: [
        {
          base: {
            stable_key: 'domain:127.0.0.1',
            registrable_domain: '127.0.0.1',
            hostnames: ['127.0.0.1'],
            is_first_party: true,
            request_count: 4,
            status_mix: {
              http_status_counts: [{ status_code: 200, count: 4 }],
              blocked: 0,
              failed: 0,
              unfinished: 0,
              unknown: 0,
            },
          },
          candidate: {
            stable_key: 'domain:127.0.0.1',
            registrable_domain: '127.0.0.1',
            hostnames: ['127.0.0.1'],
            is_first_party: true,
            request_count: 5,
            status_mix: {
              http_status_counts: [{ status_code: 200, count: 5 }],
              blocked: 0,
              failed: 0,
              unfinished: 0,
              unknown: 0,
            },
          },
          changes: [{ attribute: 'request_count', base: 4, candidate: 5, delta: 1 }],
        },
        {
          base: {
            stable_key: 'domain:localhost',
            registrable_domain: 'localhost',
            hostnames: ['localhost'],
            is_first_party: false,
            request_count: 1,
            status_mix: {
              http_status_counts: [{ status_code: 200, count: 1 }],
              blocked: 0,
              failed: 0,
              unfinished: 0,
              unknown: 0,
            },
          },
          candidate: {
            stable_key: 'domain:localhost',
            registrable_domain: 'localhost',
            hostnames: ['localhost'],
            is_first_party: false,
            request_count: 1,
            status_mix: {
              http_status_counts: [{ status_code: 200, count: 1 }],
              blocked: 0,
              failed: 0,
              unfinished: 0,
              unknown: 0,
            },
          },
          changes: [],
        },
      ],
    },
    resources: {
      added: [
        {
          stable_key: 'resource:http://localhost:8001/third-party/analytics.js',
          norm_key: 'http://localhost:8001/third-party/analytics.js',
          hostname: 'localhost',
          registrable_domain: 'localhost',
          is_first_party: false,
          resource_types: ['script'],
          methods: ['GET'],
          request_count: 1,
          status_mix: {
            http_status_counts: [{ status_code: 200, count: 1 }],
            blocked: 0,
            failed: 0,
            unfinished: 0,
            unknown: 0,
          },
        },
      ],
      removed: [
        {
          stable_key: 'resource:http://localhost:8001/third-party/tracker.js',
          norm_key: 'http://localhost:8001/third-party/tracker.js',
          hostname: 'localhost',
          registrable_domain: 'localhost',
          is_first_party: false,
          resource_types: ['script'],
          methods: ['GET'],
          request_count: 1,
          status_mix: {
            http_status_counts: [{ status_code: 200, count: 1 }],
            blocked: 0,
            failed: 0,
            unfinished: 0,
            unknown: 0,
          },
        },
      ],
      retained: [],
    },
    limitations: 'Derived comparison of two stored scans only.',
    ...overrides,
  };
}

describe('ComparisonPanel', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('waits until the active scan is terminal', () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    const { rerender } = render(
      <ComparisonPanel scanId={null} startUrl={null} scanStatus={null} />,
    );
    expect(
      screen.getByText('Run a scan to compare its observations against a baseline scan.'),
    ).toBeInTheDocument();

    rerender(
      <ComparisonPanel
        scanId="scan-1"
        startUrl="http://127.0.0.1:8001/"
        scanStatus="running"
      />,
    );
    expect(
      screen.getByText(
        'Comparison is available after the active scan finishes. Waiting for the scan to stop…',
      ),
    ).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('loads recent scans, compares snapshots, switches tabs, and swaps direction', async () => {
    const history: ScanHistoryResponse = {
      total: 2,
      limit: 50,
      offset: 0,
      items: [
        {
          scan_id: 'scan-candidate',
          start_url: 'http://127.0.0.1:8001/',
          status: 'completed',
          started_at: '2026-01-02T00:00:00Z',
          finished_at: '2026-01-02T00:00:02Z',
          elapsed_ms: 2000,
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
        },
        {
          scan_id: 'scan-base',
          start_url: 'http://127.0.0.1:8001/',
          status: 'completed',
          started_at: '2026-01-01T00:00:00Z',
          finished_at: '2026-01-01T00:00:02Z',
          elapsed_ms: 2000,
          error: null,
          warnings_count: 0,
          config: { max_pages: 20 },
          counters: {
            pages_visited: 5,
            requests_captured: 26,
            domains: 2,
            blocked_requests: 0,
            failed_requests: 0,
          },
          environment: { region: 'lab' },
        },
      ],
    };

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(history))
      .mockResolvedValueOnce(jsonResponse(makeComparison()))
      .mockResolvedValueOnce(
        jsonResponse(
          makeComparison({
            base_scan_id: 'scan-candidate',
            candidate_scan_id: 'scan-base',
          }),
        ),
      );
    vi.stubGlobal('fetch', fetchMock);

    render(
      <ComparisonPanel
        scanId="scan-candidate"
        startUrl="http://127.0.0.1:8001/"
        scanStatus="completed"
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: 'Load recent scans' }));
    await waitFor(() => {
      expect(screen.getByLabelText('Recent stored scans (2)')).toBeInTheDocument();
    });
    expect(screen.getByLabelText('Baseline scan ID')).toHaveValue('scan-base');

    fireEvent.click(screen.getByRole('button', { name: 'Compare scans' }));
    await waitFor(() => {
      expect(screen.getByText('Comparable snapshots')).toBeInTheDocument();
    });

    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      '/api/scans/scan-candidate/compare?base_scan_id=scan-base',
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );
    expect(screen.getByText('http://127.0.0.1:8001/changelog')).toBeInTheDocument();
    expect(screen.getByText('http://127.0.0.1:8001/contact')).toBeInTheDocument();
    expect(screen.getByText('4 → 5 (+1)')).toBeInTheDocument();
    expect(screen.getByText('Derived comparison of two stored scans only.')).toBeInTheDocument();

    // Switch to Domains tab and toggle unchanged items.
    fireEvent.click(screen.getByRole('tab', { name: /Domains/ }));
    expect(screen.queryByText('localhost')).not.toBeInTheDocument();
    fireEvent.click(screen.getByLabelText('Show unchanged retained items'));
    expect(screen.getByText('localhost')).toBeInTheDocument();

    // Switch to Resources tab.
    fireEvent.click(screen.getByRole('tab', { name: /Resources/ }));
    expect(
      screen.getByText('http://localhost:8001/third-party/analytics.js'),
    ).toBeInTheDocument();
    expect(
      screen.getByText('http://localhost:8001/third-party/tracker.js'),
    ).toBeInTheDocument();

    // Swap comparison direction.
    fireEvent.click(screen.getByRole('button', { name: 'Swap direction' }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenNthCalledWith(
        3,
        '/api/scans/scan-base/compare?base_scan_id=scan-candidate',
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      );
    });
  });

  it('surfaces comparability warnings, error retry, and plain-text untrusted values', async () => {
    const xssUrl = 'http://127.0.0.1:8001/?q=<img src=x onerror="window.__xss=1">';
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse({ error: { code: 'SCAN_NOT_FOUND', message: 'Scan missing' } }, 404),
      )
      .mockResolvedValueOnce(
        jsonResponse(
          makeComparison({
            comparable: false,
            warnings: [
              {
                code: 'CONFIG_MISMATCH',
                field: 'config.max_pages',
                message: 'Crawl setting differs <script>alert(1)</script>',
              },
            ],
            pages: {
              added: [
                {
                  stable_key: `page:${xssUrl}`,
                  url: xssUrl,
                  title: '<script>alert(2)</script>',
                  depth: 1,
                  status: 'visited',
                  request_count: 1,
                  status_mix: {
                    http_status_counts: [{ status_code: 200, count: 1 }],
                    blocked: 0,
                    failed: 0,
                    unfinished: 0,
                    unknown: 0,
                  },
                  resource_count: 0,
                  resource_types: [],
                },
              ],
              removed: [],
              retained: [],
            },
          }),
        ),
      );
    vi.stubGlobal('fetch', fetchMock);

    const { container } = render(
      <ComparisonPanel
        scanId="scan-candidate"
        startUrl="http://127.0.0.1:8001/"
        scanStatus="completed"
      />,
    );

    // Blank submit triggers validation message without fetching.
    fireEvent.click(screen.getByRole('button', { name: 'Compare scans' }));
    expect(
      screen.getByText('Enter or load a baseline scan ID to compare.'),
    ).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText('Baseline scan ID'), {
      target: { value: 'missing-scan' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Compare scans' }));

    await waitFor(() => {
      expect(screen.getByText('Scan not found')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Retry comparison' }));
    await waitFor(() => {
      expect(screen.getByText('1 comparability warning')).toBeInTheDocument();
    });

    const warningRegion = screen.getByRole('region', { name: 'Comparability warnings' });
    expect(
      within(warningRegion).getByText(/Crawl setting differs <script>alert\(1\)<\/script>/),
    ).toBeInTheDocument();
    expect(screen.getByText(xssUrl)).toBeInTheDocument();
    expect(container.querySelector('script, img, a')).toBeNull();
  });
});
