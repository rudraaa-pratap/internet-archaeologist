import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type {
  PerformanceFindings,
  PerformanceMetricDefinition,
  PerformanceRequestEvidence,
  PerformanceThresholds,
  ScanPerformanceResponse,
} from '../types/api';
import { PerformancePanel } from './PerformancePanel';

const thresholds: PerformanceThresholds = {
  slowest_limit: 10,
  long_redirect_min_hops: 2,
  large_asset_bytes: 262144,
  high_request_count_per_page: 20,
};

const metricDefinitions: PerformanceMetricDefinition[] = [
  {
    key: 'started_ms',
    label: 'Start offset',
    unit: 'ms',
    available: true,
    description: 'Approximate offset from page visit start.',
  },
  {
    key: 'duration_ms',
    label: 'Duration',
    unit: 'ms',
    available: true,
    description: 'Approximate elapsed time.',
  },
  {
    key: 'size_bytes',
    label: 'Transferred size',
    unit: 'bytes',
    available: true,
    description: 'Reported transferred size.',
  },
  {
    key: 'wait_ms',
    label: 'Wait / TTFB',
    unit: 'ms',
    available: false,
    description: 'Not exposed by the capture and not estimated.',
  },
  {
    key: 'download_ms',
    label: 'Download',
    unit: 'ms',
    available: false,
    description: 'Not exposed by the capture and not estimated.',
  },
  {
    key: 'redirect_hops',
    label: 'Redirect hops',
    unit: 'hops',
    available: true,
    description: 'Derived from redirect links.',
  },
];

function makeEvidence(
  overrides: Partial<PerformanceRequestEvidence> = {},
): PerformanceRequestEvidence {
  return {
    request_id: 12,
    page_id: 1,
    url: 'http://127.0.0.1:8001/static/app.js?token=[REDACTED]',
    method: 'GET',
    resource_type: 'script',
    status_code: 200,
    started_ms: 10,
    duration_ms: 1500,
    size_bytes: 300000,
    failed: false,
    blocked: false,
    failure_text: null,
    ...overrides,
  };
}

function makeFindings(overrides: Partial<PerformanceFindings> = {}): PerformanceFindings {
  return {
    slowest_requests: [makeEvidence()],
    failures: [
      {
        ...makeEvidence({
          request_id: 13,
          url: 'http://127.0.0.1:8001/blocked.js',
          status_code: null,
          duration_ms: null,
          size_bytes: null,
          blocked: true,
          failure_text: 'BLOCKED:NON_GLOBAL_IP',
        }),
        category: 'blocked',
      },
    ],
    long_redirect_chains: [
      {
        request_ids: [14, 15, 16],
        redirect_hops: 2,
        urls: [
          'http://127.0.0.1:8001/old',
          'http://127.0.0.1:8001/mid',
          'http://127.0.0.1:8001/new',
        ],
        status_codes: [301, 302, 200],
        page_id: 1,
        start_request_id: 14,
        final_request_id: 16,
      },
    ],
    large_assets: [makeEvidence({ request_id: 17 })],
    high_request_counts: [
      {
        page_id: 2,
        url: 'http://127.0.0.1:8001/heavy',
        title: 'Heavy',
        status: 'visited',
        request_count: 25,
      },
    ],
    ...overrides,
  };
}

function makePerformance(
  overrides: Partial<ScanPerformanceResponse> = {},
): ScanPerformanceResponse {
  return {
    scan_id: 'scan-1',
    status: 'completed',
    available: true,
    metric_definitions: metricDefinitions,
    thresholds,
    pages: [
      {
        page_id: 1,
        url: 'http://127.0.0.1:8001/',
        title: 'Home — Fixture',
        depth: 0,
        status: 'visited',
        request_count: 21,
        failed_count: 1,
        blocked_count: 1,
        unfinished_count: 1,
        http_error_count: 1,
        total_size_bytes: 310000,
        max_duration_ms: 1500,
        slowest_request_id: 12,
        largest_request_id: 12,
      },
    ],
    findings: makeFindings(),
    ...overrides,
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === 'string') {
    return input;
  }
  if (input instanceof URL) {
    return input.toString();
  }
  return input.url;
}

type FetchMock = ReturnType<typeof vi.fn<typeof fetch>>;

function stubFetch(responder: () => Response | Promise<Response>): FetchMock {
  const fetchMock = vi.fn<typeof fetch>((input) => {
    void input;
    try {
      return Promise.resolve(responder());
    } catch (error) {
      return Promise.reject(error instanceof Error ? error : new Error(String(error)));
    }
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

function deferred<T>(): {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason?: unknown) => void;
} {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('PerformancePanel', () => {
  it('fetches only for terminal scans and shows loading then results', async () => {
    const pending = deferred<Response>();
    const fetchMock = stubFetch(() => pending.promise);
    const { rerender } = render(
      <PerformancePanel
        scanId={null}
        scanStatus={null}
        onSelectRequest={vi.fn()}
        onInspectPage={vi.fn()}
      />,
    );
    expect(fetchMock).not.toHaveBeenCalled();
    expect(
      screen.getByText('Run a scan to see performance findings and metric definitions here.'),
    ).toBeInTheDocument();

    rerender(
      <PerformancePanel
        scanId="scan-1"
        scanStatus="running"
        onSelectRequest={vi.fn()}
        onInspectPage={vi.fn()}
      />,
    );
    expect(fetchMock).not.toHaveBeenCalled();
    expect(
      screen.getByText(/Performance findings appear when the scan finishes/),
    ).toBeInTheDocument();

    rerender(
      <PerformancePanel
        scanId="scan-1"
        scanStatus="completed"
        onSelectRequest={vi.fn()}
        onInspectPage={vi.fn()}
      />,
    );
    expect(await screen.findByText('Loading performance findings…')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(requestUrl(fetchMock.mock.calls[0]?.[0] as RequestInfo)).toBe(
      '/api/scans/scan-1/performance',
    );

    await act(async () => {
      pending.resolve(jsonResponse(makePerformance()));
      await pending.promise;
    });
    await waitFor(() =>
      expect(screen.queryByText('Loading performance findings…')).not.toBeInTheDocument(),
    );
    const region = screen.getByRole('region', { name: 'Performance' });
    expect(within(region).getByText('Page summaries (1)')).toBeInTheDocument();
    expect(within(region).getByText('Slowest requests (1)')).toBeInTheDocument();
  });

  it('renders metric definitions, unavailable phases, summaries, findings, and actions', async () => {
    stubFetch(() => jsonResponse(makePerformance()));
    const onSelectRequest = vi.fn<(requestId: number) => void>();
    const onInspectPage = vi.fn<(pageId: number) => void>();
    render(
      <PerformancePanel
        scanId="scan-1"
        scanStatus="completed"
        onSelectRequest={onSelectRequest}
        onInspectPage={onInspectPage}
      />,
    );

    const region = screen.getByRole('region', { name: 'Performance' });
    await waitFor(() =>
      expect(within(region).getByText('Page summaries (1)')).toBeInTheDocument(),
    );

    expect(within(region).getAllByText('Unavailable')).toHaveLength(2);
    expect(
      within(region).getByText('wait_ms · ms'),
    ).toBeInTheDocument();
    expect(
      within(region).getAllByText(/Not exposed by the capture and not estimated\./).length,
    ).toBeGreaterThanOrEqual(1);
    expect(
      within(region).getByText(
        'Thresholds: Top 10 slowest · ≥2 redirect hops · ≥256.0 KB assets · ≥20 requests/page',
      ),
    ).toBeInTheDocument();

    const summaryRow = within(region).getByText('Home — Fixture').closest('tr');
    expect(summaryRow).not.toBeNull();
    expect(within(summaryRow!).getByText('21')).toBeInTheDocument();
    expect(within(summaryRow!).getByText('302.7 KB')).toBeInTheDocument();
    expect(within(summaryRow!).getByText('1.50 s')).toBeInTheDocument();
    fireEvent.click(
      within(summaryRow!).getByRole('button', { name: 'Inspect waterfall for page #1' }),
    );
    expect(onInspectPage).toHaveBeenCalledWith(1);

    const slowestButton = within(region).getByRole('button', {
      name: 'Open evidence for request #12',
    });
    expect(slowestButton).toHaveTextContent(
      'GET http://127.0.0.1:8001/static/app.js?token=[REDACTED]',
    );
    expect(slowestButton).toHaveTextContent('duration 1.50 s · size 293.0 KB');
    fireEvent.click(slowestButton);
    expect(onSelectRequest).toHaveBeenCalledWith(12);

    expect(within(region).getByText('Failures (1)')).toBeInTheDocument();
    const failureButton = within(region).getByRole('button', {
      name: 'Open evidence for request #13',
    });
    expect(failureButton).toHaveTextContent('Blocked');
    expect(failureButton).toHaveTextContent('Detail: BLOCKED:NON_GLOBAL_IP');
    fireEvent.click(failureButton);
    expect(onSelectRequest).toHaveBeenCalledWith(13);

    expect(within(region).getByText('Long redirect chains (1)')).toBeInTheDocument();
    expect(within(region).getByText(/2 redirect hops · Requests #14 → #15 → #16/)).toBeInTheDocument();
    expect(
      within(region).getByText(
        'Page #1 · start request #14 · final request #16',
      ),
    ).toBeInTheDocument();
    expect(within(region).getByText('http://127.0.0.1:8001/mid')).toBeInTheDocument();
    fireEvent.click(within(region).getByRole('button', { name: 'Open evidence for request #15' }));
    expect(onSelectRequest).toHaveBeenCalledWith(15);

    expect(within(region).getByText('Large assets (1)')).toBeInTheDocument();
    fireEvent.click(within(region).getByRole('button', { name: 'Open evidence for request #17' }));
    expect(onSelectRequest).toHaveBeenCalledWith(17);

    expect(within(region).getByText('High request counts per page (1)')).toBeInTheDocument();
    const highCountButton = within(region).getByRole('button', {
      name: 'Inspect waterfall for page #2',
    });
    expect(highCountButton).toHaveTextContent('Heavy');
    expect(highCountButton).toHaveTextContent(
      'http://127.0.0.1:8001/heavy · Page #2 · 25 requests',
    );
    fireEvent.click(highCountButton);
    expect(onInspectPage).toHaveBeenCalledWith(2);
  });

  it('renders the unavailable state', async () => {
    stubFetch(() =>
      jsonResponse(
        makePerformance({
          available: false,
          pages: [],
          findings: makeFindings({
            slowest_requests: [],
            failures: [],
            long_redirect_chains: [],
            large_assets: [],
            high_request_counts: [],
          }),
        }),
      ),
    );
    render(
      <PerformancePanel
        scanId="scan-1"
        scanStatus="completed"
        selectedRequestId={12}
        onSelectRequest={vi.fn()}
        onInspectPage={vi.fn()}
      />,
    );
    const region = screen.getByRole('region', { name: 'Performance' });
    await waitFor(() =>
      expect(
        within(region).getByText('Performance findings are not available yet.'),
      ).toBeInTheDocument(),
    );
    expect(within(region).queryByText(/Page summaries/)).not.toBeInTheDocument();
  });

  it('shows empty-state messages for every findings section', async () => {
    stubFetch(() =>
      jsonResponse(
        makePerformance({
          pages: [],
          findings: makeFindings({
            slowest_requests: [],
            failures: [],
            long_redirect_chains: [],
            large_assets: [],
            high_request_counts: [],
          }),
        }),
      ),
    );
    render(
      <PerformancePanel
        scanId="scan-1"
        scanStatus="completed"
        selectedRequestId={12}
        onSelectRequest={vi.fn()}
        onInspectPage={vi.fn()}
      />,
    );
    const region = screen.getByRole('region', { name: 'Performance' });
    await waitFor(() =>
      expect(within(region).getByText('Slowest requests (0)')).toBeInTheDocument(),
    );
    expect(
      within(region).getByText('No completed requests with recorded durations were found.'),
    ).toBeInTheDocument();
    expect(
      within(region).getByText(
        'No failed, blocked, unfinished, or HTTP error requests were found.',
      ),
    ).toBeInTheDocument();
    expect(
      within(region).getByText('No redirect chains met the configured hop threshold.'),
    ).toBeInTheDocument();
    expect(
      within(region).getByText('No assets met the configured size threshold.'),
    ).toBeInTheDocument();
    expect(
      within(region).getByText('No page met the configured request-count threshold.'),
    ).toBeInTheDocument();
  });

  it('marks selected evidence buttons and shows empty summary state', async () => {
    stubFetch(() =>
      jsonResponse(
        makePerformance({
          pages: [],
          findings: makeFindings(),
        }),
      ),
    );
    render(
      <PerformancePanel
        scanId="scan-1"
        scanStatus="completed"
        selectedRequestId={12}
        onSelectRequest={vi.fn()}
        onInspectPage={vi.fn()}
      />,
    );
    const region = screen.getByRole('region', { name: 'Performance' });
    await waitFor(() =>
      expect(within(region).getByText('Page summaries (0)')).toBeInTheDocument(),
    );
    expect(
      within(region).getByText('No page summaries are available for this scan.'),
    ).toBeInTheDocument();
    expect(
      within(region).getByRole('button', { name: 'Open evidence for request #12' }),
    ).toHaveAttribute('aria-pressed', 'true');
    expect(
      within(region).getByRole('button', { name: 'Open evidence for request #17' }),
    ).toHaveAttribute('aria-pressed', 'false');
  });

  it('shows an error and retries', async () => {
    let attempts = 0;
    const fetchMock = stubFetch(() => {
      attempts += 1;
      if (attempts === 1) {
        return jsonResponse(
          {
            error: {
              code: 'SCAN_NOT_FOUND',
              message: 'Scan <img src=x onerror="window.__xss = 1"> not found.',
            },
          },
          404,
        );
      }
      return jsonResponse(makePerformance());
    });
    render(
      <PerformancePanel
        scanId="scan-1"
        scanStatus="completed"
        onSelectRequest={vi.fn()}
        onInspectPage={vi.fn()}
      />,
    );
    const region = screen.getByRole('region', { name: 'Performance' });
    const alert = await within(region).findByRole('alert');
    expect(within(alert).getByText('Scan not found')).toBeInTheDocument();
    expect(alert.querySelector('img')).toBeNull();

    fireEvent.click(within(region).getByRole('button', { name: 'Retry performance' }));
    expect(await within(region).findByText('Page summaries (1)')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(within(region).queryByRole('alert')).not.toBeInTheDocument();
  });

  it('renders untrusted values as plain text only', async () => {
    const malicious = '<img src=x onerror="window.__xss = 1">';
    stubFetch(() =>
      jsonResponse(
        makePerformance({
          pages: [
            {
              page_id: 1,
              url: `http://127.0.0.1:8001/${malicious}`,
              title: malicious,
              depth: 0,
              status: 'visited',
              request_count: 1,
              failed_count: 0,
              blocked_count: 0,
              unfinished_count: 0,
              http_error_count: 0,
              total_size_bytes: 10,
              max_duration_ms: 10,
              slowest_request_id: 1,
              largest_request_id: 1,
            },
          ],
          findings: makeFindings({
            slowest_requests: [makeEvidence({ url: `http://127.0.0.1:8001/${malicious}` })],
            failures: [],
            long_redirect_chains: [
              {
                request_ids: [1, 2],
                redirect_hops: 1,
                urls: [malicious, malicious],
                status_codes: [301, 200],
                page_id: 1,
                start_request_id: 1,
                final_request_id: 2,
              },
            ],
            large_assets: [],
            high_request_counts: [
              {
                page_id: 1,
                url: `http://127.0.0.1:8001/${malicious}`,
                title: malicious,
                status: 'visited',
                request_count: 30,
              },
            ],
          }),
        }),
      ),
    );
    const { container } = render(
      <PerformancePanel
        scanId="scan-1"
        scanStatus="completed"
        onSelectRequest={vi.fn()}
        onInspectPage={vi.fn()}
      />,
    );
    const region = screen.getByRole('region', { name: 'Performance' });
    await waitFor(() =>
      expect(within(region).getByText('Page summaries (1)')).toBeInTheDocument(),
    );
    expect(within(region).getAllByText(malicious).length).toBeGreaterThanOrEqual(1);
    expect(container.querySelector('a, img, script, svg, iframe')).toBeNull();
    expect(region.querySelector('[title]')).toBeNull();
  });
});
