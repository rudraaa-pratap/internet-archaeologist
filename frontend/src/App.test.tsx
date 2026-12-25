import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import App from './App';
vi.mock('cytoscape', () => {
  interface FakeElementDefinition {
    data?: { id?: string };
  }
  interface FakeElement {
    id: () => string;
    nonempty: () => boolean;
    data: () => undefined;
    toggleClass: () => undefined;
    remove: () => undefined;
  }
  const makeElement = (id: string): FakeElement => ({
    id: () => id,
    nonempty: () => true,
    data: () => undefined,
    toggleClass: () => undefined,
    remove: () => undefined,
  });
  let elements = new Map<string, FakeElement>();
  const core = {
    on: () => undefined,
    batch: (callback: () => void) => callback(),
    getElementById: (id: string) => elements.get(id) ?? makeElement(id),
    add: (additions: FakeElementDefinition | FakeElementDefinition[]) => {
      const list = Array.isArray(additions) ? additions : [additions];
      for (const raw of list) {
        const id = raw.data?.id;
        if (typeof id === 'string') {
          elements.set(id, makeElement(id));
        }
      }
    },
    layout: () => ({ run: () => undefined }),
    destroy: () => {
      elements = new Map();
    },
  };
  const cytoscape = (options: { elements?: FakeElementDefinition[] }) => {
    elements = new Map();
    for (const raw of options.elements ?? []) {
      const id = raw.data?.id;
      if (typeof id === 'string') {
        elements.set(id, makeElement(id));
      }
    }
    return core;
  };
  return { default: cytoscape };
});

import type {
  GraphEdge,
  GraphNode,
  ScanCancelResponse,
  ScanComparisonResponse,
  ScanConfig,
  ScanCounters,
  ScanCreateResponse,
  ExportPerformance,
  ScanEventBatch,
  ScanExportResponse,
  ScanGraphResponse,
  ScanHistoryResponse,
  ScanIntelligenceResponse,
  ScanPagesResponse,
  ScanPerformanceResponse,
  ScanRequestsResponse,
  ScanStatusResponse,
  ScanStreamEvent,
  TechnologyDetection,
} from './types/api';

function makeConfig(overrides: Partial<ScanConfig> = {}): ScanConfig {
  return {
    max_pages: 20,
    max_depth: 2,
    same_origin_only: true,
    page_timeout_ms: 15000,
    settle_time_ms: 1500,
    ...overrides,
  };
}

function makeCounters(overrides: Partial<ScanCounters> = {}): ScanCounters {
  return {
    pages_visited: 0,
    requests_captured: 0,
    domains: 0,
    blocked_requests: 0,
    failed_requests: 0,
    ...overrides,
  };
}

function makeCreateResponse(overrides: Partial<ScanCreateResponse> = {}): ScanCreateResponse {
  return {
    scan_id: 'scan-1',
    status: 'queued',
    start_url: 'http://127.0.0.1:8001/',
    config: makeConfig(),
    warnings: [],
    ...overrides,
  };
}

function makeStatus(overrides: Partial<ScanStatusResponse> = {}): ScanStatusResponse {
  return {
    scan_id: 'scan-1',
    start_url: 'http://127.0.0.1:8001/',
    status: 'queued',
    started_at: null,
    finished_at: null,
    elapsed_ms: null,
    counters: makeCounters(),
    config: makeConfig(),
    warnings: [],
    cancel_requested: false,
    error: null,
    ...overrides,
  };
}

function makeGraph(overrides: Partial<ScanGraphResponse> = {}): ScanGraphResponse {
  return {
    scan_id: 'scan-1',
    status: 'completed',
    view: 'overview',
    domain: null,
    nodes: [],
    edges: [],
    ...overrides,
  };
}

function makePages(overrides: Partial<ScanPagesResponse> = {}): ScanPagesResponse {
  return {
    scan_id: 'scan-1',
    total: 0,
    limit: 500,
    offset: 0,
    items: [],
    ...overrides,
  };
}

function makeRequests(overrides: Partial<ScanRequestsResponse> = {}): ScanRequestsResponse {
  return {
    scan_id: 'scan-1',
    total: 0,
    limit: 25,
    offset: 0,
    items: [],
    ...overrides,
  };
}

function makeIntelligence(
  overrides: Partial<ScanIntelligenceResponse> = {},
): ScanIntelligenceResponse {
  return {
    scan_id: 'scan-1',
    status: 'completed',
    technology_catalog_versions: [],
    category_catalog_version: '1.0.0',
    technologies: [],
    api_patterns: [],
    categories: [],
    unclassified: [],
    ...overrides,
  };
}

function makeExportPerformance(
  overrides: Partial<ExportPerformance> = {},
): ExportPerformance {
  return {
    metric_definitions: [],
    thresholds: {
      slowest_limit: 10,
      long_redirect_min_hops: 2,
      large_asset_bytes: 262144,
      high_request_count_per_page: 20,
    },
    pages: [],
    findings: {
      slowest_requests: [],
      failures: [],
      long_redirect_chains: [],
      large_assets: [],
      high_request_counts: [],
    },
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
    ...makeExportPerformance(),
    ...overrides,
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeBatch(
  seq: number,
  status?: ScanStatusResponse,
  graph?: ScanGraphResponse,
  scanId = 'scan-1',
): ScanEventBatch {
  const events: ScanStreamEvent[] = [];
  if (status !== undefined) {
    events.push({ type: 'scan_status', data: status });
  }
  if (graph !== undefined) {
    events.push({ type: 'graph', data: graph });
  }
  return { scan_id: scanId, seq, events };
}

function sseFrame(batch: ScanEventBatch): string {
  return `id: ${batch.seq}\nevent: scan_batch\ndata: ${JSON.stringify(batch)}\n\n`;
}

function sseResponse(batches: ScanEventBatch[] = []): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const batch of batches) {
        controller.enqueue(encoder.encode(sseFrame(batch)));
      }
      controller.close();
    },
  });
  return new Response(stream, {
    status: 200,
    headers: { 'Content-Type': 'text/event-stream' },
  });
}

interface ControlledSse {
  response: Response;
  emit: (batch: ScanEventBatch) => void;
  close: () => void;
  isClosed: () => boolean;
}

function controlledSse(): ControlledSse {
  const encoder = new TextEncoder();
  let streamController: ReadableStreamDefaultController<Uint8Array> | null = null;
  let closed = false;
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      streamController = controller;
    },
    cancel() {
      closed = true;
    },
  });
  return {
    response: new Response(stream, {
      status: 200,
      headers: { 'Content-Type': 'text/event-stream' },
    }),
    emit(batch) {
      if (closed || streamController === null) {
        return;
      }
      streamController.enqueue(encoder.encode(sseFrame(batch)));
    },
    close() {
      if (closed || streamController === null) {
        return;
      }
      closed = true;
      streamController.close();
    },
    isClosed() {
      return closed;
    },
  };
}

function completedSseResponse(status: ScanStatusResponse): Response {
  return sseResponse([
    makeBatch(
      1,
      status,
      makeGraph({ scan_id: status.scan_id, status: status.status }),
      status.scan_id,
    ),
  ]);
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

async function flushAsync(rounds = 10): Promise<void> {
  await act(async () => {
    for (let index = 0; index < rounds; index += 1) {
      await Promise.resolve();
    }
  });
}

function setupFetch(): ReturnType<typeof vi.fn<typeof fetch>> {
  const fetchMock = vi.fn<typeof fetch>();
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

function progressRegion(): HTMLElement {
  return screen.getByRole('region', { name: 'Scan progress' });
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('scan dashboard', () => {
  it('shows the empty state, default values and server limits', () => {
    render(<App />);
    expect(screen.getByText(/No scan started yet/i)).toBeInTheDocument();
    expect(screen.getByLabelText('URL')).toHaveValue('');
    expect(screen.getByLabelText('Max pages')).toHaveValue(20);
    expect(screen.getByLabelText('Max depth')).toHaveValue(2);
    expect(screen.getByText(/1–50 pages \(cap 50\)/i)).toBeInTheDocument();
    expect(screen.getByText(/cap depth 3/i)).toBeInTheDocument();
  });

  it('validates required fields and whole numbers before calling the API', async () => {
    const fetchMock = setupFetch();
    render(<App />);

    fireEvent.change(screen.getByLabelText('Max pages'), { target: { value: '1.5' } });
    fireEvent.change(screen.getByLabelText('Max depth'), { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));

    expect(await screen.findByText('Enter a URL to scan.')).toBeInTheDocument();
    expect(screen.getByText('Max pages must be a whole number.')).toBeInTheDocument();
    expect(screen.getByText('Max depth must be a whole number.')).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    ['INVALID_URL', 'Invalid URL', 'URL must include an http or https scheme.'],
    ['BLOCKED_TARGET', 'Target blocked', "Target IP '127.0.0.1' is not globally routable."],
    ['INVALID_CONFIG', 'Invalid scan settings', 'max_pages: Input should be a valid integer'],
    ['SCAN_ALREADY_RUNNING', 'A scan is already running', 'Another scan is already running (MAX_CONCURRENT_SCANS=1).'],
  ])('shows a readable %s error from the backend', async (code, title, message) => {
    const fetchMock = setupFetch();
    fetchMock.mockResolvedValueOnce(jsonResponse({ error: { code, message } }, 400));
    const user = userEvent.setup();
    render(<App />);

    await user.type(screen.getByLabelText('URL'), 'http://127.0.0.1:8001/');
    await user.click(screen.getByRole('button', { name: 'Start scan' }));

    const alert = await screen.findByRole('alert');
    expect(within(alert).getByText(title)).toBeInTheDocument();
    expect(within(alert).getByText(message)).toBeInTheDocument();
    expect(within(alert).getByText(`Code: ${code}`)).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('button', { name: 'Start scan' })).toBeEnabled();
  });

  it('submits out-of-range limits and shows clamping warnings and loading state', async () => {
    vi.useFakeTimers();
    const fetchMock = setupFetch();
    const warnings = [
      'max_pages clamped from 999 to 50 (server cap 50)',
      'max_depth clamped from 9 to 3 (server cap 3)',
    ];
    const statusDeferred = deferred<Response>();
    fetchMock
      .mockResolvedValueOnce(jsonResponse(makeCreateResponse({ warnings }), 201))
      .mockImplementationOnce(() => statusDeferred.promise);

    render(<App />);
    fireEvent.change(screen.getByLabelText('URL'), {
      target: { value: 'http://127.0.0.1:8001/' },
    });
    fireEvent.change(screen.getByLabelText('Max pages'), { target: { value: '999' } });
    fireEvent.change(screen.getByLabelText('Max depth'), { target: { value: '9' } });
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await flushAsync();

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const createCall = fetchMock.mock.calls[0];
    expect(JSON.parse(String(createCall?.[1]?.body))).toEqual({
      url: 'http://127.0.0.1:8001/',
      max_pages: 999,
      max_depth: 9,
    });

    const region = progressRegion();
    expect(within(region).getByText('Loading scan status…')).toBeInTheDocument();
    expect(within(region).getByText(warnings[0]!)).toBeInTheDocument();
    expect(within(region).getByText(warnings[1]!)).toBeInTheDocument();
    expect(within(region).getByRole('button', { name: 'Cancel scan' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start scan' })).toBeDisabled();

    const initialStatus = makeStatus({
      status: 'running',
      elapsed_ms: 1500,
      warnings,
      counters: makeCounters({
        pages_visited: 11,
        requests_captured: 22,
        domains: 33,
        blocked_requests: 44,
        failed_requests: 55,
      }),
    });
    await act(async () => {
      statusDeferred.resolve(
        sseResponse([
          makeBatch(1, initialStatus, makeGraph({ status: 'running' })),
        ]),
      );
      await statusDeferred.promise;
    });
    await flushAsync();

    expect(within(region).queryByText('Loading scan status…')).not.toBeInTheDocument();
    expect(within(region).getByText('Running')).toBeInTheDocument();
    expect(within(region).getByText('1.5 s')).toBeInTheDocument();
    expect(within(region).getByText('11')).toBeInTheDocument();
    expect(within(region).getByText('22')).toBeInTheDocument();
    expect(within(region).getByText('33')).toBeInTheDocument();
    expect(within(region).getByText('44')).toBeInTheDocument();
    expect(within(region).getByText('55')).toBeInTheDocument();
    expect(within(region).getByText(warnings[0]!)).toBeInTheDocument();
  });

  it('streams live progress without polling and stops at a completed status', async () => {
    vi.useFakeTimers();
    const fetchMock = setupFetch();
    const sse = controlledSse();
    fetchMock
      .mockResolvedValueOnce(jsonResponse(makeCreateResponse(), 201))
      .mockResolvedValueOnce(sse.response)
      .mockResolvedValueOnce(jsonResponse(makeIntelligence()))
      .mockResolvedValueOnce(jsonResponse(makePerformance()))
      .mockResolvedValueOnce(jsonResponse(makeGraph()))
      .mockResolvedValueOnce(jsonResponse(makePages()))
      .mockResolvedValueOnce(jsonResponse(makeRequests()));

    render(<App />);
    fireEvent.change(screen.getByLabelText('URL'), {
      target: { value: 'http://127.0.0.1:8001/' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await flushAsync();

    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[1]?.[0]).toBe('/api/scans/scan-1/events');
    expect(new Headers(fetchMock.mock.calls[1]?.[1]?.headers).get('Accept')).toBe(
      'text/event-stream',
    );

    await act(async () => {
      sse.emit(
        makeBatch(
          1,
          makeStatus({ status: 'running' }),
          makeGraph({ status: 'running' }),
        ),
      );
      await Promise.resolve();
    });
    await flushAsync();
    expect(within(progressRegion()).getByText('Running')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(2);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);

    await act(async () => {
      sse.emit(
        makeBatch(
          2,
          makeStatus({ status: 'completed', elapsed_ms: 2500 }),
          makeGraph({ status: 'completed' }),
        ),
      );
      await Promise.resolve();
    });
    await flushAsync();

    const region = progressRegion();
    expect(within(region).getByText('Completed')).toBeInTheDocument();
    expect(within(region).getByText('Scan completed.')).toBeInTheDocument();
    expect(within(region).queryByRole('button', { name: 'Cancel scan' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start scan' })).toBeEnabled();
    expect(fetchMock).toHaveBeenCalledTimes(7);
    expect(fetchMock.mock.calls[2]?.[0]).toBe('/api/scans/scan-1/intelligence');
    expect(fetchMock.mock.calls[3]?.[0]).toBe('/api/scans/scan-1/performance');
    expect(fetchMock.mock.calls[4]?.[0]).toBe('/api/scans/scan-1/graph?view=overview');
    expect(
      within(screen.getByRole('region', { name: 'Intelligence' })).getByText(
        'No technology matches were inferred from the retained observations.',
      ),
    ).toBeInTheDocument();
    expect(
      within(screen.getByRole('region', { name: 'Graph' })).getByText(
        'No graph data is available for this scan.',
      ),
    ).toBeInTheDocument();
    expect(fetchMock.mock.calls[5]?.[0]).toBe('/api/scans/scan-1/pages?limit=500&offset=0');
    expect(fetchMock.mock.calls[6]?.[0]).toBe('/api/scans/scan-1/requests?limit=25&offset=0');
    expect(
      within(screen.getByRole('region', { name: 'Requests' })).getByText(
        'No requests were captured for this scan.',
      ),
    ).toBeInTheDocument();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(fetchMock).toHaveBeenCalledTimes(7);
  });

  it('shows a captured-graph blast-radius estimate for an entered domain', async () => {
    const fetchMock = setupFetch();
    const sse = controlledSse();
    fetchMock
      .mockResolvedValueOnce(jsonResponse(makeCreateResponse(), 201))
      .mockResolvedValueOnce(sse.response)
      .mockResolvedValueOnce(jsonResponse(makeIntelligence()))
      .mockResolvedValueOnce(jsonResponse(makePerformance()))
      .mockResolvedValueOnce(jsonResponse(makeGraph()))
      .mockResolvedValueOnce(jsonResponse(makePages()))
      .mockResolvedValueOnce(jsonResponse(makeRequests()))
      .mockResolvedValueOnce(
        jsonResponse({
          scan_id: 'scan-1',
          status: 'completed',
          domain: 'localhost',
          hostnames: ['localhost'],
          is_first_party: false,
          estimate: true,
          basis: 'captured_graph',
          summary: {
            pages: 1,
            resources: 1,
            requests: 1,
            blocked_requests: 0,
            failed_requests: 0,
          },
          pages: [
            {
              node_id: 1,
              stable_key: 'page:http://127.0.0.1:8001/',
              url: 'http://127.0.0.1:8001/',
              title: 'Fixture Home',
              depth: 0,
              page_status: 'visited',
              reasons: ['domain_used_by_page', 'hosted_resource_requested'],
              request_count: 1,
              status_mix: {
                http_status_counts: [{ status_code: 200, count: 1 }],
                blocked: 0,
                failed: 0,
                unfinished: 0,
                unknown: 0,
              },
              evidence: { edge_ids: [14], request_ids: [8] },
            },
          ],
          resources: [
            {
              node_id: 7,
              stable_key: 'resource:http://localhost:8001/third-party/tracker.js',
              url: 'http://localhost:8001/third-party/tracker.js',
              norm_key: 'http://localhost:8001/third-party/tracker.js',
              hostname: 'localhost',
              resource_types: ['script'],
              is_first_party: false,
              request_count: 1,
              status_mix: {
                http_status_counts: [{ status_code: 200, count: 1 }],
                blocked: 0,
                failed: 0,
                unfinished: 0,
                unknown: 0,
              },
              requesting_page_node_ids: [1],
              evidence: { edge_ids: [23], request_ids: [8] },
            },
          ],
          limitations: 'Captured-graph estimate derived only from stored observations.',
        }),
      );

    render(<App />);
    fireEvent.change(screen.getByLabelText('URL'), {
      target: { value: 'http://127.0.0.1:8001/' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await flushAsync();
    await act(async () => {
      sse.emit(
        makeBatch(
          1,
          makeStatus({ status: 'completed', elapsed_ms: 2500 }),
          makeGraph({ status: 'completed' }),
        ),
      );
      await Promise.resolve();
    });
    await flushAsync();
    expect(fetchMock).toHaveBeenCalledTimes(7);

    const blastRegion = screen.getByRole('region', { name: 'Blast radius' });
    fireEvent.change(within(blastRegion).getByLabelText('Domain or hostname'), {
      target: { value: 'localhost' },
    });
    fireEvent.click(within(blastRegion).getByRole('button', { name: 'Show blast radius' }));
    await flushAsync();

    expect(fetchMock.mock.calls[7]?.[0]).toBe(
      '/api/scans/scan-1/blast-radius?domain=localhost',
    );
    expect(
      within(blastRegion).getByText('Third-party · localhost'),
    ).toBeInTheDocument();
    expect(
      within(blastRegion).getByText('http://localhost:8001/third-party/tracker.js'),
    ).toBeInTheDocument();
    expect(
      within(blastRegion).getByText(
        'Captured-graph estimate derived only from stored observations.',
      ),
    ).toBeInTheDocument();
  });

  it('renders live overview graph snapshots from the SSE stream while a scan is running', async () => {
    const fetchMock = setupFetch();
    const sse = controlledSse();
    fetchMock
      .mockResolvedValueOnce(jsonResponse(makeCreateResponse(), 201))
      .mockResolvedValueOnce(sse.response);

    render(<App />);
    fireEvent.change(screen.getByLabelText('URL'), {
      target: { value: 'http://127.0.0.1:8001/' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await flushAsync();

    const graphRegion = () => screen.getByRole('region', { name: 'Graph' });
    expect(
      within(graphRegion()).getByText(
        'Live graph updates as pages are observed. Waiting for the first page…',
      ),
    ).toBeInTheDocument();

    const pageNode: GraphNode = {
      id: 1,
      node_type: 'page',
      stable_key: 'page:http://127.0.0.1:8001/',
      label: 'Home — Fixture',
      metadata: {},
    };
    const domainNode: GraphNode = {
      id: 2,
      node_type: 'domain',
      stable_key: 'domain:127.0.0.1',
      label: '127.0.0.1',
      metadata: {},
    };
    const edge: GraphEdge = {
      id: 11,
      source_id: 1,
      target_id: 2,
      relation: 'DOMAIN_USED_BY_PAGE',
      request_id: 1,
      evidence_page_id: null,
      metadata: { count: 1 },
    };

    await act(async () => {
      sse.emit(
        makeBatch(
          1,
          makeStatus({ status: 'running' }),
          makeGraph({ status: 'running', nodes: [pageNode], edges: [] }),
        ),
      );
      await Promise.resolve();
    });
    await flushAsync();
    expect(within(graphRegion()).getByText('1 node · 0 edges')).toBeInTheDocument();
    expect(within(graphRegion()).getByText(/Live overview graph/)).toBeInTheDocument();
    expect(within(progressRegion()).getByText('Running')).toBeInTheDocument();

    await act(async () => {
      sse.emit(
        makeBatch(
          2,
          makeStatus({ status: 'running' }),
          makeGraph({
            status: 'running',
            nodes: [pageNode, domainNode],
            edges: [edge],
          }),
        ),
      );
      await Promise.resolve();
    });
    await flushAsync();
    expect(within(graphRegion()).getByText('2 nodes · 1 edge')).toBeInTheDocument();
    expect(
      within(graphRegion()).getByRole('img', { name: 'Interactive graph canvas' }),
    ).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('opens the evidence drawer from a request row and loads scan export once', async () => {
    vi.useFakeTimers();
    const fetchMock = setupFetch();
    const page = {
      id: 1,
      url: 'http://127.0.0.1:8001/',
      norm_key: 'http://127.0.0.1:8001/',
      title: 'Home — Fixture',
      depth: 0,
      status: 'visited' as const,
      visited_at: null,
      links_json: [],
    };
    const request = {
      id: 12,
      page_id: 1,
      url: 'http://127.0.0.1:8001/static/app.js',
      method: 'GET',
      resource_type: 'script',
      status_code: 200,
      started_ms: 15,
      duration_ms: 20,
      size_bytes: 800,
      failed: false,
      failure_text: null,
      blocked: false,
      redirected_from_id: null,
      page_url: 'http://127.0.0.1:8001/',
      page_title: 'Home — Fixture',
    };
    const exportData: ScanExportResponse = {
      scan: {
        id: 'scan-1',
        start_url: 'http://127.0.0.1:8001/',
        status: 'completed',
        started_at: null,
        finished_at: null,
        elapsed_ms: 100,
        error: null,
        cancel_requested: false,
        warnings: [],
      },
      config: {},
      environment: null,
      limitations: '',
      pages: [page],
      requests: [request],
      domains: [],
      graph: {
        nodes: [
          {
            id: 1,
            node_type: 'page',
            stable_key: 'page:http://127.0.0.1:8001/',
            label: 'Home — Fixture',
            metadata: {},
          },
          {
            id: 2,
            node_type: 'resource',
            stable_key: 'resource:http://127.0.0.1:8001/static/app.js',
            label: 'http://127.0.0.1:8001/static/app.js',
            metadata: {},
          },
        ],
        edges: [
          {
            id: 11,
            source_id: 1,
            target_id: 2,
            relation: 'PAGE_REQUESTED',
            request_id: 12,
            evidence_page_id: null,
            metadata: { count: 1 },
          },
        ],
      },
      intelligence: {
        technology_catalog_versions: [],
        category_catalog_version: '1.0.0',
        technologies: [],
        api_patterns: [],
        categories: [],
        unclassified: [],
      },
      performance: makeExportPerformance(),
    };
    fetchMock
      .mockResolvedValueOnce(jsonResponse(makeCreateResponse(), 201))
      .mockResolvedValueOnce(completedSseResponse(makeStatus({ status: 'completed' })))
      .mockResolvedValueOnce(jsonResponse(makeIntelligence()))
      .mockResolvedValueOnce(jsonResponse(makePerformance()))
      .mockResolvedValueOnce(jsonResponse(makeGraph()))
      .mockResolvedValueOnce(jsonResponse(makePages({ total: 1, items: [page] })))
      .mockResolvedValueOnce(jsonResponse(makeRequests({ total: 1, items: [request] })))
      .mockResolvedValueOnce(jsonResponse(exportData));

    render(<App />);
    fireEvent.change(screen.getByLabelText('URL'), {
      target: { value: 'http://127.0.0.1:8001/' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await flushAsync();
    expect(fetchMock).toHaveBeenCalledTimes(7);

    fireEvent.click(
      screen.getByRole('button', { name: 'Open evidence for request #12' }),
    );
    await flushAsync();
    const dialog = screen.getByRole('dialog', { name: 'Evidence' });
    expect(within(dialog).getByText('Request fields')).toBeInTheDocument();
    expect(within(dialog).getByText('http://127.0.0.1:8001/static/app.js')).toBeInTheDocument();
    expect(
      within(dialog).getByText('Graph edges referencing this request (1)'),
    ).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(8);
    expect(fetchMock.mock.calls[7]?.[0]).toBe('/api/scans/scan-1/export');

    fireEvent.click(within(dialog).getByRole('button', { name: 'Close evidence drawer' }));
    expect(screen.queryByRole('dialog', { name: 'Evidence' })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Open evidence for request #12' }));
    await flushAsync();
    expect(screen.getByRole('dialog', { name: 'Evidence' })).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(8);
  });

  it('opens technology evidence from the intelligence panel and labels observations', async () => {
    vi.useFakeTimers();
    const fetchMock = setupFetch();
    const technology: TechnologyDetection = {
      rule_id: 'tech-wordpress',
      rule_version: '1.0.0',
      name: 'WordPress',
      category: 'cms',
      description: 'Content management system.',
      confidence: 'high',
      interpretation: 'inferred',
      evidence_total: 1,
      evidence: [
        {
          kind: 'html_marker',
          page_id: 1,
          request_id: null,
          field: 'meta_generator',
          observed_value: 'WordPress 6.4',
          matched_pattern: '^WordPress',
        },
      ],
    };
    const intelligence = {
      technology_catalog_versions: ['1.0.0'],
      category_catalog_version: '1.0.0',
      technologies: [technology],
      api_patterns: [],
      categories: [],
      unclassified: [],
    };
    const page = {
      id: 1,
      url: 'http://127.0.0.1:8001/',
      norm_key: 'http://127.0.0.1:8001/',
      title: 'Home — Fixture',
      depth: 0,
      status: 'visited' as const,
      visited_at: null,
      links_json: [],
    };
    const exportData: ScanExportResponse = {
      scan: {
        id: 'scan-1',
        start_url: 'http://127.0.0.1:8001/',
        status: 'completed',
        started_at: null,
        finished_at: null,
        elapsed_ms: 100,
        error: null,
        cancel_requested: false,
        warnings: [],
      },
      config: {},
      environment: null,
      limitations: '',
      pages: [page],
      requests: [],
      domains: [],
      graph: { nodes: [], edges: [] },
      intelligence,
      performance: makeExportPerformance(),
    };
    fetchMock
      .mockResolvedValueOnce(jsonResponse(makeCreateResponse(), 201))
      .mockResolvedValueOnce(completedSseResponse(makeStatus({ status: 'completed' })))
      .mockResolvedValueOnce(
        jsonResponse({ scan_id: 'scan-1', status: 'completed', ...intelligence }),
      )
      .mockResolvedValueOnce(jsonResponse(makePerformance()))
      .mockResolvedValueOnce(jsonResponse(makeGraph()))
      .mockResolvedValueOnce(jsonResponse(makePages({ total: 1, items: [page] })))
      .mockResolvedValueOnce(jsonResponse(makeRequests()))
      .mockResolvedValueOnce(jsonResponse(exportData));

    render(<App />);
    fireEvent.change(screen.getByLabelText('URL'), {
      target: { value: 'http://127.0.0.1:8001/' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await flushAsync();
    expect(fetchMock).toHaveBeenCalledTimes(7);

    expect(within(screen.getByRole('region', { name: 'Graph' })).getByText('Observed')).toBeInTheDocument();
    expect(
      within(screen.getByRole('region', { name: 'Requests' })).getByText('Observed'),
    ).toBeInTheDocument();
    const intelligenceRegion = screen.getByRole('region', { name: 'Intelligence' });
    expect(within(intelligenceRegion).getAllByText('Inferred').length).toBeGreaterThanOrEqual(1);

    fireEvent.click(within(intelligenceRegion).getByRole('button', { name: /WordPress/ }));
    await flushAsync();
    const dialog = screen.getByRole('dialog', { name: 'Evidence' });
    expect(within(dialog).getByText('Technology evidence')).toBeInTheDocument();
    expect(within(dialog).getByText('tech-wordpress')).toBeInTheDocument();
    expect(within(dialog).getByText('WordPress 6.4')).toBeInTheDocument();
    expect(within(dialog).getByText('^WordPress')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(8);
    expect(fetchMock.mock.calls[7]?.[0]).toBe('/api/scans/scan-1/export');
  });

  it('inspects a page waterfall from performance findings and opens request evidence', async () => {
    vi.useFakeTimers();
    const fetchMock = setupFetch();
    const page = {
      id: 1,
      url: 'http://127.0.0.1:8001/',
      norm_key: 'http://127.0.0.1:8001/',
      title: 'Home — Fixture',
      depth: 0,
      status: 'visited' as const,
      visited_at: null,
      links_json: [],
    };
    const request = {
      id: 12,
      page_id: 1,
      url: 'http://127.0.0.1:8001/static/app.js?token=[REDACTED]',
      method: 'GET',
      resource_type: 'script',
      status_code: 200,
      started_ms: 15,
      duration_ms: 20,
      size_bytes: 800,
      failed: false,
      failure_text: null,
      blocked: false,
      redirected_from_id: null,
      page_url: 'http://127.0.0.1:8001/',
      page_title: 'Home — Fixture',
    };
    const performance = makePerformance({
      pages: [
        {
          page_id: 1,
          url: 'http://127.0.0.1:8001/',
          title: 'Home — Fixture',
          depth: 0,
          status: 'visited',
          request_count: 1,
          failed_count: 0,
          blocked_count: 0,
          unfinished_count: 0,
          http_error_count: 0,
          total_size_bytes: 800,
          max_duration_ms: 20,
          slowest_request_id: 12,
          largest_request_id: 12,
        },
      ],
      findings: {
        slowest_requests: [
          {
            request_id: 12,
            page_id: 1,
            url: request.url,
            method: 'GET',
            resource_type: 'script',
            status_code: 200,
            started_ms: 15,
            duration_ms: 20,
            size_bytes: 800,
            failed: false,
            blocked: false,
            failure_text: null,
          },
        ],
        failures: [],
        long_redirect_chains: [],
        large_assets: [],
        high_request_counts: [],
      },
    });
    const waterfall = {
      scan_id: 'scan-1',
      status: 'completed',
      page,
      timeline_end_ms: 35,
      requests: [request],
    };
    const exportData: ScanExportResponse = {
      scan: {
        id: 'scan-1',
        start_url: 'http://127.0.0.1:8001/',
        status: 'completed',
        started_at: null,
        finished_at: null,
        elapsed_ms: 100,
        error: null,
        cancel_requested: false,
        warnings: [],
      },
      config: {},
      environment: null,
      limitations: '',
      pages: [page],
      requests: [request],
      domains: [],
      graph: { nodes: [], edges: [] },
      intelligence: {
        technology_catalog_versions: [],
        category_catalog_version: '1.0.0',
        technologies: [],
        api_patterns: [],
        categories: [],
        unclassified: [],
      },
      performance: makeExportPerformance(),
    };
    fetchMock
      .mockResolvedValueOnce(jsonResponse(makeCreateResponse(), 201))
      .mockResolvedValueOnce(completedSseResponse(makeStatus({ status: 'completed' })))
      .mockResolvedValueOnce(jsonResponse(makeIntelligence()))
      .mockResolvedValueOnce(jsonResponse(performance))
      .mockResolvedValueOnce(jsonResponse(makeGraph()))
      .mockResolvedValueOnce(jsonResponse(makePages({ total: 1, items: [page] })))
      .mockResolvedValueOnce(jsonResponse(makeRequests({ total: 1, items: [request] })))
      .mockResolvedValueOnce(jsonResponse(waterfall))
      .mockResolvedValueOnce(jsonResponse(exportData));

    render(<App />);
    fireEvent.change(screen.getByLabelText('URL'), {
      target: { value: 'http://127.0.0.1:8001/' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await flushAsync();
    expect(fetchMock).toHaveBeenCalledTimes(7);

    const performanceRegion = screen.getByRole('region', { name: 'Performance' });
    expect(within(performanceRegion).getByText('Observed')).toBeInTheDocument();
    const waterfallRegion = screen.getByRole('region', { name: 'Waterfall' });
    expect(within(waterfallRegion).getByText('Observed')).toBeInTheDocument();
    expect(
      within(waterfallRegion).getByText('Select a page in Performance to inspect its waterfall.'),
    ).toBeInTheDocument();

    fireEvent.click(
      within(performanceRegion).getByRole('button', { name: 'Inspect waterfall for page #1' }),
    );
    await flushAsync();
    expect(fetchMock).toHaveBeenCalledTimes(8);
    expect(fetchMock.mock.calls[7]?.[0]).toBe('/api/scans/scan-1/pages/1/waterfall');
    expect(
      within(waterfallRegion).getByText('http://127.0.0.1:8001/static/app.js?token=[REDACTED]'),
    ).toBeInTheDocument();

    fireEvent.click(
      within(waterfallRegion).getByRole('button', { name: 'Open evidence for request #12' }),
    );
    await flushAsync();
    expect(fetchMock).toHaveBeenCalledTimes(9);
    expect(fetchMock.mock.calls[8]?.[0]).toBe('/api/scans/scan-1/export');
    const dialog = screen.getByRole('dialog', { name: 'Evidence' });
    expect(within(dialog).getByText('Request fields')).toBeInTheDocument();
    expect(
      within(dialog).getByText('http://127.0.0.1:8001/static/app.js?token=[REDACTED]'),
    ).toBeInTheDocument();
  });

  it('closes the live stream when the component unmounts', async () => {
    const fetchMock = setupFetch();
    const sse = controlledSse();
    fetchMock
      .mockResolvedValueOnce(jsonResponse(makeCreateResponse(), 201))
      .mockResolvedValueOnce(sse.response);

    const { unmount } = render(<App />);
    fireEvent.change(screen.getByLabelText('URL'), {
      target: { value: 'http://127.0.0.1:8001/' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await flushAsync();
    expect(fetchMock).toHaveBeenCalledTimes(2);

    const signal = fetchMock.mock.calls[1]?.[1]?.signal;
    expect(signal?.aborted).toBe(false);
    unmount();
    await flushAsync();
    expect(signal?.aborted).toBe(true);
    expect(sse.isClosed()).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('shows a connection problem when the stream ends early and resumes with Retry from Last-Event-ID', async () => {
    const fetchMock = setupFetch();
    const resumed = controlledSse();
    fetchMock
      .mockResolvedValueOnce(jsonResponse(makeCreateResponse(), 201))
      .mockResolvedValueOnce(
        sseResponse([
          makeBatch(
            1,
            makeStatus({
              status: 'queued',
              counters: makeCounters({ pages_visited: 3, requests_captured: 7 }),
            }),
            makeGraph({ status: 'queued' }),
          ),
        ]),
      )
      .mockResolvedValueOnce(resumed.response);

    render(<App />);
    fireEvent.change(screen.getByLabelText('URL'), {
      target: { value: 'http://127.0.0.1:8001/' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await flushAsync();
    expect(fetchMock).toHaveBeenCalledTimes(2);

    const region = progressRegion();
    const alert = within(region).getByRole('alert');
    expect(within(alert).getByText('Connection problem')).toBeInTheDocument();
    expect(within(alert).getByText(/ended unexpectedly/)).toBeInTheDocument();
    expect(within(region).getByText('Queued')).toBeInTheDocument();
    expect(within(region).getByText('3')).toBeInTheDocument();
    expect(within(region).getByText('7')).toBeInTheDocument();

    fireEvent.click(within(region).getByRole('button', { name: 'Retry' }));
    await flushAsync();
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(fetchMock.mock.calls[2]?.[0]).toBe('/api/scans/scan-1/events');
    expect(new Headers(fetchMock.mock.calls[2]?.[1]?.headers).get('Last-Event-ID')).toBe('1');

    await act(async () => {
      resumed.emit(
        makeBatch(
          2,
          makeStatus({ status: 'running' }),
          makeGraph({ status: 'running' }),
        ),
      );
      await Promise.resolve();
    });
    await flushAsync();

    expect(within(region).queryByText('Connection problem')).not.toBeInTheDocument();
    expect(within(region).getByText('Running')).toBeInTheDocument();
  });

  it('cancels a running scan, shows the cancelling state, and stops after the cancelled event', async () => {
    vi.useFakeTimers();
    const fetchMock = setupFetch();
    const sse = controlledSse();
    const cancelResponse: ScanCancelResponse = {
      scan_id: 'scan-1',
      status: 'running',
      cancel_requested: true,
    };
    fetchMock
      .mockResolvedValueOnce(jsonResponse(makeCreateResponse(), 201))
      .mockResolvedValueOnce(sse.response)
      .mockResolvedValueOnce(jsonResponse(cancelResponse))
      .mockResolvedValueOnce(jsonResponse(makeIntelligence({ status: 'cancelled' })))
      .mockResolvedValueOnce(jsonResponse(makePerformance({ status: 'cancelled' })))
      .mockResolvedValueOnce(jsonResponse(makeGraph({ status: 'cancelled' })))
      .mockResolvedValueOnce(jsonResponse(makePages()))
      .mockResolvedValueOnce(jsonResponse(makeRequests()));

    render(<App />);
    fireEvent.change(screen.getByLabelText('URL'), {
      target: { value: 'http://127.0.0.1:8001/' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await flushAsync();

    await act(async () => {
      sse.emit(
        makeBatch(
          1,
          makeStatus({ status: 'running' }),
          makeGraph({ status: 'running' }),
        ),
      );
      await Promise.resolve();
    });
    await flushAsync();

    const region = progressRegion();
    expect(within(region).getByText('Running')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start scan' })).toBeDisabled();

    fireEvent.click(within(region).getByRole('button', { name: 'Cancel scan' }));
    await flushAsync();

    expect(fetchMock).toHaveBeenCalledTimes(3);
    const cancelCall = fetchMock.mock.calls[2];
    expect(cancelCall?.[0]).toBe('/api/scans/scan-1/cancel');
    expect(cancelCall?.[1]?.method).toBe('POST');
    expect(within(region).getByRole('button', { name: 'Cancelling…' })).toBeDisabled();
    expect(
      within(region).getByText('Cancellation requested. Waiting for the scan to stop.'),
    ).toBeInTheDocument();

    await act(async () => {
      sse.emit(
        makeBatch(
          2,
          makeStatus({ status: 'cancelled', cancel_requested: true }),
          makeGraph({ status: 'cancelled' }),
        ),
      );
      await Promise.resolve();
    });
    await flushAsync();

    expect(within(region).getByText('Cancelled')).toBeInTheDocument();
    expect(within(region).getByText('Scan cancelled.')).toBeInTheDocument();
    expect(
      within(region).queryByRole('button', { name: 'Cancelling…' }),
    ).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start scan' })).toBeEnabled();
    expect(fetchMock).toHaveBeenCalledTimes(8);
    expect(fetchMock.mock.calls[3]?.[0]).toBe('/api/scans/scan-1/intelligence');
    expect(fetchMock.mock.calls[4]?.[0]).toBe('/api/scans/scan-1/performance');
    expect(fetchMock.mock.calls[5]?.[0]).toBe('/api/scans/scan-1/graph?view=overview');
    expect(fetchMock.mock.calls[6]?.[0]).toBe('/api/scans/scan-1/pages?limit=500&offset=0');
    expect(fetchMock.mock.calls[7]?.[0]).toBe('/api/scans/scan-1/requests?limit=25&offset=0');

    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(fetchMock).toHaveBeenCalledTimes(8);
  });

  it('shows a failed gate scan, renders untrusted values as plain text, and stops streaming', async () => {
    vi.useFakeTimers();
    const fetchMock = setupFetch();
    const maliciousWarning = '<script>window.__xss = 1</script> warning';
    const maliciousError =
      '<img src=x onerror="window.__xss = 2"> Non-fixture targets are disabled until the egress proxy is implemented';
    fetchMock
      .mockResolvedValueOnce(
        jsonResponse(
          makeCreateResponse({
            start_url: 'http://example.com/?q=<img src=x onerror="window.__xss = 3">',
            warnings: [maliciousWarning],
          }),
          201,
        ),
      )
      .mockResolvedValueOnce(
        completedSseResponse(
          makeStatus({
            status: 'failed',
            start_url: 'http://example.com/?q=<img src=x onerror="window.__xss = 3">',
            warnings: [maliciousWarning],
            error: maliciousError,
          }),
        ),
      )
      .mockResolvedValueOnce(jsonResponse(makeIntelligence({ status: 'failed' })))
      .mockResolvedValueOnce(jsonResponse(makePerformance({ status: 'failed' })))
      .mockResolvedValueOnce(jsonResponse(makeGraph({ status: 'failed' })))
      .mockResolvedValueOnce(jsonResponse(makePages()))
      .mockResolvedValueOnce(jsonResponse(makeRequests()));

    render(<App />);
    fireEvent.change(screen.getByLabelText('URL'), {
      target: { value: 'http://example.com/' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await flushAsync();

    const region = progressRegion();
    const alert = within(region).getByRole('alert');
    expect(within(alert).getByText('Scan failed')).toBeInTheDocument();
    expect(within(alert).getByText(maliciousError)).toBeInTheDocument();
    const statusValue = within(region).getByText('Status').nextElementSibling;
    expect(statusValue).toHaveTextContent('Failed');
    expect(within(region).getByText(maliciousWarning)).toBeInTheDocument();
    expect(
      within(region).getByText('http://example.com/?q=<img src=x onerror="window.__xss = 3">'),
    ).toBeInTheDocument();
    expect(region.querySelector('img, script, a')).toBeNull();
    expect(document.querySelector('img')).toBeNull();
    expect(screen.getByRole('button', { name: 'Start scan' })).toBeEnabled();
    expect(fetchMock).toHaveBeenCalledTimes(7);
    expect(fetchMock.mock.calls[2]?.[0]).toBe('/api/scans/scan-1/intelligence');
    expect(fetchMock.mock.calls[3]?.[0]).toBe('/api/scans/scan-1/performance');
    expect(fetchMock.mock.calls[4]?.[0]).toBe('/api/scans/scan-1/graph?view=overview');
    expect(
      within(screen.getByRole('region', { name: 'Graph' })).getByText(
        'No graph data is available for this scan.',
      ),
    ).toBeInTheDocument();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(fetchMock).toHaveBeenCalledTimes(7);
  });

  it('compares the finished active scan against a baseline scan in the Time Machine panel', async () => {
    vi.useFakeTimers();
    const fetchMock = setupFetch();
    const comparison: ScanComparisonResponse = {
      base_scan_id: 'scan-0',
      candidate_scan_id: 'scan-1',
      comparable: false,
      warnings: [
        {
          code: 'CONFIG_MISMATCH',
          field: 'config.max_pages',
          message: "Crawl setting 'max_pages' differs between scans (10 vs 20).",
        },
      ],
      summary: {
        pages: { added: 1, removed: 0, retained: 1, changed: 0 },
        domains: { added: 0, removed: 0, retained: 1, changed: 0 },
        resources: { added: 0, removed: 0, retained: 0, changed: 0 },
      },
      pages: {
        added: [
          {
            stable_key: 'page:http://127.0.0.1:8001/about',
            url: 'http://127.0.0.1:8001/about',
            title: 'About',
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
      domains: { added: [], removed: [], retained: [] },
      resources: { added: [], removed: [], retained: [] },
      limitations: 'Derived comparison of two stored scans only.',
    };

    fetchMock
      .mockResolvedValueOnce(jsonResponse(makeCreateResponse(), 201))
      .mockResolvedValueOnce(completedSseResponse(makeStatus({ status: 'completed' })))
      .mockResolvedValueOnce(jsonResponse(makeIntelligence()))
      .mockResolvedValueOnce(jsonResponse(makePerformance()))
      .mockResolvedValueOnce(jsonResponse(makeGraph()))
      .mockResolvedValueOnce(jsonResponse(makePages()))
      .mockResolvedValueOnce(jsonResponse(makeRequests()))
      .mockResolvedValueOnce(jsonResponse(comparison));

    render(<App />);
    fireEvent.change(screen.getByLabelText('URL'), {
      target: { value: 'http://127.0.0.1:8001/' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await flushAsync();

    const compareSection = screen.getByRole('region', { name: 'Time Machine comparison' });
    fireEvent.change(within(compareSection).getByLabelText('Baseline scan ID'), {
      target: { value: 'scan-0' },
    });
    fireEvent.click(within(compareSection).getByRole('button', { name: 'Compare scans' }));
    await flushAsync();

    expect(fetchMock).toHaveBeenCalledTimes(8);
    expect(fetchMock.mock.calls[7]?.[0]).toBe('/api/scans/scan-1/compare?base_scan_id=scan-0');
    expect(within(compareSection).getByText('1 comparability warning')).toBeInTheDocument();
    expect(
      within(compareSection).getByText('http://127.0.0.1:8001/about'),
    ).toBeInTheDocument();
  });

  it('opens a historical scan from Scan history, triggers Time Machine compare, and clears active scan on delete', async () => {
    vi.useFakeTimers();
    const fetchMock = setupFetch();
    const history: ScanHistoryResponse = {
      total: 2,
      limit: 10,
      offset: 0,
      items: [
        {
          scan_id: 'scan-2',
          start_url: 'http://127.0.0.1:8001/',
          status: 'completed',
          started_at: '2026-01-02T00:00:00Z',
          finished_at: '2026-01-02T00:00:02Z',
          elapsed_ms: 2000,
          error: null,
          warnings_count: 0,
          config: { ...makeConfig() },
          counters: makeCounters({ pages_visited: 5, requests_captured: 27, domains: 2 }),
          environment: { region: 'lab', browser: 'chromium', browser_version: '131.0' },
        },
        {
          scan_id: 'scan-1',
          start_url: 'http://127.0.0.1:8001/',
          status: 'completed',
          started_at: '2026-01-01T00:00:00Z',
          finished_at: '2026-01-01T00:00:02Z',
          elapsed_ms: 2000,
          error: null,
          warnings_count: 0,
          config: { ...makeConfig() },
          counters: makeCounters({ pages_visited: 4, requests_captured: 20, domains: 2 }),
          environment: { region: 'lab', browser: 'chromium', browser_version: '131.0' },
        },
      ],
    };
    const comparison: ScanComparisonResponse = {
      base_scan_id: 'scan-1',
      candidate_scan_id: 'scan-2',
      comparable: true,
      warnings: [],
      summary: {
        pages: { added: 1, removed: 0, retained: 4, changed: 0 },
        domains: { added: 0, removed: 0, retained: 2, changed: 0 },
        resources: { added: 0, removed: 0, retained: 0, changed: 0 },
      },
      pages: {
        added: [
          {
            stable_key: 'page:http://127.0.0.1:8001/new',
            url: 'http://127.0.0.1:8001/new',
            title: 'New Page',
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
      domains: { added: [], removed: [], retained: [] },
      resources: { added: [], removed: [], retained: [] },
      limitations: 'Derived comparison only.',
    };

    fetchMock
      .mockResolvedValueOnce(jsonResponse(history))
      .mockResolvedValueOnce(
        completedSseResponse(makeStatus({ scan_id: 'scan-2', status: 'completed' })),
      )
      .mockResolvedValueOnce(jsonResponse(makeIntelligence({ scan_id: 'scan-2' })))
      .mockResolvedValueOnce(jsonResponse(makePerformance({ scan_id: 'scan-2' })))
      .mockResolvedValueOnce(jsonResponse(makeGraph({ scan_id: 'scan-2' })))
      .mockResolvedValueOnce(jsonResponse(makePages({ scan_id: 'scan-2' })))
      .mockResolvedValueOnce(jsonResponse(makeRequests({ scan_id: 'scan-2' })))
      .mockResolvedValueOnce(jsonResponse(history))
      .mockResolvedValueOnce(jsonResponse(comparison))
      .mockResolvedValueOnce(jsonResponse({ scan_id: 'scan-2', deleted: true }))
      .mockResolvedValueOnce(
        jsonResponse({ ...history, total: 1, items: [history.items[1]!] }),
      );

    render(<App />);

    const historySection = screen.getByRole('region', { name: 'Scan history' });
    fireEvent.click(within(historySection).getByRole('button', { name: 'Load scan history' }));
    await flushAsync();

    fireEvent.click(within(historySection).getByRole('button', { name: 'Open scan scan-2' }));
    await flushAsync();

    expect(within(progressRegion()).getByText('Completed')).toBeInTheDocument();

    fireEvent.click(
      within(historySection).getByRole('button', { name: 'Compare scan-1 with active scan' }),
    );
    await flushAsync();

    const compareSection = screen.getByRole('region', { name: 'Time Machine comparison' });
    expect(within(compareSection).getByText('Comparable snapshots')).toBeInTheDocument();
    expect(
      within(compareSection).getByText('http://127.0.0.1:8001/new'),
    ).toBeInTheDocument();

    // Deleting the currently active scan clears it back to empty dashboard state.
    fireEvent.click(within(historySection).getByRole('button', { name: 'Delete scan scan-2' }));
    fireEvent.click(
      within(historySection).getByRole('button', { name: 'Confirm delete scan scan-2' }),
    );
    await flushAsync();

    expect(within(progressRegion()).getByText(/No scan started yet/i)).toBeInTheDocument();
    expect(within(historySection).getByText('Showing 1–1 of 1')).toBeInTheDocument();
  });
});
