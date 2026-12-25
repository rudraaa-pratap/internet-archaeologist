import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ScanBlastRadiusResponse } from '../types/api';
import { BlastRadiusPanel } from './BlastRadiusPanel';

function makeBlastRadius(
  overrides: Partial<ScanBlastRadiusResponse> = {},
): ScanBlastRadiusResponse {
  return {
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
      requests: 2,
      blocked_requests: 1,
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
        request_count: 2,
        status_mix: {
          http_status_counts: [{ status_code: 200, count: 1 }],
          blocked: 1,
          failed: 0,
          unfinished: 0,
          unknown: 0,
        },
        evidence: { edge_ids: [14, 22], request_ids: [102, 301] },
      },
    ],
    resources: [
      {
        node_id: 7,
        stable_key: 'resource:http://localhost:8001/tracker.js',
        url: 'http://localhost:8001/tracker.js',
        norm_key: 'http://localhost:8001/tracker.js',
        hostname: 'localhost',
        resource_types: ['script'],
        is_first_party: false,
        request_count: 2,
        status_mix: {
          http_status_counts: [{ status_code: 200, count: 1 }],
          blocked: 1,
          failed: 0,
          unfinished: 0,
          unknown: 0,
        },
        requesting_page_node_ids: [1],
        evidence: { edge_ids: [22, 23], request_ids: [301, 302] },
      },
    ],
    limitations: 'Captured-graph estimate derived only from stored observations.',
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

function stubFetch(responder: (url: string) => Response | Promise<Response>): FetchMock {
  const fetchMock = vi.fn<typeof fetch>((input) => {
    try {
      return Promise.resolve(responder(requestUrl(input)));
    } catch (error) {
      return Promise.reject(error instanceof Error ? error : new Error(String(error)));
    }
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function region(): HTMLElement {
  return screen.getByRole('region', { name: 'Blast radius' });
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('BlastRadiusPanel', () => {
  it('gates fetching on terminal scan status and explicit domain submission', async () => {
    const fetchMock = stubFetch(() => jsonResponse(makeBlastRadius()));
    const { rerender } = render(
      <BlastRadiusPanel scanId={null} scanStatus={null} onSelectEdge={vi.fn()} />,
    );
    expect(fetchMock).not.toHaveBeenCalled();
    expect(
      screen.getByText("Run a scan to estimate a domain's blast radius."),
    ).toBeInTheDocument();

    rerender(<BlastRadiusPanel scanId="scan-1" scanStatus="running" onSelectEdge={vi.fn()} />);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(
      screen.getByText('Blast radius is available after the scan finishes.'),
    ).toBeInTheDocument();

    rerender(<BlastRadiusPanel scanId="scan-1" scanStatus="completed" onSelectEdge={vi.fn()} />);
    expect(fetchMock).not.toHaveBeenCalled();

    const input = screen.getByLabelText('Domain or hostname');
    fireEvent.change(input, { target: { value: '  localhost  ' } });
    fireEvent.click(screen.getByRole('button', { name: 'Show blast radius' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(requestUrl(fetchMock.mock.calls[0]?.[0] as RequestInfo)).toBe(
      '/api/scans/scan-1/blast-radius?domain=localhost',
    );
  });

  it('renders summary, pages, resources, evidence and limitations from the API', async () => {
    const fetchMock = stubFetch(() => jsonResponse(makeBlastRadius()));
    const onSelectEdge = vi.fn();
    render(
      <BlastRadiusPanel scanId="scan-1" scanStatus="completed" onSelectEdge={onSelectEdge} />,
    );
    fireEvent.change(screen.getByLabelText('Domain or hostname'), {
      target: { value: 'localhost' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Show blast radius' }));

    await waitFor(() => expect(screen.getByText(/Canonical domain: localhost/)).toBeInTheDocument());
    const scope = within(region());
    expect(scope.getByText('Captured-graph estimate')).toBeInTheDocument();
    expect(scope.getByText('Third-party · localhost')).toBeInTheDocument();
    expect(scope.getByText('Fixture Home', { exact: false })).toBeInTheDocument();
    expect(
      scope.getByText(/Direct request to domain · Requested hosted resource · 2 requests/),
    ).toBeInTheDocument();
    expect(
      scope.getByText(/script · Third-party · 2 requests · requested by 1 page/),
    ).toBeInTheDocument();
    expect(scope.getByText('Host: localhost')).toBeInTheDocument();
    expect(
      scope.getByText('Captured-graph estimate derived only from stored observations.'),
    ).toBeInTheDocument();

    fireEvent.click(
      scope.getByRole('button', { name: 'Open edge evidence #14 for http://127.0.0.1:8001/' }),
    );
    expect(onSelectEdge).toHaveBeenCalledWith(14);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('reacts to a domain requested from graph node details and highlights selected evidence', async () => {
    const fetchMock = stubFetch(() => jsonResponse(makeBlastRadius()));
    const onSelectEdge = vi.fn();
    const { rerender } = render(
      <BlastRadiusPanel scanId="scan-1" scanStatus="completed" onSelectEdge={onSelectEdge} />,
    );
    expect(fetchMock).not.toHaveBeenCalled();

    rerender(
      <BlastRadiusPanel
        scanId="scan-1"
        scanStatus="completed"
        requestedDomain={{ domain: 'localhost', requestKey: 1 }}
        selectedEdgeId={22}
        onSelectEdge={onSelectEdge}
      />,
    );
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(screen.getByLabelText('Domain or hostname')).toHaveValue('localhost');
    const resourceButton = await screen.findByRole('button', {
      name: 'Open edge evidence #22 for http://localhost:8001/tracker.js',
    });
    expect(resourceButton).toHaveAttribute('aria-pressed', 'true');
    expect(
      screen.getByRole('button', {
        name: 'Open edge evidence #14 for http://127.0.0.1:8001/',
      }),
    ).toHaveAttribute('aria-pressed', 'false');

    rerender(
      <BlastRadiusPanel
        scanId="scan-1"
        scanStatus="completed"
        requestedDomain={{ domain: 'localhost', requestKey: 2 }}
        selectedEdgeId={22}
        onSelectEdge={onSelectEdge}
      />,
    );
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
  });

  it('shows an error with retry and keeps backend messages plain text', async () => {
    let attempts = 0;
    const fetchMock = stubFetch(() => {
      attempts += 1;
      if (attempts === 1) {
        return jsonResponse(
          {
            error: {
              code: 'UNKNOWN_DOMAIN',
              message: 'Domain "<img src=x onerror=alert(1)>" was not observed.',
            },
          },
          400,
        );
      }
      return jsonResponse(makeBlastRadius());
    });
    render(
      <BlastRadiusPanel scanId="scan-1" scanStatus="completed" onSelectEdge={vi.fn()} />,
    );
    fireEvent.change(screen.getByLabelText('Domain or hostname'), {
      target: { value: 'missing.example' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Show blast radius' }));

    const alert = await screen.findByRole('alert');
    expect(within(alert).getByText('Unknown domain')).toBeInTheDocument();
    expect(
      within(alert).getByText('Domain "<img src=x onerror=alert(1)>" was not observed.'),
    ).toBeInTheDocument();
    expect(alert.querySelector('img')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Retry blast radius' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
    expect(fetchMock.mock.calls[1]?.[0]).toBe(
      '/api/scans/scan-1/blast-radius?domain=missing.example',
    );
  });

  it('renders scanned values as plain text with no links, HTML or title attributes', async () => {
    const payload = makeBlastRadius({
      domain: '<b>localhost</b>',
      hostnames: ['<script>alert(1)</script>'],
      pages: [
        {
          ...makeBlastRadius().pages[0],
          url: 'http://127.0.0.1:8001/<img src=x onerror=alert(1)>',
          title: '<a href="javascript:alert(1)">Title</a>',
        },
      ],
      resources: [
        {
          ...makeBlastRadius().resources[0],
          url: 'http://localhost:8001/<svg onload=alert(1)>',
          hostname: '<iframe srcdoc="x">',
        },
      ],
      limitations: '<script>alert("limits")</script>',
    });
    stubFetch(() => jsonResponse(payload));
    const { container } = render(
      <BlastRadiusPanel scanId="scan-1" scanStatus="completed" onSelectEdge={vi.fn()} />,
    );
    fireEvent.change(screen.getByLabelText('Domain or hostname'), {
      target: { value: 'localhost' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Show blast radius' }));

    await waitFor(() =>
      expect(
        screen.getByText('http://127.0.0.1:8001/<img src=x onerror=alert(1)>'),
      ).toBeInTheDocument(),
    );
    const scope = region();
    expect(scope.querySelector('a')).toBeNull();
    expect(scope.querySelector('img')).toBeNull();
    expect(scope.querySelector('script')).toBeNull();
    expect(scope.querySelector('svg')).toBeNull();
    expect(scope.querySelector('iframe')).toBeNull();
    expect(scope.querySelector('[title]')).toBeNull();
    expect(container.querySelector('a, img, script, svg, iframe')).toBeNull();
  });

  it('aborts an in-flight request when the panel unmounts', async () => {
    const pending = deferred<Response>();
    const fetchMock = stubFetch(() => pending.promise);
    const { unmount } = render(
      <BlastRadiusPanel scanId="scan-1" scanStatus="completed" onSelectEdge={vi.fn()} />,
    );
    fireEvent.change(screen.getByLabelText('Domain or hostname'), {
      target: { value: 'localhost' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Show blast radius' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    const signal = fetchMock.mock.calls[0]?.[1]?.signal;
    expect(signal).not.toBeUndefined();
    unmount();
    expect(signal?.aborted).toBe(true);
    await act(async () => {
      pending.resolve(jsonResponse(makeBlastRadius()));
    });
  });

  it('shows empty connected sections when an observed domain has no graph connections', async () => {
    stubFetch(() =>
      jsonResponse(
        makeBlastRadius({
          summary: {
            pages: 0,
            resources: 0,
            requests: 0,
            blocked_requests: 0,
            failed_requests: 0,
          },
          pages: [],
          resources: [],
        }),
      ),
    );
    render(
      <BlastRadiusPanel scanId="scan-1" scanStatus="completed" onSelectEdge={vi.fn()} />,
    );
    fireEvent.change(screen.getByLabelText('Domain or hostname'), {
      target: { value: 'localhost' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Show blast radius' }));

    expect(
      await screen.findByText('No connected pages were observed for this domain.'),
    ).toBeInTheDocument();
    expect(
      screen.getByText('No connected resources were observed for this domain.'),
    ).toBeInTheDocument();
  });
});
