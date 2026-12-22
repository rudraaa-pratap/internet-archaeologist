import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { CapturedRequest, PageWaterfallResponse, ScanPage } from '../types/api';
import { WaterfallPanel } from './WaterfallPanel';

const page: ScanPage = {
  id: 1,
  url: 'http://127.0.0.1:8001/',
  norm_key: 'http://127.0.0.1:8001/',
  title: 'Home — Fixture',
  depth: 0,
  status: 'visited',
  visited_at: null,
  links_json: [],
};

function makeRequest(overrides: Partial<CapturedRequest> = {}): CapturedRequest {
  return {
    id: 10,
    page_id: 1,
    url: 'http://127.0.0.1:8001/',
    method: 'GET',
    resource_type: 'document',
    status_code: 200,
    started_ms: 0,
    duration_ms: 100,
    size_bytes: 512,
    failed: false,
    failure_text: null,
    blocked: false,
    redirected_from_id: null,
    page_url: 'http://127.0.0.1:8001/',
    page_title: 'Home — Fixture',
    ...overrides,
  };
}

function makeWaterfall(
  overrides: Partial<PageWaterfallResponse> = {},
): PageWaterfallResponse {
  return {
    scan_id: 'scan-1',
    status: 'completed',
    page,
    timeline_end_ms: 200,
    requests: [
      makeRequest({ id: 10, started_ms: 0, duration_ms: 100 }),
      makeRequest({
        id: 11,
        url: 'http://127.0.0.1:8001/static/app.js?token=[REDACTED]',
        resource_type: 'script',
        started_ms: 50,
        duration_ms: 150,
        size_bytes: 300000,
      }),
      makeRequest({
        id: 12,
        url: 'http://127.0.0.1:8001/unfinished.js',
        resource_type: 'script',
        status_code: null,
        started_ms: null,
        duration_ms: null,
        size_bytes: null,
        failure_text: 'UNFINISHED:page_ended',
      }),
    ],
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

describe('WaterfallPanel', () => {
  it('fetches only when a terminal scan has a selected page and shows loading then results', async () => {
    const pending = deferred<Response>();
    const fetchMock = stubFetch(() => pending.promise);
    const { rerender } = render(
      <WaterfallPanel
        scanId={null}
        scanStatus={null}
        pageId={null}
        onSelectRequest={vi.fn()}
      />,
    );
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.getByText('Run a scan to inspect a page waterfall here.')).toBeInTheDocument();

    rerender(
      <WaterfallPanel
        scanId="scan-1"
        scanStatus="running"
        pageId={1}
        onSelectRequest={vi.fn()}
      />,
    );
    expect(fetchMock).not.toHaveBeenCalled();
    expect(
      screen.getByText(/Waterfall data appears when the scan finishes/),
    ).toBeInTheDocument();

    rerender(
      <WaterfallPanel
        scanId="scan-1"
        scanStatus="completed"
        pageId={null}
        onSelectRequest={vi.fn()}
      />,
    );
    expect(fetchMock).not.toHaveBeenCalled();
    expect(
      screen.getByText('Select a page in Performance to inspect its waterfall.'),
    ).toBeInTheDocument();

    rerender(
      <WaterfallPanel
        scanId="scan-1"
        scanStatus="completed"
        pageId={1}
        onSelectRequest={vi.fn()}
      />,
    );
    expect(await screen.findByText('Loading waterfall…')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(requestUrl(fetchMock.mock.calls[0]?.[0] as RequestInfo)).toBe(
      '/api/scans/scan-1/pages/1/waterfall',
    );

    await act(async () => {
      pending.resolve(jsonResponse(makeWaterfall()));
      await pending.promise;
    });
    await waitFor(() =>
      expect(screen.queryByText('Loading waterfall…')).not.toBeInTheDocument(),
    );
    const region = screen.getByRole('region', { name: 'Waterfall' });
    expect(within(region).getByText('3 requests · timeline 200 ms')).toBeInTheDocument();
  });

  it('renders ordered request rows with timing bars and selectable evidence', async () => {
    stubFetch(() => jsonResponse(makeWaterfall()));
    const onSelectRequest = vi.fn<(requestId: number) => void>();
    render(
      <WaterfallPanel
        scanId="scan-1"
        scanStatus="completed"
        pageId={1}
        selectedRequestId={11}
        onSelectRequest={onSelectRequest}
      />,
    );
    const region = screen.getByRole('region', { name: 'Waterfall' });
    await waitFor(() =>
      expect(within(region).getByText('Home — Fixture')).toBeInTheDocument(),
    );
    expect(within(region).getByText('http://127.0.0.1:8001/ · Page #1')).toBeInTheDocument();
    expect(within(region).getByText('Timeline end: 200 ms')).toBeInTheDocument();

    const rows = within(region).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(3);
    expect(rows[0]).toHaveAttribute('data-request-id', '10');
    expect(rows[1]).toHaveAttribute('data-request-id', '11');
    expect(rows[2]).toHaveAttribute('data-request-id', '12');
    expect(rows[1]).toHaveClass('bg-slate-100');
    expect(rows[0]).not.toHaveClass('bg-slate-100');

    expect(rows[0]).toHaveTextContent('Start 0 ms · Duration 100 ms');
    expect(rows[1]).toHaveTextContent('Start 50 ms · Duration 150 ms');
    expect(rows[1]).toHaveTextContent('293.0 KB');
    expect(rows[2]).toHaveTextContent('Timing unavailable');
    expect(rows[2]).toHaveTextContent('UNFINISHED:page_ended');

    const bar = rows[1]?.querySelector('div[aria-hidden="true"] > div');
    expect(bar).not.toBeNull();
    expect(bar).toHaveStyle({ marginLeft: '25%', width: '75%' });

    fireEvent.click(
      within(region).getByRole('button', { name: 'Open evidence for request #11' }),
    );
    expect(onSelectRequest).toHaveBeenCalledWith(11);
  });

  it('shows an empty state and a page with no timeline', async () => {
    stubFetch(() =>
      jsonResponse(
        makeWaterfall({
          timeline_end_ms: null,
          requests: [],
          page: { ...page, title: '   ' },
        }),
      ),
    );
    render(
      <WaterfallPanel
        scanId="scan-1"
        scanStatus="completed"
        pageId={1}
        onSelectRequest={vi.fn()}
      />,
    );
    const region = screen.getByRole('region', { name: 'Waterfall' });
    await waitFor(() =>
      expect(
        within(region).getByText('No requests were recorded for this page.'),
      ).toBeInTheDocument(),
    );
    expect(within(region).getByText('http://127.0.0.1:8001/')).toBeInTheDocument();
    expect(within(region).getByText('0 requests')).toBeInTheDocument();
  });

  it('shows a missing page error and retries', async () => {
    let attempts = 0;
    const fetchMock = stubFetch(() => {
      attempts += 1;
      if (attempts === 1) {
        return jsonResponse(
          {
            error: {
              code: 'PAGE_NOT_FOUND',
              message: 'Page <img src=x onerror="window.__xss = 1"> was not found.',
            },
          },
          404,
        );
      }
      return jsonResponse(makeWaterfall());
    });
    render(
      <WaterfallPanel
        scanId="scan-1"
        scanStatus="completed"
        pageId={1}
        onSelectRequest={vi.fn()}
      />,
    );
    const region = screen.getByRole('region', { name: 'Waterfall' });
    const alert = await within(region).findByRole('alert');
    expect(within(alert).getByText('Page not found')).toBeInTheDocument();
    expect(alert.querySelector('img')).toBeNull();

    fireEvent.click(within(region).getByRole('button', { name: 'Retry waterfall' }));
    expect(await within(region).findByText('Home — Fixture')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(within(region).queryByRole('alert')).not.toBeInTheDocument();
  });

  it('refetches when the selected page changes', async () => {
    const fetchMock = stubFetch(() => jsonResponse(makeWaterfall()));
    const { rerender } = render(
      <WaterfallPanel
        scanId="scan-1"
        scanStatus="completed"
        pageId={1}
        onSelectRequest={vi.fn()}
      />,
    );
    const region = screen.getByRole('region', { name: 'Waterfall' });
    await waitFor(() =>
      expect(within(region).getByText('Home — Fixture')).toBeInTheDocument(),
    );

    rerender(
      <WaterfallPanel
        scanId="scan-1"
        scanStatus="completed"
        pageId={2}
        onSelectRequest={vi.fn()}
      />,
    );
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(requestUrl(fetchMock.mock.calls[1]?.[0] as RequestInfo)).toBe(
      '/api/scans/scan-1/pages/2/waterfall',
    );
  });

  it('renders untrusted page and request values as plain text only', async () => {
    const malicious = '<img src=x onerror="window.__xss = 1">';
    stubFetch(() =>
      jsonResponse(
        makeWaterfall({
          page: { ...page, title: malicious, url: `http://127.0.0.1:8001/${malicious}` },
          requests: [
            makeRequest({
              url: `http://127.0.0.1:8001/${malicious}`,
              failure_text: malicious,
              status_code: null,
              failed: true,
              duration_ms: null,
            }),
          ],
        }),
      ),
    );
    const { container } = render(
      <WaterfallPanel
        scanId="scan-1"
        scanStatus="completed"
        pageId={1}
        onSelectRequest={vi.fn()}
      />,
    );
    const region = screen.getByRole('region', { name: 'Waterfall' });
    await waitFor(() =>
      expect(within(region).getAllByText(`http://127.0.0.1:8001/${malicious}`, { exact: false }).length).toBeGreaterThanOrEqual(1),
    );
    expect(within(region).getAllByText(malicious).length).toBeGreaterThanOrEqual(1);
    expect(container.querySelector('a, img, script, svg, iframe')).toBeNull();
    expect(region.querySelector('[title]')).toBeNull();
  });
});
