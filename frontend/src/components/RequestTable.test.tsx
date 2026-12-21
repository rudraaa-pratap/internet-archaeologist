import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type {
  CapturedRequest,
  ScanPage,
  ScanPagesResponse,
  ScanRequestsResponse,
} from '../types/api';
import { RequestTable } from './RequestTable';

function makePage(overrides: Partial<ScanPage> = {}): ScanPage {
  return {
    id: 1,
    url: 'http://127.0.0.1:8001/',
    norm_key: 'http://127.0.0.1:8001/',
    title: 'Home — Fixture',
    depth: 0,
    status: 'visited',
    visited_at: null,
    links_json: [],
    ...overrides,
  };
}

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
    page_title: 'Home — Fixture',
    ...overrides,
  };
}

const pages: ScanPage[] = [
  makePage(),
  makePage({
    id: 2,
    url: 'http://127.0.0.1:8001/about',
    norm_key: 'http://127.0.0.1:8001/about',
    title: 'About — Fixture',
    depth: 1,
  }),
];

const requests: CapturedRequest[] = [
  makeRequest({
    id: 11,
    page_id: 1,
    url: 'http://127.0.0.1:8001/',
    resource_type: 'document',
    status_code: 200,
    started_ms: 0,
    duration_ms: 40,
    size_bytes: 1200,
  }),
  makeRequest({
    id: 12,
    page_id: 1,
    url: 'http://127.0.0.1:8001/static/app.js',
    resource_type: 'script',
    status_code: 200,
    started_ms: 15,
    duration_ms: 20,
    size_bytes: 800,
  }),
  makeRequest({
    id: 13,
    page_id: 1,
    url: 'http://127.0.0.1:8001/static/missing.js',
    resource_type: 'script',
    status_code: 404,
    started_ms: 30,
    duration_ms: 10,
    size_bytes: 120,
  }),
  makeRequest({
    id: 14,
    page_id: 2,
    url: 'http://localhost:8001/third-party/tracker.js',
    resource_type: 'script',
    status_code: 200,
    started_ms: 25,
    duration_ms: 30,
    size_bytes: 2048,
    page_url: 'http://127.0.0.1:8001/about',
    page_title: 'About — Fixture',
  }),
  makeRequest({
    id: 15,
    page_id: 2,
    url: 'http://127.0.0.1:8001/api/mock-data',
    resource_type: 'fetch',
    status_code: null,
    started_ms: 40,
    duration_ms: null,
    size_bytes: null,
    failed: true,
    failure_text: 'net::ERR_FAILED',
    page_url: 'http://127.0.0.1:8001/about',
    page_title: 'About — Fixture',
  }),
  makeRequest({
    id: 16,
    page_id: 2,
    url: 'http://127.0.0.1:8001/blocked.js',
    resource_type: 'script',
    status_code: null,
    started_ms: 50,
    duration_ms: null,
    size_bytes: null,
    blocked: true,
    failure_text: 'NON_GLOBAL_IP',
    page_url: 'http://127.0.0.1:8001/about',
    page_title: 'About — Fixture',
  }),
  makeRequest({
    id: 17,
    page_id: 1,
    url: 'http://127.0.0.1:8001/redirect-target',
    resource_type: 'document',
    status_code: 200,
    started_ms: 60,
    duration_ms: 35,
    size_bytes: 2400,
    redirected_from_id: 11,
  }),
];

function hostname(url: string): string | null {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

function errorResponse(code: string, message: string, status: number): Response {
  return jsonResponse({ error: { code, message } }, status);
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

function requestUrls(fetchMock: FetchMock): string[] {
  return urls(fetchMock).filter((url) => url.includes('/requests'));
}

function pageUrls(fetchMock: FetchMock): string[] {
  return urls(fetchMock).filter((url) => url.includes('/pages'));
}

function urls(fetchMock: FetchMock): string[] {
  return fetchMock.mock.calls.map(([input]) => requestUrl(input));
}

type FetchMock = ReturnType<typeof vi.fn<typeof fetch>>;

function pagesResponse(items: ScanPage[]): Response {
  const body: ScanPagesResponse = {
    scan_id: 'scan-1',
    total: items.length,
    limit: 500,
    offset: 0,
    items,
  };
  return jsonResponse(body);
}

function filterAndPaginate(url: string, items: CapturedRequest[], limitFallback = 100): Response {
  const parsed = new URL(url, 'http://localhost');
  let filtered = [...items];
  const domain = parsed.searchParams.get('domain');
  if (domain !== null) {
    filtered = filtered.filter((request) => hostname(request.url) === domain);
  }
  const resourceType = parsed.searchParams.get('resource_type');
  if (resourceType !== null) {
    filtered = filtered.filter((request) => request.resource_type === resourceType);
  }
  const statusCode = parsed.searchParams.get('status_code');
  if (statusCode !== null) {
    filtered = filtered.filter(
      (request) => request.status_code !== null && request.status_code === Number(statusCode),
    );
  }
  const pageId = parsed.searchParams.get('page_id');
  if (pageId !== null) {
    filtered = filtered.filter((request) => request.page_id === Number(pageId));
  }
  const limit = Number(parsed.searchParams.get('limit') ?? String(limitFallback));
  const offset = Number(parsed.searchParams.get('offset') ?? '0');
  const body: ScanRequestsResponse = {
    scan_id: 'scan-1',
    total: filtered.length,
    limit,
    offset,
    items: filtered.slice(offset, offset + limit),
  };
  return jsonResponse(body);
}

function defaultRoute(url: string): Response {
  const parsed = new URL(url, 'http://localhost');
  if (parsed.pathname.endsWith('/pages')) {
    return pagesResponse(pages);
  }
  if (parsed.pathname.endsWith('/requests')) {
    return filterAndPaginate(url, requests);
  }
  return errorResponse('NOT_FOUND', 'Not found', 404);
}

function stubFetch(
  responder: (url: string) => Response | Promise<Response> = defaultRoute,
): FetchMock {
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

async function waitForRequests(
  fetchMock: FetchMock,
  callCount: number,
  summary: string,
): Promise<HTMLElement> {
  await waitFor(() => expect(requestUrls(fetchMock)).toHaveLength(callCount));
  await waitFor(() => expect(screen.queryByText('Loading requests…')).not.toBeInTheDocument());
  expect(await screen.findByText(summary)).toBeInTheDocument();
  return screen.getByRole('region', { name: 'Requests' });
}

function requestRow(id: number): HTMLElement {
  const cell = screen.getByText(`#${id}`);
  const row = cell.closest('tr');
  if (row === null) {
    throw new Error(`Expected row for request ${id}`);
  }
  return row;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('RequestTable', () => {
  it('waits for a terminal scan status and shows loading before rendering requests', async () => {
    const requestDeferred = deferred<Response>();
    const fetchMock = stubFetch((url) => {
      const parsed = new URL(url, 'http://localhost');
      if (parsed.pathname.endsWith('/pages')) {
        return pagesResponse(pages);
      }
      return requestDeferred.promise;
    });
    const { rerender } = render(<RequestTable scanId={null} scanStatus={null} />);

    expect(screen.getByText('Run a scan to see its requests here.')).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();

    rerender(<RequestTable scanId="scan-1" scanStatus="running" />);
    expect(
      screen.getByText('Requests appear when the scan finishes. Waiting for the scan to stop…'),
    ).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();

    rerender(<RequestTable scanId="scan-1" scanStatus="completed" />);
    await waitFor(() => expect(requestUrls(fetchMock)).toHaveLength(1));
    expect(await screen.findByText('Loading requests…')).toBeInTheDocument();
    expect(pageUrls(fetchMock)).toEqual(['/api/scans/scan-1/pages?limit=500&offset=0']);
    expect(requestUrls(fetchMock)).toEqual(['/api/scans/scan-1/requests?limit=25&offset=0']);

    requestDeferred.resolve(defaultRoute('/api/scans/scan-1/requests'));
    const region = await waitForRequests(fetchMock, 1, '7 requests');
    expect(within(region).getByRole('table', { name: 'Observed requests' })).toBeInTheDocument();
  });

  it('renders request rows with statuses, timing, size, page info, redirects, and failures', async () => {
    const fetchMock = stubFetch();
    render(<RequestTable scanId="scan-1" scanStatus="completed" />);
    const region = await waitForRequests(fetchMock, 1, '7 requests');

    const table = within(region).getByRole('table', { name: 'Observed requests' });
    const headers = within(table)
      .getAllByRole('columnheader')
      .map((header) => header.textContent);
    expect(headers).toEqual([
      'ID',
      'Status',
      'Method',
      'Type',
      'URL',
      'Page',
      'Started',
      'Duration',
      'Size',
    ]);

    const first = requestRow(11);
    expect(within(first).getByText('200')).toBeInTheDocument();
    expect(within(first).getByText('GET')).toBeInTheDocument();
    expect(within(first).getByText('document')).toBeInTheDocument();
    expect(within(first).getAllByText('http://127.0.0.1:8001/')).toHaveLength(2);
    expect(within(first).getByText('Home — Fixture')).toBeInTheDocument();
    expect(within(first).getByText('Page #1')).toBeInTheDocument();
    expect(within(first).getByText('0 ms')).toBeInTheDocument();
    expect(within(first).getByText('40 ms')).toBeInTheDocument();
    expect(within(first).getByText('1.2 KB')).toBeInTheDocument();

    const script = requestRow(12);
    expect(within(script).getByText('http://127.0.0.1:8001/static/app.js')).toBeInTheDocument();
    expect(within(script).getByText('800 B')).toBeInTheDocument();

    const missing = requestRow(13);
    expect(within(missing).getByText('404')).toBeInTheDocument();

    const tracker = requestRow(14);
    expect(within(tracker).getByText('About — Fixture')).toBeInTheDocument();
    expect(within(tracker).getByText('http://127.0.0.1:8001/about')).toBeInTheDocument();
    expect(within(tracker).getByText('Page #2')).toBeInTheDocument();
    expect(within(tracker).getByText('2.0 KB')).toBeInTheDocument();

    const failed = requestRow(15);
    expect(within(failed).getByText('Failed')).toBeInTheDocument();
    expect(within(failed).getByText('net::ERR_FAILED')).toBeInTheDocument();
    expect(within(failed).getAllByText('—')).toHaveLength(2);

    const blocked = requestRow(16);
    expect(within(blocked).getByText('Blocked')).toBeInTheDocument();
    expect(within(blocked).getByText('NON_GLOBAL_IP')).toBeInTheDocument();

    const redirected = requestRow(17);
    expect(within(redirected).getByText('Redirected from #11')).toBeInTheDocument();

    expect(within(region).getByText('1–7 of 7 · Page 1 of 1')).toBeInTheDocument();
    expect(within(region).getByRole('button', { name: 'Previous page' })).toBeDisabled();
    expect(within(region).getByRole('button', { name: 'Next page' })).toBeDisabled();
    expect(region.querySelector('a, img, script')).toBeNull();
    expect(region.querySelector('[title]')).toBeNull();
  });

  it('applies combined filters, reloads with query params, and clears filters', async () => {
    const fetchMock = stubFetch();
    render(<RequestTable scanId="scan-1" scanStatus="completed" />);
    const region = await waitForRequests(fetchMock, 1, '7 requests');

    const pageSelect = within(region).getByLabelText('Page');
    await waitFor(() => expect(pageSelect).toBeEnabled());
    expect(within(pageSelect).getByRole('option', { name: 'Home — Fixture (#1)' })).toBeInTheDocument();
    expect(within(pageSelect).getByRole('option', { name: 'About — Fixture (#2)' })).toBeInTheDocument();

    fireEvent.change(within(region).getByLabelText('Domain'), {
      target: { value: ' 127.0.0.1 ' },
    });
    fireEvent.change(within(region).getByLabelText('Resource type'), {
      target: { value: 'script' },
    });
    fireEvent.change(within(region).getByLabelText('Status code'), {
      target: { value: '404' },
    });
    fireEvent.change(pageSelect, { target: { value: '1' } });
    fireEvent.click(within(region).getByRole('button', { name: 'Apply filters' }));

    const filteredRegion = await waitForRequests(fetchMock, 2, '1 request');
    expect(requestUrls(fetchMock)).toEqual([
      '/api/scans/scan-1/requests?limit=25&offset=0',
      '/api/scans/scan-1/requests?limit=25&offset=0&domain=127.0.0.1&resource_type=script&status_code=404&page_id=1',
    ]);
    expect(within(filteredRegion).getByText('#13')).toBeInTheDocument();
    expect(
      within(filteredRegion).queryByText('http://127.0.0.1:8001/static/app.js'),
    ).not.toBeInTheDocument();
    expect(within(filteredRegion).getByRole('button', { name: 'Clear filters' })).toBeInTheDocument();
    expect(within(filteredRegion).getByLabelText('Domain')).toHaveValue('127.0.0.1');

    fireEvent.click(within(filteredRegion).getByRole('button', { name: 'Clear filters' }));
    const clearedRegion = await waitForRequests(fetchMock, 3, '7 requests');
    expect(requestUrls(fetchMock)).toEqual([
      '/api/scans/scan-1/requests?limit=25&offset=0',
      '/api/scans/scan-1/requests?limit=25&offset=0&domain=127.0.0.1&resource_type=script&status_code=404&page_id=1',
      '/api/scans/scan-1/requests?limit=25&offset=0',
    ]);
    expect(within(clearedRegion).getByLabelText('Domain')).toHaveValue('');
    expect(within(clearedRegion).getByLabelText('Resource type')).toHaveValue('');
    expect(within(clearedRegion).getByLabelText('Status code')).toHaveValue(null);
    expect(within(clearedRegion).getByLabelText('Page')).toHaveValue('');
    expect(within(clearedRegion).queryByRole('button', { name: 'Clear filters' })).not.toBeInTheDocument();
  });

  it('validates the status code and can clear a draft without fetching', async () => {
    const fetchMock = stubFetch();
    render(<RequestTable scanId="scan-1" scanStatus="completed" />);
    const region = await waitForRequests(fetchMock, 1, '7 requests');

    fireEvent.change(within(region).getByLabelText('Status code'), { target: { value: '99' } });
    fireEvent.click(within(region).getByRole('button', { name: 'Apply filters' }));
    expect(
      within(region).getByRole('alert'),
    ).toHaveTextContent('Status code must be a whole number between 100 and 599.');
    expect(requestUrls(fetchMock)).toHaveLength(1);

    fireEvent.click(within(region).getByRole('button', { name: 'Clear filters' }));
    expect(within(region).queryByRole('alert')).not.toBeInTheDocument();
    expect(within(region).getByLabelText('Status code')).toHaveValue(null);
    expect(requestUrls(fetchMock)).toHaveLength(1);

    fireEvent.change(within(region).getByLabelText('Status code'), { target: { value: '200' } });
    fireEvent.click(within(region).getByRole('button', { name: 'Apply filters' }));
    await waitForRequests(fetchMock, 2, '4 requests');
    expect(requestUrls(fetchMock)[1]).toBe(
      '/api/scans/scan-1/requests?limit=25&offset=0&status_code=200',
    );
  });

  it('paginates, resets offset on filters, and changes page size', async () => {
    const manyRequests = Array.from({ length: 60 }, (_, index) =>
      makeRequest({
        id: index + 101,
        url: `http://127.0.0.1:8001/item-${index + 1}.js`,
        resource_type: 'script',
        page_title: 'Home — Fixture',
      }),
    );
    const fetchMock = stubFetch((url) => {
      const parsed = new URL(url, 'http://localhost');
      if (parsed.pathname.endsWith('/pages')) {
        return pagesResponse([pages[0]!]);
      }
      return filterAndPaginate(url, manyRequests, 25);
    });
    render(<RequestTable scanId="scan-1" scanStatus="completed" />);
    const region = await waitForRequests(fetchMock, 1, '60 requests');
    expect(within(region).getByText('1–25 of 60 · Page 1 of 3')).toBeInTheDocument();
    expect(within(region).getByRole('button', { name: 'Previous page' })).toBeDisabled();
    expect(within(region).getByRole('button', { name: 'Next page' })).toBeEnabled();

    fireEvent.click(within(region).getByRole('button', { name: 'Next page' }));
    const pageTwoRegion = await waitForRequests(fetchMock, 2, '60 requests');
    await waitFor(() =>
      expect(within(pageTwoRegion).getByText('26–50 of 60 · Page 2 of 3')).toBeInTheDocument(),
    );
    expect(requestUrls(fetchMock)[1]).toBe('/api/scans/scan-1/requests?limit=25&offset=25');
    expect(within(pageTwoRegion).getByRole('button', { name: 'Previous page' })).toBeEnabled();

    fireEvent.change(within(pageTwoRegion).getByLabelText('Domain'), {
      target: { value: '127.0.0.1' },
    });
    fireEvent.click(within(pageTwoRegion).getByRole('button', { name: 'Apply filters' }));
    const filterResetRegion = await waitForRequests(fetchMock, 3, '60 requests');
    await waitFor(() =>
      expect(within(filterResetRegion).getByText('1–25 of 60 · Page 1 of 3')).toBeInTheDocument(),
    );
    expect(requestUrls(fetchMock)[2]).toBe(
      '/api/scans/scan-1/requests?limit=25&offset=0&domain=127.0.0.1',
    );

    fireEvent.click(within(filterResetRegion).getByRole('button', { name: 'Next page' }));
    await waitForRequests(fetchMock, 4, '60 requests');
    expect(requestUrls(fetchMock)[3]).toBe(
      '/api/scans/scan-1/requests?limit=25&offset=25&domain=127.0.0.1',
    );

    const rowsPerPage = await waitFor(() =>
      within(screen.getByRole('region', { name: 'Requests' })).getByLabelText('Rows per page'),
    );
    fireEvent.change(rowsPerPage, { target: { value: '50' } });
    const fiftyRegion = await waitForRequests(fetchMock, 5, '60 requests');
    await waitFor(() =>
      expect(within(fiftyRegion).getByText('1–50 of 60 · Page 1 of 2')).toBeInTheDocument(),
    );
    expect(requestUrls(fetchMock)[4]).toBe(
      '/api/scans/scan-1/requests?limit=50&offset=0&domain=127.0.0.1',
    );
    expect(within(fiftyRegion).getByLabelText('Rows per page')).toHaveValue('50');

    fireEvent.click(within(fiftyRegion).getByRole('button', { name: 'Next page' }));
    const lastRegion = await waitForRequests(fetchMock, 6, '60 requests');
    await waitFor(() =>
      expect(within(lastRegion).getByText('51–60 of 60 · Page 2 of 2')).toBeInTheDocument(),
    );
    expect(requestUrls(fetchMock)[5]).toBe(
      '/api/scans/scan-1/requests?limit=50&offset=50&domain=127.0.0.1',
    );
    expect(within(lastRegion).getByRole('button', { name: 'Next page' })).toBeDisabled();
    expect(within(lastRegion).getByRole('button', { name: 'Previous page' })).toBeEnabled();
  });

  it('shows empty states for no requests and for filters with no matches', async () => {
    const fetchMock = stubFetch();
    render(<RequestTable scanId="scan-1" scanStatus="completed" />);
    const region = await waitForRequests(fetchMock, 1, '7 requests');

    fireEvent.change(within(region).getByLabelText('Domain'), {
      target: { value: 'missing.example' },
    });
    fireEvent.click(within(region).getByRole('button', { name: 'Apply filters' }));
    const filteredRegion = await waitForRequests(fetchMock, 2, '0 requests');
    expect(
      within(filteredRegion).getByText(
        'No requests match the current filters. Clear filters to see all requests.',
      ),
    ).toBeInTheDocument();
    expect(within(filteredRegion).queryByRole('table')).not.toBeInTheDocument();

    fireEvent.click(within(filteredRegion).getByRole('button', { name: 'Clear filters' }));
    await waitForRequests(fetchMock, 3, '7 requests');
  });

  it('shows an empty state when the scan captured no requests', async () => {
    const fetchMock = stubFetch((url) => {
      const parsed = new URL(url, 'http://localhost');
      if (parsed.pathname.endsWith('/pages')) {
        return pagesResponse([]);
      }
      return filterAndPaginate(url, []);
    });
    render(<RequestTable scanId="scan-1" scanStatus="completed" />);
    const region = await waitForRequests(fetchMock, 1, '0 requests');
    expect(
      within(region).getByText('No requests were captured for this scan.'),
    ).toBeInTheDocument();
    expect(within(region).queryByRole('table')).not.toBeInTheDocument();
    expect(within(region).getByLabelText('Page')).toBeDisabled();
    expect(within(region).queryByRole('button', { name: 'Clear filters' })).not.toBeInTheDocument();
  });

  it('shows request API errors as plain text and recovers with Retry requests', async () => {
    let requestAttempts = 0;
    const fetchMock = stubFetch((url) => {
      const parsed = new URL(url, 'http://localhost');
      if (parsed.pathname.endsWith('/pages')) {
        return pagesResponse(pages);
      }
      requestAttempts += 1;
      if (requestAttempts === 1) {
        return errorResponse(
          'SCAN_NOT_FOUND',
          'Scan <img src=x onerror="window.__xss = 1"> was not found.',
          404,
        );
      }
      return defaultRoute(url);
    });
    render(<RequestTable scanId="scan-1" scanStatus="completed" />);

    const alert = await screen.findByRole('alert');
    expect(within(alert).getByText('Scan not found')).toBeInTheDocument();
    expect(
      within(alert).getByText('Scan <img src=x onerror="window.__xss = 1"> was not found.'),
    ).toBeInTheDocument();
    expect(within(alert).getByText('Code: SCAN_NOT_FOUND')).toBeInTheDocument();
    expect(alert.querySelector('img')).toBeNull();
    expect(screen.queryByText('7 requests')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Retry requests' }));
    const region = await waitForRequests(fetchMock, 2, '7 requests');
    expect(within(region).queryByRole('alert')).not.toBeInTheDocument();
    expect(within(region).getByText('#11')).toBeInTheDocument();
  });

  it('handles page filter load errors and retries loading pages', async () => {
    let pageAttempts = 0;
    const fetchMock = stubFetch((url) => {
      const parsed = new URL(url, 'http://localhost');
      if (parsed.pathname.endsWith('/pages')) {
        pageAttempts += 1;
        if (pageAttempts === 1) {
          return errorResponse('HTTP_500', 'Could not load pages.', 500);
        }
        return pagesResponse(pages);
      }
      return defaultRoute(url);
    });
    render(<RequestTable scanId="scan-1" scanStatus="completed" />);
    const region = await waitForRequests(fetchMock, 1, '7 requests');

    expect(within(region).getByText('Could not load pages.')).toBeInTheDocument();
    expect(within(region).getByLabelText('Page')).toBeDisabled();
    fireEvent.click(within(region).getByRole('button', { name: 'Reload pages' }));
    await waitFor(() => expect(pageUrls(fetchMock)).toHaveLength(2));
    await waitFor(() => expect(within(region).getByLabelText('Page')).toBeEnabled());
    expect(within(region).queryByText(/Could not load pages/)).not.toBeInTheDocument();
  });

  it('opens request evidence from a row click, keyboard, or ID button and marks selection', async () => {
    const onSelectRequest = vi.fn<(requestId: number) => void>();
    const fetchMock = stubFetch();
    const { rerender } = render(
      <RequestTable
        scanId="scan-1"
        scanStatus="completed"
        onSelectRequest={onSelectRequest}
      />,
    );
    await waitForRequests(fetchMock, 1, '7 requests');

    const row = requestRow(11);
    expect(row).toHaveAttribute('tabindex', '0');
    fireEvent.click(row);
    expect(onSelectRequest).toHaveBeenLastCalledWith(11);

    fireEvent.keyDown(row, { key: 'Enter' });
    expect(onSelectRequest).toHaveBeenLastCalledWith(11);
    fireEvent.keyDown(row, { key: ' ' });
    expect(onSelectRequest).toHaveBeenCalledTimes(3);

    const idButton = within(row).getByRole('button', {
      name: 'Open evidence for request #11',
    });
    fireEvent.click(idButton);
    expect(onSelectRequest).toHaveBeenCalledTimes(4);
    expect(onSelectRequest).toHaveBeenLastCalledWith(11);

    rerender(
      <RequestTable
        scanId="scan-1"
        scanStatus="completed"
        onSelectRequest={onSelectRequest}
        selectedRequestId={11}
      />,
    );
    expect(requestRow(11).className).toContain('bg-slate-100');
    expect(requestRow(12).className).not.toContain('bg-slate-100');
  });

  it('renders untrusted request and page values as plain text only', async () => {
    const maliciousTitle = '<img src=x onerror="window.__xss = 1">Home';
    const maliciousPageUrl = '<script>window.__xss = 2</script>';
    const maliciousRequestUrl = '<svg onload="window.__xss = 3">/asset.js';
    const maliciousFailure = '<iframe src="javascript:window.__xss=4">failed';
    const maliciousResourceType = '<b>script</b>';
    const maliciousRequest = makeRequest({
      id: 50,
      page_id: 3,
      url: maliciousRequestUrl,
      method: 'GET',
      resource_type: maliciousResourceType,
      status_code: null,
      failed: true,
      failure_text: maliciousFailure,
      page_url: maliciousPageUrl,
      page_title: maliciousTitle,
    });
    const fetchMock = stubFetch((url) => {
      const parsed = new URL(url, 'http://localhost');
      if (parsed.pathname.endsWith('/pages')) {
        return pagesResponse([
          makePage({ id: 3, url: maliciousPageUrl, title: maliciousTitle }),
        ]);
      }
      return filterAndPaginate(url, [maliciousRequest]);
    });
    render(<RequestTable scanId="scan-1" scanStatus="completed" />);
    const region = await waitForRequests(fetchMock, 1, '1 request');

    expect(within(region).getAllByText(maliciousRequestUrl)).toHaveLength(1);
    expect(within(region).getAllByText(maliciousResourceType)).toHaveLength(1);
    expect(within(region).getAllByText(maliciousFailure).length).toBeGreaterThanOrEqual(1);
    expect(within(region).getAllByText(maliciousPageUrl).length).toBeGreaterThanOrEqual(1);
    expect(within(region).getAllByText(maliciousTitle).length).toBeGreaterThanOrEqual(1);
    expect(region.querySelector('a, img, script, svg, iframe')).toBeNull();
    expect(region.querySelector('[title]')).toBeNull();
    expect(document.querySelector('img, script, svg, iframe')).toBeNull();
  });
});
