import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, errorTitle, readableError, toApiError } from './errors';
import { getScanExport } from './export';
import { getScanGraph } from './graph';
import { getScanPages } from './pages';
import { getScanRequests } from './requests';
import { cancelScan, createScan, getScan } from './scans';
import type { ScanCreateResponse, ScanRequest } from '../types/api';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

async function captureApiError(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof ApiError) {
      return error;
    }
    throw error;
  }
  throw new Error('Expected the request to reject');
}

const created: ScanCreateResponse = {
  scan_id: 'scan-1',
  status: 'queued',
  start_url: 'http://127.0.0.1:8001/',
  config: {
    max_pages: 20,
    max_depth: 2,
    same_origin_only: true,
    page_timeout_ms: 15000,
    settle_time_ms: 1500,
  },
  warnings: [],
};

describe('typed API client', () => {
  let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

  beforeEach(() => {
    fetchMock = vi.fn<typeof fetch>();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('creates a scan with JSON headers and parses the response', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(created, 201));
    const input: ScanRequest = {
      url: 'http://127.0.0.1:8001/',
      max_pages: 10,
      max_depth: 1,
    };

    const result = await createScan(input);
    expect(result).toEqual(created);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const call = fetchMock.mock.calls[0];
    expect(call).toBeDefined();
    const [url, init] = call ?? [];
    expect(url).toBe('/api/scans');
    expect(init?.method).toBe('POST');
    const headers = new Headers(init?.headers);
    expect(headers.get('Accept')).toBe('application/json');
    expect(headers.get('Content-Type')).toBe('application/json');
    expect(JSON.parse(String(init?.body))).toEqual(input);
  });

  it('reads a scan status and encodes the scan id', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse({ scan_id: 'a/b' }));
    await getScan('a/b');
    const call = fetchMock.mock.calls[0];
    expect(call?.[0]).toBe('/api/scans/a%2Fb');
    expect(call?.[1]?.method).toBeUndefined();
  });

  it('posts to the cancel route', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ scan_id: 'scan-1', status: 'running', cancel_requested: true }),
    );
    const result = await cancelScan('scan-1');
    expect(result.cancel_requested).toBe(true);
    const call = fetchMock.mock.calls[0];
    expect(call?.[0]).toBe('/api/scans/scan-1/cancel');
    expect(call?.[1]?.method).toBe('POST');
  });

  it('builds graph query parameters for view, domain, party and resource type', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        scan_id: 'a/b',
        status: 'completed',
        view: 'expanded',
        domain: '127.0.0.1',
        nodes: [],
        edges: [],
      }),
    );
    await getScanGraph('a/b', {
      view: 'expanded',
      domain: '127.0.0.1',
      firstParty: false,
      resourceType: 'script',
    });
    const call = fetchMock.mock.calls[0];
    expect(call?.[0]).toBe(
      '/api/scans/a%2Fb/graph?view=expanded&domain=127.0.0.1&first_party=false&resource_type=script',
    );
    expect(call?.[1]?.method).toBeUndefined();
  });

  it('uses the export endpoint and encodes the scan id', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        scan: { id: 'a/b' },
        config: {},
        environment: null,
        limitations: '',
        pages: [],
        requests: [],
        domains: [],
        graph: { nodes: [], edges: [] },
      }),
    );
    await getScanExport('a/b');
    const call = fetchMock.mock.calls[0];
    expect(call?.[0]).toBe('/api/scans/a%2Fb/export');
    expect(call?.[1]?.method).toBeUndefined();
  });

  it('omits unset graph query parameters', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse({ scan_id: 'scan-1', nodes: [], edges: [] }));
    await getScanGraph('scan-1');
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/scans/scan-1/graph');
  });

  it('builds request query parameters for pagination and filters', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ scan_id: 'a/b', total: 0, limit: 50, offset: 25, items: [] }),
    );
    await getScanRequests('a/b', {
      limit: 50,
      offset: 25,
      domain: '  127.0.0.1  ',
      resourceType: 'script',
      statusCode: 404,
      pageId: 7,
    });
    const call = fetchMock.mock.calls[0];
    expect(call?.[0]).toBe(
      '/api/scans/a%2Fb/requests?limit=50&offset=25&domain=127.0.0.1&resource_type=script&status_code=404&page_id=7',
    );
    expect(call?.[1]?.method).toBeUndefined();
  });

  it('omits unset request query parameters and blank domains', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ scan_id: 'scan-1', total: 0, limit: 100, offset: 0, items: [] }),
    );
    await getScanRequests('scan-1', { domain: '   ', resourceType: '' });
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/scans/scan-1/requests');
  });

  it('builds pages query parameters and encodes the scan id', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ scan_id: 'a/b', total: 0, limit: 500, offset: 0, items: [] }),
    );
    await getScanPages('a/b', { limit: 500, offset: 0 });
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      '/api/scans/a%2Fb/pages?limit=500&offset=0',
    );
  });

  it('omits unset pages query parameters', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ scan_id: 'scan-1', total: 0, limit: 100, offset: 0, items: [] }),
    );
    await getScanPages('scan-1');
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/scans/scan-1/pages');
  });

  it('maps a structured backend error envelope to one ApiError', async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(
        { error: { code: 'BLOCKED_TARGET', message: "Target IP '127.0.0.1' is not globally routable." } },
        400,
      ),
    );

    const error = await captureApiError(
      createScan({ url: 'http://127.0.0.1:8001/' }),
    );
    expect(error.status).toBe(400);
    expect(error.code).toBe('BLOCKED_TARGET');
    expect(error.message).toBe("Target IP '127.0.0.1' is not globally routable.");
    expect(readableError(error)).toEqual({
      title: 'Target blocked',
      message: "Target IP '127.0.0.1' is not globally routable.",
      code: 'BLOCKED_TARGET',
    });
  });

  it('turns fetch failures into a network ApiError', async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    const error = await captureApiError(getScan('scan-1'));
    expect(error.status).toBeNull();
    expect(error.code).toBe('NETWORK_ERROR');
    expect(errorTitle(error.code)).toBe('Connection problem');
    expect(error.message).toContain('Could not reach the backend API');
  });

  it('handles a non-JSON error response without throwing a parse error', async () => {
    fetchMock.mockResolvedValueOnce(new Response('bad gateway', { status: 502 }));
    const error = await captureApiError(getScan('scan-1'));
    expect(error.status).toBe(502);
    expect(error.code).toBe('HTTP_502');
    expect(error.message).toBe('The server returned HTTP 502.');
  });

  it('handles an empty success response as an invalid response', async () => {
    fetchMock.mockResolvedValueOnce(new Response('', { status: 200 }));
    const error = await captureApiError(getScan('scan-1'));
    expect(error.code).toBe('INVALID_RESPONSE');
    expect(error.message).toContain('empty or invalid response');
  });

  it('rethrows abort errors instead of reporting a network error', async () => {
    fetchMock.mockRejectedValueOnce(new DOMException('Aborted', 'AbortError'));
    await expect(getScan('scan-1', new AbortController().signal)).rejects.toMatchObject({
      name: 'AbortError',
    });
  });

  it('maps readable titles for the expected error codes', () => {
    expect(errorTitle('INVALID_URL')).toBe('Invalid URL');
    expect(errorTitle('INVALID_CONFIG')).toBe('Invalid scan settings');
    expect(errorTitle('SCAN_ALREADY_RUNNING')).toBe('A scan is already running');
    expect(errorTitle('SCAN_NOT_FOUND')).toBe('Scan not found');
    expect(errorTitle('INVALID_VIEW')).toBe('Invalid graph view');
    expect(errorTitle('DOMAIN_REQUIRED')).toBe('Domain required');
    expect(errorTitle('UNKNOWN_DOMAIN')).toBe('Unknown domain');
    expect(errorTitle('SOMETHING_NEW')).toBe('Request failed');
  });

  it('normalizes unexpected thrown values', () => {
    const existing = new ApiError('same', { status: 400, code: 'INVALID_URL' });
    expect(toApiError(existing)).toBe(existing);
    const fallback = toApiError('nope');
    expect(fallback.code).toBe('UNKNOWN_ERROR');
    expect(fallback.status).toBeNull();
  });
});
