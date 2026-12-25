import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from './errors';
import { getScanBlastRadius } from './blastRadius';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const payload = {
  scan_id: 'scan-1',
  status: 'completed',
  domain: 'localhost',
  hostnames: ['localhost'],
  is_first_party: false,
  estimate: true,
  basis: 'captured_graph',
  summary: {
    pages: 0,
    resources: 0,
    requests: 0,
    blocked_requests: 0,
    failed_requests: 0,
  },
  pages: [],
  resources: [],
  limitations: 'Captured-graph estimate.',
};

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('getScanBlastRadius', () => {
  it('encodes the scan id and domain and parses a valid payload', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse(payload));
    vi.stubGlobal('fetch', fetchMock);
    await expect(getScanBlastRadius('scan/1', 'sub.example.com')).resolves.toEqual(payload);
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      '/api/scans/scan%2F1/blast-radius?domain=sub.example.com',
    );
  });

  it('maps backend validation errors through the shared API error layer', async () => {
    vi.stubGlobal(
      'fetch',
      vi
        .fn<typeof fetch>()
        .mockResolvedValue(
          jsonResponse(
            { error: { code: 'DOMAIN_REQUIRED', message: 'Domain required.' } },
            400,
          ),
        ),
    );
    await expect(getScanBlastRadius('scan-1', '')).rejects.toMatchObject({
      status: 400,
      code: 'DOMAIN_REQUIRED',
      message: 'Domain required.',
    });
  });

  it('rejects malformed response payloads', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>().mockResolvedValue(jsonResponse({ scan_id: 'scan-1' })),
    );
    await expect(getScanBlastRadius('scan-1', 'localhost')).rejects.toEqual(
      expect.objectContaining<Partial<ApiError>>({
        code: 'INVALID_RESPONSE',
      }),
    );
  });
});
