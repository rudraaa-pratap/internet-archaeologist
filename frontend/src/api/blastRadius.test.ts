import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from './errors';
import { getScanBlastRadius, replayScanBlastRadius } from './blastRadius';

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

const replayPayload = {
  scan_id: 'scan-1',
  status: 'completed',
  domain: 'localhost',
  hostnames: ['localhost'],
  is_first_party: false,
  basis: 'isolated_replay',
  summary: {
    baseline_pages: 5,
    replayed_pages: 5,
    skipped_pages: 0,
    navigation_errors: 0,
    missing_resources: 5,
    new_errors: 5,
    dom_marker_changes: 0,
    replay_requests: 12,
    replay_blocked_requests: 5,
    replay_failed_requests: 0,
  },
  pages: [],
  errors: [],
  missing_resources: [],
  dom_marker_changes: [],
  warnings: [],
  limitations: 'Controlled isolated replay.',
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

describe('replayScanBlastRadius', () => {
  it('posts to the replay endpoint with encoded scan id and domain', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse(replayPayload));
    vi.stubGlobal('fetch', fetchMock);
    await expect(replayScanBlastRadius('scan/1', 'sub.example.com')).resolves.toEqual(
      replayPayload,
    );
    const [url, init] = fetchMock.mock.calls[0] ?? [];
    expect(url).toBe(
      '/api/scans/scan%2F1/blast-radius/replay?domain=sub.example.com',
    );
    expect(init?.method).toBe('POST');
  });

  it('maps backend replay errors through the shared API error layer', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>().mockResolvedValue(
        jsonResponse(
          {
            error: {
              code: 'REPLAY_ALREADY_RUNNING',
              message: 'Another isolated replay is already running.',
            },
          },
          409,
        ),
      ),
    );
    await expect(replayScanBlastRadius('scan-1', 'localhost')).rejects.toMatchObject({
      status: 409,
      code: 'REPLAY_ALREADY_RUNNING',
      message: 'Another isolated replay is already running.',
    });
  });

  it('rejects malformed replay payloads', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>().mockResolvedValue(
        jsonResponse({ ...replayPayload, warnings: 'not-a-list' }),
      ),
    );
    await expect(replayScanBlastRadius('scan-1', 'localhost')).rejects.toEqual(
      expect.objectContaining<Partial<ApiError>>({
        code: 'INVALID_RESPONSE',
      }),
    );
  });
});
