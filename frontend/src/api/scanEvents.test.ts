import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from './errors';
import { streamScanEvents } from './scanEvents';
import type {
  ScanConfig,
  ScanCounters,
  ScanEventBatch,
  ScanGraphResponse,
  ScanStatusResponse,
} from '../types/api';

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
    status: 'running',
    view: 'overview',
    domain: null,
    nodes: [],
    edges: [],
    ...overrides,
  };
}

function makeBatch(seq: number, scanId = 'scan-1'): ScanEventBatch {
  return {
    scan_id: scanId,
    seq,
    events: [
      { type: 'scan_status', data: makeStatus({ scan_id: scanId }) },
      { type: 'graph', data: makeGraph({ scan_id: scanId }) },
    ],
  };
}

function sseFrame(batch: ScanEventBatch): string {
  return `id: ${batch.seq}\nevent: scan_batch\ndata: ${JSON.stringify(batch)}\n\n`;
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
  throw new Error('Expected the stream to reject');
}

describe('scan event SSE stream', () => {
  let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

  beforeEach(() => {
    fetchMock = vi.fn<typeof fetch>();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('streams typed batches across split chunks and ignores comments and unknown events', async () => {
    const first = makeBatch(1);
    const second = makeBatch(2);
    const encoder = new TextEncoder();
    const chunks: Uint8Array[] = [
      encoder.encode(': keep-alive\n\n'),
      encoder.encode('event: ignored\ndata: {}\n\n'),
      encoder.encode(sseFrame(first).slice(0, 17)),
      encoder.encode(sseFrame(first).slice(17)),
      encoder.encode(`id: 2\r\nevent: scan_batch\r\ndata: ${JSON.stringify(second)}\r\n\r\n`),
    ];
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        for (const chunk of chunks) {
          controller.enqueue(chunk);
        }
        controller.close();
      },
    });
    fetchMock.mockResolvedValueOnce(
      new Response(stream, {
        status: 200,
        headers: { 'Content-Type': 'text/event-stream' },
      }),
    );

    const received: ScanEventBatch[] = [];
    await streamScanEvents('scan-1', {
      onBatch: (batch) => received.push(batch),
    });

    expect(received).toEqual([first, second]);
    const call = fetchMock.mock.calls[0];
    expect(call?.[0]).toBe('/api/scans/scan-1/events');
    const headers = new Headers(call?.[1]?.headers);
    expect(headers.get('Accept')).toBe('text/event-stream');
    expect(headers.get('Last-Event-ID')).toBeNull();
  });

  it('encodes the scan id and sends Last-Event-ID when resuming after a sequence', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response('', {
        status: 200,
        headers: { 'Content-Type': 'text/event-stream' },
      }),
    );

    await streamScanEvents('a/b', {
      lastEventId: 42,
      onBatch: () => {},
    });

    const call = fetchMock.mock.calls[0];
    expect(call?.[0]).toBe('/api/scans/a%2Fb/events');
    expect(new Headers(call?.[1]?.headers).get('Last-Event-ID')).toBe('42');
  });

  it('maps a structured non-OK response to the shared ApiError shape', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error: { code: 'SCAN_NOT_FOUND', message: "Scan 'missing' was not found." },
        }),
        { status: 404, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    const error = await captureApiError(
      streamScanEvents('missing', { onBatch: () => {} }),
    );
    expect(error.code).toBe('SCAN_NOT_FOUND');
    expect(error.status).toBe(404);
    expect(error.message).toBe("Scan 'missing' was not found.");
  });

  it('maps non-JSON non-OK responses to an HTTP ApiError', async () => {
    fetchMock.mockResolvedValueOnce(new Response('bad gateway', { status: 502 }));
    const error = await captureApiError(
      streamScanEvents('scan-1', { onBatch: () => {} }),
    );
    expect(error.code).toBe('HTTP_502');
    expect(error.status).toBe(502);
  });

  it('maps fetch failures to a network ApiError', async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    const error = await captureApiError(
      streamScanEvents('scan-1', { onBatch: () => {} }),
    );
    expect(error.code).toBe('NETWORK_ERROR');
    expect(error.status).toBeNull();
    expect(error.message).toContain('Could not reach the backend API');
  });

  it('rejects a response without a streaming body', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(null, {
        status: 200,
        headers: { 'Content-Type': 'text/event-stream' },
      }),
    );
    const error = await captureApiError(
      streamScanEvents('scan-1', { onBatch: () => {} }),
    );
    expect(error.code).toBe('INVALID_RESPONSE');
    expect(error.status).toBe(200);
  });

  it.each([
    ['malformed JSON', 'event: scan_batch\ndata: {not-json}\n\n'],
    ['an unknown event type', 'event: scan_batch\ndata: {"scan_id":"scan-1","seq":1,"events":[{"type":"other","data":{}}]}\n\n'],
    [
      'an invalid status payload',
      `event: scan_batch\ndata: ${JSON.stringify({
        scan_id: 'scan-1',
        seq: 1,
        events: [{ type: 'scan_status', data: { scan_id: 'scan-1' } }],
      })}\n\n`,
    ],
  ])('rejects %s as an invalid server response', async (_label, frame) => {
    const encoder = new TextEncoder();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode(frame));
        controller.close();
      },
    });
    fetchMock.mockResolvedValueOnce(
      new Response(stream, {
        status: 200,
        headers: { 'Content-Type': 'text/event-stream' },
      }),
    );

    const received: ScanEventBatch[] = [];
    const error = await captureApiError(
      streamScanEvents('scan-1', { onBatch: (batch) => received.push(batch) }),
    );
    expect(error.code).toBe('INVALID_RESPONSE');
    expect(received).toEqual([]);
  });

  it('maps a mid-stream read failure to a network ApiError', async () => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.error(new Error('socket reset'));
      },
    });
    fetchMock.mockResolvedValueOnce(
      new Response(stream, {
        status: 200,
        headers: { 'Content-Type': 'text/event-stream' },
      }),
    );

    const error = await captureApiError(
      streamScanEvents('scan-1', { onBatch: () => {} }),
    );
    expect(error.code).toBe('NETWORK_ERROR');
    expect(error.status).toBe(200);
    expect(error.message).toContain('interrupted while reading');
  });

  it('cancels the underlying stream when aborted', async () => {
    let cancelled = false;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        const encoder = new TextEncoder();
        controller.enqueue(encoder.encode(sseFrame(makeBatch(1))));
      },
      cancel() {
        cancelled = true;
      },
    });
    fetchMock.mockResolvedValueOnce(
      new Response(stream, {
        status: 200,
        headers: { 'Content-Type': 'text/event-stream' },
      }),
    );
    const controller = new AbortController();
    const received: ScanEventBatch[] = [];
    const done = streamScanEvents('scan-1', {
      signal: controller.signal,
      onBatch: (batch) => {
        received.push(batch);
        controller.abort();
      },
    });

    await done;
    expect(received).toHaveLength(1);
    expect(cancelled).toBe(true);
  });
});
