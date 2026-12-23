import { act, renderHook, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type {
  GraphNode,
  ScanConfig,
  ScanCounters,
  ScanEventBatch,
  ScanGraphResponse,
  ScanStatusResponse,
  ScanStreamEvent,
} from '../types/api';
import { useScanStream } from './useScanStream';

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

function makeNode(id: number, label: string): GraphNode {
  return {
    id,
    node_type: 'page',
    stable_key: `page:http://127.0.0.1:8001/${id}`,
    label,
    metadata: {},
  };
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

function sseResponse(batches: ScanEventBatch[]): Response {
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
    isClosed() {
      return closed;
    },
  };
}

describe('useScanStream', () => {
  let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

  beforeEach(() => {
    fetchMock = vi.fn<typeof fetch>();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('keeps the latest status and live graph snapshots in sequence order', async () => {
    const stream = controlledSse();
    fetchMock.mockResolvedValueOnce(stream.response);
    const { result } = renderHook(() => useScanStream('scan-1'));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/scans/scan-1/events');
    expect(result.current.scan).toBeNull();
    expect(result.current.graph).toBeNull();

    act(() => {
      stream.emit(
        makeBatch(
          1,
          makeStatus({ status: 'queued' }),
          makeGraph({ status: 'queued' }),
        ),
      );
    });
    await waitFor(() => expect(result.current.scan?.status).toBe('queued'));
    expect(result.current.graph?.nodes).toEqual([]);

    act(() => {
      stream.emit(
        makeBatch(
          2,
          makeStatus({ status: 'running', elapsed_ms: 1200 }),
          makeGraph({
            status: 'running',
            nodes: [makeNode(1, 'Home')],
          }),
        ),
      );
    });
    await waitFor(() => expect(result.current.scan?.status).toBe('running'));
    expect(result.current.scan?.elapsed_ms).toBe(1200);
    expect(result.current.graph?.nodes.map((node) => node.label)).toEqual(['Home']);
    expect(result.current.streamError).toBeNull();

    act(() => {
      stream.emit(
        makeBatch(
          1,
          makeStatus({ status: 'failed' }),
          makeGraph({ status: 'failed' }),
        ),
      );
      stream.emit(
        makeBatch(
          3,
          makeStatus({ scan_id: 'scan-2', status: 'failed' }),
          makeGraph({ scan_id: 'scan-2', status: 'failed' }),
          'scan-2',
        ),
      );
    });
    await act(async () => {
      await Promise.resolve();
    });
    expect(result.current.scan?.status).toBe('running');
    expect(result.current.graph?.nodes).toHaveLength(1);

    act(() => {
      stream.emit(
        makeBatch(
          3,
          makeStatus({ status: 'completed', elapsed_ms: 2500 }),
          makeGraph({
            status: 'completed',
            nodes: [makeNode(1, 'Home'), makeNode(2, 'About')],
          }),
        ),
      );
    });
    await waitFor(() => expect(result.current.scan?.status).toBe('completed'));
    expect(result.current.scan?.elapsed_ms).toBe(2500);
    expect(result.current.graph?.nodes).toHaveLength(2);
    expect(result.current.streamError).toBeNull();
    await waitFor(() => expect(stream.isClosed()).toBe(true));
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('reports an interrupted stream, keeps the last snapshot, and resumes with Last-Event-ID', async () => {
    const resumed = controlledSse();
    fetchMock
      .mockResolvedValueOnce(
        sseResponse([
          makeBatch(
            1,
            makeStatus({ status: 'queued' }),
            makeGraph({ status: 'queued', nodes: [makeNode(1, 'Home')] }),
          ),
        ]),
      )
      .mockResolvedValueOnce(resumed.response);

    const { result } = renderHook(() => useScanStream('scan-1'));
    await waitFor(() => expect(result.current.streamError?.code).toBe('NETWORK_ERROR'));
    expect(result.current.streamError?.message).toContain('ended unexpectedly');
    expect(result.current.scan?.status).toBe('queued');
    expect(result.current.graph?.nodes).toHaveLength(1);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    act(() => {
      result.current.retry();
    });
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(fetchMock.mock.calls[1]?.[0]).toBe('/api/scans/scan-1/events');
    expect(new Headers(fetchMock.mock.calls[1]?.[1]?.headers).get('Last-Event-ID')).toBe('1');
    await waitFor(() => expect(result.current.streamError).toBeNull());

    act(() => {
      resumed.emit(
        makeBatch(
          2,
          makeStatus({ status: 'running' }),
          makeGraph({ status: 'running', nodes: [makeNode(2, 'About')] }),
        ),
      );
    });
    await waitFor(() => expect(result.current.scan?.status).toBe('running'));
    expect(result.current.graph?.nodes.map((node) => node.label)).toEqual(['About']);
    expect(result.current.streamError).toBeNull();

    act(() => {
      resumed.emit(
        makeBatch(
          3,
          makeStatus({ status: 'cancelled', cancel_requested: true }),
          makeGraph({ status: 'cancelled', nodes: [makeNode(2, 'About')] }),
        ),
      );
    });
    await waitFor(() => expect(result.current.scan?.status).toBe('cancelled'));
    expect(result.current.streamError).toBeNull();
    await waitFor(() => expect(resumed.isClosed()).toBe(true));
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('maps an unreachable stream to a connection problem and recovers on Retry', async () => {
    const resumed = controlledSse();
    fetchMock
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValueOnce(resumed.response);

    const { result } = renderHook(() => useScanStream('scan-1'));
    await waitFor(() => expect(result.current.streamError?.code).toBe('NETWORK_ERROR'));
    expect(result.current.streamError?.message).toContain('Could not reach the backend API');
    expect(result.current.scan).toBeNull();
    expect(result.current.graph).toBeNull();
    expect(new Headers(fetchMock.mock.calls[0]?.[1]?.headers).get('Last-Event-ID')).toBeNull();

    act(() => {
      result.current.retry();
    });
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(result.current.streamError).toBeNull());

    act(() => {
      resumed.emit(
        makeBatch(
          1,
          makeStatus({ status: 'running' }),
          makeGraph({ status: 'running', nodes: [makeNode(1, 'Home')] }),
        ),
      );
    });
    await waitFor(() => expect(result.current.scan?.status).toBe('running'));
    expect(result.current.graph?.nodes).toHaveLength(1);
    expect(result.current.streamError).toBeNull();
  });

  it('surfaces a missing scan error from the stream endpoint', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error: { code: 'SCAN_NOT_FOUND', message: "Scan 'missing' was not found." },
        }),
        { status: 404, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    const { result } = renderHook(() => useScanStream('missing'));
    await waitFor(() => expect(result.current.streamError?.code).toBe('SCAN_NOT_FOUND'));
    expect(result.current.streamError?.status).toBe(404);
    expect(result.current.scan).toBeNull();
    expect(result.current.graph).toBeNull();
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/scans/missing/events');
  });

  it('resets state and reconnects without Last-Event-ID when the scan id changes', async () => {
    const first = controlledSse();
    const second = controlledSse();
    fetchMock
      .mockResolvedValueOnce(first.response)
      .mockResolvedValueOnce(second.response);

    const { result, rerender } = renderHook(({ scanId }) => useScanStream(scanId), {
      initialProps: { scanId: 'scan-1' },
    });
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    const firstSignal = fetchMock.mock.calls[0]?.[1]?.signal;

    act(() => {
      first.emit(
        makeBatch(
          1,
          makeStatus({ status: 'running' }),
          makeGraph({ status: 'running', nodes: [makeNode(1, 'Scan one')] }),
        ),
      );
    });
    await waitFor(() => expect(result.current.scan?.status).toBe('running'));

    rerender({ scanId: 'scan-2' });
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(firstSignal?.aborted).toBe(true));
    expect(fetchMock.mock.calls[1]?.[0]).toBe('/api/scans/scan-2/events');
    expect(new Headers(fetchMock.mock.calls[1]?.[1]?.headers).get('Last-Event-ID')).toBeNull();
    expect(result.current.scan).toBeNull();
    expect(result.current.graph).toBeNull();
    expect(result.current.streamError).toBeNull();

    act(() => {
      second.emit(
        makeBatch(
          1,
          makeStatus({ scan_id: 'scan-2', status: 'queued' }),
          makeGraph({
            scan_id: 'scan-2',
            status: 'queued',
            nodes: [makeNode(2, 'Scan two')],
          }),
          'scan-2',
        ),
      );
    });
    await waitFor(() => expect(result.current.scan?.scan_id).toBe('scan-2'));
    expect(result.current.graph?.nodes.map((node) => node.label)).toEqual(['Scan two']);
  });

  it('does not fetch until a scan id exists and aborts the stream on unmount', async () => {
    const stream = controlledSse();
    fetchMock.mockResolvedValueOnce(stream.response);

    const { result, rerender, unmount } = renderHook(
      ({ scanId }: { scanId: string | null }) => useScanStream(scanId),
      { initialProps: { scanId: null as string | null } },
    );
    await act(async () => {
      await Promise.resolve();
    });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(result.current.scan).toBeNull();

    rerender({ scanId: 'scan-1' });
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    const signal = fetchMock.mock.calls[0]?.[1]?.signal;
    expect(signal?.aborted).toBe(false);

    unmount();
    await waitFor(() => expect(signal?.aborted).toBe(true));
    await waitFor(() => expect(stream.isClosed()).toBe(true));
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
