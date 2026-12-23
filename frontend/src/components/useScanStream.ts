import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, toApiError } from '../api/errors';
import { isAbortError } from '../api/guards';
import { streamScanEvents } from '../api/scanEvents';
import type { ScanGraphResponse, ScanStatusResponse } from '../types/api';
import { isTerminalStatus } from './polling';

interface StreamSnapshot {
  scanId: string | null;
  scan: ScanStatusResponse | null;
  graph: ScanGraphResponse | null;
  error: ApiError | null;
}

export interface ScanStreamResult {
  scan: ScanStatusResponse | null;
  graph: ScanGraphResponse | null;
  streamError: ApiError | null;
  retry: () => void;
}

function streamInterruptedError(): ApiError {
  return new ApiError(
    'The live progress stream ended unexpectedly. Retry to reconnect from the last received update.',
    { status: null, code: 'NETWORK_ERROR' },
  );
}

/**
 * Subscribe to a scan's SSE stream and keep the latest status + live overview
 * graph snapshot in memory. Retrying resumes with Last-Event-ID replay.
 */
export function useScanStream(scanId: string | null): ScanStreamResult {
  const [snapshot, setSnapshot] = useState<StreamSnapshot>({
    scanId: null,
    scan: null,
    graph: null,
    error: null,
  });
  const [retryToken, setRetryToken] = useState(0);
  const resumeRef = useRef<{ scanId: string | null; lastSeq: number }>({
    scanId: null,
    lastSeq: 0,
  });

  useEffect(() => {
    if (scanId === null) {
      return;
    }

    if (resumeRef.current.scanId !== scanId) {
      resumeRef.current = { scanId, lastSeq: 0 };
    }

    let disposed = false;
    let terminalReceived = false;
    const controller = new AbortController();

    setSnapshot((previous) =>
      previous.scanId === scanId
        ? { ...previous, error: null }
        : { scanId, scan: null, graph: null, error: null },
    );

    const run = async (): Promise<void> => {
      try {
        await streamScanEvents(scanId, {
          lastEventId: resumeRef.current.lastSeq,
          signal: controller.signal,
          onBatch: (batch) => {
            if (disposed || batch.scan_id !== scanId) {
              return;
            }
            if (batch.seq <= resumeRef.current.lastSeq) {
              return;
            }
            resumeRef.current.lastSeq = batch.seq;
            const statusEvent = batch.events.find(
              (event) => event.type === 'scan_status',
            );
            const terminal =
              statusEvent !== undefined && isTerminalStatus(statusEvent.data.status);
            setSnapshot((previous) => {
              const base =
                previous.scanId === scanId
                  ? previous
                  : { scanId, scan: null, graph: null, error: null };
              let scan = base.scan;
              let graph = base.graph;
              for (const event of batch.events) {
                if (event.type === 'scan_status') {
                  scan = event.data;
                } else if (event.type === 'graph') {
                  graph = event.data;
                }
              }
              return { scanId, scan, graph, error: null };
            });
            if (terminal) {
              terminalReceived = true;
              controller.abort();
            }
          },
        });
        if (disposed || terminalReceived || controller.signal.aborted) {
          return;
        }
        setSnapshot((previous) => ({
          scanId,
          scan: previous.scanId === scanId ? previous.scan : null,
          graph: previous.scanId === scanId ? previous.graph : null,
          error: streamInterruptedError(),
        }));
      } catch (error) {
        if (disposed || isAbortError(error) || controller.signal.aborted) {
          return;
        }
        setSnapshot((previous) => ({
          scanId,
          scan: previous.scanId === scanId ? previous.scan : null,
          graph: previous.scanId === scanId ? previous.graph : null,
          error: toApiError(error),
        }));
      }
    };

    void run();

    return () => {
      disposed = true;
      controller.abort();
    };
  }, [scanId, retryToken]);

  const current =
    snapshot.scanId === scanId
      ? snapshot
      : { scanId, scan: null, graph: null, error: null };

  const retry = useCallback(() => {
    setRetryToken((value) => value + 1);
  }, []);

  return {
    scan: current.scan,
    graph: current.graph,
    streamError: current.error,
    retry,
  };
}
