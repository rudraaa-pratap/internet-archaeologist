import { useCallback, useEffect, useState } from 'react';
import { getScan } from '../api/scans';
import { toApiError, type ApiError } from '../api/errors';
import { isAbortError } from '../api/guards';
import type { ScanStatusResponse } from '../types/api';
import { isTerminalStatus, POLL_INTERVAL_MS } from './polling';

interface PollSnapshot {
  scanId: string | null;
  scan: ScanStatusResponse | null;
  error: ApiError | null;
}

export interface ScanPollingResult {
  scan: ScanStatusResponse | null;
  pollError: ApiError | null;
  retry: () => void;
}

export function useScanPolling(scanId: string | null): ScanPollingResult {
  const [snapshot, setSnapshot] = useState<PollSnapshot>({
    scanId: null,
    scan: null,
    error: null,
  });
  const [retryToken, setRetryToken] = useState(0);

  useEffect(() => {
    if (scanId === null) {
      return;
    }

    let disposed = false;
    let timerId: ReturnType<typeof setTimeout> | undefined;
    let controller: AbortController | null = null;

    setSnapshot((previous) =>
      previous.scanId === scanId ? { ...previous, error: null } : { scanId, scan: null, error: null },
    );

    const poll = async (): Promise<void> => {
      if (disposed) {
        return;
      }
      controller = new AbortController();
      try {
        const next = await getScan(scanId, controller.signal);
        if (disposed) {
          return;
        }
        setSnapshot({ scanId, scan: next, error: null });
        if (!isTerminalStatus(next.status)) {
          timerId = setTimeout(() => {
            timerId = undefined;
            void poll();
          }, POLL_INTERVAL_MS);
        }
      } catch (error) {
        if (disposed || isAbortError(error)) {
          return;
        }
        setSnapshot((previous) => ({
          scanId,
          scan: previous.scanId === scanId ? previous.scan : null,
          error: toApiError(error),
        }));
      }
    };

    void poll();

    return () => {
      disposed = true;
      if (timerId !== undefined) {
        clearTimeout(timerId);
      }
      controller?.abort();
    };
  }, [scanId, retryToken]);

  const current =
    snapshot.scanId === scanId ? snapshot : { scanId, scan: null, error: null };

  const retry = useCallback(() => {
    setRetryToken((value) => value + 1);
  }, []);

  return {
    scan: current.scan,
    pollError: current.error,
    retry,
  };
}
