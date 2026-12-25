import { useState } from 'react';
import { toApiError, type ApiError } from '../api/errors';
import { cancelScan } from '../api/scans';
import type { ScanStatusResponse } from '../types/api';
import { ErrorNotice } from './ErrorNotice';
import { formatElapsed } from './format';
import { isActiveStatus, isTerminalStatus, statusLabel } from './polling';

interface ProgressPanelProps {
  scanId: string | null;
  startUrl: string | null;
  initialWarnings: string[];
  scan: ScanStatusResponse | null;
  streamError: ApiError | null;
  onRetry: () => void;
}

type CancelState = 'idle' | 'pending' | 'requested';

function terminalMessage(status: ScanStatusResponse['status']): string | null {
  switch (status) {
    case 'completed':
      return 'Scan completed.';
    case 'cancelled':
      return 'Scan cancelled.';
    default:
      return null;
  }
}

export function ProgressPanel({
  scanId,
  startUrl,
  initialWarnings,
  scan,
  streamError,
  onRetry,
}: ProgressPanelProps) {
  const [cancelState, setCancelState] = useState<CancelState>('idle');
  const [cancelError, setCancelError] = useState<ApiError | null>(null);

  const status = scan?.status ?? null;
  const loadingStatus = scanId !== null && scan === null && streamError === null;
  const scanNotFound = streamError?.code === 'SCAN_NOT_FOUND';
  const showCancel =
    scanId !== null && !scanNotFound && (status === null ? streamError === null : isActiveStatus(status));
  const cancelRequested = cancelState !== 'idle' || scan?.cancel_requested === true;
  const active = status !== null && isActiveStatus(status);
  const warnings = scan?.warnings ?? initialWarnings;

  async function handleCancel(): Promise<void> {
    if (scanId === null || cancelState !== 'idle' || scan?.cancel_requested === true) {
      return;
    }
    setCancelState('pending');
    setCancelError(null);
    try {
      const result = await cancelScan(scanId);
      setCancelState(result.cancel_requested ? 'requested' : 'idle');
    } catch (error) {
      setCancelState('idle');
      setCancelError(toApiError(error));
    }
  }

  return (
    <section
      id="progress"
      aria-labelledby="progress-heading"
      className="panel"
    >
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="eyebrow">03 · Live excavation</p>
          <h2 id="progress-heading" className="panel-title mt-1">
            Scan progress
          </h2>
        </div>
        {showCancel && (
          <button
            type="button"
            onClick={() => void handleCancel()}
            disabled={cancelState !== 'idle' || scan?.cancel_requested === true}
            className="btn btn-danger btn-sm"
          >
            {cancelRequested ? 'Cancelling…' : 'Cancel scan'}
          </button>
        )}
      </div>

      {scanId === null && (
        <p className="note-box mt-4">
          No scan started yet. Enter a URL above to begin.
        </p>
      )}

      {scanId !== null && (
        <div className="mt-4 space-y-4">
          <p className="text-sm text-slate-700">
            <span className="eyebrow mr-2">Target</span>
            <span className="break-all font-mono text-[0.78rem]">
              {scan?.start_url ?? startUrl ?? 'Unknown target'}
            </span>
          </p>

          {streamError !== null && (
            <div className="space-y-2">
              <ErrorNotice error={streamError} />
              <button
                type="button"
                onClick={onRetry}
                className="btn btn-secondary btn-sm"
              >
                Retry
              </button>
            </div>
          )}

          {loadingStatus && (
            <p role="status" className="text-sm text-slate-600">
              Loading scan status…
            </p>
          )}

          {scan !== null && (
            <dl className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-4">
              <div className="stat-tile">
                <dt>Status</dt>
                <dd>{statusLabel(scan.status)}</dd>
              </div>
              <div className="stat-tile">
                <dt>Elapsed</dt>
                <dd>{formatElapsed(scan.elapsed_ms)}</dd>
              </div>
              <div className="stat-tile">
                <dt>Pages visited</dt>
                <dd>{scan.counters.pages_visited}</dd>
              </div>
              <div className="stat-tile">
                <dt>Requests captured</dt>
                <dd>{scan.counters.requests_captured}</dd>
              </div>
              <div className="stat-tile">
                <dt>Domains</dt>
                <dd>{scan.counters.domains}</dd>
              </div>
              <div className="stat-tile">
                <dt>Blocked</dt>
                <dd>{scan.counters.blocked_requests}</dd>
              </div>
              <div className="stat-tile">
                <dt>Failed</dt>
                <dd>{scan.counters.failed_requests}</dd>
              </div>
            </dl>
          )}

          {cancelRequested && (active || cancelState === 'pending') && (
            <p role="status" className="text-sm font-medium text-amber-800">
              Cancellation requested. Waiting for the scan to stop.
            </p>
          )}

          {cancelError !== null && <ErrorNotice error={cancelError} />}

          {scan?.error != null && (
            <div
              role="alert"
              className="rounded-md border border-red-200 border-l-[3px] border-l-red-700 bg-red-50 px-4 py-3 text-red-900"
            >
              <p className="font-semibold">{scan.status === 'failed' ? 'Scan failed' : 'Scan error'}</p>
              <p className="mt-1 whitespace-pre-wrap break-words text-sm">{scan.error}</p>
            </div>
          )}

          {scan !== null && isTerminalStatus(scan.status) && terminalMessage(scan.status) !== null && (
            <p className="inline-flex items-center gap-2 rounded-full border border-slate-200 bg-slate-50 px-3 py-1 text-xs font-semibold text-slate-700">
              <span aria-hidden="true" className="inline-block h-1.5 w-1.5 rounded-full bg-amber-600" />
              {terminalMessage(scan.status)}
            </p>
          )}

          <div>
            <h3 className="eyebrow">Warnings</h3>
            {warnings.length === 0 ? (
              <p className="mt-1 text-sm text-slate-600">No warnings.</p>
            ) : (
              <ul className="mt-2 space-y-1.5 rounded-md border border-amber-200/80 bg-amber-50/60 px-3 py-2.5 text-sm text-amber-950">
                {warnings.map((warning, index) => (
                  <li key={`${index}-${warning}`} className="flex gap-2 break-words">
                    <span aria-hidden="true" className="mt-[0.45rem] h-1 w-1 shrink-0 rounded-full bg-amber-600" />
                    <span>{warning}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
