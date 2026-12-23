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
      aria-labelledby="progress-heading"
      className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="progress-heading" className="text-lg font-semibold text-slate-900">
          Scan progress
        </h2>
        {showCancel && (
          <button
            type="button"
            onClick={() => void handleCancel()}
            disabled={cancelState !== 'idle' || scan?.cancel_requested === true}
            className="rounded-md border border-red-300 bg-white px-3 py-1.5 text-sm font-medium text-red-800 hover:bg-red-50 disabled:cursor-not-allowed disabled:border-slate-300 disabled:text-slate-400"
          >
            {cancelRequested ? 'Cancelling…' : 'Cancel scan'}
          </button>
        )}
      </div>

      {scanId === null && (
        <p className="mt-4 text-sm text-slate-600">
          No scan started yet. Enter a URL above to begin.
        </p>
      )}

      {scanId !== null && (
        <div className="mt-4 space-y-4">
          <p className="text-sm text-slate-700">
            <span className="font-medium">Target:</span>{' '}
            <span className="break-all">{scan?.start_url ?? startUrl ?? 'Unknown target'}</span>
          </p>

          {streamError !== null && (
            <div className="space-y-2">
              <ErrorNotice error={streamError} />
              <button
                type="button"
                onClick={onRetry}
                className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-50"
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
            <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3">
              <div className="rounded-md bg-slate-50 px-3 py-2">
                <dt className="text-xs uppercase tracking-wide text-slate-500">Status</dt>
                <dd className="mt-1 text-sm font-semibold text-slate-900">
                  {statusLabel(scan.status)}
                </dd>
              </div>
              <div className="rounded-md bg-slate-50 px-3 py-2">
                <dt className="text-xs uppercase tracking-wide text-slate-500">Elapsed</dt>
                <dd className="mt-1 text-sm font-semibold text-slate-900">
                  {formatElapsed(scan.elapsed_ms)}
                </dd>
              </div>
              <div className="rounded-md bg-slate-50 px-3 py-2">
                <dt className="text-xs uppercase tracking-wide text-slate-500">Pages visited</dt>
                <dd className="mt-1 text-sm font-semibold text-slate-900">
                  {scan.counters.pages_visited}
                </dd>
              </div>
              <div className="rounded-md bg-slate-50 px-3 py-2">
                <dt className="text-xs uppercase tracking-wide text-slate-500">Requests captured</dt>
                <dd className="mt-1 text-sm font-semibold text-slate-900">
                  {scan.counters.requests_captured}
                </dd>
              </div>
              <div className="rounded-md bg-slate-50 px-3 py-2">
                <dt className="text-xs uppercase tracking-wide text-slate-500">Domains</dt>
                <dd className="mt-1 text-sm font-semibold text-slate-900">{scan.counters.domains}</dd>
              </div>
              <div className="rounded-md bg-slate-50 px-3 py-2">
                <dt className="text-xs uppercase tracking-wide text-slate-500">Blocked</dt>
                <dd className="mt-1 text-sm font-semibold text-slate-900">
                  {scan.counters.blocked_requests}
                </dd>
              </div>
              <div className="rounded-md bg-slate-50 px-3 py-2">
                <dt className="text-xs uppercase tracking-wide text-slate-500">Failed</dt>
                <dd className="mt-1 text-sm font-semibold text-slate-900">
                  {scan.counters.failed_requests}
                </dd>
              </div>
            </dl>
          )}

          {cancelRequested && (active || cancelState === 'pending') && (
            <p role="status" className="text-sm text-amber-800">
              Cancellation requested. Waiting for the scan to stop.
            </p>
          )}

          {cancelError !== null && <ErrorNotice error={cancelError} />}

          {scan?.error != null && (
            <div
              role="alert"
              className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-red-900"
            >
              <p className="font-semibold">{scan.status === 'failed' ? 'Scan failed' : 'Scan error'}</p>
              <p className="mt-1 whitespace-pre-wrap break-words text-sm">{scan.error}</p>
            </div>
          )}

          {scan !== null && isTerminalStatus(scan.status) && terminalMessage(scan.status) !== null && (
            <p className="text-sm font-medium text-slate-700">{terminalMessage(scan.status)}</p>
          )}

          <div>
            <h3 className="text-sm font-semibold text-slate-800">Warnings</h3>
            {warnings.length === 0 ? (
              <p className="mt-1 text-sm text-slate-600">No warnings.</p>
            ) : (
              <ul className="mt-1 list-disc space-y-1 pl-5 text-sm text-slate-700">
                {warnings.map((warning, index) => (
                  <li key={`${index}-${warning}`} className="break-words">
                    {warning}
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
