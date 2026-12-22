import { useEffect, useState } from 'react';
import { toApiError, type ApiError } from '../api/errors';
import { isAbortError } from '../api/guards';
import { getPageWaterfall } from '../api/performance';
import type {
  CapturedRequest,
  PageWaterfallResponse,
  ScanStatus,
} from '../types/api';
import { ErrorNotice } from './ErrorNotice';
import { InterpretationBadge } from './InterpretationBadge';
import { isTerminalStatus } from './polling';
import {
  formatRequestBytes,
  formatRequestMs,
  requestStatusDetail,
  requestStatusLabel,
  type RequestStatusTone,
} from './requestTableModel';
import {
  waterfallBarGeometry,
  waterfallBarTone,
  waterfallTimingLabel,
} from './performanceModel';

interface WaterfallPanelProps {
  scanId: string | null;
  scanStatus: ScanStatus | null;
  pageId: number | null;
  selectedRequestId?: number | null;
  onSelectRequest: (requestId: number) => void;
}

const BAR_TONE_CLASSES: Record<RequestStatusTone, string> = {
  ok: 'bg-emerald-500',
  redirect: 'bg-sky-500',
  client: 'bg-amber-500',
  server: 'bg-red-500',
  blocked: 'bg-rose-500',
  failed: 'bg-red-500',
  pending: 'bg-slate-400',
};

function pageDisplayTitle(data: PageWaterfallResponse): string {
  const title = data.page.title?.trim();
  return title !== undefined && title.length > 0 ? title : data.page.url;
}

export function WaterfallPanel({
  scanId,
  scanStatus,
  pageId,
  selectedRequestId = null,
  onSelectRequest,
}: WaterfallPanelProps) {
  const [data, setData] = useState<PageWaterfallResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [retryToken, setRetryToken] = useState(0);

  const terminal = scanStatus !== null && isTerminalStatus(scanStatus);
  const canFetch = scanId !== null && terminal && pageId !== null;

  useEffect(() => {
    if (!canFetch || scanId === null || pageId === null) {
      return;
    }
    const controller = new AbortController();
    let active = true;
    setLoading(true);
    setError(null);
    setData(null);

    getPageWaterfall(scanId, pageId, controller.signal)
      .then((response) => {
        if (!active) {
          return;
        }
        setData(response);
        setLoading(false);
      })
      .catch((caught: unknown) => {
        if (!active || isAbortError(caught)) {
          return;
        }
        setData(null);
        setError(toApiError(caught));
        setLoading(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [canFetch, scanId, pageId, retryToken]);

  const currentData =
    data !== null && data.scan_id === scanId && data.page.id === pageId ? data : null;
  const showLoading = canFetch && (loading || (currentData === null && error === null));
  const loaded = showLoading || error !== null ? null : currentData;

  function renderRequestRow(request: CapturedRequest) {
    const isSelected = selectedRequestId === request.id;
    const geometry =
      loaded === null
        ? null
        : waterfallBarGeometry(request, loaded.timeline_end_ms);
    const detail = requestStatusDetail(request);
    return (
      <tr
        key={request.id}
        data-request-id={request.id}
        className={`align-top ${isSelected ? 'bg-slate-100' : 'hover:bg-slate-50'}`}
      >
        <td className="whitespace-nowrap px-3 py-2 font-medium text-slate-700">
          <button
            type="button"
            onClick={() => onSelectRequest(request.id)}
            aria-label={`Open evidence for request #${request.id}`}
            className="rounded text-slate-800 underline decoration-slate-400 underline-offset-2 hover:text-slate-950 focus:outline-none focus:ring-1 focus:ring-slate-500"
          >
            #{request.id}
          </button>
        </td>
        <td className="min-w-[120px] px-3 py-2">
          <span className="inline-flex rounded-full border border-slate-200 bg-slate-50 px-2 py-0.5 text-xs font-medium text-slate-700">
            {requestStatusLabel(request)}
          </span>
          {detail !== null && (
            <p className="mt-1 break-words text-xs text-slate-600">{detail}</p>
          )}
        </td>
        <td className="whitespace-nowrap px-3 py-2 text-slate-700">
          {request.method} · {request.resource_type}
        </td>
        <td className="min-w-[220px] break-all px-3 py-2 text-slate-800">
          {request.url}
        </td>
        <td className="min-w-[200px] px-3 py-2">
          {geometry === null ? (
            <p className="text-xs text-slate-500">Timing unavailable</p>
          ) : (
            <div
              className="h-3 w-full overflow-hidden rounded bg-slate-100"
              aria-hidden="true"
            >
              <div
                className={`h-3 rounded ${BAR_TONE_CLASSES[waterfallBarTone(request)]}`}
                style={{ marginLeft: geometry.left, width: geometry.width }}
              />
            </div>
          )}
          <p className="mt-1 text-xs text-slate-600">{waterfallTimingLabel(request)}</p>
        </td>
        <td className="whitespace-nowrap px-3 py-2 text-slate-700">
          {formatRequestMs(request.started_ms)}
        </td>
        <td className="whitespace-nowrap px-3 py-2 text-slate-700">
          {formatRequestMs(request.duration_ms)}
        </td>
        <td className="whitespace-nowrap px-3 py-2 text-slate-700">
          {formatRequestBytes(request.size_bytes)}
        </td>
      </tr>
    );
  }

  return (
    <section
      aria-labelledby="waterfall-heading"
      className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 id="waterfall-heading" className="text-lg font-semibold text-slate-900">
              Waterfall
            </h2>
            <InterpretationBadge interpretation="observed" />
          </div>
          <p className="mt-1 text-xs text-slate-500">
            Stored browser-observed requests for one page, ordered by start offset. Bars show
            approximate start and duration only; wait/time-to-first-byte and download phases are not
            available.
          </p>
        </div>
        {loaded !== null && (
          <span className="rounded-full bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-700">
            {loaded.requests.length} request{loaded.requests.length === 1 ? '' : 's'}
            {loaded.timeline_end_ms !== null
              ? ` · timeline ${formatRequestMs(loaded.timeline_end_ms)}`
              : ''}
          </span>
        )}
      </div>

      {scanId === null && (
        <p className="mt-4 text-sm text-slate-600">
          Run a scan to inspect a page waterfall here.
        </p>
      )}

      {scanId !== null && !terminal && (
        <p role="status" className="mt-4 text-sm text-slate-600">
          Waterfall data appears when the scan finishes. Waiting for the scan to stop…
        </p>
      )}

      {scanId !== null && terminal && pageId === null && (
        <p className="mt-4 text-sm text-slate-600">
          Select a page in Performance to inspect its waterfall.
        </p>
      )}

      {canFetch && (
        <div className="mt-4 space-y-4">
          {showLoading && (
            <p role="status" className="text-sm text-slate-600">
              Loading waterfall…
            </p>
          )}

          {error !== null && !showLoading && (
            <div className="space-y-2">
              <ErrorNotice error={error} />
              <button
                type="button"
                onClick={() => setRetryToken((value) => value + 1)}
                className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-50"
              >
                Retry waterfall
              </button>
            </div>
          )}

          {loaded !== null && (
            <>
              <div>
                <h3 className="break-words text-sm font-semibold text-slate-900">
                  {pageDisplayTitle(loaded)}
                </h3>
                <p className="mt-0.5 break-all text-xs text-slate-600">
                  {loaded.page.url} · Page #{loaded.page.id}
                </p>
                {loaded.timeline_end_ms !== null && (
                  <p className="mt-0.5 text-xs text-slate-600">
                    Timeline end: {formatRequestMs(loaded.timeline_end_ms)}
                  </p>
                )}
              </div>

              {loaded.requests.length === 0 ? (
                <p className="rounded-md border border-slate-200 bg-slate-50 px-4 py-3 text-sm text-slate-600">
                  No requests were recorded for this page.
                </p>
              ) : (
                <div className="overflow-x-auto rounded-md border border-slate-200">
                  <table
                    aria-label="Page waterfall requests"
                    className="min-w-full divide-y divide-slate-200 text-left text-xs"
                  >
                    <thead className="bg-slate-50 text-slate-600">
                      <tr>
                        <th scope="col" className="whitespace-nowrap px-3 py-2 font-semibold">
                          ID
                        </th>
                        <th scope="col" className="whitespace-nowrap px-3 py-2 font-semibold">
                          Status
                        </th>
                        <th scope="col" className="whitespace-nowrap px-3 py-2 font-semibold">
                          Method · Type
                        </th>
                        <th scope="col" className="px-3 py-2 font-semibold">
                          URL
                        </th>
                        <th scope="col" className="px-3 py-2 font-semibold">
                          Timing
                        </th>
                        <th scope="col" className="whitespace-nowrap px-3 py-2 font-semibold">
                          Started
                        </th>
                        <th scope="col" className="whitespace-nowrap px-3 py-2 font-semibold">
                          Duration
                        </th>
                        <th scope="col" className="whitespace-nowrap px-3 py-2 font-semibold">
                          Size
                        </th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 bg-white">
                      {loaded.requests.map(renderRequestRow)}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}
        </div>
      )}
    </section>
  );
}
