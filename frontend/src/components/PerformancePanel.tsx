import { useEffect, useState, type ReactNode } from 'react';
import { toApiError, type ApiError } from '../api/errors';
import { isAbortError } from '../api/guards';
import { getScanPerformance } from '../api/performance';
import type {
  PerformanceFailure,
  PerformanceRequestEvidence,
  ScanPerformanceResponse,
  ScanStatus,
} from '../types/api';
import { ErrorNotice } from './ErrorNotice';
import { InterpretationBadge } from './InterpretationBadge';
import {
  failureCategoryLabel,
  metricAvailabilityLabel,
  pageSummaryTitle,
  performanceRequestStatusLabel,
  redirectChainRequestIds,
  thresholdsSummary,
} from './performanceModel';
import { isTerminalStatus } from './polling';
import { formatRequestBytes, formatRequestMs } from './requestTableModel';

interface PerformancePanelProps {
  scanId: string | null;
  scanStatus: ScanStatus | null;
  selectedRequestId?: number | null;
  onSelectRequest: (requestId: number) => void;
  onInspectPage: (pageId: number) => void;
}

function EvidenceRequestButton({
  evidence,
  selected,
  category,
  onSelectRequest,
}: {
  evidence: PerformanceRequestEvidence;
  selected: boolean;
  category?: string;
  onSelectRequest: (requestId: number) => void;
}) {
  return (
    <button
      type="button"
      aria-pressed={selected}
      aria-label={`Open evidence for request #${evidence.request_id}`}
      onClick={() => onSelectRequest(evidence.request_id)}
      className={`w-full rounded-md border px-3 py-2 text-left hover:bg-slate-50 focus:outline-none focus:ring-1 focus:ring-slate-500 ${
        selected ? 'border-slate-900 bg-slate-50' : 'border-slate-200 bg-white'
      }`}
    >
      <span className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-semibold text-slate-900">
          Request #{evidence.request_id}
        </span>
        <span className="rounded-full border border-slate-200 bg-slate-50 px-2 py-0.5 text-[11px] font-medium text-slate-700">
          {performanceRequestStatusLabel(evidence)}
        </span>
        {category !== undefined && (
          <span className="rounded-full border border-amber-200 bg-amber-50 px-2 py-0.5 text-[11px] font-medium text-amber-800">
            {failureCategoryLabel(category)}
          </span>
        )}
      </span>
      <span className="mt-1 block break-all text-xs text-slate-700">
        {evidence.method} {evidence.url}
      </span>
      <span className="mt-1 block text-xs text-slate-600">
        Page #{evidence.page_id} · duration {formatRequestMs(evidence.duration_ms)} · size{' '}
        {formatRequestBytes(evidence.size_bytes)}
      </span>
      {evidence.failure_text !== null && evidence.failure_text.trim().length > 0 && (
        <span className="mt-1 block break-words text-xs text-slate-600">
          Detail: {evidence.failure_text}
        </span>
      )}
    </button>
  );
}

function FindingsSection({
  id,
  title,
  count,
  emptyMessage,
  children,
}: {
  id: string;
  title: string;
  count: number;
  emptyMessage: string;
  children?: ReactNode;
}) {
  return (
    <section aria-labelledby={id}>
      <h3 id={id} className="text-sm font-semibold text-slate-800">
        {title} ({count})
      </h3>
      {count === 0 ? (
        <p className="mt-2 text-sm text-slate-600">{emptyMessage}</p>
      ) : (
        <div className="mt-2">{children}</div>
      )}
    </section>
  );
}

export function PerformancePanel({
  scanId,
  scanStatus,
  selectedRequestId = null,
  onSelectRequest,
  onInspectPage,
}: PerformancePanelProps) {
  const [data, setData] = useState<ScanPerformanceResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [retryToken, setRetryToken] = useState(0);

  const terminal = scanStatus !== null && isTerminalStatus(scanStatus);
  const canFetch = scanId !== null && terminal;

  useEffect(() => {
    if (!canFetch || scanId === null) {
      return;
    }
    const controller = new AbortController();
    let active = true;
    setLoading(true);
    setError(null);
    setData(null);

    getScanPerformance(scanId, controller.signal)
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
  }, [canFetch, scanId, retryToken]);

  const showLoading = canFetch && (loading || (data === null && error === null));
  const loaded = showLoading || error !== null ? null : data;

  return (
    <section
      aria-labelledby="performance-heading"
      className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 id="performance-heading" className="text-lg font-semibold text-slate-900">
              Performance
            </h2>
            <InterpretationBadge interpretation="observed" />
          </div>
          <p className="mt-1 text-xs text-slate-500">
            Deterministic findings derived from stored browser-observed request timings and sizes.
            Wait/time-to-first-byte and download phases are not exposed by the capture and are not
            estimated.
          </p>
        </div>
        {loaded !== null && (
          <span className="rounded-full bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-700">
            {loaded.findings.slowest_requests.length} slow ·{' '}
            {loaded.findings.failures.length} failure
            {loaded.findings.failures.length === 1 ? '' : 's'} ·{' '}
            {loaded.findings.long_redirect_chains.length} redirect chain
            {loaded.findings.long_redirect_chains.length === 1 ? '' : 's'} ·{' '}
            {loaded.findings.large_assets.length} large asset
            {loaded.findings.large_assets.length === 1 ? '' : 's'}
          </span>
        )}
      </div>

      {scanId === null && (
        <p className="mt-4 text-sm text-slate-600">
          Run a scan to see performance findings and metric definitions here.
        </p>
      )}

      {scanId !== null && !terminal && (
        <p role="status" className="mt-4 text-sm text-slate-600">
          Performance findings appear when the scan finishes. Waiting for the scan to stop…
        </p>
      )}

      {canFetch && (
        <div className="mt-4 space-y-5">
          {showLoading && (
            <p role="status" className="text-sm text-slate-600">
              Loading performance findings…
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
                Retry performance
              </button>
            </div>
          )}

          {loaded !== null && (
            <>
              <section aria-labelledby="performance-metrics-heading">
                <h3
                  id="performance-metrics-heading"
                  className="text-sm font-semibold text-slate-800"
                >
                  Metric definitions
                </h3>
                <ul className="mt-2 grid gap-2 sm:grid-cols-2">
                  {loaded.metric_definitions.map((metric) => (
                    <li
                      key={metric.key}
                      className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-sm font-medium text-slate-900">{metric.label}</span>
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${
                            metric.available
                              ? 'border-sky-200 bg-sky-50 text-sky-800'
                              : 'border-slate-300 bg-slate-100 text-slate-700'
                          }`}
                        >
                          {metricAvailabilityLabel(metric.available)}
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-slate-600">
                        {metric.key} · {metric.unit}
                      </p>
                      <p className="mt-1 break-words text-xs text-slate-600">
                        {metric.description}
                      </p>
                    </li>
                  ))}
                </ul>
                <p className="mt-2 break-words text-xs text-slate-600">
                  Thresholds: {thresholdsSummary(loaded.thresholds)}
                </p>
              </section>

              {!loaded.available && (
                <p role="status" className="text-sm text-slate-600">
                  Performance findings are not available yet.
                </p>
              )}

              {loaded.available && (
                <>
                  <section aria-labelledby="performance-pages-heading">
                    <h3
                      id="performance-pages-heading"
                      className="text-sm font-semibold text-slate-800"
                    >
                      Page summaries ({loaded.pages.length})
                    </h3>
                    {loaded.pages.length === 0 ? (
                      <p className="mt-2 text-sm text-slate-600">
                        No page summaries are available for this scan.
                      </p>
                    ) : (
                      <div className="mt-2 overflow-x-auto">
                        <table className="min-w-full border-collapse text-left text-xs">
                          <thead>
                            <tr className="border-b border-slate-200 text-slate-500">
                              <th scope="col" className="px-2 py-1.5 font-medium">
                                Page
                              </th>
                              <th scope="col" className="px-2 py-1.5 font-medium">
                                Requests
                              </th>
                              <th scope="col" className="px-2 py-1.5 font-medium">
                                Failed
                              </th>
                              <th scope="col" className="px-2 py-1.5 font-medium">
                                Blocked
                              </th>
                              <th scope="col" className="px-2 py-1.5 font-medium">
                                Unfinished
                              </th>
                              <th scope="col" className="px-2 py-1.5 font-medium">
                                HTTP errors
                              </th>
                              <th scope="col" className="px-2 py-1.5 font-medium">
                                Total size
                              </th>
                              <th scope="col" className="px-2 py-1.5 font-medium">
                                Max duration
                              </th>
                              <th scope="col" className="px-2 py-1.5 font-medium">
                                Waterfall
                              </th>
                            </tr>
                          </thead>
                          <tbody>
                            {loaded.pages.map((page) => (
                              <tr key={page.page_id} className="border-b border-slate-100">
                                <td className="max-w-xs px-2 py-1.5 align-top">
                                  <span className="block break-words font-medium text-slate-900">
                                    {pageSummaryTitle(page)}
                                  </span>
                                  <span className="block break-all text-slate-500">
                                    {page.url} · Page #{page.page_id}
                                  </span>
                                </td>
                                <td className="px-2 py-1.5 align-top text-slate-800">
                                  {page.request_count}
                                </td>
                                <td className="px-2 py-1.5 align-top text-slate-800">
                                  {page.failed_count}
                                </td>
                                <td className="px-2 py-1.5 align-top text-slate-800">
                                  {page.blocked_count}
                                </td>
                                <td className="px-2 py-1.5 align-top text-slate-800">
                                  {page.unfinished_count}
                                </td>
                                <td className="px-2 py-1.5 align-top text-slate-800">
                                  {page.http_error_count}
                                </td>
                                <td className="px-2 py-1.5 align-top text-slate-800">
                                  {formatRequestBytes(page.total_size_bytes)}
                                </td>
                                <td className="px-2 py-1.5 align-top text-slate-800">
                                  {formatRequestMs(page.max_duration_ms)}
                                </td>
                                <td className="px-2 py-1.5 align-top">
                                  <button
                                    type="button"
                                    aria-label={`Inspect waterfall for page #${page.page_id}`}
                                    onClick={() => onInspectPage(page.page_id)}
                                    className="rounded-md border border-slate-300 bg-white px-2 py-0.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
                                  >
                                    Inspect
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </section>

                  <FindingsSection
                    id="performance-slowest-heading"
                    title="Slowest requests"
                    count={loaded.findings.slowest_requests.length}
                    emptyMessage="No completed requests with recorded durations were found."
                  >
                    <ul className="space-y-2">
                      {loaded.findings.slowest_requests.map((item) => (
                        <li key={item.request_id}>
                          <EvidenceRequestButton
                            evidence={item}
                            selected={selectedRequestId === item.request_id}
                            onSelectRequest={onSelectRequest}
                          />
                        </li>
                      ))}
                    </ul>
                  </FindingsSection>

                  <FindingsSection
                    id="performance-failures-heading"
                    title="Failures"
                    count={loaded.findings.failures.length}
                    emptyMessage="No failed, blocked, unfinished, or HTTP error requests were found."
                  >
                    <ul className="space-y-2">
                      {loaded.findings.failures.map((item: PerformanceFailure) => (
                        <li key={`${item.category}-${item.request_id}`}>
                          <EvidenceRequestButton
                            evidence={item}
                            category={item.category}
                            selected={selectedRequestId === item.request_id}
                            onSelectRequest={onSelectRequest}
                          />
                        </li>
                      ))}
                    </ul>
                  </FindingsSection>

                  <FindingsSection
                    id="performance-redirects-heading"
                    title="Long redirect chains"
                    count={loaded.findings.long_redirect_chains.length}
                    emptyMessage="No redirect chains met the configured hop threshold."
                  >
                    <ul className="space-y-2">
                      {loaded.findings.long_redirect_chains.map((chain) => (
                        <li
                          key={chain.request_ids.join('-')}
                          className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2"
                        >
                          <p className="text-sm font-medium text-slate-900">
                            {chain.redirect_hops} redirect hops · Requests{' '}
                            {redirectChainRequestIds(chain)}
                          </p>
                          <p className="mt-0.5 text-xs text-slate-600">
                            Page #{chain.page_id} · start request #{chain.start_request_id} · final
                            request #{chain.final_request_id}
                          </p>
                          <ol className="mt-2 space-y-1.5">
                            {chain.request_ids.map((requestId, index) => (
                              <li key={requestId}>
                                <button
                                  type="button"
                                  aria-label={`Open evidence for request #${requestId}`}
                                  onClick={() => onSelectRequest(requestId)}
                                  className="w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-left hover:bg-slate-50 focus:outline-none focus:ring-1 focus:ring-slate-500"
                                >
                                  <span className="block text-xs font-medium text-slate-900">
                                    Request #{requestId} · status{' '}
                                    {chain.status_codes[index] === null
                                      ? '—'
                                      : chain.status_codes[index]}
                                  </span>
                                  <span className="block break-all text-xs text-slate-700">
                                    {chain.urls[index] ?? 'URL unavailable'}
                                  </span>
                                </button>
                              </li>
                            ))}
                          </ol>
                        </li>
                      ))}
                    </ul>
                  </FindingsSection>

                  <FindingsSection
                    id="performance-large-assets-heading"
                    title="Large assets"
                    count={loaded.findings.large_assets.length}
                    emptyMessage="No assets met the configured size threshold."
                  >
                    <ul className="space-y-2">
                      {loaded.findings.large_assets.map((item) => (
                        <li key={item.request_id}>
                          <EvidenceRequestButton
                            evidence={item}
                            selected={selectedRequestId === item.request_id}
                            onSelectRequest={onSelectRequest}
                          />
                        </li>
                      ))}
                    </ul>
                  </FindingsSection>

                  <FindingsSection
                    id="performance-high-counts-heading"
                    title="High request counts per page"
                    count={loaded.findings.high_request_counts.length}
                    emptyMessage="No page met the configured request-count threshold."
                  >
                    <ul className="space-y-2">
                      {loaded.findings.high_request_counts.map((item) => (
                        <li key={item.page_id}>
                          <button
                            type="button"
                            aria-label={`Inspect waterfall for page #${item.page_id}`}
                            onClick={() => onInspectPage(item.page_id)}
                            className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 text-left hover:bg-slate-50 focus:outline-none focus:ring-1 focus:ring-slate-500"
                          >
                            <span className="block break-words text-sm font-medium text-slate-900">
                              {item.title?.trim() || item.url}
                            </span>
                            <span className="mt-0.5 block break-all text-xs text-slate-600">
                              {item.url} · Page #{item.page_id} · {item.request_count} requests
                            </span>
                          </button>
                        </li>
                      ))}
                    </ul>
                  </FindingsSection>
                </>
              )}
            </>
          )}
        </div>
      )}
    </section>
  );
}
