import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import { toApiError, type ApiError } from '../api/errors';
import { getScanPages } from '../api/pages';
import { getScanRequests } from '../api/requests';
import { isAbortError } from '../api/guards';
import type {
  CapturedRequest,
  ScanPage,
  ScanRequestsResponse,
  ScanStatus,
} from '../types/api';
import { ErrorNotice } from './ErrorNotice';
import { InterpretationBadge } from './InterpretationBadge';
import { isTerminalStatus } from './polling';
import {
  DEFAULT_REQUEST_PAGE_SIZE,
  REQUEST_PAGE_SIZES,
  RESOURCE_TYPE_OPTIONS,
  formatRequestBytes,
  formatRequestMs,
  pageOptionLabel,
  requestPageTitle,
  requestStatusDetail,
  requestStatusLabel,
  requestStatusTone,
  summarizeRequestPage,
  type RequestStatusTone,
} from './requestTableModel';

interface RequestTableProps {
  scanId: string | null;
  scanStatus: ScanStatus | null;
  onSelectRequest?: (requestId: number) => void;
  selectedRequestId?: number | null;
}

interface RequestFilters {
  domain: string;
  resourceType: string;
  statusCode: number | null;
  pageId: number | null;
}

const EMPTY_FILTERS: RequestFilters = {
  domain: '',
  resourceType: '',
  statusCode: null,
  pageId: null,
};

const STATUS_TONE_CLASSES: Record<RequestStatusTone, string> = {
  ok: 'border-emerald-200 bg-emerald-50 text-emerald-800',
  redirect: 'border-sky-200 bg-sky-50 text-sky-800',
  client: 'border-amber-200 bg-amber-50 text-amber-800',
  server: 'border-red-200 bg-red-50 text-red-800',
  blocked: 'border-rose-200 bg-rose-50 text-rose-800',
  failed: 'border-red-200 bg-red-50 text-red-800',
  pending: 'border-slate-200 bg-slate-100 text-slate-700',
};

const INPUT_CLASS =
  'mt-1 block w-full rounded-md border border-slate-300 bg-white px-2 py-1.5 text-sm text-slate-900 shadow-sm focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500 disabled:bg-slate-100 disabled:text-slate-500';

function isRequestPageSize(value: number): value is (typeof REQUEST_PAGE_SIZES)[number] {
  return value === 25 || value === 50 || value === 100;
}

export function RequestTable({
  scanId,
  scanStatus,
  onSelectRequest,
  selectedRequestId = null,
}: RequestTableProps) {
  const [domainDraft, setDomainDraft] = useState('');
  const [resourceTypeDraft, setResourceTypeDraft] = useState('');
  const [statusDraft, setStatusDraft] = useState('');
  const [pageDraft, setPageDraft] = useState('');
  const [applied, setApplied] = useState<RequestFilters>(EMPTY_FILTERS);
  const [filterError, setFilterError] = useState<string | null>(null);
  const [pageSize, setPageSize] = useState<number>(DEFAULT_REQUEST_PAGE_SIZE);
  const [offset, setOffset] = useState(0);
  const [response, setResponse] = useState<ScanRequestsResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [retryToken, setRetryToken] = useState(0);
  const [pages, setPages] = useState<ScanPage[]>([]);
  const [pagesLoading, setPagesLoading] = useState(false);
  const [pagesError, setPagesError] = useState<ApiError | null>(null);
  const [pagesToken, setPagesToken] = useState(0);

  const terminal = scanStatus !== null && isTerminalStatus(scanStatus);
  const canFetch = scanId !== null && terminal;

  useEffect(() => {
    if (!canFetch || scanId === null) {
      return;
    }
    const controller = new AbortController();
    let active = true;
    setPagesLoading(true);
    setPagesError(null);

    getScanPages(scanId, { limit: 500, offset: 0 }, controller.signal)
      .then((result) => {
        if (!active) {
          return;
        }
        setPages(result.items);
        setPagesLoading(false);
      })
      .catch((caught: unknown) => {
        if (!active || isAbortError(caught)) {
          return;
        }
        setPages([]);
        setPagesError(toApiError(caught));
        setPagesLoading(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [canFetch, scanId, pagesToken]);

  useEffect(() => {
    if (!canFetch || scanId === null) {
      return;
    }
    const controller = new AbortController();
    let active = true;
    setLoading(true);
    setError(null);
    setResponse(null);

    getScanRequests(
      scanId,
      {
        limit: pageSize,
        offset,
        domain: applied.domain.length > 0 ? applied.domain : undefined,
        resourceType: applied.resourceType.length > 0 ? applied.resourceType : undefined,
        statusCode: applied.statusCode ?? undefined,
        pageId: applied.pageId ?? undefined,
      },
      controller.signal,
    )
      .then((result) => {
        if (!active) {
          return;
        }
        setResponse(result);
        setLoading(false);
      })
      .catch((caught: unknown) => {
        if (!active || isAbortError(caught)) {
          return;
        }
        setResponse(null);
        setError(toApiError(caught));
        setLoading(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [
    canFetch,
    scanId,
    pageSize,
    offset,
    applied.domain,
    applied.resourceType,
    applied.statusCode,
    applied.pageId,
    retryToken,
  ]);

  const currentResponse =
    response !== null && response.scan_id === scanId ? response : null;
  const showLoading =
    canFetch && (loading || (currentResponse === null && error === null));
  const appliedActive =
    applied.domain.length > 0 ||
    applied.resourceType.length > 0 ||
    applied.statusCode !== null ||
    applied.pageId !== null;
  const draftActive =
    domainDraft.trim().length > 0 ||
    resourceTypeDraft.length > 0 ||
    statusDraft.trim().length > 0 ||
    pageDraft.length > 0;
  const showClear = appliedActive || draftActive;
  const pageFilterDisabled =
    pagesLoading || pagesError !== null || pages.length === 0;

  function handleSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    const rawStatus = statusDraft.trim();
    let statusCode: number | null = null;
    if (rawStatus.length > 0) {
      if (!/^\d+$/.test(rawStatus)) {
        setFilterError('Status code must be a whole number between 100 and 599.');
        return;
      }
      const parsed = Number(rawStatus);
      if (!Number.isInteger(parsed) || parsed < 100 || parsed > 599) {
        setFilterError('Status code must be a whole number between 100 and 599.');
        return;
      }
      statusCode = parsed;
    }
    const domain = domainDraft.trim();
    setFilterError(null);
    setDomainDraft(domain);
    setApplied({
      domain,
      resourceType: resourceTypeDraft,
      statusCode,
      pageId: pageDraft.length > 0 ? Number(pageDraft) : null,
    });
    setOffset(0);
  }

  function handleClear(): void {
    setDomainDraft('');
    setResourceTypeDraft('');
    setStatusDraft('');
    setPageDraft('');
    setFilterError(null);
    if (appliedActive) {
      setApplied(EMPTY_FILTERS);
      setOffset(0);
    }
  }

  function handlePageSizeChange(event: ChangeEvent<HTMLSelectElement>): void {
    const nextSize = Number(event.target.value);
    if (!isRequestPageSize(nextSize)) {
      return;
    }
    setPageSize(nextSize);
    setOffset(0);
  }

  function renderStatusCell(request: CapturedRequest) {
    const detail = requestStatusDetail(request);
    return (
      <td className="min-w-[130px] px-3 py-2 align-top">
        <span
          className={`inline-flex rounded-full border px-2 py-0.5 text-xs font-medium ${STATUS_TONE_CLASSES[requestStatusTone(request)]}`}
        >
          {requestStatusLabel(request)}
        </span>
        {detail !== null && (
          <p className="mt-1 break-words text-slate-600">{detail}</p>
        )}
        {request.redirected_from_id !== null && (
          <p className="mt-1 text-slate-500">Redirected from #{request.redirected_from_id}</p>
        )}
      </td>
    );
  }

  function renderPagination(result: ScanRequestsResponse) {
    const summary = summarizeRequestPage(
      result.total,
      result.limit,
      result.offset,
      result.items.length,
    );
    return (
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <label htmlFor="requests-page-size" className="text-xs text-slate-600">
            Rows per page
          </label>
          <select
            id="requests-page-size"
            value={pageSize}
            onChange={handlePageSizeChange}
            className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 shadow-sm focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500"
          >
            {REQUEST_PAGE_SIZES.map((size) => (
              <option key={size} value={size}>
                {size}
              </option>
            ))}
          </select>
        </div>
        <nav aria-label="Request pagination" className="flex flex-wrap items-center gap-3">
          <p className="text-xs text-slate-600">
            {summary.firstItem}–{summary.lastItem} of {result.total} · Page {summary.page} of{' '}
            {summary.pageCount}
          </p>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => setOffset(Math.max(0, result.offset - result.limit))}
              disabled={!summary.hasPrevious}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:text-slate-400"
            >
              Previous page
            </button>
            <button
              type="button"
              onClick={() => setOffset(result.offset + result.limit)}
              disabled={!summary.hasNext}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:text-slate-400"
            >
              Next page
            </button>
          </div>
        </nav>
      </div>
    );
  }

  return (
    <section
      aria-labelledby="requests-heading"
      className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 id="requests-heading" className="text-lg font-semibold text-slate-900">
              Requests
            </h2>
            <InterpretationBadge interpretation="observed" />
          </div>
          <p className="mt-1 text-xs text-slate-500">
            Browser-observed requests captured during the scan. Sensitive query values are
            redacted.
          </p>
        </div>
        {currentResponse !== null && (
          <span className="rounded-full bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-700">
            {currentResponse.total}{' '}
            {currentResponse.total === 1 ? 'request' : 'requests'}
          </span>
        )}
      </div>

      {scanId === null && (
        <p className="mt-4 text-sm text-slate-600">Run a scan to see its requests here.</p>
      )}

      {scanId !== null && !terminal && (
        <p role="status" className="mt-4 text-sm text-slate-600">
          Requests appear when the scan finishes. Waiting for the scan to stop…
        </p>
      )}

      {scanId !== null && terminal && (
        <div className="mt-4 space-y-4">
          <form
            onSubmit={handleSubmit}
            noValidate
            aria-label="Request filters"
            className="space-y-3"
          >
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <label htmlFor="requests-domain" className="block text-xs font-medium text-slate-700">
                  Domain
                </label>
                <input
                  id="requests-domain"
                  type="text"
                  autoComplete="off"
                  placeholder="All domains"
                  value={domainDraft}
                  onChange={(event) => setDomainDraft(event.target.value)}
                  className={INPUT_CLASS}
                />
              </div>

              <div>
                <label
                  htmlFor="requests-resource-type"
                  className="block text-xs font-medium text-slate-700"
                >
                  Resource type
                </label>
                <select
                  id="requests-resource-type"
                  value={resourceTypeDraft}
                  onChange={(event) => setResourceTypeDraft(event.target.value)}
                  className={INPUT_CLASS}
                >
                  <option value="">All resource types</option>
                  {RESOURCE_TYPE_OPTIONS.map((resourceType) => (
                    <option key={resourceType} value={resourceType}>
                      {resourceType}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label
                  htmlFor="requests-status-code"
                  className="block text-xs font-medium text-slate-700"
                >
                  Status code
                </label>
                <input
                  id="requests-status-code"
                  type="number"
                  inputMode="numeric"
                  min={100}
                  max={599}
                  placeholder="All statuses"
                  value={statusDraft}
                  onChange={(event) => setStatusDraft(event.target.value)}
                  className={INPUT_CLASS}
                />
              </div>

              <div>
                <label htmlFor="requests-page" className="block text-xs font-medium text-slate-700">
                  Page
                </label>
                <select
                  id="requests-page"
                  value={pageDraft}
                  onChange={(event) => setPageDraft(event.target.value)}
                  disabled={pageFilterDisabled}
                  className={INPUT_CLASS}
                >
                  <option value="">All pages</option>
                  {pages.map((page) => (
                    <option key={page.id} value={String(page.id)}>
                      {pageOptionLabel(page)}
                    </option>
                  ))}
                </select>
                {pagesLoading && (
                  <p className="mt-1 text-xs text-slate-500">Loading pages…</p>
                )}
                {pagesError !== null && (
                  <p className="mt-1 text-xs text-amber-800">
                    Could not load pages.{' '}
                    <button
                      type="button"
                      onClick={() => setPagesToken((value) => value + 1)}
                      className="font-medium underline hover:text-amber-900"
                    >
                      Reload pages
                    </button>
                  </p>
                )}
              </div>
            </div>

            {filterError !== null && (
              <p role="alert" className="text-sm text-red-700">
                {filterError}
              </p>
            )}

            <div className="flex flex-wrap gap-2">
              <button
                type="submit"
                className="rounded-md bg-slate-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-slate-800"
              >
                Apply filters
              </button>
              {showClear && (
                <button
                  type="button"
                  onClick={handleClear}
                  className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-50"
                >
                  Clear filters
                </button>
              )}
            </div>
          </form>

          {showLoading && (
            <p role="status" className="text-sm text-slate-600">
              Loading requests…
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
                Retry requests
              </button>
            </div>
          )}

          {currentResponse !== null && !showLoading && error === null && (
            <>
              {currentResponse.items.length === 0 ? (
                <p className="rounded-md border border-slate-200 bg-slate-50 px-4 py-3 text-sm text-slate-600">
                  {appliedActive
                    ? 'No requests match the current filters. Clear filters to see all requests.'
                    : 'No requests were captured for this scan.'}
                </p>
              ) : (
                <>
                  <div className="overflow-x-auto rounded-md border border-slate-200">
                    <table
                      aria-label="Observed requests"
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
                            Method
                          </th>
                          <th scope="col" className="whitespace-nowrap px-3 py-2 font-semibold">
                            Type
                          </th>
                          <th scope="col" className="px-3 py-2 font-semibold">
                            URL
                          </th>
                          <th scope="col" className="px-3 py-2 font-semibold">
                            Page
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
                        {currentResponse.items.map((request) => {
                          const pageTitle = requestPageTitle(request);
                          const isSelected = selectedRequestId === request.id;
                          const selectable = onSelectRequest !== undefined;
                          return (
                            <tr
                              key={request.id}
                              data-request-id={request.id}
                              tabIndex={selectable ? 0 : undefined}
                              onClick={
                                selectable ? () => onSelectRequest(request.id) : undefined
                              }
                              onKeyDown={
                                selectable
                                  ? (event) => {
                                      if (event.target !== event.currentTarget) {
                                        return;
                                      }
                                      if (event.key === 'Enter' || event.key === ' ') {
                                        event.preventDefault();
                                        onSelectRequest(request.id);
                                      }
                                    }
                                  : undefined
                              }
                              className={`align-top ${
                                isSelected
                                  ? 'bg-slate-100'
                                  : selectable
                                    ? 'cursor-pointer hover:bg-slate-50'
                                    : ''
                              }`}
                            >
                              <td className="whitespace-nowrap px-3 py-2 font-medium text-slate-700">
                                {selectable ? (
                                  <button
                                    type="button"
                                    onClick={(event) => {
                                      event.stopPropagation();
                                      onSelectRequest(request.id);
                                    }}
                                    aria-label={`Open evidence for request #${request.id}`}
                                    className="rounded text-slate-800 underline decoration-slate-400 underline-offset-2 hover:text-slate-950 focus:outline-none focus:ring-1 focus:ring-slate-500"
                                  >
                                    #{request.id}
                                  </button>
                                ) : (
                                  <>#{request.id}</>
                                )}
                              </td>
                              {renderStatusCell(request)}
                              <td className="whitespace-nowrap px-3 py-2 text-slate-700">
                                {request.method}
                              </td>
                              <td className="whitespace-nowrap px-3 py-2 text-slate-700">
                                {request.resource_type}
                              </td>
                              <td className="min-w-[220px] break-all px-3 py-2 text-slate-800">
                                {request.url}
                              </td>
                              <td className="min-w-[190px] px-3 py-2">
                                <p className="break-words font-medium text-slate-800">
                                  {pageTitle}
                                </p>
                                {pageTitle !== request.page_url && (
                                  <p className="mt-1 break-all text-slate-500">
                                    {request.page_url}
                                  </p>
                                )}
                                <p className="mt-1 text-slate-500">Page #{request.page_id}</p>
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
                        })}
                      </tbody>
                    </table>
                  </div>

                  {renderPagination(currentResponse)}
                </>
              )}
            </>
          )}
        </div>
      )}
    </section>
  );
}
