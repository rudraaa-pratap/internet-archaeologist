import { useEffect, useRef, useState } from 'react';
import { toApiError, type ApiError } from '../api/errors';
import { isAbortError } from '../api/guards';
import { deleteScan, listScans } from '../api/history';
import type { ScanHistoryItem, ScanHistoryResponse, ScanStatus } from '../types/api';
import { ErrorNotice } from './ErrorNotice';
import { formatElapsed } from './format';
import {
  canDeleteHistoryItem,
  historyConfigSummary,
  historyCountersSummary,
  historyEnvironmentSummary,
  historyPaginationSummary,
  historyStatusBadgeClass,
  historyTimestampSummary,
} from './historyModel';
import { isTerminalStatus, statusLabel } from './polling';

const PAGE_SIZE_OPTIONS = [10, 25, 50] as const;

interface ScanHistoryPanelProps {
  activeScanId: string | null;
  activeScanStatus: ScanStatus | null;
  refreshTrigger: number;
  onSelectScan: (item: ScanHistoryItem) => void;
  onCompareWithActive: (item: ScanHistoryItem) => void;
  onDeletedScan: (scanId: string) => void;
}

export function ScanHistoryPanel({
  activeScanId,
  activeScanStatus,
  refreshTrigger,
  onSelectScan,
  onCompareWithActive,
  onDeletedScan,
}: ScanHistoryPanelProps) {
  const [isOpen, setIsOpen] = useState(false);
  const [limit, setLimit] = useState<number>(10);
  const [offset, setOffset] = useState<number>(0);
  const [reloadCount, setReloadCount] = useState<number>(0);

  const [data, setData] = useState<ScanHistoryResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<ApiError | null>(null);

  const deleteController = useRef<AbortController | null>(null);
  const activeTerminal = activeScanStatus !== null && isTerminalStatus(activeScanStatus);

  useEffect(() => {
    return () => {
      deleteController.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (!isOpen) {
      return;
    }
    const controller = new AbortController();
    let active = true;
    setLoading(true);
    setError(null);

    listScans(limit, offset, controller.signal)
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
        setError(toApiError(caught));
        setLoading(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [isOpen, limit, offset, reloadCount, refreshTrigger]);

  async function handleConfirmDelete(item: ScanHistoryItem): Promise<void> {
    deleteController.current?.abort();
    const controller = new AbortController();
    deleteController.current = controller;

    setDeletingId(item.scan_id);
    setDeleteError(null);

    try {
      await deleteScan(item.scan_id, controller.signal);
      if (deleteController.current !== controller) {
        return;
      }
      setConfirmDeleteId(null);
      setDeletingId(null);
      onDeletedScan(item.scan_id);
      if (data !== null && data.items.length === 1 && offset > 0) {
        setOffset(Math.max(0, offset - limit));
      } else {
        setReloadCount((value) => value + 1);
      }
    } catch (caught: unknown) {
      if (deleteController.current !== controller || isAbortError(caught)) {
        return;
      }
      setDeletingId(null);
      setConfirmDeleteId(null);
      setDeleteError(toApiError(caught));
    }
  }

  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const hasPrevious = offset > 0;
  const hasNext = data !== null && offset + items.length < total;

  return (
    <section
      aria-labelledby="scan-history-heading"
      className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 id="scan-history-heading" className="text-lg font-semibold text-slate-900">
            Scan history
          </h2>
          <p className="mt-1 text-xs text-slate-500">
            Browse retained scans, reopen a past scan in the dashboard, select a baseline for Time
            Machine comparison, or delete old scans.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {!isOpen ? (
            <button
              type="button"
              onClick={() => setIsOpen(true)}
              className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-50"
            >
              Load scan history
            </button>
          ) : (
            <>
              <button
                type="button"
                onClick={() => setReloadCount((value) => value + 1)}
                disabled={loading}
                className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:text-slate-400"
              >
                {loading ? 'Refreshing…' : 'Refresh history'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setIsOpen(false);
                  setConfirmDeleteId(null);
                  setDeleteError(null);
                }}
                className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50"
              >
                Hide history
              </button>
            </>
          )}
        </div>
      </div>

      {isOpen && (
        <div className="mt-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-xs text-slate-600">
              {loading && data === null
                ? 'Loading stored scans…'
                : historyPaginationSummary(total, offset, items.length)}
            </p>
            <div className="flex items-center gap-2">
              <label
                htmlFor="history-page-size"
                className="text-xs font-medium text-slate-700"
              >
                Per page
              </label>
              <select
                id="history-page-size"
                value={limit}
                onChange={(event) => {
                  setLimit(Number(event.target.value));
                  setOffset(0);
                }}
                className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900"
              >
                {PAGE_SIZE_OPTIONS.map((size) => (
                  <option key={size} value={size}>
                    {size}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {deleteError !== null && <ErrorNotice error={deleteError} />}

          {error !== null && (
            <div className="space-y-2">
              <ErrorNotice error={error} />
              <button
                type="button"
                onClick={() => setReloadCount((value) => value + 1)}
                className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-50"
              >
                Retry history
              </button>
            </div>
          )}

          {error === null && data !== null && items.length === 0 && (
            <p className="text-sm text-slate-600">No stored scans found.</p>
          )}

          {items.length > 0 && (
            <ul className="space-y-3" aria-label="Stored scans">
              {items.map((item) => {
                const isViewing = item.scan_id === activeScanId;
                const canCompare =
                  activeScanId !== null && activeTerminal && !isViewing;
                const deletable = canDeleteHistoryItem(item);
                const confirmingDelete = confirmDeleteId === item.scan_id;
                const isDeleting = deletingId === item.scan_id;

                return (
                  <li
                    key={item.scan_id}
                    className={`rounded-md border p-4 ${
                      isViewing
                        ? 'border-slate-900 bg-slate-50'
                        : 'border-slate-200 bg-white'
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="break-all text-sm font-semibold text-slate-900">
                            {item.start_url}
                          </span>
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${historyStatusBadgeClass(
                              item.status,
                            )}`}
                          >
                            {statusLabel(item.status)}
                          </span>
                          {isViewing && (
                            <span className="rounded-full border border-slate-900 bg-slate-900 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-white">
                              Viewing
                            </span>
                          )}
                        </div>
                        <p className="text-xs text-slate-600">
                          {historyCountersSummary(item.counters)} ·{' '}
                          {formatElapsed(item.elapsed_ms)} · {historyConfigSummary(item.config)}
                        </p>
                        <p className="text-xs text-slate-500">
                          {historyEnvironmentSummary(item.environment)} ·{' '}
                          {historyTimestampSummary(item)} · ID: {item.scan_id}
                          {item.warnings_count > 0
                            ? ` · ${item.warnings_count} warning${item.warnings_count === 1 ? '' : 's'}`
                            : ''}
                        </p>
                        {item.error !== null && item.error.trim().length > 0 && (
                          <p className="break-words text-xs text-rose-700">
                            Error: {item.error}
                          </p>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={isViewing}
                          aria-label={`Open scan ${item.scan_id}`}
                          onClick={() => onSelectScan(item)}
                          className="rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-700 disabled:cursor-not-allowed disabled:bg-slate-300"
                        >
                          {isViewing ? 'Active in dashboard' : 'Open scan'}
                        </button>
                        <button
                          type="button"
                          disabled={!canCompare}
                          aria-label={`Compare ${item.scan_id} with active scan`}
                          onClick={() => onCompareWithActive(item)}
                          className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:text-slate-400"
                        >
                          Compare with active
                        </button>
                        {!confirmingDelete ? (
                          <button
                            type="button"
                            disabled={!deletable || isDeleting}
                            aria-label={`Delete scan ${item.scan_id}`}
                            onClick={() => {
                              setConfirmDeleteId(item.scan_id);
                              setDeleteError(null);
                            }}
                            className="rounded-md border border-rose-200 bg-white px-3 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:cursor-not-allowed disabled:border-slate-200 disabled:text-slate-400"
                          >
                            Delete
                          </button>
                        ) : (
                          <>
                            <button
                              type="button"
                              disabled={isDeleting}
                              aria-label={`Confirm delete scan ${item.scan_id}`}
                              onClick={() => void handleConfirmDelete(item)}
                              className="rounded-md bg-rose-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-800 disabled:cursor-not-allowed disabled:bg-rose-400"
                            >
                              {isDeleting ? 'Deleting…' : 'Confirm delete'}
                            </button>
                            <button
                              type="button"
                              disabled={isDeleting}
                              onClick={() => setConfirmDeleteId(null)}
                              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                            >
                              Cancel
                            </button>
                          </>
                        )}
                      </div>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}

          {total > 0 && (
            <div className="flex items-center justify-between border-t border-slate-200 pt-3">
              <button
                type="button"
                disabled={!hasPrevious || loading}
                onClick={() => setOffset(Math.max(0, offset - limit))}
                className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:text-slate-400"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={!hasNext || loading}
                onClick={() => setOffset(offset + limit)}
                className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:text-slate-400"
              >
                Next
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
