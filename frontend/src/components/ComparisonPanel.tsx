import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { compareScans, listBaselineScans } from '../api/comparison';
import { toApiError, type ApiError } from '../api/errors';
import { isAbortError } from '../api/guards';
import type {
  AttributeChange,
  DomainAttributes,
  PageAttributes,
  ResourceAttributes,
  RetainedEntity,
  ScanComparisonResponse,
  ScanHistoryItem,
  ScanStatus,
} from '../types/api';
import { ErrorNotice } from './ErrorNotice';
import {
  attributeLabel,
  baselineOptionLabel,
  formatChangeLine,
  formatStatusMixSummary,
  pickDefaultBaselineId,
  sectionCountLabel,
  warningCodeLabel,
} from './comparisonModel';
import { isTerminalStatus } from './polling';

type ComparisonTab = 'pages' | 'domains' | 'resources';

interface ComparisonPanelProps {
  scanId: string | null;
  startUrl: string | null;
  scanStatus: ScanStatus | null;
  requestedBaseline?: { scanId: string; requestKey: number } | null;
}

function RetainedChangesList({ changes }: { changes: AttributeChange[] }) {
  if (changes.length === 0) {
    return <p className="mt-1 text-xs text-slate-500">No attribute changes observed.</p>;
  }
  return (
    <dl className="mt-2 space-y-1 text-xs">
      {changes.map((change) => (
        <div
          key={change.attribute}
          className="flex flex-wrap items-baseline justify-between gap-2 rounded bg-slate-50 px-2 py-1"
        >
          <dt className="font-medium text-slate-700">{attributeLabel(change.attribute)}</dt>
          <dd className="break-all text-slate-800">{formatChangeLine(change)}</dd>
        </div>
      ))}
    </dl>
  );
}

function PageDiffCard({
  item,
  badge,
}: {
  item: PageAttributes;
  badge: 'Added' | 'Removed';
}) {
  const tone =
    badge === 'Added'
      ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
      : 'border-rose-200 bg-rose-50 text-rose-800';
  return (
    <li className="rounded-md border border-slate-200 bg-white p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="break-all text-sm font-medium text-slate-900">{item.url}</span>
        <span
          className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${tone}`}
        >
          {badge}
        </span>
      </div>
      <p className="mt-1 break-words text-xs text-slate-600">
        {item.title !== null && item.title.length > 0 ? `${item.title} · ` : ''}
        {item.status} · depth {item.depth} · {item.request_count} request
        {item.request_count === 1 ? '' : 's'} · {item.resource_count} resource
        {item.resource_count === 1 ? '' : 's'}
      </p>
      <p className="mt-1 text-xs text-slate-500">{formatStatusMixSummary(item.status_mix)}</p>
    </li>
  );
}

function DomainDiffCard({
  item,
  badge,
}: {
  item: DomainAttributes;
  badge: 'Added' | 'Removed';
}) {
  const tone =
    badge === 'Added'
      ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
      : 'border-rose-200 bg-rose-50 text-rose-800';
  return (
    <li className="rounded-md border border-slate-200 bg-white p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="break-words text-sm font-medium text-slate-900">
          {item.registrable_domain}
        </span>
        <span
          className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${tone}`}
        >
          {badge}
        </span>
      </div>
      <p className="mt-1 break-words text-xs text-slate-600">
        {item.is_first_party ? 'First-party' : 'Third-party'} · {item.request_count} request
        {item.request_count === 1 ? '' : 's'}
        {item.hostnames.length > 0 ? ` · hosts: ${item.hostnames.join(', ')}` : ''}
      </p>
      <p className="mt-1 text-xs text-slate-500">{formatStatusMixSummary(item.status_mix)}</p>
    </li>
  );
}

function ResourceDiffCard({
  item,
  badge,
}: {
  item: ResourceAttributes;
  badge: 'Added' | 'Removed';
}) {
  const tone =
    badge === 'Added'
      ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
      : 'border-rose-200 bg-rose-50 text-rose-800';
  return (
    <li className="rounded-md border border-slate-200 bg-white p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="break-all text-sm font-medium text-slate-900">{item.norm_key}</span>
        <span
          className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${tone}`}
        >
          {badge}
        </span>
      </div>
      <p className="mt-1 break-words text-xs text-slate-600">
        {item.registrable_domain} · {item.is_first_party ? 'First-party' : 'Third-party'} ·{' '}
        {item.resource_types.join(', ') || 'resource'} · {item.methods.join(', ') || 'GET'} ·{' '}
        {item.request_count} request{item.request_count === 1 ? '' : 's'}
      </p>
      <p className="mt-1 text-xs text-slate-500">{formatStatusMixSummary(item.status_mix)}</p>
    </li>
  );
}

function RetainedCard<T>({
  item,
  title,
  subtitle,
}: {
  item: RetainedEntity<T>;
  title: string;
  subtitle: string;
}) {
  const changed = item.changes.length > 0;
  return (
    <li className="rounded-md border border-slate-200 bg-white p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="break-all text-sm font-medium text-slate-900">{title}</span>
        <span
          className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${
            changed
              ? 'border-amber-200 bg-amber-50 text-amber-800'
              : 'border-slate-200 bg-slate-50 text-slate-600'
          }`}
        >
          {changed ? `Changed (${item.changes.length})` : 'Unchanged'}
        </span>
      </div>
      <p className="mt-1 break-words text-xs text-slate-600">{subtitle}</p>
      <RetainedChangesList changes={item.changes} />
    </li>
  );
}

export function ComparisonPanel({
  scanId,
  startUrl,
  scanStatus,
  requestedBaseline = null,
}: ComparisonPanelProps) {
  const [baseScanInput, setBaseScanInput] = useState('');
  const [activePair, setActivePair] = useState<{ baseId: string; candidateId: string } | null>(
    null,
  );
  const [activeTab, setActiveTab] = useState<ComparisonTab>('pages');
  const [showUnchanged, setShowUnchanged] = useState(false);

  const [historyItems, setHistoryItems] = useState<ScanHistoryItem[] | null>(null);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState<ApiError | null>(null);

  const [data, setData] = useState<ScanComparisonResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [validationMessage, setValidationMessage] = useState<string | null>(null);

  const compareController = useRef<AbortController | null>(null);
  const historyController = useRef<AbortController | null>(null);
  const lastAppliedBaselineKey = useRef<number | null>(null);

  const terminal = scanStatus !== null && isTerminalStatus(scanStatus);

  useEffect(() => {
    return () => {
      compareController.current?.abort();
      historyController.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (
      requestedBaseline === null ||
      scanId === null ||
      !terminal ||
      lastAppliedBaselineKey.current === requestedBaseline.requestKey
    ) {
      return;
    }
    lastAppliedBaselineKey.current = requestedBaseline.requestKey;
    setBaseScanInput(requestedBaseline.scanId);
    void runComparison(scanId, requestedBaseline.scanId);
  }, [requestedBaseline, scanId, terminal]);

  async function runComparison(candidateId: string, baseId: string): Promise<void> {
    const trimmedBase = baseId.trim();
    if (trimmedBase.length === 0) {
      setValidationMessage('Enter or load a baseline scan ID to compare.');
      return;
    }

    compareController.current?.abort();
    const controller = new AbortController();
    compareController.current = controller;

    setValidationMessage(null);
    setActivePair({ baseId: trimmedBase, candidateId });
    setLoading(true);
    setError(null);
    setData(null);

    try {
      const response = await compareScans(candidateId, trimmedBase, controller.signal);
      if (compareController.current !== controller) {
        return;
      }
      setData(response);
      setLoading(false);
    } catch (caught: unknown) {
      if (compareController.current !== controller || isAbortError(caught)) {
        return;
      }
      setData(null);
      setError(toApiError(caught));
      setLoading(false);
    }
  }

  async function handleLoadBaselines(): Promise<void> {
    historyController.current?.abort();
    const controller = new AbortController();
    historyController.current = controller;
    setHistoryLoading(true);
    setHistoryError(null);

    try {
      const response = await listBaselineScans(50, 0, controller.signal);
      if (historyController.current !== controller) {
        return;
      }
      setHistoryItems(response.items);
      setHistoryLoading(false);
      if (baseScanInput.trim().length === 0) {
        const defaultId = pickDefaultBaselineId(response.items, scanId, startUrl);
        if (defaultId !== null) {
          setBaseScanInput(defaultId);
        }
      }
    } catch (caught: unknown) {
      if (historyController.current !== controller || isAbortError(caught)) {
        return;
      }
      setHistoryError(toApiError(caught));
      setHistoryLoading(false);
    }
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    if (scanId === null) {
      return;
    }
    void runComparison(scanId, baseScanInput);
  }

  function handleSwapDirection(): void {
    if (activePair === null) {
      return;
    }
    setBaseScanInput(activePair.candidateId);
    void runComparison(activePair.baseId, activePair.candidateId);
  }

  return (
    <section
      aria-labelledby="comparison-heading"
      className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="comparison-heading" className="text-lg font-semibold text-slate-900">
            Time Machine comparison
          </h2>
          <p className="mt-1 text-xs text-slate-500">
            Compare captured pages, domains, and non-document resources against an earlier baseline
            scan. Scope and environment differences are warned, never hidden.
          </p>
        </div>
        {data !== null && (
          <span
            className={`rounded-full border px-2.5 py-1 text-xs font-semibold ${
              data.comparable
                ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                : 'border-amber-200 bg-amber-50 text-amber-800'
            }`}
          >
            {data.comparable
              ? 'Comparable snapshots'
              : `${data.warnings.length} comparability warning${data.warnings.length === 1 ? '' : 's'}`}
          </span>
        )}
      </div>

      {scanId === null && (
        <p className="mt-4 text-sm text-slate-600">
          Run a scan to compare its observations against a baseline scan.
        </p>
      )}

      {scanId !== null && !terminal && (
        <p role="status" className="mt-4 text-sm text-slate-600">
          Comparison is available after the active scan finishes. Waiting for the scan to stop…
        </p>
      )}

      {scanId !== null && terminal && (
        <div className="mt-4 space-y-5">
          <form onSubmit={handleSubmit} noValidate className="space-y-3">
            <div className="flex flex-wrap items-end gap-3">
              <div className="min-w-[240px] flex-1">
                <label
                  htmlFor="comparison-base-scan-id"
                  className="block text-xs font-medium text-slate-700"
                >
                  Baseline scan ID
                </label>
                <input
                  id="comparison-base-scan-id"
                  type="text"
                  value={baseScanInput}
                  onChange={(event) => {
                    setBaseScanInput(event.target.value);
                    setValidationMessage(null);
                  }}
                  placeholder="Enter a stored scan ID to compare against"
                  className="mt-1 w-full rounded-md border border-slate-300 px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={loading}
                className="rounded-md bg-slate-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-slate-700 disabled:cursor-not-allowed disabled:bg-slate-400"
              >
                {loading ? 'Comparing…' : 'Compare scans'}
              </button>
              <button
                type="button"
                onClick={() => void handleLoadBaselines()}
                disabled={historyLoading}
                className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:text-slate-400"
              >
                {historyLoading ? 'Loading scans…' : 'Load recent scans'}
              </button>
              {activePair !== null && (
                <button
                  type="button"
                  onClick={handleSwapDirection}
                  disabled={loading}
                  className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:text-slate-400"
                >
                  Swap direction
                </button>
              )}
            </div>

            {historyItems !== null && (
              <div>
                <label
                  htmlFor="comparison-baseline-select"
                  className="block text-xs font-medium text-slate-700"
                >
                  Recent stored scans ({historyItems.length})
                </label>
                {historyItems.length === 0 ? (
                  <p className="mt-1 text-xs text-slate-600">No stored scans found.</p>
                ) : (
                  <select
                    id="comparison-baseline-select"
                    value={baseScanInput}
                    onChange={(event) => {
                      setBaseScanInput(event.target.value);
                      setValidationMessage(null);
                    }}
                    className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900"
                  >
                    <option value="">Select a baseline scan…</option>
                    {historyItems.map((item) => (
                      <option key={item.scan_id} value={item.scan_id}>
                        {baselineOptionLabel(item)}
                      </option>
                    ))}
                  </select>
                )}
              </div>
            )}

            {validationMessage !== null && (
              <p role="alert" className="text-xs font-medium text-rose-700">
                {validationMessage}
              </p>
            )}
          </form>

          {historyError !== null && <ErrorNotice error={historyError} />}

          {loading && (
            <p role="status" className="text-sm text-slate-600">
              Comparing scan snapshots…
            </p>
          )}

          {error !== null && !loading && activePair !== null && (
            <div className="space-y-2">
              <ErrorNotice error={error} />
              <button
                type="button"
                onClick={() => void runComparison(activePair.candidateId, activePair.baseId)}
                className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-50"
              >
                Retry comparison
              </button>
            </div>
          )}

          {data !== null && !loading && (
            <div className="space-y-5">
              <p className="text-xs text-slate-600">
                Baseline: {data.base_scan_id} → Candidate: {data.candidate_scan_id}
              </p>

              {data.warnings.length > 0 && (
                <div
                  role="region"
                  aria-label="Comparability warnings"
                  className="rounded-md border border-amber-200 bg-amber-50 p-4"
                >
                  <h3 className="text-sm font-semibold text-amber-900">
                    Comparability warnings ({data.warnings.length})
                  </h3>
                  <ul className="mt-2 space-y-1.5 text-xs text-amber-900">
                    {data.warnings.map((warning, index) => (
                      <li key={`${warning.code}-${warning.field}-${index}`}>
                        <span className="font-semibold">{warningCodeLabel(warning.code)}</span> (
                        {warning.field}): {warning.message}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="grid gap-3 sm:grid-cols-3">
                <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
                  <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
                    Pages
                  </p>
                  <p className="mt-1 text-sm font-semibold text-slate-900">
                    {sectionCountLabel(data.summary.pages)}
                  </p>
                </div>
                <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
                  <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
                    Domains
                  </p>
                  <p className="mt-1 text-sm font-semibold text-slate-900">
                    {sectionCountLabel(data.summary.domains)}
                  </p>
                </div>
                <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
                  <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
                    Resources
                  </p>
                  <p className="mt-1 text-sm font-semibold text-slate-900">
                    {sectionCountLabel(data.summary.resources)}
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-2">
                <div role="tablist" aria-label="Comparison sections" className="flex gap-2">
                  {(
                    [
                      ['pages', `Pages (${data.summary.pages.added + data.summary.pages.removed + data.summary.pages.retained})`],
                      ['domains', `Domains (${data.summary.domains.added + data.summary.domains.removed + data.summary.domains.retained})`],
                      ['resources', `Resources (${data.summary.resources.added + data.summary.resources.removed + data.summary.resources.retained})`],
                    ] as const
                  ).map(([tabKey, tabLabel]) => (
                    <button
                      key={tabKey}
                      type="button"
                      role="tab"
                      aria-selected={activeTab === tabKey}
                      onClick={() => setActiveTab(tabKey)}
                      className={`rounded-md px-3 py-1.5 text-xs font-medium ${
                        activeTab === tabKey
                          ? 'bg-slate-900 text-white'
                          : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                      }`}
                    >
                      {tabLabel}
                    </button>
                  ))}
                </div>
                <label className="flex items-center gap-2 text-xs text-slate-700">
                  <input
                    type="checkbox"
                    checked={showUnchanged}
                    onChange={(event) => setShowUnchanged(event.target.checked)}
                    className="rounded border-slate-300"
                  />
                  Show unchanged retained items
                </label>
              </div>

              {activeTab === 'pages' && (
                <ComparisonSectionView
                  added={data.pages.added}
                  removed={data.pages.removed}
                  retained={data.pages.retained}
                  showUnchanged={showUnchanged}
                  emptyLabel="No page differences observed."
                  renderAdded={(item) => (
                    <PageDiffCard key={`add-${item.stable_key}`} item={item} badge="Added" />
                  )}
                  renderRemoved={(item) => (
                    <PageDiffCard key={`rem-${item.stable_key}`} item={item} badge="Removed" />
                  )}
                  renderRetained={(item) => (
                    <RetainedCard
                      key={`ret-${item.candidate.stable_key}`}
                      item={item}
                      title={item.candidate.url}
                      subtitle={`${item.candidate.title ?? 'Untitled'} · ${item.candidate.status} · ${item.candidate.request_count} requests`}
                    />
                  )}
                />
              )}

              {activeTab === 'domains' && (
                <ComparisonSectionView
                  added={data.domains.added}
                  removed={data.domains.removed}
                  retained={data.domains.retained}
                  showUnchanged={showUnchanged}
                  emptyLabel="No domain differences observed."
                  renderAdded={(item) => (
                    <DomainDiffCard key={`add-${item.stable_key}`} item={item} badge="Added" />
                  )}
                  renderRemoved={(item) => (
                    <DomainDiffCard key={`rem-${item.stable_key}`} item={item} badge="Removed" />
                  )}
                  renderRetained={(item) => (
                    <RetainedCard
                      key={`ret-${item.candidate.stable_key}`}
                      item={item}
                      title={item.candidate.registrable_domain}
                      subtitle={`${item.candidate.is_first_party ? 'First-party' : 'Third-party'} · ${item.candidate.request_count} requests`}
                    />
                  )}
                />
              )}

              {activeTab === 'resources' && (
                <ComparisonSectionView
                  added={data.resources.added}
                  removed={data.resources.removed}
                  retained={data.resources.retained}
                  showUnchanged={showUnchanged}
                  emptyLabel="No resource differences observed."
                  renderAdded={(item) => (
                    <ResourceDiffCard key={`add-${item.stable_key}`} item={item} badge="Added" />
                  )}
                  renderRemoved={(item) => (
                    <ResourceDiffCard key={`rem-${item.stable_key}`} item={item} badge="Removed" />
                  )}
                  renderRetained={(item) => (
                    <RetainedCard
                      key={`ret-${item.candidate.stable_key}`}
                      item={item}
                      title={item.candidate.norm_key}
                      subtitle={`${item.candidate.registrable_domain} · ${item.candidate.resource_types.join(', ') || 'resource'} · ${item.candidate.request_count} requests`}
                    />
                  )}
                />
              )}

              <p className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs text-slate-600">
                {data.limitations}
              </p>
            </div>
          )}
        </div>
      )}
    </section>
  );
}

function ComparisonSectionView<T>({
  added,
  removed,
  retained,
  showUnchanged,
  emptyLabel,
  renderAdded,
  renderRemoved,
  renderRetained,
}: {
  added: T[];
  removed: T[];
  retained: Array<RetainedEntity<T>>;
  showUnchanged: boolean;
  emptyLabel: string;
  renderAdded: (item: T) => ReactNode;
  renderRemoved: (item: T) => ReactNode;
  renderRetained: (item: RetainedEntity<T>) => ReactNode;
}) {
  const visibleRetained = showUnchanged
    ? retained
    : retained.filter((item) => item.changes.length > 0);
  const hasAnything = added.length > 0 || removed.length > 0 || visibleRetained.length > 0;

  if (!hasAnything) {
    return (
      <p className="text-sm text-slate-600">
        {emptyLabel}
        {!showUnchanged && retained.length > 0
          ? ` (${retained.length} unchanged retained item${retained.length === 1 ? '' : 's'} hidden.)`
          : ''}
      </p>
    );
  }

  return (
    <div className="space-y-4">
      {added.length > 0 && (
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wide text-emerald-800">
            Added ({added.length})
          </h3>
          <ul className="mt-2 space-y-2">{added.map(renderAdded)}</ul>
        </div>
      )}
      {removed.length > 0 && (
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wide text-rose-800">
            Removed ({removed.length})
          </h3>
          <ul className="mt-2 space-y-2">{removed.map(renderRemoved)}</ul>
        </div>
      )}
      {visibleRetained.length > 0 && (
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            {showUnchanged ? `Retained (${visibleRetained.length})` : `Changed (${visibleRetained.length})`}
          </h3>
          <ul className="mt-2 space-y-2">{visibleRetained.map(renderRetained)}</ul>
        </div>
      )}
    </div>
  );
}
