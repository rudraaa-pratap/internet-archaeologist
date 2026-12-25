import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { getScanBlastRadius, replayScanBlastRadius } from '../api/blastRadius';
import { toApiError, type ApiError } from '../api/errors';
import { isAbortError } from '../api/guards';
import type {
  BlastRadiusPage,
  BlastRadiusResource,
  ScanBlastRadiusReplayResponse,
  ScanBlastRadiusResponse,
  ScanStatus,
} from '../types/api';
import { formatStatusMixSummary } from './comparisonModel';
import { ErrorNotice } from './ErrorNotice';
import { isTerminalStatus } from './polling';
import {
  blastReasonSummary,
  pageBlastSubtitle,
  partyLabel,
  primaryEvidenceEdgeId,
  replayErrorDetail,
  replayErrorKindLabel,
  replayErrorSourceLabel,
  replayMarkerChangeDetail,
  replayMissingResourceDetail,
  replayOutcomeLabel,
  replayPageBaselineDetail,
  replayPageOutcomeDetail,
  requestCountLabel,
  requestingPagesLabel,
  resourceTypesLabel,
} from './blastRadiusModel';

interface BlastRadiusPanelProps {
  scanId: string | null;
  scanStatus: ScanStatus | null;
  requestedDomain?: { domain: string; requestKey: number } | null;
  selectedEdgeId?: number | null;
  onSelectEdge: (edgeId: number) => void;
}

function SummaryCard({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2">
      <p className="text-xs text-slate-500">{label}</p>
      <p className="mt-0.5 text-lg font-semibold text-slate-900">{value}</p>
    </div>
  );
}

function Section({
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

function EvidenceButton({
  edgeId,
  subject,
  selected,
  onSelectEdge,
}: {
  edgeId: number | null;
  subject: string;
  selected: boolean;
  onSelectEdge: (edgeId: number) => void;
}) {
  if (edgeId === null) {
    return null;
  }
  return (
    <button
      type="button"
      aria-pressed={selected}
      aria-label={`Open edge evidence #${edgeId} for ${subject}`}
      onClick={() => onSelectEdge(edgeId)}
      className={`mt-2 rounded-md border px-2.5 py-1 text-xs font-medium hover:bg-slate-50 focus:outline-none focus:ring-1 focus:ring-slate-500 ${
        selected ? 'border-slate-900 bg-slate-50 text-slate-900' : 'border-slate-300 bg-white text-slate-800'
      }`}
    >
      Edge evidence #{edgeId}
    </button>
  );
}

function PageCard({
  page,
  selectedEdgeId,
  onSelectEdge,
}: {
  page: BlastRadiusPage;
  selectedEdgeId: number | null;
  onSelectEdge: (edgeId: number) => void;
}) {
  const subtitle = pageBlastSubtitle(page);
  const edgeId = primaryEvidenceEdgeId(page.evidence);
  return (
    <li className="rounded-md border border-slate-200 bg-white p-3">
      <p className="break-all text-sm font-medium text-slate-900">{page.url}</p>
      {subtitle.length > 0 && (
        <p className="mt-1 break-words text-xs text-slate-600">{subtitle}</p>
      )}
      <p className="mt-1 break-words text-xs text-slate-600">
        {blastReasonSummary(page.reasons)} · {requestCountLabel(page.request_count)}
      </p>
      <p className="mt-1 text-xs text-slate-500">{formatStatusMixSummary(page.status_mix)}</p>
      <EvidenceButton
        edgeId={edgeId}
        subject={page.url}
        selected={edgeId !== null && edgeId === selectedEdgeId}
        onSelectEdge={onSelectEdge}
      />
    </li>
  );
}

function ResourceCard({
  resource,
  selectedEdgeId,
  onSelectEdge,
}: {
  resource: BlastRadiusResource;
  selectedEdgeId: number | null;
  onSelectEdge: (edgeId: number) => void;
}) {
  const edgeId = primaryEvidenceEdgeId(resource.evidence);
  return (
    <li className="rounded-md border border-slate-200 bg-white p-3">
      <p className="break-all text-sm font-medium text-slate-900">{resource.url}</p>
      <p className="mt-1 break-words text-xs text-slate-600">
        {resourceTypesLabel(resource.resource_types)} · {partyLabel(resource.is_first_party)} ·{' '}
        {requestCountLabel(resource.request_count)} · requested by{' '}
        {requestingPagesLabel(resource)}
      </p>
      <p className="mt-1 break-words text-xs text-slate-500">
        Host: {resource.hostname}
      </p>
      <p className="mt-1 text-xs text-slate-500">{formatStatusMixSummary(resource.status_mix)}</p>
      <EvidenceButton
        edgeId={edgeId}
        subject={resource.url}
        selected={edgeId !== null && edgeId === selectedEdgeId}
        onSelectEdge={onSelectEdge}
      />
    </li>
  );
}

function ReplayResults({ replay }: { replay: ScanBlastRadiusReplayResponse }) {
  return (
    <div className="mt-3 space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <h4 className="text-sm font-semibold text-slate-800">Replay comparison</h4>
        <span className="inline-flex shrink-0 rounded-full border border-amber-200 bg-amber-50 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-amber-800">
          Controlled replay
        </span>
        <span className="rounded-full bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-700">
          {partyLabel(replay.is_first_party)} · {replay.domain}
        </span>
      </div>
      <dl className="grid gap-2 sm:grid-cols-3 lg:grid-cols-5">
        <SummaryCard label="Replayed pages" value={replay.summary.replayed_pages} />
        <SummaryCard label="Missing resources" value={replay.summary.missing_resources} />
        <SummaryCard label="New errors" value={replay.summary.new_errors} />
        <SummaryCard label="DOM marker changes" value={replay.summary.dom_marker_changes} />
        <SummaryCard label="Blocked requests" value={replay.summary.replay_blocked_requests} />
      </dl>
      <p className="break-words text-xs text-slate-600">
        Baseline pages: {replay.summary.baseline_pages} · Skipped pages:{' '}
        {replay.summary.skipped_pages} · Navigation errors: {replay.summary.navigation_errors} ·
        Replay requests: {replay.summary.replay_requests} · Replay failed requests:{' '}
        {replay.summary.replay_failed_requests}
      </p>
      {replay.warnings.length > 0 && (
        <div>
          <h5 className="text-xs font-semibold text-amber-900">
            Replay warnings ({replay.warnings.length})
          </h5>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-xs text-amber-800">
            {replay.warnings.map((warning, index) => (
              <li key={`${index}-${warning}`} className="break-words">
                {warning}
              </li>
            ))}
          </ul>
        </div>
      )}

      <Section
        id="blast-radius-replay-pages-heading"
        title="Replay page outcomes"
        count={replay.pages.length}
        emptyMessage="No baseline visited pages were available for isolated replay."
      >
        <ul className="space-y-2">
          {replay.pages.map((page) => (
            <li key={page.stable_key} className="rounded-md border border-slate-200 bg-white p-3">
              <p className="break-all text-sm font-medium text-slate-900">{page.url}</p>
              <p className="mt-1 break-words text-xs text-slate-600">
                Baseline: {replayPageBaselineDetail(page)}
              </p>
              <p className="mt-1 break-words text-xs text-slate-600">
                Replay: {replayOutcomeLabel(page.replay_outcome)} ·{' '}
                {replayPageOutcomeDetail(page)}
              </p>
            </li>
          ))}
        </ul>
      </Section>

      <Section
        id="blast-radius-replay-missing-heading"
        title="Missing resources"
        count={replay.missing_resources.length}
        emptyMessage="No baseline resources went missing in isolated replay."
      >
        <ul className="space-y-2">
          {replay.missing_resources.map((item) => (
            <li
              key={`${item.page_stable_key}-${item.stable_key}`}
              className="rounded-md border border-slate-200 bg-white p-3"
            >
              <p className="break-all text-sm font-medium text-slate-900">{item.url}</p>
              <p className="mt-1 break-all text-xs text-slate-600">Page: {item.page_url}</p>
              <p className="mt-1 break-words text-xs text-slate-600">
                {replayMissingResourceDetail(item)}
              </p>
            </li>
          ))}
        </ul>
      </Section>

      <Section
        id="blast-radius-replay-errors-heading"
        title="Replay errors"
        count={replay.errors.length}
        emptyMessage="No replay errors were observed."
      >
        <ul className="space-y-2">
          {replay.errors.map((item, index) => (
            <li
              key={`${item.page_stable_key}-${item.source}-${item.url}-${item.kind}-${index}`}
              className="rounded-md border border-slate-200 bg-white p-3"
            >
              <p className="break-all text-sm font-medium text-slate-900">{item.url}</p>
              <p className="mt-1 break-all text-xs text-slate-600">Page: {item.page_url}</p>
              <p className="mt-1 break-words text-xs text-slate-600">
                {replayErrorSourceLabel(item.source)} · {replayErrorKindLabel(item.kind)} ·{' '}
                {replayErrorDetail(item)}
              </p>
            </li>
          ))}
        </ul>
      </Section>

      <Section
        id="blast-radius-replay-markers-heading"
        title="DOM marker changes"
        count={replay.dom_marker_changes.length}
        emptyMessage="No allowlisted DOM marker changes were observed."
      >
        <ul className="space-y-2">
          {replay.dom_marker_changes.map((change) => (
            <li
              key={`${change.page_stable_key}-${change.key}`}
              className="rounded-md border border-slate-200 bg-white p-3"
            >
              <p className="break-all text-sm font-medium text-slate-900">{change.page_url}</p>
              <p className="mt-1 break-words text-xs text-slate-600">
                {replayMarkerChangeDetail(change)}
              </p>
            </li>
          ))}
        </ul>
      </Section>

      <p className="border-t border-slate-200 pt-3 text-xs text-slate-500">
        {replay.limitations}
      </p>
    </div>
  );
}

export function BlastRadiusPanel({
  scanId,
  scanStatus,
  requestedDomain = null,
  selectedEdgeId = null,
  onSelectEdge,
}: BlastRadiusPanelProps) {
  const [domainInput, setDomainInput] = useState('');
  const [activeDomain, setActiveDomain] = useState<string | null>(null);
  const [data, setData] = useState<ScanBlastRadiusResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [retryToken, setRetryToken] = useState(0);
  const [replayDomain, setReplayDomain] = useState<string | null>(null);
  const [replayToken, setReplayToken] = useState(0);
  const [replay, setReplay] = useState<ScanBlastRadiusReplayResponse | null>(null);
  const [replayLoading, setReplayLoading] = useState(false);
  const [replayError, setReplayError] = useState<ApiError | null>(null);
  const lastAppliedRequestKey = useRef<number | null>(null);

  const terminal = scanStatus !== null && isTerminalStatus(scanStatus);
  const canFetch = scanId !== null && terminal && activeDomain !== null;
  const canReplay =
    scanId !== null && terminal && replayDomain !== null && replayToken > 0;

  function clearReplay(): void {
    setReplayDomain(null);
    setReplay(null);
    setReplayError(null);
    setReplayLoading(false);
    setReplayToken(0);
  }

  useEffect(() => {
    clearReplay();
  }, [scanId]);

  useEffect(() => {
    if (
      requestedDomain === null ||
      lastAppliedRequestKey.current === requestedDomain.requestKey
    ) {
      return;
    }
    lastAppliedRequestKey.current = requestedDomain.requestKey;
    clearReplay();
    setDomainInput(requestedDomain.domain);
    setActiveDomain(requestedDomain.domain);
    setRetryToken((value) => value + 1);
  }, [requestedDomain]);

  useEffect(() => {
    if (!canFetch || scanId === null || activeDomain === null) {
      return;
    }
    const controller = new AbortController();
    let active = true;
    setLoading(true);
    setError(null);
    setData(null);

    getScanBlastRadius(scanId, activeDomain, controller.signal)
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
  }, [canFetch, scanId, activeDomain, retryToken]);

  useEffect(() => {
    if (!canReplay || scanId === null || replayDomain === null) {
      return;
    }
    const controller = new AbortController();
    let active = true;
    setReplayLoading(true);
    setReplayError(null);
    setReplay(null);

    replayScanBlastRadius(scanId, replayDomain, controller.signal)
      .then((response) => {
        if (!active) {
          return;
        }
        setReplay(response);
        setReplayLoading(false);
      })
      .catch((caught: unknown) => {
        if (!active || isAbortError(caught)) {
          return;
        }
        setReplay(null);
        setReplayError(toApiError(caught));
        setReplayLoading(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [canReplay, scanId, replayDomain, replayToken]);

  function handleSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    const trimmed = domainInput.trim();
    if (trimmed.length === 0 || !terminal) {
      return;
    }
    clearReplay();
    setActiveDomain(trimmed);
    setRetryToken((value) => value + 1);
  }

  function startReplay(domain: string): void {
    if (scanId === null || !terminal || replayLoading) {
      return;
    }
    setReplayDomain(domain);
    setReplayError(null);
    setReplay(null);
    setReplayToken((value) => value + 1);
  }

  const showLoading = canFetch && (loading || (data === null && error === null));
  const loaded = showLoading || error !== null ? null : data;

  return (
    <section
      aria-labelledby="blast-radius-heading"
      className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 id="blast-radius-heading" className="text-lg font-semibold text-slate-900">
              Blast radius
            </h2>
            <span className="inline-flex shrink-0 rounded-full border border-violet-200 bg-violet-50 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-violet-800">
              Captured-graph estimate
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-500">
            Reverse traversal from a selected domain to the pages and resources connected to it in
            the stored observed graph. The captured-graph view is an estimate; isolated replay is a
            separate controlled run that blocks the domain in a fresh browser session.
          </p>
        </div>
        {loaded !== null && (
          <span className="rounded-full bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-700">
            {partyLabel(loaded.is_first_party)} · {loaded.domain}
          </span>
        )}
      </div>

      {scanId === null && (
        <p className="mt-4 text-sm text-slate-600">Run a scan to estimate a domain's blast radius.</p>
      )}

      {scanId !== null && !terminal && (
        <p role="status" className="mt-4 text-sm text-slate-600">
          Blast radius is available after the scan finishes.
        </p>
      )}

      {scanId !== null && terminal && (
        <div className="mt-4 space-y-4">
          <form onSubmit={handleSubmit} className="flex flex-wrap items-end gap-2">
            <div className="min-w-[220px] flex-1">
              <label htmlFor="blast-radius-domain" className="block text-xs font-medium text-slate-700">
                Domain or hostname
              </label>
              <input
                id="blast-radius-domain"
                type="text"
                autoComplete="off"
                placeholder="e.g. example.com or cdn.example.com"
                value={domainInput}
                onChange={(event) => setDomainInput(event.target.value)}
                className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 text-sm text-slate-900 shadow-sm focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500"
              />
            </div>
            <button
              type="submit"
              disabled={domainInput.trim().length === 0}
              className="rounded-md bg-slate-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              Show blast radius
            </button>
          </form>
          <p className="text-xs text-slate-500">
            Tip: select a domain node in the graph and choose “Show blast radius” to use an observed
            domain.
          </p>

          {activeDomain === null && (
            <p className="text-sm text-slate-600">
              Enter an observed domain or hostname, or choose one from the graph.
            </p>
          )}

          {showLoading && (
            <p role="status" className="text-sm text-slate-600">
              Loading blast radius…
            </p>
          )}

          {error !== null && (
            <div className="space-y-2">
              <ErrorNotice error={error} />
              <button
                type="button"
                onClick={() => setRetryToken((value) => value + 1)}
                className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-50"
              >
                Retry blast radius
              </button>
            </div>
          )}

          {loaded !== null && (
            <>
              <dl className="grid gap-2 sm:grid-cols-3 lg:grid-cols-5">
                <SummaryCard label="Pages" value={loaded.summary.pages} />
                <SummaryCard label="Resources" value={loaded.summary.resources} />
                <SummaryCard label="Requests to domain" value={loaded.summary.requests} />
                <SummaryCard label="Blocked" value={loaded.summary.blocked_requests} />
                <SummaryCard label="Failed" value={loaded.summary.failed_requests} />
              </dl>

              <p className="break-words text-xs text-slate-600">
                Canonical domain: {loaded.domain}
                {loaded.hostnames.length > 0 ? ` · Observed hosts: ${loaded.hostnames.join(', ')}` : ''}
              </p>

              <Section
                id="blast-radius-pages-heading"
                title="Connected pages"
                count={loaded.pages.length}
                emptyMessage="No connected pages were observed for this domain."
              >
                <ul className="space-y-2">
                  {loaded.pages.map((page) => (
                    <PageCard
                      key={page.node_id}
                      page={page}
                      selectedEdgeId={selectedEdgeId}
                      onSelectEdge={onSelectEdge}
                    />
                  ))}
                </ul>
              </Section>

              <Section
                id="blast-radius-resources-heading"
                title="Connected resources"
                count={loaded.resources.length}
                emptyMessage="No connected resources were observed for this domain."
              >
                <ul className="space-y-2">
                  {loaded.resources.map((resource) => (
                    <ResourceCard
                      key={resource.node_id}
                      resource={resource}
                      selectedEdgeId={selectedEdgeId}
                      onSelectEdge={onSelectEdge}
                    />
                  ))}
                </ul>
              </Section>

              <p className="border-t border-slate-200 pt-3 text-xs text-slate-500">
                {loaded.limitations}
              </p>

              <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-800">Isolated replay</h3>
                    <p className="mt-1 text-xs text-slate-600">
                      Re-visit the stored baseline pages in a fresh browser session with{' '}
                      {loaded.domain} and its observed hostnames blocked. Observations are transient
                      and are not saved to the scan.
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={replayLoading}
                    onClick={() => startReplay(loaded.domain)}
                    className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    Run isolated replay
                  </button>
                </div>

                {replayLoading && (
                  <p role="status" className="mt-3 text-sm text-slate-600">
                    Running isolated replay with {replayDomain ?? loaded.domain} blocked…
                  </p>
                )}

                {replayError !== null && (
                  <div className="mt-3 space-y-2">
                    <ErrorNotice error={replayError} />
                    <button
                      type="button"
                      disabled={replayLoading || replayDomain === null}
                      onClick={() => {
                        if (replayDomain !== null) {
                          startReplay(replayDomain);
                        }
                      }}
                      className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      Retry isolated replay
                    </button>
                  </div>
                )}

                {replay !== null && <ReplayResults replay={replay} />}
              </div>
            </>
          )}
        </div>
      )}
    </section>
  );
}
