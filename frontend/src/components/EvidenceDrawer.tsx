import { useEffect, useRef, useState, type ReactNode } from 'react';
import { toApiError, type ApiError } from '../api/errors';
import { getScanExport } from '../api/export';
import { isAbortError } from '../api/guards';
import { getEdgeCount, nodeDisplayLabel, nodeTypeLabel, relationLabel } from '../graph/graphModel';
import type {
  CapturedRequest,
  GraphNode,
  ScanExportResponse,
  ScanPage,
} from '../types/api';
import { ErrorNotice } from './ErrorNotice';
import { InterpretationBadge } from './InterpretationBadge';
import {
  resolveCategoryEvidence,
  resolveEdgeEvidence,
  resolveRequestEvidence,
  resolveTechnologyEvidence,
  selectionSummary,
  type EvidenceEdgeReference,
  type EvidenceSelection,
} from './evidenceModel';
import {
  categoryDisplayName,
  confidenceLabel,
  describeTechnologyEvidence,
  formatPageIds,
  pageReference,
  requestReference,
} from './intelligenceModel';
import {
  formatRequestBytes,
  formatRequestMs,
  requestStatusDetail,
  requestStatusLabel,
} from './requestTableModel';

interface EvidenceDrawerProps {
  scanId: string | null;
  selection: EvidenceSelection | null;
  onClose: () => void;
  onSelectRequest: (requestId: number) => void;
  onSelectEdge: (edgeId: number) => void;
}

function textOrDash(value: string | null | undefined): string {
  const trimmed = value?.trim();
  return trimmed !== undefined && trimmed.length > 0 ? trimmed : '—';
}

function pageTitle(page: ScanPage): string {
  const title = page.title?.trim();
  return title !== undefined && title.length > 0 ? title : page.url;
}

function nodeSummary(node: GraphNode | null, fallbackId: number): string {
  if (node === null) {
    return `Node #${fallbackId}`;
  }
  return `${nodeDisplayLabel(node)} (${nodeTypeLabel(node.node_type)}, Node #${node.id})`;
}

function DetailItem({
  label,
  children,
  wide = false,
}: {
  label: string;
  children: ReactNode;
  wide?: boolean;
}) {
  return (
    <div className={wide ? 'sm:col-span-2' : undefined}>
      <dt className="text-xs text-slate-500">{label}</dt>
      <dd className="break-words text-sm text-slate-800">{children}</dd>
    </div>
  );
}

function ReferencingEdgeList({
  edges,
  onSelectEdge,
}: {
  edges: EvidenceEdgeReference[];
  onSelectEdge: (edgeId: number) => void;
}) {
  if (edges.length === 0) {
    return (
      <p className="mt-2 text-sm text-slate-600">
        No graph edges reference this request as their sample evidence.
      </p>
    );
  }

  return (
    <ul className="mt-2 space-y-2">
      {edges.map(({ edge, source, target }) => (
        <li
          key={edge.id}
          className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2"
        >
          <p className="text-sm font-medium text-slate-900">
            {relationLabel(edge.relation)}{' '}
            <span className="font-normal text-slate-500">({edge.relation})</span>
          </p>
          <p className="mt-1 break-words text-xs text-slate-700">
            {nodeSummary(source, edge.source_id)} → {nodeSummary(target, edge.target_id)}
          </p>
          <p className="mt-1 text-xs text-slate-600">
            Edge #{edge.id} · count ×{getEdgeCount(edge)}
          </p>
          <button
            type="button"
            onClick={() => onSelectEdge(edge.id)}
            aria-label={`View evidence for edge ${edge.id}`}
            className="mt-2 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50"
          >
            View edge evidence
          </button>
        </li>
      ))}
    </ul>
  );
}

function RequestSummary({
  request,
  onSelectRequest,
}: {
  request: CapturedRequest;
  onSelectRequest: (requestId: number) => void;
}) {
  return (
    <div className="mt-2 rounded-md border border-slate-200 bg-slate-50 px-3 py-3">
      <dl className="grid gap-2 sm:grid-cols-2">
        <DetailItem label="Request ID">#{request.id}</DetailItem>
        <DetailItem label="Status">{requestStatusLabel(request)}</DetailItem>
        <DetailItem label="Method">{request.method}</DetailItem>
        <DetailItem label="Resource type">{request.resource_type}</DetailItem>
        <DetailItem label="URL" wide>
          <span className="break-all">{request.url}</span>
        </DetailItem>
        <DetailItem label="Page" wide>
          <span className="break-words">
            {textOrDash(request.page_title ?? request.page_url)}
          </span>
          <span className="mt-0.5 block break-all text-xs text-slate-500">
            {request.page_url} · Page #{request.page_id}
          </span>
        </DetailItem>
      </dl>
      <button
        type="button"
        onClick={() => onSelectRequest(request.id)}
        className="mt-3 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50"
      >
        View request evidence
      </button>
    </div>
  );
}

function EdgeEvidenceView({
  data,
  edgeId,
  onSelectRequest,
}: {
  data: ScanExportResponse;
  edgeId: number;
  onSelectRequest: (requestId: number) => void;
}) {
  const detail = resolveEdgeEvidence(data, edgeId);
  if (detail === null) {
    return (
      <p className="text-sm text-slate-600">No evidence was found for edge #{edgeId}.</p>
    );
  }

  const { edge, source, target, request, page } = detail;

  return (
    <div className="space-y-5">
      <section aria-labelledby="edge-fields-heading">
        <div className="flex flex-wrap items-center gap-2">
          <h3 id="edge-fields-heading" className="text-sm font-semibold text-slate-900">
            Edge evidence
          </h3>
          <InterpretationBadge interpretation="observed" />
        </div>
        <dl className="mt-3 grid gap-3 sm:grid-cols-2">
          <DetailItem label="Edge ID">#{edge.id}</DetailItem>
          <DetailItem label="Relation">
            {relationLabel(edge.relation)} ({edge.relation})
          </DetailItem>
          <DetailItem label="Count">×{getEdgeCount(edge)}</DetailItem>
          <DetailItem label="Source node">
            {nodeSummary(source, edge.source_id)}
          </DetailItem>
          <DetailItem label="Target node">
            {nodeSummary(target, edge.target_id)}
          </DetailItem>
        </dl>
      </section>

      {edge.request_id !== null && (
        <section aria-labelledby="edge-request-heading">
          <h3 id="edge-request-heading" className="text-sm font-semibold text-slate-900">
            Evidence request
          </h3>
          {request === null ? (
            <p className="mt-2 text-sm text-slate-600">
              Request #{edge.request_id} was not found in this scan export.
            </p>
          ) : (
            <RequestSummary request={request} onSelectRequest={onSelectRequest} />
          )}
        </section>
      )}

      {edge.evidence_page_id !== null && (
        <section aria-labelledby="edge-page-heading">
          <h3 id="edge-page-heading" className="text-sm font-semibold text-slate-900">
            Evidence page
          </h3>
          {page === null ? (
            <p className="mt-2 text-sm text-slate-600">
              Page #{edge.evidence_page_id} was not found in this scan export.
            </p>
          ) : (
            <dl className="mt-2 grid gap-3 rounded-md border border-slate-200 bg-slate-50 px-3 py-3 sm:grid-cols-2">
              <DetailItem label="Page ID">#{page.id}</DetailItem>
              <DetailItem label="Status">{page.status}</DetailItem>
              <DetailItem label="Title" wide>
                {pageTitle(page)}
              </DetailItem>
              <DetailItem label="URL" wide>
                <span className="break-all">{page.url}</span>
              </DetailItem>
              <DetailItem label="Depth">{page.depth}</DetailItem>
              <DetailItem label="Links discovered">{page.links_json.length}</DetailItem>
            </dl>
          )}
        </section>
      )}

      {edge.request_id === null && edge.evidence_page_id === null && (
        <p className="text-sm text-slate-600">
          No evidence reference is attached to this edge.
        </p>
      )}
    </div>
  );
}

function RequestEvidenceView({
  data,
  requestId,
  onSelectEdge,
}: {
  data: ScanExportResponse;
  requestId: number;
  onSelectEdge: (edgeId: number) => void;
}) {
  const detail = resolveRequestEvidence(data, requestId);
  if (detail === null) {
    return (
      <p className="text-sm text-slate-600">
        No evidence was found for request #{requestId}.
      </p>
    );
  }

  const { request, page, referencingEdges } = detail;
  const failureDetail = requestStatusDetail(request);

  return (
    <div className="space-y-5">
      <section aria-labelledby="request-fields-heading">
        <div className="flex flex-wrap items-center gap-2">
          <h3 id="request-fields-heading" className="text-sm font-semibold text-slate-900">
            Request fields
          </h3>
          <InterpretationBadge interpretation="observed" />
        </div>
        <dl className="mt-3 grid gap-3 sm:grid-cols-2">
          <DetailItem label="Request ID">#{request.id}</DetailItem>
          <DetailItem label="Status">{requestStatusLabel(request)}</DetailItem>
          <DetailItem label="Method">{request.method}</DetailItem>
          <DetailItem label="Resource type">{request.resource_type}</DetailItem>
          <DetailItem label="Status code">
            {request.status_code === null ? '—' : request.status_code}
          </DetailItem>
          <DetailItem label="Started">{formatRequestMs(request.started_ms)}</DetailItem>
          <DetailItem label="Duration">{formatRequestMs(request.duration_ms)}</DetailItem>
          <DetailItem label="Size">{formatRequestBytes(request.size_bytes)}</DetailItem>
          <DetailItem label="Failed">{request.failed ? 'Yes' : 'No'}</DetailItem>
          <DetailItem label="Blocked">{request.blocked ? 'Yes' : 'No'}</DetailItem>
          <DetailItem label="Redirected from">
            {request.redirected_from_id === null
              ? '—'
              : `Request #${request.redirected_from_id}`}
          </DetailItem>
          <DetailItem label="Failure detail">{failureDetail ?? '—'}</DetailItem>
          <DetailItem label="URL" wide>
            <span className="break-all">{request.url}</span>
          </DetailItem>
        </dl>
      </section>

      <section aria-labelledby="request-page-heading">
        <h3 id="request-page-heading" className="text-sm font-semibold text-slate-900">
          Page that caused this request
        </h3>
        <dl className="mt-2 grid gap-3 rounded-md border border-slate-200 bg-slate-50 px-3 py-3 sm:grid-cols-2">
          <DetailItem label="Page ID">#{request.page_id}</DetailItem>
          {page !== null && (
            <>
              <DetailItem label="Page status">{page.status}</DetailItem>
              <DetailItem label="Page depth">{page.depth}</DetailItem>
            </>
          )}
          <DetailItem label="Title" wide>
            {page !== null ? pageTitle(page) : textOrDash(request.page_title ?? request.page_url)}
          </DetailItem>
          <DetailItem label="URL" wide>
            <span className="break-all">{page !== null ? page.url : request.page_url}</span>
          </DetailItem>
        </dl>
      </section>

      <section aria-labelledby="request-edges-heading">
        <h3 id="request-edges-heading" className="text-sm font-semibold text-slate-900">
          Graph edges referencing this request ({referencingEdges.length})
        </h3>
        <ReferencingEdgeList edges={referencingEdges} onSelectEdge={onSelectEdge} />
      </section>
    </div>
  );
}

function EvidenceRequestLink({
  data,
  requestId,
  onSelectRequest,
}: {
  data: ScanExportResponse;
  requestId: number;
  onSelectRequest: (requestId: number) => void;
}) {
  return (
    <div className="mt-1 rounded-md border border-slate-200 bg-white px-2.5 py-2">
      <p className="break-all text-xs text-slate-700">
        {requestReference(data.requests, requestId)}
      </p>
      <button
        type="button"
        onClick={() => onSelectRequest(requestId)}
        aria-label={`View evidence for request ${requestId}`}
        className="mt-1.5 rounded-md border border-slate-300 bg-white px-2 py-0.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
      >
        View request evidence
      </button>
    </div>
  );
}

function TechnologyEvidenceView({
  data,
  ruleId,
  onSelectRequest,
}: {
  data: ScanExportResponse;
  ruleId: string;
  onSelectRequest: (requestId: number) => void;
}) {
  const detection = resolveTechnologyEvidence(data, ruleId);
  if (detection === null) {
    return (
      <p className="text-sm text-slate-600">
        No evidence was found for technology rule {ruleId}.
      </p>
    );
  }

  const catalogVersions =
    data.intelligence.technology_catalog_versions.length > 0
      ? data.intelligence.technology_catalog_versions.join(', ')
      : '—';
  const shownCount = detection.evidence.length;

  return (
    <div className="space-y-5">
      <section aria-labelledby="technology-fields-heading">
        <div className="flex flex-wrap items-center gap-2">
          <h3 id="technology-fields-heading" className="text-sm font-semibold text-slate-900">
            Technology evidence
          </h3>
          <InterpretationBadge interpretation={detection.interpretation} />
        </div>
        <p className="mt-2 break-words text-base font-semibold text-slate-900">
          {detection.name || detection.rule_id}
        </p>
        <dl className="mt-3 grid gap-3 sm:grid-cols-2">
          <DetailItem label="Rule ID">{detection.rule_id || '—'}</DetailItem>
          <DetailItem label="Rule version">{detection.rule_version || '—'}</DetailItem>
          <DetailItem label="Catalog versions">{catalogVersions}</DetailItem>
          <DetailItem label="Category">
            {categoryDisplayName(detection.category)}
          </DetailItem>
          <DetailItem label="Confidence">
            {confidenceLabel(detection.confidence)}
          </DetailItem>
          <DetailItem label="Evidence shown">
            {shownCount} of {detection.evidence_total}
          </DetailItem>
          <DetailItem label="Description" wide>
            {detection.description || '—'}
          </DetailItem>
        </dl>
      </section>

      <section aria-labelledby="technology-evidence-heading">
        <h3 id="technology-evidence-heading" className="text-sm font-semibold text-slate-900">
          Exact evidence ({shownCount})
        </h3>
        {shownCount === 0 ? (
          <p className="mt-2 text-sm text-slate-600">
            No evidence items are stored for this detection.
          </p>
        ) : (
          <ul className="mt-2 space-y-2">
            {detection.evidence.map((item, index) => (
              <li
                key={`${index}-${item.kind}-${item.page_id ?? 'none'}-${item.request_id ?? 'none'}`}
                className="rounded-md border border-slate-200 bg-slate-50 px-3 py-3"
              >
                <p className="text-sm font-medium text-slate-900">
                  {describeTechnologyEvidence(item)}
                </p>
                <dl className="mt-2 space-y-2">
                  {item.field !== null && item.field.trim().length > 0 && (
                    <DetailItem label="Field">
                      <span className="break-all">{item.field}</span>
                    </DetailItem>
                  )}
                  <DetailItem label="Observed value" wide>
                    <span className="break-all font-mono text-xs">
                      {item.observed_value || '—'}
                    </span>
                  </DetailItem>
                  <DetailItem label="Matched pattern" wide>
                    <span className="break-all font-mono text-xs">
                      {item.matched_pattern || '—'}
                    </span>
                  </DetailItem>
                  {item.page_id !== null && (
                    <DetailItem label="Page" wide>
                      {pageReference(data.pages, item.page_id)}
                    </DetailItem>
                  )}
                  {item.request_id !== null && (
                    <DetailItem label="Request" wide>
                      <EvidenceRequestLink
                        data={data}
                        requestId={item.request_id}
                        onSelectRequest={onSelectRequest}
                      />
                    </DetailItem>
                  )}
                  {item.page_id === null && item.request_id === null && (
                    <DetailItem label="Reference" wide>
                      No page or request reference was recorded for this item.
                    </DetailItem>
                  )}
                </dl>
              </li>
            ))}
          </ul>
        )}
        {detection.evidence_total > shownCount && (
          <p className="mt-2 text-xs text-slate-600">
            Showing the first {shownCount} of {detection.evidence_total} evidence items; additional
            items were capped at capture time.
          </p>
        )}
      </section>
    </div>
  );
}

function CategoryEvidenceView({
  data,
  ruleId,
  onSelectRequest,
}: {
  data: ScanExportResponse;
  ruleId: string;
  onSelectRequest: (requestId: number) => void;
}) {
  const category = resolveCategoryEvidence(data, ruleId);
  if (category === null) {
    return (
      <p className="text-sm text-slate-600">
        No evidence was found for category rule {ruleId}.
      </p>
    );
  }

  const catalogVersion = data.intelligence.category_catalog_version || '—';

  return (
    <div className="space-y-5">
      <section aria-labelledby="category-fields-heading">
        <div className="flex flex-wrap items-center gap-2">
          <h3 id="category-fields-heading" className="text-sm font-semibold text-slate-900">
            Category evidence
          </h3>
          <InterpretationBadge interpretation={category.interpretation} />
        </div>
        <p className="mt-2 break-words text-base font-semibold text-slate-900">
          {categoryDisplayName(category.category)}
        </p>
        <dl className="mt-3 grid gap-3 sm:grid-cols-2">
          <DetailItem label="Rule ID">{category.rule_id || '—'}</DetailItem>
          <DetailItem label="Rule version">{category.rule_version || '—'}</DetailItem>
          <DetailItem label="Catalog version">{catalogVersion}</DetailItem>
          <DetailItem label="Category key">{category.category || '—'}</DetailItem>
          <DetailItem label="Confidence">
            {confidenceLabel(category.confidence)}
          </DetailItem>
          <DetailItem label="Requests">{category.request_count}</DetailItem>
          <DetailItem label="Description" wide>
            {category.description || '—'}
          </DetailItem>
          <DetailItem label="Contacting pages" wide>
            {category.page_ids.length === 0 ? (
              'None recorded'
            ) : (
              <ul className="space-y-0.5">
                {category.page_ids.map((pageId) => (
                  <li key={pageId} className="break-words">
                    {pageReference(data.pages, pageId)}
                  </li>
                ))}
              </ul>
            )}
          </DetailItem>
        </dl>
      </section>

      <section aria-labelledby="category-domains-heading">
        <h3 id="category-domains-heading" className="text-sm font-semibold text-slate-900">
          Domain evidence ({category.domains.length})
        </h3>
        {category.domains.length === 0 ? (
          <p className="mt-2 text-sm text-slate-600">
            No domain evidence is stored for this category.
          </p>
        ) : (
          <ul className="mt-2 space-y-3">
            {category.domains.map((domain) => (
              <li
                key={`${domain.hostname}-${domain.matched_domain}`}
                className="rounded-md border border-slate-200 bg-slate-50 px-3 py-3"
              >
                <p className="break-all text-sm font-semibold text-slate-900">
                  {domain.hostname}
                </p>
                <dl className="mt-2 grid gap-2 sm:grid-cols-2">
                  <DetailItem label="Hostname">
                    <span className="break-all">{domain.hostname || '—'}</span>
                  </DetailItem>
                  <DetailItem label="Registrable domain">
                    <span className="break-all">{domain.registrable_domain || '—'}</span>
                  </DetailItem>
                  <DetailItem label="Matched domain" wide>
                    <span className="break-all">{domain.matched_domain || '—'}</span>
                  </DetailItem>
                  <DetailItem label="Contacting pages" wide>
                    {formatPageIds(domain.page_ids)}
                    {domain.page_ids.length > 0 && (
                      <ul className="mt-1 space-y-0.5">
                        {domain.page_ids.map((pageId) => (
                          <li key={pageId} className="break-words">
                            {pageReference(data.pages, pageId)}
                          </li>
                        ))}
                      </ul>
                    )}
                  </DetailItem>
                  <DetailItem label="Request evidence" wide>
                    {domain.request_ids.length === 0 ? (
                      'None recorded'
                    ) : (
                      <ul className="mt-1 space-y-2">
                        {domain.request_ids.map((requestId) => (
                          <li key={requestId}>
                            <EvidenceRequestLink
                              data={data}
                              requestId={requestId}
                              onSelectRequest={onSelectRequest}
                            />
                          </li>
                        ))}
                      </ul>
                    )}
                  </DetailItem>
                </dl>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

export function EvidenceDrawer({
  scanId,
  selection,
  onClose,
  onSelectRequest,
  onSelectEdge,
}: EvidenceDrawerProps) {
  const [exportData, setExportData] = useState<ScanExportResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [retryToken, setRetryToken] = useState(0);
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);
  const onCloseRef = useRef(onClose);

  useEffect(() => {
    onCloseRef.current = onClose;
  }, [onClose]);

  const open = scanId !== null && selection !== null;

  useEffect(() => {
    if (!open || scanId === null || exportData !== null) {
      return;
    }
    const controller = new AbortController();
    let active = true;
    setLoading(true);
    setError(null);

    getScanExport(scanId, controller.signal)
      .then((result) => {
        if (!active) {
          return;
        }
        setExportData(result);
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
  }, [open, scanId, exportData, retryToken]);

  useEffect(() => {
    if (!open) {
      return;
    }
    const previousFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeButtonRef.current?.focus();
    const handleKeyDown = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') {
        onCloseRef.current();
      }
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
      previousFocus?.focus();
    };
  }, [open]);

  if (!open || selection === null) {
    return null;
  }

  const showLoading = loading || (exportData === null && error === null);

  return (
    <div className="fixed inset-0 z-50">
      <div
        aria-hidden="true"
        onClick={onClose}
        className="absolute inset-0 bg-slate-900/30"
      />
      <aside
        role="dialog"
        aria-modal="true"
        aria-labelledby="evidence-drawer-heading"
        className="absolute inset-y-0 right-0 flex w-full max-w-xl flex-col border-l border-slate-200 bg-white shadow-xl"
      >
        <header className="flex items-start justify-between gap-3 border-b border-slate-200 px-5 py-4">
          <div>
            <h2 id="evidence-drawer-heading" className="text-lg font-semibold text-slate-900">
              Evidence
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">{selectionSummary(selection)}</p>
          </div>
          <button
            ref={closeButtonRef}
            type="button"
            onClick={onClose}
            aria-label="Close evidence drawer"
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50 focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500"
          >
            Close
          </button>
        </header>

        <div className="flex-1 space-y-4 overflow-y-auto px-5 py-4">
          {showLoading && (
            <p role="status" className="text-sm text-slate-600">
              Loading evidence…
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
                Retry evidence
              </button>
            </div>
          )}

          {exportData !== null && !showLoading && error === null && (
            <>
              {selection.kind === 'request' && (
                <RequestEvidenceView
                  data={exportData}
                  requestId={selection.requestId}
                  onSelectEdge={onSelectEdge}
                />
              )}
              {selection.kind === 'edge' && (
                <EdgeEvidenceView
                  data={exportData}
                  edgeId={selection.edgeId}
                  onSelectRequest={onSelectRequest}
                />
              )}
              {selection.kind === 'technology' && (
                <TechnologyEvidenceView
                  data={exportData}
                  ruleId={selection.ruleId}
                  onSelectRequest={onSelectRequest}
                />
              )}
              {selection.kind === 'category' && (
                <CategoryEvidenceView
                  data={exportData}
                  ruleId={selection.ruleId}
                  onSelectRequest={onSelectRequest}
                />
              )}
            </>
          )}
        </div>
      </aside>
    </div>
  );
}
