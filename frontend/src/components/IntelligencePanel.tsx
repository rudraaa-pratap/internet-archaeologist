import { useEffect, useState } from 'react';
import { toApiError, type ApiError } from '../api/errors';
import { getScanIntelligence } from '../api/intelligence';
import { isAbortError } from '../api/guards';
import type { ScanIntelligenceResponse, ScanStatus } from '../types/api';
import { ErrorNotice } from './ErrorNotice';
import { InterpretationBadge } from './InterpretationBadge';
import type { EvidenceSelection } from './evidenceModel';
import {
  categoryDisplayName,
  clusterTitle,
  confidenceLabel,
  formatClusterContentTypes,
  formatClusterMethods,
  formatPageIds,
  formatRequestIds,
  formatStatusCounts,
} from './intelligenceModel';
import { isTerminalStatus } from './polling';

interface IntelligencePanelProps {
  scanId: string | null;
  scanStatus: ScanStatus | null;
  selectedSelection?: EvidenceSelection | null;
  onSelectTechnology: (ruleId: string) => void;
  onSelectCategory: (ruleId: string) => void;
}

export function IntelligencePanel({
  scanId,
  scanStatus,
  selectedSelection = null,
  onSelectTechnology,
  onSelectCategory,
}: IntelligencePanelProps) {
  const [data, setData] = useState<ScanIntelligenceResponse | null>(null);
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

    getScanIntelligence(scanId, controller.signal)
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
  const selectedTechnologyRuleId =
    selectedSelection?.kind === 'technology' ? selectedSelection.ruleId : null;
  const selectedCategoryRuleId =
    selectedSelection?.kind === 'category' ? selectedSelection.ruleId : null;

  return (
    <section
      aria-labelledby="intelligence-heading"
      className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 id="intelligence-heading" className="text-lg font-semibold text-slate-900">
              Intelligence
            </h2>
            <InterpretationBadge interpretation="inferred" />
          </div>
          <p className="mt-1 text-xs text-slate-500">
            Inferred technologies, API patterns, and third-party categories from observed browser
            data. Click a technology or category to inspect its exact evidence and rule.
          </p>
        </div>
        {loaded !== null && (
          <span className="rounded-full bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-700">
            {loaded.technologies.length} technolog
            {loaded.technologies.length === 1 ? 'y' : 'ies'} · {loaded.api_patterns.length} API
            pattern{loaded.api_patterns.length === 1 ? '' : 's'} · {loaded.categories.length}{' '}
            categor{loaded.categories.length === 1 ? 'y' : 'ies'}
          </span>
        )}
      </div>

      {scanId === null && (
        <p className="mt-4 text-sm text-slate-600">
          Run a scan to see inferred technologies, API patterns, and third-party categories here.
        </p>
      )}

      {scanId !== null && !terminal && (
        <p role="status" className="mt-4 text-sm text-slate-600">
          Intelligence results appear when the scan finishes. Waiting for the scan to stop…
        </p>
      )}

      {canFetch && (
        <div className="mt-4 space-y-5">
          {showLoading && (
            <p role="status" className="text-sm text-slate-600">
              Loading intelligence…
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
                Retry intelligence
              </button>
            </div>
          )}

          {loaded !== null && (
            <>
              <p className="text-xs text-slate-500">
                Technology catalogs:{' '}
                {loaded.technology_catalog_versions.length > 0
                  ? loaded.technology_catalog_versions.join(', ')
                  : 'none matched'}
                {' · '}Category catalog: {loaded.category_catalog_version || '—'}
              </p>

              <section aria-labelledby="intelligence-technologies-heading">
                <h3
                  id="intelligence-technologies-heading"
                  className="text-sm font-semibold text-slate-800"
                >
                  Technologies ({loaded.technologies.length})
                </h3>
                {loaded.technologies.length === 0 ? (
                  <p className="mt-2 text-sm text-slate-600">
                    No technology matches were inferred from the retained observations.
                  </p>
                ) : (
                  <ul className="mt-2 grid gap-2 sm:grid-cols-2">
                    {loaded.technologies.map((technology) => {
                      const selected = technology.rule_id === selectedTechnologyRuleId;
                      return (
                        <li key={technology.rule_id}>
                          <button
                            type="button"
                            aria-pressed={selected}
                            onClick={() => onSelectTechnology(technology.rule_id)}
                            className={`w-full rounded-md border px-3 py-2 text-left hover:bg-slate-50 focus:outline-none focus:ring-1 focus:ring-slate-500 ${
                              selected
                                ? 'border-slate-900 bg-slate-50'
                                : 'border-slate-200 bg-white'
                            }`}
                          >
                            <span className="flex flex-wrap items-center justify-between gap-2">
                              <span className="break-words text-sm font-semibold text-slate-900">
                                {technology.name || technology.rule_id}
                              </span>
                              <InterpretationBadge interpretation={technology.interpretation} />
                            </span>
                            <span className="mt-1 block text-xs text-slate-600">
                              {categoryDisplayName(technology.category)} · confidence{' '}
                              {confidenceLabel(technology.confidence)} · evidence ×
                              {technology.evidence_total}
                            </span>
                            <span className="mt-0.5 block break-all text-xs text-slate-500">
                              Rule {technology.rule_id} v{technology.rule_version}
                            </span>
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </section>

              <section aria-labelledby="intelligence-api-patterns-heading">
                <h3
                  id="intelligence-api-patterns-heading"
                  className="text-sm font-semibold text-slate-800"
                >
                  API patterns ({loaded.api_patterns.length})
                </h3>
                {loaded.api_patterns.length === 0 ? (
                  <p className="mt-2 text-sm text-slate-600">
                    No XHR or fetch request clusters were observed.
                  </p>
                ) : (
                  <ul className="mt-2 space-y-2">
                    {loaded.api_patterns.map((cluster) => (
                      <li
                        key={`${cluster.host}\u0000${cluster.path_pattern}`}
                        className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <p className="break-all text-sm font-semibold text-slate-900">
                            {clusterTitle(cluster)}
                          </p>
                          <InterpretationBadge interpretation={cluster.interpretation} />
                        </div>
                        <dl className="mt-2 grid gap-1.5 text-xs sm:grid-cols-2">
                          <div>
                            <dt className="text-slate-500">Requests</dt>
                            <dd className="text-slate-800">
                              {cluster.request_count} (IDs {formatRequestIds(cluster.request_ids)})
                            </dd>
                          </div>
                          <div>
                            <dt className="text-slate-500">Methods</dt>
                            <dd className="break-words text-slate-800">
                              {formatClusterMethods(cluster.methods)}
                            </dd>
                          </div>
                          <div>
                            <dt className="text-slate-500">Statuses</dt>
                            <dd className="break-words text-slate-800">
                              {formatStatusCounts(cluster.status_counts)}
                            </dd>
                          </div>
                          <div>
                            <dt className="text-slate-500">Content types</dt>
                            <dd className="break-all text-slate-800">
                              {formatClusterContentTypes(cluster.content_types)}
                            </dd>
                          </div>
                          <div className="sm:col-span-2">
                            <dt className="text-slate-500">Contacting pages</dt>
                            <dd className="break-words text-slate-800">
                              {formatPageIds(cluster.page_ids)}
                            </dd>
                          </div>
                        </dl>
                        {cluster.sample_urls.length > 0 && (
                          <div className="mt-2">
                            <p className="text-xs text-slate-500">
                              Observed URLs (showing {cluster.sample_urls.length} of{' '}
                              {cluster.unique_url_count} unique)
                            </p>
                            <ul className="mt-1 space-y-0.5">
                              {cluster.sample_urls.map((url, index) => (
                                <li
                                  key={`${index}-${url}`}
                                  className="break-all text-xs text-slate-700"
                                >
                                  {url}
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              <section aria-labelledby="intelligence-categories-heading">
                <h3
                  id="intelligence-categories-heading"
                  className="text-sm font-semibold text-slate-800"
                >
                  Third-party categories ({loaded.categories.length})
                </h3>
                {loaded.categories.length === 0 ? (
                  <p className="mt-2 text-sm text-slate-600">
                    No curated third-party categories matched observed third-party domains.
                  </p>
                ) : (
                  <ul className="mt-2 grid gap-2 sm:grid-cols-2">
                    {loaded.categories.map((category) => {
                      const selected = category.rule_id === selectedCategoryRuleId;
                      return (
                        <li key={category.rule_id}>
                          <button
                            type="button"
                            aria-pressed={selected}
                            onClick={() => onSelectCategory(category.rule_id)}
                            className={`w-full rounded-md border px-3 py-2 text-left hover:bg-slate-50 focus:outline-none focus:ring-1 focus:ring-slate-500 ${
                              selected
                                ? 'border-slate-900 bg-slate-50'
                                : 'border-slate-200 bg-white'
                            }`}
                          >
                            <span className="flex flex-wrap items-center justify-between gap-2">
                              <span className="break-words text-sm font-semibold text-slate-900">
                                {categoryDisplayName(category.category)}
                              </span>
                              <InterpretationBadge interpretation={category.interpretation} />
                            </span>
                            <span className="mt-1 block break-words text-xs text-slate-700">
                              {category.description}
                            </span>
                            <span className="mt-1 block text-xs text-slate-600">
                              Confidence {confidenceLabel(category.confidence)} ·{' '}
                              {category.domains.length} domain
                              {category.domains.length === 1 ? '' : 's'} ·{' '}
                              {category.request_count} request
                              {category.request_count === 1 ? '' : 's'}
                            </span>
                            <span className="mt-0.5 block break-words text-xs text-slate-600">
                              Contacted by: {formatPageIds(category.page_ids)}
                            </span>
                            <span className="mt-0.5 block break-all text-xs text-slate-500">
                              {category.domains
                                .map((domain) => domain.hostname)
                                .join(', ') || 'No domain evidence'}
                            </span>
                            <span className="mt-0.5 block break-all text-xs text-slate-500">
                              Rule {category.rule_id} v{category.rule_version}
                            </span>
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </section>

              <section aria-labelledby="intelligence-unclassified-heading">
                <h3
                  id="intelligence-unclassified-heading"
                  className="text-sm font-semibold text-slate-800"
                >
                  Unclassified third-party domains ({loaded.unclassified.length})
                </h3>
                {loaded.unclassified.length === 0 ? (
                  <p className="mt-2 text-sm text-slate-600">
                    No unclassified third-party domains were observed.
                  </p>
                ) : (
                  <ul className="mt-2 space-y-2">
                    {loaded.unclassified.map((item) => (
                      <li
                        key={`${item.hostname}-${item.registrable_domain}`}
                        className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <p className="break-all text-sm font-semibold text-slate-900">
                            {item.hostname}
                          </p>
                          <InterpretationBadge interpretation={item.interpretation} />
                        </div>
                        <p className="mt-1 break-all text-xs text-slate-600">
                          Registrable domain: {item.registrable_domain}
                        </p>
                        <p className="mt-1 break-words text-xs text-slate-600">
                          Contacted by: {formatPageIds(item.page_ids)} · Requests:{' '}
                          {formatRequestIds(item.request_ids)}
                        </p>
                        <p className="mt-1 break-words text-xs text-slate-600">{item.note}</p>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </>
          )}
        </div>
      )}
    </section>
  );
}
