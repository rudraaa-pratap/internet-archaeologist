import { useEffect, useMemo, useState, type ChangeEvent } from 'react';
import { toApiError, type ApiError } from '../api/errors';
import { getScanGraph, type GraphQuery } from '../api/graph';
import { isAbortError } from '../api/guards';
import { ErrorNotice } from '../components/ErrorNotice';
import { InterpretationBadge } from '../components/InterpretationBadge';
import { isTerminalStatus } from '../components/polling';
import type {
  GraphNode,
  GraphView as GraphViewMode,
  ScanGraphResponse,
  ScanStatus,
} from '../types/api';
import { GraphCanvas } from './GraphCanvas';
import { NodeDetails } from './NodeDetails';
import {
  collectResourceTypes,
  domainNameFromNode,
  findMatchingNodeIds,
  mergeUniqueStrings,
  nodeDisplayLabel,
  nodeTypeLabel,
} from './graphModel';

interface GraphViewProps {
  scanId: string | null;
  scanStatus: ScanStatus | null;
  liveGraph?: ScanGraphResponse | null;
  selectedEdgeId?: number | null;
  onSelectEdge?: (edgeId: number) => void;
  onShowBlastRadius?: (domain: string) => void;
}

type PartyFilter = 'all' | 'first' | 'third';

const MAX_SEARCH_RESULTS = 50;

function GraphLegend() {
  return (
    <div
      role="group"
      aria-label="Graph legend"
      className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-600"
    >
      <span className="flex items-center gap-1.5">
        <span aria-hidden="true" className="inline-block h-3 w-3 rounded-sm bg-blue-600" />
        Page
      </span>
      <span className="flex items-center gap-1.5">
        <span aria-hidden="true" className="inline-block h-3 w-3 rotate-45 bg-amber-600" />
        Domain
      </span>
      <span className="flex items-center gap-1.5">
        <span aria-hidden="true" className="inline-block h-3 w-3 rounded-sm bg-emerald-600" />
        Resource
      </span>
      <span className="text-slate-500">Dashed border: third-party</span>
    </div>
  );
}

export function GraphView({
  scanId,
  scanStatus,
  liveGraph = null,
  selectedEdgeId = null,
  onSelectEdge,
  onShowBlastRadius,
}: GraphViewProps) {
  const [viewMode, setViewMode] = useState<GraphViewMode>('overview');
  const [selectedDomain, setSelectedDomain] = useState<string | null>(null);
  const [domainOptions, setDomainOptions] = useState<string[]>([]);
  const [partyFilter, setPartyFilter] = useState<PartyFilter>('all');
  const [resourceTypeFilter, setResourceTypeFilter] = useState<string | null>(null);
  const [resourceTypesByDomain, setResourceTypesByDomain] = useState<Record<string, string[]>>(
    {},
  );
  const [graph, setGraph] = useState<ScanGraphResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [retryToken, setRetryToken] = useState(0);
  const [selectedNodeId, setSelectedNodeId] = useState<number | null>(null);
  const [searchQuery, setSearchQuery] = useState('');

  const terminal = scanStatus !== null && isTerminalStatus(scanStatus);
  const expandedReady =
    viewMode === 'overview' || (selectedDomain !== null && selectedDomain.length > 0);
  const canFetch = scanId !== null && terminal && expandedReady;

  useEffect(() => {
    if (!canFetch || scanId === null) {
      return;
    }
    if (viewMode === 'expanded' && (selectedDomain === null || selectedDomain.length === 0)) {
      return;
    }

    const controller = new AbortController();
    let active = true;
    setLoading(true);
    setError(null);
    setGraph(null);

    const query: GraphQuery = { view: viewMode };
    if (viewMode === 'expanded' && selectedDomain !== null) {
      query.domain = selectedDomain;
    }
    if (partyFilter === 'first') {
      query.firstParty = true;
    } else if (partyFilter === 'third') {
      query.firstParty = false;
    }
    if (viewMode === 'expanded' && resourceTypeFilter !== null) {
      query.resourceType = resourceTypeFilter;
    }

    getScanGraph(scanId, query, controller.signal)
      .then((response) => {
        if (!active) {
          return;
        }
        setGraph(response);
        setLoading(false);
        if (response.view === 'overview') {
          const domains = response.nodes
            .map(domainNameFromNode)
            .filter((value): value is string => value !== null);
          setDomainOptions((previous) => mergeUniqueStrings(previous, domains));
        } else {
          const responseDomain = response.domain;
          if (responseDomain !== null && responseDomain.length > 0) {
            setDomainOptions((previous) => mergeUniqueStrings(previous, [responseDomain]));
          }
          const domainKey = responseDomain ?? selectedDomain;
          if (domainKey !== null) {
            const types = collectResourceTypes(response.nodes);
            setResourceTypesByDomain((previous) => ({
              ...previous,
              [domainKey]: mergeUniqueStrings(previous[domainKey] ?? [], types),
            }));
          }
        }
      })
      .catch((caught: unknown) => {
        if (!active || isAbortError(caught)) {
          return;
        }
        setGraph(null);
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
    viewMode,
    selectedDomain,
    partyFilter,
    resourceTypeFilter,
    retryToken,
  ]);

  const showLoading = loading || (canFetch && graph === null && error === null);
  const loadedGraph = showLoading || error !== null ? null : graph;
  const liveOverviewGraph =
    scanId !== null && !terminal && liveGraph !== null && liveGraph.nodes.length > 0
      ? liveGraph
      : null;
  const displayedGraph = terminal ? loadedGraph : liveOverviewGraph;

  const searchTerm = searchQuery.trim();
  const searchMatchIds = useMemo(() => {
    if (displayedGraph === null || searchTerm.length === 0) {
      return null;
    }
    return findMatchingNodeIds(displayedGraph.nodes, searchTerm);
  }, [displayedGraph, searchTerm]);

  const searchResults = useMemo(() => {
    if (displayedGraph === null || searchMatchIds === null || searchMatchIds.size === 0) {
      return [];
    }
    return displayedGraph.nodes.filter((node) => searchMatchIds.has(node.id));
  }, [displayedGraph, searchMatchIds]);

  const activeFilters =
    partyFilter !== 'all' || (viewMode === 'expanded' && resourceTypeFilter !== null);
  const resourceTypeOptions =
    viewMode === 'expanded' && selectedDomain !== null
      ? resourceTypesByDomain[selectedDomain] ?? []
      : [];
  const resourceTypeDisabled =
    showLoading || viewMode !== 'expanded' || resourceTypeOptions.length === 0;

  function handleViewChange(event: ChangeEvent<HTMLSelectElement>): void {
    const nextView = event.target.value;
    if (nextView === 'overview') {
      setResourceTypeFilter(null);
      setViewMode('overview');
      return;
    }
    if (nextView === 'expanded' && domainOptions.length > 0) {
      const nextDomain =
        selectedDomain !== null && domainOptions.includes(selectedDomain)
          ? selectedDomain
          : domainOptions[0];
      if (nextDomain === undefined) {
        return;
      }
      setSelectedDomain(nextDomain);
      setResourceTypeFilter(null);
      setViewMode('expanded');
    }
  }

  function handleDomainChange(event: ChangeEvent<HTMLSelectElement>): void {
    const value = event.target.value;
    if (value.length > 0) {
      setSelectedDomain(value);
      setResourceTypeFilter(null);
    }
  }

  function handlePartyChange(event: ChangeEvent<HTMLSelectElement>): void {
    const value = event.target.value;
    if (value === 'all' || value === 'first' || value === 'third') {
      setPartyFilter(value);
    }
  }

  function handleResourceTypeChange(event: ChangeEvent<HTMLSelectElement>): void {
    const value = event.target.value;
    setResourceTypeFilter(value.length === 0 ? null : value);
  }

  function handleExpandDomain(node: GraphNode): void {
    const domain = domainNameFromNode(node);
    if (domain === null) {
      return;
    }
    setDomainOptions((previous) => mergeUniqueStrings(previous, [domain]));
    setSelectedDomain(domain);
    setResourceTypeFilter(null);
    setViewMode('expanded');
  }

  function handleShowBlastRadius(node: GraphNode): void {
    const domain = domainNameFromNode(node);
    if (domain === null) {
      return;
    }
    onShowBlastRadius?.(domain);
  }

  function handleClearFilters(): void {
    setPartyFilter('all');
    setResourceTypeFilter(null);
  }

  const visibleSearchResults = searchResults.slice(0, MAX_SEARCH_RESULTS);

  const renderGraphContent = (activeGraph: ScanGraphResponse) => (
    <>
      <div>
        <label htmlFor="graph-search" className="block text-xs font-medium text-slate-700">
          Search nodes
        </label>
        <input
          id="graph-search"
          type="search"
          autoComplete="off"
          placeholder="Search by title, URL, domain, or type"
          value={searchQuery}
          onChange={(event) => setSearchQuery(event.target.value)}
          className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 text-sm text-slate-900 shadow-sm focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500"
        />
        {searchTerm.length > 0 && (
          <div aria-live="polite" className="mt-2">
            {searchResults.length === 0 ? (
              <p className="text-sm text-slate-600">No nodes match “{searchTerm}”.</p>
            ) : (
              <>
                <p className="text-xs text-slate-600">
                  {searchResults.length} matching node
                  {searchResults.length === 1 ? '' : 's'}.
                </p>
                <ul className="mt-1.5 flex max-h-40 flex-wrap gap-1.5 overflow-y-auto">
                  {visibleSearchResults.map((node) => (
                    <li key={node.id}>
                      <button
                        type="button"
                        onClick={() => setSelectedNodeId(node.id)}
                        className="max-w-full break-words rounded-md border border-slate-300 bg-white px-2 py-1 text-left text-xs text-slate-800 hover:bg-slate-50"
                      >
                        <span className="font-medium">{nodeDisplayLabel(node)}</span>{' '}
                        <span className="text-slate-500">
                          ({nodeTypeLabel(node.node_type)})
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
                {searchResults.length > visibleSearchResults.length && (
                  <p className="mt-1 text-xs text-slate-500">
                    Showing the first {MAX_SEARCH_RESULTS} matches. Refine the search to
                    narrow them.
                  </p>
                )}
              </>
            )}
          </div>
        )}
      </div>

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_340px]">
        <div className="space-y-2">
          <GraphCanvas
            graph={activeGraph}
            selectedNodeId={selectedNodeId}
            selectedEdgeId={selectedEdgeId}
            searchMatchIds={searchMatchIds}
            onSelectNode={setSelectedNodeId}
            onSelectEdge={(edgeId) => onSelectEdge?.(edgeId)}
          />
          <GraphLegend />
        </div>
        <NodeDetails
          graph={activeGraph}
          selectedNodeId={selectedNodeId}
          canExpandDomain={terminal}
          onExpandDomain={handleExpandDomain}
          onShowBlastRadius={
            onShowBlastRadius === undefined ? undefined : handleShowBlastRadius
          }
          onSelectEdge={(edgeId) => onSelectEdge?.(edgeId)}
        />
      </div>
    </>
  );

  return (
    <section
      aria-labelledby="graph-heading"
      className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 id="graph-heading" className="text-lg font-semibold text-slate-900">
              Graph
            </h2>
            <InterpretationBadge interpretation="observed" />
          </div>
          <p className="mt-1 text-xs text-slate-500">
            Observed view of pages, domains, and resources.
          </p>
        </div>
        {displayedGraph !== null && (
          <span className="rounded-full bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-700">
            {displayedGraph.nodes.length}{' '}
            {displayedGraph.nodes.length === 1 ? 'node' : 'nodes'} ·{' '}
            {displayedGraph.edges.length} {displayedGraph.edges.length === 1 ? 'edge' : 'edges'}
          </span>
        )}
      </div>

      {scanId === null && (
        <p className="mt-4 text-sm text-slate-600">Run a scan to see its graph here.</p>
      )}

      {scanId !== null && !terminal && (
        <div className="mt-4 space-y-4">
          <p role="status" className="text-sm text-slate-600">
            {displayedGraph === null
              ? 'Live graph updates as pages are observed. Waiting for the first page…'
              : 'Live overview graph — updating as pages are observed. Filters and expanded domains are available after the scan finishes.'}
          </p>
          {displayedGraph !== null && renderGraphContent(displayedGraph)}
        </div>
      )}

      {scanId !== null && terminal && (
        <div className="mt-4 space-y-4">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <label htmlFor="graph-view" className="block text-xs font-medium text-slate-700">
                View
              </label>
              <select
                id="graph-view"
                value={viewMode}
                onChange={handleViewChange}
                disabled={showLoading}
                className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-2 py-1.5 text-sm text-slate-900 shadow-sm focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500 disabled:bg-slate-100 disabled:text-slate-500"
              >
                <option value="overview">Overview (pages + domains)</option>
                <option value="expanded" disabled={domainOptions.length === 0}>
                  Expanded domain
                </option>
              </select>
            </div>

            <div>
              <label htmlFor="graph-domain" className="block text-xs font-medium text-slate-700">
                Domain
              </label>
              <select
                id="graph-domain"
                value={selectedDomain ?? ''}
                onChange={handleDomainChange}
                disabled={showLoading || viewMode !== 'expanded' || domainOptions.length === 0}
                className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-2 py-1.5 text-sm text-slate-900 shadow-sm focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500 disabled:bg-slate-100 disabled:text-slate-500"
              >
                {domainOptions.length === 0 && <option value="">No domains observed</option>}
                {domainOptions.length > 0 && selectedDomain === null && (
                  <option value="">Select a domain</option>
                )}
                {domainOptions.map((domain) => (
                  <option key={domain} value={domain}>
                    {domain}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="graph-party" className="block text-xs font-medium text-slate-700">
                Party
              </label>
              <select
                id="graph-party"
                value={partyFilter}
                onChange={handlePartyChange}
                disabled={showLoading}
                className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-2 py-1.5 text-sm text-slate-900 shadow-sm focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500 disabled:bg-slate-100 disabled:text-slate-500"
              >
                <option value="all">All parties</option>
                <option value="first">First-party only</option>
                <option value="third">Third-party only</option>
              </select>
            </div>

            <div>
              <label htmlFor="graph-resource-type" className="block text-xs font-medium text-slate-700">
                Resource type
              </label>
              <select
                id="graph-resource-type"
                value={resourceTypeFilter ?? ''}
                onChange={handleResourceTypeChange}
                disabled={resourceTypeDisabled}
                aria-describedby="graph-resource-type-help"
                className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-2 py-1.5 text-sm text-slate-900 shadow-sm focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500 disabled:bg-slate-100 disabled:text-slate-500"
              >
                <option value="">All resource types</option>
                {resourceTypeOptions.map((resourceType) => (
                  <option key={resourceType} value={resourceType}>
                    {resourceType}
                  </option>
                ))}
              </select>
              <p id="graph-resource-type-help" className="mt-1 text-xs text-slate-500">
                Applies to resources in expanded domain view.
              </p>
            </div>
          </div>

          {activeFilters && (
            <div>
              <button
                type="button"
                onClick={handleClearFilters}
                disabled={showLoading}
                className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:text-slate-400"
              >
                Clear filters
              </button>
            </div>
          )}

          {showLoading && (
            <p role="status" className="text-sm text-slate-600">
              Loading graph…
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
                Retry graph
              </button>
            </div>
          )}

          {loadedGraph !== null && loadedGraph.nodes.length === 0 && (
            <p className="rounded-md border border-slate-200 bg-slate-50 px-4 py-3 text-sm text-slate-600">
              {activeFilters
                ? 'No nodes match the current filters. Clear filters to see the full graph.'
                : 'No graph data is available for this scan.'}
            </p>
          )}

          {loadedGraph !== null && loadedGraph.nodes.length > 0 &&
            renderGraphContent(loadedGraph)}
        </div>
      )}
    </section>
  );
}
