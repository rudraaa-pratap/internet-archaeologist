import type { GraphNode, ScanGraphResponse } from '../types/api';
import {
  buildNodeDetails,
  nodeDisplayLabel,
  nodeUrl,
} from './graphModel';

interface NodeDetailsProps {
  graph: ScanGraphResponse;
  selectedNodeId: number | null;
  canExpandDomain?: boolean;
  onExpandDomain: (node: GraphNode) => void;
  onShowBlastRadius?: (node: GraphNode) => void;
  onSelectEdge: (edgeId: number) => void;
}

export function NodeDetails({
  graph,
  selectedNodeId,
  canExpandDomain = true,
  onExpandDomain,
  onShowBlastRadius,
  onSelectEdge,
}: NodeDetailsProps) {
  const selectedNode =
    selectedNodeId === null
      ? null
      : graph.nodes.find((node) => node.id === selectedNodeId) ?? null;

  if (selectedNode === null) {
    return (
      <aside
        aria-label="Selected node details"
        className="rounded-md border border-slate-200 bg-slate-50 p-4"
      >
        <h3 className="text-sm font-semibold text-slate-800">Node details</h3>
        <p className="mt-2 text-sm text-slate-600">
          Select a node in the graph or a search result to see its counts and connected pages.
        </p>
      </aside>
    );
  }

  const detail = buildNodeDetails(graph, selectedNode);

  return (
    <aside
      aria-label="Selected node details"
      className="max-h-[620px] space-y-4 overflow-y-auto rounded-md border border-slate-200 bg-slate-50 p-4"
    >
      <div>
        <p className="text-xs font-medium uppercase tracking-wide text-slate-500">Selected node</p>
        <h3 className="mt-1 break-words text-base font-semibold text-slate-900">
          {detail.displayLabel}
        </h3>
        <p className="mt-1 text-xs text-slate-600">
          {detail.typeLabel}
          {detail.partyLabel !== null ? ` · ${detail.partyLabel}` : ''}
        </p>
      </div>

      {selectedNode.node_type === 'domain' && canExpandDomain && (
        <div className="space-y-2">
          <button
            type="button"
            onClick={() => onExpandDomain(selectedNode)}
            className="w-full rounded-md bg-slate-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-slate-700"
          >
            Expand domain
          </button>
          {onShowBlastRadius !== undefined && (
            <button
              type="button"
              onClick={() => onShowBlastRadius(selectedNode)}
              className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-50"
            >
              Show blast radius
            </button>
          )}
        </div>
      )}

      {detail.counts.length > 0 && (
        <dl className="grid grid-cols-2 gap-2">
          {detail.counts.map((count) => (
            <div key={count.label} className="rounded-md bg-white px-2 py-1.5">
              <dt className="text-xs text-slate-500">{count.label}</dt>
              <dd className="mt-0.5 text-sm font-semibold text-slate-900">{count.value}</dd>
            </div>
          ))}
        </dl>
      )}

      {detail.metadata.length > 0 && (
        <div>
          <h4 className="text-sm font-semibold text-slate-800">Node details</h4>
          <dl className="mt-2 space-y-1.5 text-sm">
            {detail.metadata.map((entry) => (
              <div key={entry.label}>
                <dt className="text-xs text-slate-500">{entry.label}</dt>
                <dd className="break-words text-slate-800">{entry.value}</dd>
              </div>
            ))}
          </dl>
        </div>
      )}

      <div>
        <h4 className="text-sm font-semibold text-slate-800">
          Connected pages ({detail.connectedPages.length})
        </h4>
        {detail.connectedPages.length === 0 ? (
          <p className="mt-2 text-sm text-slate-600">
            No connected pages in the current graph view.
          </p>
        ) : (
          <ul className="mt-2 space-y-2">
            {detail.connectedPages.map((item) => {
              const pageUrl = nodeUrl(item.page);
              const label = nodeDisplayLabel(item.page);
              return (
                <li
                  key={item.page.id}
                  className="rounded-md border border-slate-200 bg-white px-2.5 py-2"
                >
                  <p className="break-words text-sm font-medium text-slate-900">{label}</p>
                  {pageUrl !== null && pageUrl !== label && (
                    <p className="break-all text-xs text-slate-500">{pageUrl}</p>
                  )}
                  <div className="mt-1 space-y-0.5">
                    {item.relations.map((relation) => (
                      <p key={relation.relationship} className="text-xs text-slate-600">
                        {relation.relationship} · {relation.countLabel}
                      </p>
                    ))}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      {detail.incidentEdges.length > 0 && (
        <div>
          <h4 className="text-sm font-semibold text-slate-800">
            Edges ({detail.incidentEdges.length})
          </h4>
          <ul className="mt-2 space-y-1">
            {detail.incidentEdges.map((edge) => {
              const arrow =
                edge.direction === 'outgoing'
                  ? '→'
                  : edge.direction === 'incoming'
                    ? '←'
                    : '↺';
              return (
                <li key={edge.id}>
                  <button
                    type="button"
                    onClick={() => onSelectEdge(edge.id)}
                    aria-label={`View evidence for edge ${edge.id}`}
                    className="w-full break-words rounded-md px-1 py-0.5 text-left text-xs text-slate-600 hover:bg-white hover:text-slate-900 hover:underline focus:bg-white focus:outline-none focus:ring-1 focus:ring-slate-500"
                  >
                    <span className="font-medium text-slate-700">{edge.relation}</span> {arrow}{' '}
                    {edge.otherNodeLabel}{' '}
                    <span className="whitespace-nowrap">(×{edge.count})</span>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </aside>
  );
}
