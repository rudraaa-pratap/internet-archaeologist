import type {
  CapturedRequest,
  GraphEdge,
  GraphNode,
  ScanExportResponse,
  ScanPage,
  TechnologyDetection,
  ThirdPartyCategory,
} from '../types/api';

export type EvidenceSelection =
  | { kind: 'request'; requestId: number }
  | { kind: 'edge'; edgeId: number }
  | { kind: 'technology'; ruleId: string }
  | { kind: 'category'; ruleId: string };

export interface EvidenceEdgeReference {
  edge: GraphEdge;
  source: GraphNode | null;
  target: GraphNode | null;
}

export interface RequestEvidenceDetail {
  request: CapturedRequest;
  page: ScanPage | null;
  referencingEdges: EvidenceEdgeReference[];
}

export interface EdgeEvidenceDetail {
  edge: GraphEdge;
  source: GraphNode | null;
  target: GraphNode | null;
  request: CapturedRequest | null;
  page: ScanPage | null;
}

function edgeReferences(
  data: ScanExportResponse,
  edges: GraphEdge[],
): EvidenceEdgeReference[] {
  const nodesById = new Map(data.graph.nodes.map((node) => [node.id, node]));
  return edges.map((edge) => ({
    edge,
    source: nodesById.get(edge.source_id) ?? null,
    target: nodesById.get(edge.target_id) ?? null,
  }));
}

export function resolveRequestEvidence(
  data: ScanExportResponse,
  requestId: number,
): RequestEvidenceDetail | null {
  const request = data.requests.find((item) => item.id === requestId);
  if (request === undefined) {
    return null;
  }
  const page = data.pages.find((item) => item.id === request.page_id) ?? null;
  const edges = data.graph.edges.filter((edge) => edge.request_id === requestId);
  return {
    request,
    page,
    referencingEdges: edgeReferences(data, edges),
  };
}

export function resolveEdgeEvidence(
  data: ScanExportResponse,
  edgeId: number,
): EdgeEvidenceDetail | null {
  const edge = data.graph.edges.find((item) => item.id === edgeId);
  if (edge === undefined) {
    return null;
  }
  const nodesById = new Map(data.graph.nodes.map((node) => [node.id, node]));
  return {
    edge,
    source: nodesById.get(edge.source_id) ?? null,
    target: nodesById.get(edge.target_id) ?? null,
    request:
      edge.request_id === null
        ? null
        : data.requests.find((item) => item.id === edge.request_id) ?? null,
    page:
      edge.evidence_page_id === null
        ? null
        : data.pages.find((item) => item.id === edge.evidence_page_id) ?? null,
  };
}

export function resolveTechnologyEvidence(
  data: ScanExportResponse,
  ruleId: string,
): TechnologyDetection | null {
  return data.intelligence.technologies.find((item) => item.rule_id === ruleId) ?? null;
}

export function resolveCategoryEvidence(
  data: ScanExportResponse,
  ruleId: string,
): ThirdPartyCategory | null {
  return data.intelligence.categories.find((item) => item.rule_id === ruleId) ?? null;
}

export function selectionSummary(selection: EvidenceSelection): string {
  switch (selection.kind) {
    case 'request':
      return `Request #${selection.requestId}`;
    case 'edge':
      return `Edge #${selection.edgeId}`;
    case 'technology':
      return `Technology rule ${selection.ruleId}`;
    case 'category':
      return `Category rule ${selection.ruleId}`;
  }
}
