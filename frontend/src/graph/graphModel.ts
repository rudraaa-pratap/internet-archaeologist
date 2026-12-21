import type {
  GraphEdge,
  GraphEdgeRelation,
  GraphNode,
  GraphNodeMetadata,
  GraphNodeType,
  ScanGraphResponse,
} from '../types/api';

const NODE_TYPE_LABELS = new Map<string, string>([
  ['page', 'Page'],
  ['domain', 'Domain'],
  ['resource', 'Resource'],
]);

const RELATION_LABELS = new Map<string, string>([
  ['PAGE_LINKS_TO', 'Page link'],
  ['DOMAIN_USED_BY_PAGE', 'Domain used by page'],
  ['PAGE_REQUESTED', 'Page requested'],
  ['RESOURCE_HOSTED_ON', 'Resource hosted on'],
]);

type CountUnit = 'link' | 'request' | 'edge';

export interface GraphNodeElementData {
  id: string;
  label: string;
  nodeType: GraphNodeType;
  stableKey: string;
}

export interface GraphEdgeElementData {
  id: string;
  source: string;
  target: string;
  relation: GraphEdgeRelation;
  count: number;
}

export interface GraphElementDefinition {
  data: GraphNodeElementData | GraphEdgeElementData;
  classes?: string;
}

export interface DetailValue {
  label: string;
  value: string;
}

export interface DetailCount {
  label: string;
  value: number;
}

export interface ConnectedPageRelation {
  relationship: string;
  count: number;
  countLabel: string;
}

export interface ConnectedPageDetail {
  page: GraphNode;
  relations: ConnectedPageRelation[];
}

export interface IncidentEdgeDetail {
  id: number;
  relation: string;
  otherNodeLabel: string;
  direction: 'outgoing' | 'incoming' | 'self';
  count: number;
}

export interface GraphNodeDetail {
  node: GraphNode;
  displayLabel: string;
  typeLabel: string;
  partyLabel: string | null;
  metadata: DetailValue[];
  counts: DetailCount[];
  connectedPages: ConnectedPageDetail[];
  incidentEdges: IncidentEdgeDetail[];
}

function readString(metadata: GraphNodeMetadata, key: string): string | null {
  const value = metadata[key];
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function readNumber(metadata: GraphNodeMetadata, key: string): number | null {
  const value = metadata[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function readBoolean(metadata: GraphNodeMetadata, key: string): boolean | null {
  const value = metadata[key];
  return typeof value === 'boolean' ? value : null;
}

function readStringArray(metadata: GraphNodeMetadata, key: string): string[] {
  const value = metadata[key];
  if (!Array.isArray(value)) {
    return [];
  }
  const result: string[] = [];
  for (const item of value) {
    if (typeof item === 'string') {
      const trimmed = item.trim();
      if (trimmed.length > 0) {
        result.push(trimmed);
      }
    }
  }
  return result;
}

export function nodeDisplayLabel(node: GraphNode): string {
  const label = typeof node.label === 'string' ? node.label.trim() : '';
  if (label.length > 0) {
    return label;
  }
  const key = typeof node.stable_key === 'string' ? node.stable_key.trim() : '';
  if (key.length > 0) {
    return key;
  }
  return `Node ${node.id}`;
}

export function nodeTypeLabel(nodeType: string): string {
  const label = NODE_TYPE_LABELS.get(nodeType);
  if (label !== undefined) {
    return label;
  }
  const trimmed = nodeType.trim();
  return trimmed.length > 0 ? trimmed : 'Unknown';
}

export function relationLabel(relation: string): string {
  const label = RELATION_LABELS.get(relation);
  if (label !== undefined) {
    return label;
  }
  const trimmed = relation.trim();
  return trimmed.length > 0 ? trimmed : 'Unknown relation';
}

function nodeFirstParty(node: GraphNode): boolean | null {
  return readBoolean(node.metadata, 'is_first_party');
}

export function nodePartyLabel(node: GraphNode): string | null {
  const firstParty = nodeFirstParty(node);
  if (firstParty === null) {
    return null;
  }
  return firstParty ? 'First-party' : 'Third-party';
}

export function isThirdPartyNode(node: GraphNode): boolean {
  return nodeFirstParty(node) === false;
}

export function nodeUrl(node: GraphNode): string | null {
  return readString(node.metadata, 'url');
}

export function domainNameFromNode(node: GraphNode): string | null {
  if (node.node_type !== 'domain') {
    return null;
  }
  const key = typeof node.stable_key === 'string' ? node.stable_key.trim() : '';
  if (key.startsWith('domain:')) {
    const value = key.slice('domain:'.length).trim();
    if (value.length > 0) {
      return value;
    }
  }
  const label = nodeDisplayLabel(node);
  return label.length > 0 ? label : null;
}

export function getNodeSearchText(node: GraphNode): string {
  const parts: string[] = [nodeDisplayLabel(node), node.stable_key, node.node_type];
  const metadata = node.metadata;
  for (const key of ['url', 'norm_key', 'hostname', 'registrable_domain', 'status']) {
    const value = readString(metadata, key);
    if (value !== null) {
      parts.push(value);
    }
  }
  for (const key of ['hostnames', 'resource_types']) {
    for (const value of readStringArray(metadata, key)) {
      parts.push(value);
    }
  }
  const firstParty = nodeFirstParty(node);
  if (firstParty !== null) {
    parts.push(firstParty ? 'first-party' : 'third-party');
  }
  const depth = readNumber(metadata, 'depth');
  if (depth !== null) {
    parts.push(String(depth));
  }
  return parts.join(' ').toLowerCase();
}

export function findMatchingNodeIds(nodes: GraphNode[], query: string): Set<number> {
  const terms = query
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter((term) => term.length > 0);
  const matches = new Set<number>();
  if (terms.length === 0) {
    return matches;
  }
  for (const node of nodes) {
    const text = getNodeSearchText(node);
    if (terms.every((term) => text.includes(term))) {
      matches.add(node.id);
    }
  }
  return matches;
}

export function matchingNodes(nodes: GraphNode[], query: string): GraphNode[] {
  const ids = findMatchingNodeIds(nodes, query);
  if (ids.size === 0) {
    return [];
  }
  return nodes.filter((node) => ids.has(node.id));
}

export function getEdgeCount(edge: GraphEdge): number {
  const raw = edge.metadata.count;
  if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 1) {
    return Math.floor(raw);
  }
  return 1;
}

export function collectResourceTypes(nodes: GraphNode[]): string[] {
  const types = new Set<string>();
  for (const node of nodes) {
    if (node.node_type !== 'resource') {
      continue;
    }
    for (const resourceType of readStringArray(node.metadata, 'resource_types')) {
      types.add(resourceType);
    }
  }
  return Array.from(types).sort();
}

export function mergeUniqueStrings(existing: string[], additions: string[]): string[] {
  const merged = new Set(existing);
  for (const value of additions) {
    const trimmed = value.trim();
    if (trimmed.length > 0) {
      merged.add(trimmed);
    }
  }
  return Array.from(merged);
}

export function toCytoscapeElements(graph: ScanGraphResponse): GraphElementDefinition[] {
  const nodeIds = new Set(graph.nodes.map((node) => String(node.id)));
  const elements: GraphElementDefinition[] = graph.nodes.map((node) => ({
    data: {
      id: String(node.id),
      label: nodeDisplayLabel(node),
      nodeType: node.node_type,
      stableKey: node.stable_key,
    },
    classes: isThirdPartyNode(node) ? 'graph-node-third-party' : '',
  }));

  for (const edge of graph.edges) {
    const source = String(edge.source_id);
    const target = String(edge.target_id);
    if (!nodeIds.has(source) || !nodeIds.has(target)) {
      continue;
    }
    elements.push({
      data: {
        id: `edge-${edge.id}`,
        source,
        target,
        relation: edge.relation,
        count: getEdgeCount(edge),
      },
    });
  }

  return elements;
}

function pluralize(count: number, unit: CountUnit): string {
  const noun = count === 1 ? unit : `${unit}s`;
  return `${count} ${noun}`;
}

function relationUnit(relation: GraphEdgeRelation): CountUnit {
  if (relation === 'PAGE_LINKS_TO') {
    return 'link';
  }
  if (
    relation === 'DOMAIN_USED_BY_PAGE' ||
    relation === 'PAGE_REQUESTED' ||
    relation === 'RESOURCE_HOSTED_ON'
  ) {
    return 'request';
  }
  return 'edge';
}

function buildNodeMetadata(node: GraphNode): DetailValue[] {
  const entries: DetailValue[] = [];
  const metadata = node.metadata;
  const add = (label: string, value: string | null): void => {
    if (value !== null && value.length > 0) {
      entries.push({ label, value });
    }
  };

  if (node.node_type === 'page') {
    add('URL', readString(metadata, 'url'));
    const depth = readNumber(metadata, 'depth');
    add('Depth', depth === null ? null : String(depth));
    add('Status', readString(metadata, 'status'));
  } else if (node.node_type === 'domain') {
    add('Hostnames', readStringArray(metadata, 'hostnames').join(', '));
    add('Party', nodePartyLabel(node));
  } else if (node.node_type === 'resource') {
    add('URL', readString(metadata, 'url'));
    add('Hostname', readString(metadata, 'hostname'));
    add('Hosted on', readString(metadata, 'registrable_domain'));
    add('Resource types', readStringArray(metadata, 'resource_types').join(', '));
    add('Party', nodePartyLabel(node));
  } else {
    add('Stable key', node.stable_key);
  }

  return entries;
}

export function buildNodeDetails(graph: ScanGraphResponse, node: GraphNode): GraphNodeDetail {
  const nodesById = new Map(graph.nodes.map((item) => [item.id, item]));
  const incident = graph.edges.filter(
    (edge) => edge.source_id === node.id || edge.target_id === node.id,
  );

  interface ConnectedAccumulator {
    page: GraphNode;
    relations: Map<string, { relationship: string; count: number; unit: CountUnit }>;
  }

  const connected = new Map<number, ConnectedAccumulator>();

  const addConnectedPage = (
    page: GraphNode,
    relationship: string,
    count: number,
    unit: CountUnit,
  ): void => {
    let accumulator = connected.get(page.id);
    if (accumulator === undefined) {
      accumulator = { page, relations: new Map() };
      connected.set(page.id, accumulator);
    }
    const existing = accumulator.relations.get(relationship);
    if (existing === undefined) {
      accumulator.relations.set(relationship, { relationship, count, unit });
    } else {
      existing.count += count;
    }
  };

  for (const edge of incident) {
    const otherId = edge.source_id === node.id ? edge.target_id : edge.source_id;
    const other = nodesById.get(otherId);
    if (other === undefined || other.id === node.id || other.node_type !== 'page') {
      continue;
    }

    const count = getEdgeCount(edge);
    if (node.node_type === 'page' && edge.relation === 'PAGE_LINKS_TO') {
      const relationship =
        edge.source_id === node.id ? 'This page links to it' : 'It links to this page';
      addConnectedPage(other, relationship, count, 'link');
    } else if (
      node.node_type === 'domain' &&
      edge.relation === 'DOMAIN_USED_BY_PAGE' &&
      edge.target_id === node.id
    ) {
      addConnectedPage(other, 'Page uses this domain', count, 'request');
    } else if (
      node.node_type === 'resource' &&
      edge.relation === 'PAGE_REQUESTED' &&
      edge.target_id === node.id
    ) {
      addConnectedPage(other, 'Page requests this resource', count, 'request');
    } else {
      const direction = edge.source_id === node.id ? 'outgoing' : 'incoming';
      addConnectedPage(other, `${relationLabel(edge.relation)} (${direction})`, count, relationUnit(edge.relation));
    }
  }

  const connectedPages: ConnectedPageDetail[] = Array.from(connected.values())
    .map((accumulator) => ({
      page: accumulator.page,
      relations: Array.from(accumulator.relations.values()).map((relation) => ({
        relationship: relation.relationship,
        count: relation.count,
        countLabel: pluralize(relation.count, relation.unit),
      })),
    }))
    .sort((left, right) => {
      const byLabel = nodeDisplayLabel(left.page).localeCompare(nodeDisplayLabel(right.page));
      return byLabel !== 0 ? byLabel : left.page.id - right.page.id;
    });

  const uniquePageIds = new Set(connectedPages.map((item) => item.page.id));
  const counts: DetailCount[] = [];

  if (node.node_type === 'page') {
    const domainsUsed = new Set<number>();
    let observedRequests = 0;
    for (const edge of incident) {
      if (edge.relation !== 'DOMAIN_USED_BY_PAGE' || edge.source_id !== node.id) {
        continue;
      }
      const target = nodesById.get(edge.target_id);
      if (target !== undefined && target.node_type === 'domain') {
        domainsUsed.add(target.id);
      }
      observedRequests += getEdgeCount(edge);
    }
    counts.push(
      { label: 'Linked pages', value: uniquePageIds.size },
      { label: 'Domains used', value: domainsUsed.size },
      { label: 'Observed requests', value: observedRequests },
    );
  } else if (node.node_type === 'domain') {
    let observedRequests = 0;
    const resourceIds = new Set<number>();
    for (const edge of incident) {
      if (edge.relation === 'DOMAIN_USED_BY_PAGE' && edge.target_id === node.id) {
        observedRequests += getEdgeCount(edge);
      }
      if (edge.relation === 'RESOURCE_HOSTED_ON' && edge.target_id === node.id) {
        const source = nodesById.get(edge.source_id);
        if (source !== undefined && source.node_type === 'resource') {
          resourceIds.add(source.id);
        }
      }
    }
    counts.push(
      { label: 'Connected pages', value: uniquePageIds.size },
      { label: 'Observed requests', value: observedRequests },
    );
    if (resourceIds.size > 0) {
      counts.push({ label: 'Resources shown', value: resourceIds.size });
    }
  } else if (node.node_type === 'resource') {
    let observedRequests = 0;
    for (const edge of incident) {
      if (edge.relation === 'PAGE_REQUESTED' && edge.target_id === node.id) {
        observedRequests += getEdgeCount(edge);
      }
    }
    if (observedRequests === 0) {
      for (const edge of incident) {
        if (edge.relation === 'RESOURCE_HOSTED_ON' && edge.source_id === node.id) {
          observedRequests += getEdgeCount(edge);
        }
      }
    }
    counts.push(
      { label: 'Requesting pages', value: uniquePageIds.size },
      { label: 'Observed requests', value: observedRequests },
    );
  } else {
    const connectedNodeIds = new Set<number>();
    for (const edge of incident) {
      if (edge.source_id === node.id) {
        connectedNodeIds.add(edge.target_id);
      }
      if (edge.target_id === node.id) {
        connectedNodeIds.add(edge.source_id);
      }
    }
    counts.push(
      { label: 'Connected pages', value: uniquePageIds.size },
      { label: 'Connected nodes', value: connectedNodeIds.size },
    );
  }

  const incidentEdges: IncidentEdgeDetail[] = incident
    .map((edge) => {
      const otherId = edge.source_id === node.id ? edge.target_id : edge.source_id;
      const other = nodesById.get(otherId);
      let direction: IncidentEdgeDetail['direction'];
      if (edge.source_id === node.id && edge.target_id === node.id) {
        direction = 'self';
      } else if (edge.source_id === node.id) {
        direction = 'outgoing';
      } else {
        direction = 'incoming';
      }
      return {
        id: edge.id,
        relation: relationLabel(edge.relation),
        otherNodeLabel: other === undefined ? `Node ${otherId}` : nodeDisplayLabel(other),
        direction,
        count: getEdgeCount(edge),
      };
    })
    .sort((left, right) => {
      const byRelation = left.relation.localeCompare(right.relation);
      if (byRelation !== 0) {
        return byRelation;
      }
      const byOther = left.otherNodeLabel.localeCompare(right.otherNodeLabel);
      return byOther !== 0 ? byOther : left.id - right.id;
    });

  return {
    node,
    displayLabel: nodeDisplayLabel(node),
    typeLabel: nodeTypeLabel(node.node_type),
    partyLabel: nodePartyLabel(node),
    metadata: buildNodeMetadata(node),
    counts,
    connectedPages,
    incidentEdges,
  };
}
