import { describe, expect, it } from 'vitest';
import type { GraphEdge, GraphNode, ScanGraphResponse } from '../types/api';
import {
  buildNodeDetails,
  collectResourceTypes,
  domainNameFromNode,
  findMatchingNodeIds,
  getEdgeCount,
  isThirdPartyNode,
  matchingNodes,
  nodeDisplayLabel,
  nodePartyLabel,
  nodeTypeLabel,
  toCytoscapeElements,
} from './graphModel';

function makeNode(overrides: Partial<GraphNode> & Pick<GraphNode, 'id' | 'node_type' | 'stable_key' | 'label'>): GraphNode {
  return {
    metadata: {},
    ...overrides,
  };
}

function makeEdge(overrides: Partial<GraphEdge> & Pick<GraphEdge, 'id' | 'source_id' | 'target_id' | 'relation'>): GraphEdge {
  return {
    request_id: null,
    evidence_page_id: null,
    metadata: { count: 1 },
    ...overrides,
  };
}

function makeGraph(overrides: Partial<ScanGraphResponse> = {}): ScanGraphResponse {
  return {
    scan_id: 'scan-1',
    status: 'completed',
    view: 'overview',
    domain: null,
    nodes: [],
    edges: [],
    ...overrides,
  };
}

const homePage = makeNode({
  id: 1,
  node_type: 'page',
  stable_key: 'page:http://127.0.0.1:8001/',
  label: 'Home — Fixture',
  metadata: {
    url: 'http://127.0.0.1:8001/',
    norm_key: 'http://127.0.0.1:8001/',
    depth: 0,
    status: 'visited',
  },
});

const aboutPage = makeNode({
  id: 2,
  node_type: 'page',
  stable_key: 'page:http://127.0.0.1:8001/about',
  label: 'About — Fixture',
  metadata: {
    url: 'http://127.0.0.1:8001/about',
    norm_key: 'http://127.0.0.1:8001/about',
    depth: 1,
    status: 'visited',
  },
});

const firstPartyDomain = makeNode({
  id: 3,
  node_type: 'domain',
  stable_key: 'domain:127.0.0.1',
  label: '127.0.0.1',
  metadata: { hostnames: ['127.0.0.1'], is_first_party: true },
});

const thirdPartyDomain = makeNode({
  id: 4,
  node_type: 'domain',
  stable_key: 'domain:localhost',
  label: 'localhost',
  metadata: { hostnames: ['localhost'], is_first_party: false },
});

const appScript = makeNode({
  id: 5,
  node_type: 'resource',
  stable_key: 'resource:http://127.0.0.1:8001/static/app.js',
  label: 'http://127.0.0.1:8001/static/app.js',
  metadata: {
    norm_key: 'http://127.0.0.1:8001/static/app.js',
    url: 'http://127.0.0.1:8001/static/app.js',
    resource_types: ['script'],
    hostname: '127.0.0.1',
    registrable_domain: '127.0.0.1',
    is_first_party: true,
  },
});

const trackerScript = makeNode({
  id: 6,
  node_type: 'resource',
  stable_key: 'resource:http://localhost:8001/tracker.js',
  label: 'http://localhost:8001/tracker.js',
  metadata: {
    url: 'http://localhost:8001/tracker.js',
    resource_types: ['script'],
    hostname: 'localhost',
    registrable_domain: 'localhost',
    is_first_party: false,
  },
});

const overviewEdges: GraphEdge[] = [
  makeEdge({
    id: 11,
    source_id: 1,
    target_id: 1,
    relation: 'PAGE_LINKS_TO',
    evidence_page_id: 1,
  }),
  makeEdge({
    id: 12,
    source_id: 1,
    target_id: 2,
    relation: 'PAGE_LINKS_TO',
    evidence_page_id: 1,
  }),
  makeEdge({
    id: 13,
    source_id: 2,
    target_id: 1,
    relation: 'PAGE_LINKS_TO',
    evidence_page_id: 2,
  }),
  makeEdge({
    id: 14,
    source_id: 1,
    target_id: 3,
    relation: 'DOMAIN_USED_BY_PAGE',
    request_id: 101,
    metadata: { count: 7 },
  }),
  makeEdge({
    id: 15,
    source_id: 1,
    target_id: 4,
    relation: 'DOMAIN_USED_BY_PAGE',
    request_id: 102,
  }),
  makeEdge({
    id: 16,
    source_id: 2,
    target_id: 3,
    relation: 'DOMAIN_USED_BY_PAGE',
    request_id: 103,
    metadata: { count: 4 },
  }),
];

const overviewGraph = makeGraph({
  nodes: [homePage, aboutPage, firstPartyDomain, thirdPartyDomain],
  edges: overviewEdges,
});

const expandedOverrides: Partial<ScanGraphResponse> = {
  view: 'expanded',
  domain: '127.0.0.1',
  nodes: [homePage, aboutPage, firstPartyDomain, thirdPartyDomain, appScript, trackerScript],
  edges: [
    ...overviewEdges,
    makeEdge({
      id: 17,
      source_id: 1,
      target_id: 5,
      relation: 'PAGE_REQUESTED',
      request_id: 201,
      metadata: { count: 2 },
    }),
    makeEdge({
      id: 18,
      source_id: 2,
      target_id: 5,
      relation: 'PAGE_REQUESTED',
      request_id: 202,
    }),
    makeEdge({
      id: 19,
      source_id: 5,
      target_id: 3,
      relation: 'RESOURCE_HOSTED_ON',
      request_id: 203,
      metadata: { count: 3 },
    }),
  ],
};

describe('graph model labels and metadata', () => {
  it('produces safe labels and type/party labels', () => {
    expect(nodeDisplayLabel(homePage)).toBe('Home — Fixture');
    expect(nodeDisplayLabel(makeNode({ id: 9, node_type: 'page', stable_key: 'page:x', label: '  ' }))).toBe(
      'page:x',
    );
    expect(nodeDisplayLabel(makeNode({ id: 10, node_type: 'page', stable_key: '', label: '' }))).toBe(
      'Node 10',
    );
    expect(nodeTypeLabel('page')).toBe('Page');
    expect(nodeTypeLabel('domain')).toBe('Domain');
    expect(nodeTypeLabel('resource')).toBe('Resource');
    expect(nodeTypeLabel('custom')).toBe('custom');
    expect(nodeTypeLabel('')).toBe('Unknown');
    expect(nodePartyLabel(firstPartyDomain)).toBe('First-party');
    expect(nodePartyLabel(thirdPartyDomain)).toBe('Third-party');
    expect(nodePartyLabel(homePage)).toBeNull();
    expect(isThirdPartyNode(thirdPartyDomain)).toBe(true);
    expect(isThirdPartyNode(firstPartyDomain)).toBe(false);
    expect(domainNameFromNode(thirdPartyDomain)).toBe('localhost');
    expect(domainNameFromNode(homePage)).toBeNull();
  });

  it('sanitizes edge counts', () => {
    expect(getEdgeCount(makeEdge({ id: 1, source_id: 1, target_id: 2, relation: 'PAGE_LINKS_TO' }))).toBe(
      1,
    );
    expect(
      getEdgeCount(
        makeEdge({
          id: 2,
          source_id: 1,
          target_id: 2,
          relation: 'PAGE_LINKS_TO',
          metadata: { count: 5.9 },
        }),
      ),
    ).toBe(5);
    expect(
      getEdgeCount(
        makeEdge({
          id: 3,
          source_id: 1,
          target_id: 2,
          relation: 'PAGE_LINKS_TO',
          metadata: { count: 0 },
        }),
      ),
    ).toBe(1);
  });

  it('collects unique sorted resource types', () => {
    expect(collectResourceTypes(expandedOverrides.nodes ?? [])).toEqual(['script']);
    const imageResource = makeNode({
      id: 7,
      node_type: 'resource',
      stable_key: 'resource:image',
      label: 'image',
      metadata: { resource_types: ['image', 'fetch'] },
    });
    expect(
      collectResourceTypes([...(expandedOverrides.nodes ?? []), imageResource]),
    ).toEqual(['fetch', 'image', 'script']);
  });
});

describe('graph search', () => {
  it('matches labels, URLs, types, party labels and metadata terms', () => {
    const nodes = [homePage, aboutPage, firstPartyDomain, thirdPartyDomain, appScript, trackerScript];
    expect(findMatchingNodeIds(nodes, '')).toEqual(new Set());
    expect(findMatchingNodeIds(nodes, 'about')).toEqual(new Set([2]));
    expect(findMatchingNodeIds(nodes, 'third-party')).toEqual(new Set([4, 6]));
    expect(findMatchingNodeIds(nodes, 'script')).toEqual(new Set([5, 6]));
    expect(findMatchingNodeIds(nodes, 'app js')).toEqual(new Set([5]));
    expect(findMatchingNodeIds(nodes, '127.0.0.1 domain')).toEqual(new Set([3]));
    expect(findMatchingNodeIds(nodes, 'localhost')).toEqual(new Set([4, 6]));
    expect(findMatchingNodeIds(nodes, 'no-such-node')).toEqual(new Set());
    expect(matchingNodes(nodes, 'about').map((node) => node.id)).toEqual([2]);
  });
});

describe('cytoscape element mapping', () => {
  it('maps nodes, edges, counts and third-party classes', () => {
    const graph = makeGraph(expandedOverrides);
    const elements = toCytoscapeElements(graph);
    const nodes = elements.filter((element) => 'label' in element.data);
    const edges = elements.filter((element) => 'relation' in element.data);
    expect(nodes).toHaveLength(6);
    expect(edges).toHaveLength(9);
    expect(nodes.find((element) => element.data.id === '1')).toEqual({
      data: {
        id: '1',
        label: 'Home — Fixture',
        nodeType: 'page',
        stableKey: 'page:http://127.0.0.1:8001/',
      },
      classes: '',
    });
    expect(nodes.find((element) => element.data.id === '4')?.classes).toBe(
      'graph-node-third-party',
    );
    expect(nodes.find((element) => element.data.id === '6')?.classes).toBe(
      'graph-node-third-party',
    );
    expect(edges.find((element) => element.data.id === 'edge-14')).toEqual({
      data: {
        id: 'edge-14',
        source: '1',
        target: '3',
        relation: 'DOMAIN_USED_BY_PAGE',
        count: 7,
      },
    });
  });

  it('skips edges whose endpoints are missing', () => {
    const graph = makeGraph({
      nodes: [homePage],
      edges: [
        makeEdge({ id: 1, source_id: 1, target_id: 999, relation: 'PAGE_LINKS_TO' }),
        makeEdge({ id: 2, source_id: 1, target_id: 1, relation: 'PAGE_LINKS_TO' }),
      ],
    });
    const elements = toCytoscapeElements(graph);
    expect(elements).toHaveLength(2);
    expect(elements[1]?.data).toMatchObject({ id: 'edge-2', source: '1', target: '1' });
  });
});

describe('node details and connected pages', () => {
  it('summarizes a page with linked pages, domains, request counts and reciprocal links', () => {
    const detail = buildNodeDetails(overviewGraph, homePage);
    expect(detail.typeLabel).toBe('Page');
    expect(detail.partyLabel).toBeNull();
    expect(detail.metadata).toEqual([
      { label: 'URL', value: 'http://127.0.0.1:8001/' },
      { label: 'Depth', value: '0' },
      { label: 'Status', value: 'visited' },
    ]);
    expect(detail.counts).toEqual([
      { label: 'Linked pages', value: 1 },
      { label: 'Domains used', value: 2 },
      { label: 'Observed requests', value: 8 },
    ]);
    expect(detail.connectedPages).toHaveLength(1);
    expect(detail.connectedPages[0]?.page.label).toBe('About — Fixture');
    expect(detail.connectedPages[0]?.relations).toEqual([
      { relationship: 'This page links to it', count: 1, countLabel: '1 link' },
      { relationship: 'It links to this page', count: 1, countLabel: '1 link' },
    ]);
    expect(detail.incidentEdges).toHaveLength(5);
    expect(detail.incidentEdges.find((edge) => edge.id === 11)?.direction).toBe('self');
    expect(detail.incidentEdges.find((edge) => edge.id === 12)?.direction).toBe('outgoing');
    expect(detail.incidentEdges.find((edge) => edge.id === 13)?.direction).toBe('incoming');
  });

  it('lists pages that use a selected domain with request counts', () => {
    const detail = buildNodeDetails(overviewGraph, firstPartyDomain);
    expect(detail.typeLabel).toBe('Domain');
    expect(detail.partyLabel).toBe('First-party');
    expect(detail.metadata).toEqual([
      { label: 'Hostnames', value: '127.0.0.1' },
      { label: 'Party', value: 'First-party' },
    ]);
    expect(detail.counts).toEqual([
      { label: 'Connected pages', value: 2 },
      { label: 'Observed requests', value: 11 },
    ]);
    expect(detail.connectedPages.map((item) => item.page.label)).toEqual([
      'About — Fixture',
      'Home — Fixture',
    ]);
    expect(detail.connectedPages[1]?.relations).toEqual([
      { relationship: 'Page uses this domain', count: 7, countLabel: '7 requests' },
    ]);

    const thirdPartyDetail = buildNodeDetails(overviewGraph, thirdPartyDomain);
    expect(thirdPartyDetail.partyLabel).toBe('Third-party');
    expect(thirdPartyDetail.connectedPages).toHaveLength(1);
    expect(thirdPartyDetail.connectedPages[0]?.relations[0]?.countLabel).toBe('1 request');
  });

  it('lists requesting pages for an expanded resource and resources for a domain', () => {
    const graph = makeGraph(expandedOverrides);
    const resourceDetail = buildNodeDetails(graph, appScript);
    expect(resourceDetail.counts).toEqual([
      { label: 'Requesting pages', value: 2 },
      { label: 'Observed requests', value: 3 },
    ]);
    expect(resourceDetail.metadata).toEqual([
      { label: 'URL', value: 'http://127.0.0.1:8001/static/app.js' },
      { label: 'Hostname', value: '127.0.0.1' },
      { label: 'Hosted on', value: '127.0.0.1' },
      { label: 'Resource types', value: 'script' },
      { label: 'Party', value: 'First-party' },
    ]);
    expect(resourceDetail.connectedPages.map((item) => item.page.label)).toEqual([
      'About — Fixture',
      'Home — Fixture',
    ]);
    expect(resourceDetail.connectedPages[0]?.relations).toEqual([
      { relationship: 'Page requests this resource', count: 1, countLabel: '1 request' },
    ]);
    expect(resourceDetail.connectedPages[1]?.relations).toEqual([
      { relationship: 'Page requests this resource', count: 2, countLabel: '2 requests' },
    ]);
    expect(resourceDetail.incidentEdges.map((edge) => edge.relation)).toEqual([
      'Page requested',
      'Page requested',
      'Resource hosted on',
    ]);

    const domainDetail = buildNodeDetails(graph, firstPartyDomain);
    expect(domainDetail.counts).toEqual([
      { label: 'Connected pages', value: 2 },
      { label: 'Observed requests', value: 11 },
      { label: 'Resources shown', value: 1 },
    ]);
  });

  it('handles missing metadata and unknown node types safely', () => {
    const mystery = makeNode({
      id: 99,
      node_type: 'page',
      stable_key: '',
      label: '',
      metadata: {
        url: 123,
        depth: 'deep',
        is_first_party: 'yes',
      } as unknown as GraphNode['metadata'],
    });
    const graph = makeGraph({ nodes: [mystery], edges: [] });
    const detail = buildNodeDetails(graph, mystery);
    expect(detail.displayLabel).toBe('Node 99');
    expect(detail.metadata).toEqual([]);
    expect(detail.counts).toEqual([
      { label: 'Linked pages', value: 0 },
      { label: 'Domains used', value: 0 },
      { label: 'Observed requests', value: 0 },
    ]);
  });
});
