import { describe, expect, it } from 'vitest';
import type {
  CapturedRequest,
  GraphEdge,
  GraphNode,
  ScanExportResponse,
  ScanPage,
} from '../types/api';
import {
  resolveCategoryEvidence,
  resolveEdgeEvidence,
  resolveRequestEvidence,
  resolveTechnologyEvidence,
  selectionSummary,
} from './evidenceModel';

function makePage(overrides: Partial<ScanPage> = {}): ScanPage {
  return {
    id: 1,
    url: 'http://127.0.0.1:8001/',
    norm_key: 'http://127.0.0.1:8001/',
    title: 'Home',
    depth: 0,
    status: 'visited',
    visited_at: null,
    links_json: [],
    ...overrides,
  };
}

function makeRequest(overrides: Partial<CapturedRequest> = {}): CapturedRequest {
  return {
    id: 10,
    page_id: 1,
    url: 'http://127.0.0.1:8001/static/app.js',
    method: 'GET',
    resource_type: 'script',
    status_code: 200,
    started_ms: 10,
    duration_ms: 20,
    size_bytes: 512,
    failed: false,
    failure_text: null,
    blocked: false,
    redirected_from_id: null,
    page_url: 'http://127.0.0.1:8001/',
    page_title: 'Home',
    ...overrides,
  };
}

function makeNode(overrides: Partial<GraphNode> & Pick<GraphNode, 'id' | 'node_type' | 'stable_key' | 'label'>): GraphNode {
  return { metadata: {}, ...overrides };
}

function makeEdge(
  overrides: Partial<GraphEdge> &
    Pick<GraphEdge, 'id' | 'source_id' | 'target_id' | 'relation'>,
): GraphEdge {
  return {
    request_id: null,
    evidence_page_id: null,
    metadata: { count: 1 },
    ...overrides,
  };
}

const pageNode = makeNode({
  id: 1,
  node_type: 'page',
  stable_key: 'page:http://127.0.0.1:8001/',
  label: 'Home',
});
const domainNode = makeNode({
  id: 2,
  node_type: 'domain',
  stable_key: 'domain:127.0.0.1',
  label: '127.0.0.1',
});
const resourceNode = makeNode({
  id: 3,
  node_type: 'resource',
  stable_key: 'resource:http://127.0.0.1:8001/static/app.js',
  label: 'http://127.0.0.1:8001/static/app.js',
});

const request = makeRequest();
const linkEdge = makeEdge({
  id: 20,
  source_id: 1,
  target_id: 1,
  relation: 'PAGE_LINKS_TO',
  evidence_page_id: 1,
  metadata: { count: 2 },
});
const requestEdge = makeEdge({
  id: 21,
  source_id: 1,
  target_id: 3,
  relation: 'PAGE_REQUESTED',
  request_id: 10,
  metadata: { count: 3 },
});

const exportData: ScanExportResponse = {
  scan: {
    id: 'scan-1',
    start_url: 'http://127.0.0.1:8001/',
    status: 'completed',
    started_at: null,
    finished_at: null,
    elapsed_ms: 100,
    error: null,
    cancel_requested: false,
    warnings: [],
  },
  config: {},
  environment: null,
  limitations: '',
  pages: [makePage()],
  requests: [request],
  domains: [],
  graph: {
    nodes: [pageNode, domainNode, resourceNode],
    edges: [linkEdge, requestEdge],
  },
  intelligence: {
    technology_catalog_versions: ['1.0.0'],
    category_catalog_version: '1.0.0',
    technologies: [
      {
        rule_id: 'tech-react',
        rule_version: '1.0.0',
        name: 'React',
        category: 'JavaScript library',
        description: 'JavaScript library.',
        confidence: 'medium',
        interpretation: 'inferred',
        evidence_total: 1,
        evidence: [
          {
            kind: 'html_marker',
            page_id: 1,
            request_id: null,
            field: 'global:React',
            observed_value: 'present',
            matched_pattern: 'React',
          },
        ],
      },
    ],
    api_patterns: [],
    categories: [
      {
        category: 'analytics',
        description: 'Analytics category.',
        rule_id: 'category-analytics',
        rule_version: '1.0.0',
        confidence: 'medium',
        interpretation: 'inferred',
        domains: [],
        page_ids: [1],
        request_count: 0,
      },
    ],
    unclassified: [],
  },
  performance: {
    metric_definitions: [],
    thresholds: {
      slowest_limit: 10,
      long_redirect_min_hops: 2,
      large_asset_bytes: 262144,
      high_request_count_per_page: 20,
    },
    pages: [],
    findings: {
      slowest_requests: [],
      failures: [],
      long_redirect_chains: [],
      large_assets: [],
      high_request_counts: [],
    },
  },
};

describe('evidence model', () => {
  it('resolves a request with its page and referencing graph edges', () => {
    const detail = resolveRequestEvidence(exportData, 10);
    expect(detail).not.toBeNull();
    expect(detail?.request).toEqual(request);
    expect(detail?.page).toEqual(makePage());
    expect(detail?.referencingEdges).toHaveLength(1);
    expect(detail?.referencingEdges[0]?.edge).toEqual(requestEdge);
    expect(detail?.referencingEdges[0]?.source).toEqual(pageNode);
    expect(detail?.referencingEdges[0]?.target).toEqual(resourceNode);
  });

  it('returns null for unknown requests and keeps missing page references null', () => {
    expect(resolveRequestEvidence(exportData, 999)).toBeNull();
    const withoutPage = { ...exportData, pages: [] };
    const detail = resolveRequestEvidence(withoutPage, 10);
    expect(detail?.page).toBeNull();
  });

  it('resolves request-backed and page-backed edges with nodes and evidence', () => {
    const requestBacked = resolveEdgeEvidence(exportData, 21);
    expect(requestBacked).toMatchObject({
      edge: requestEdge,
      source: pageNode,
      target: resourceNode,
      request,
      page: null,
    });

    const pageBacked = resolveEdgeEvidence(exportData, 20);
    expect(pageBacked).toMatchObject({
      edge: linkEdge,
      source: pageNode,
      target: pageNode,
      request: null,
      page: makePage(),
    });
  });

  it('resolves missing node and evidence references safely', () => {
    const missingReferences: ScanExportResponse = {
      ...exportData,
      pages: [],
      requests: [],
      graph: {
        nodes: [],
        edges: [
          makeEdge({
            id: 22,
            source_id: 90,
            target_id: 91,
            relation: 'PAGE_REQUESTED',
            request_id: 999,
          }),
          makeEdge({
            id: 23,
            source_id: 90,
            target_id: 91,
            relation: 'PAGE_LINKS_TO',
            evidence_page_id: 999,
          }),
          makeEdge({
            id: 24,
            source_id: 90,
            target_id: 91,
            relation: 'DOMAIN_USED_BY_PAGE',
          }),
        ],
      },
    };
    expect(resolveEdgeEvidence(missingReferences, 22)).toMatchObject({
      source: null,
      target: null,
      request: null,
      page: null,
    });
    expect(resolveEdgeEvidence(missingReferences, 23)).toMatchObject({
      request: null,
      page: null,
    });
    expect(resolveEdgeEvidence(missingReferences, 24)).toMatchObject({
      request: null,
      page: null,
    });
    expect(resolveEdgeEvidence(missingReferences, 999)).toBeNull();
  });

  it('resolves technology and category evidence by rule ID', () => {
    expect(resolveTechnologyEvidence(exportData, 'tech-react')?.name).toBe('React');
    expect(resolveTechnologyEvidence(exportData, 'tech-missing')).toBeNull();
    expect(resolveCategoryEvidence(exportData, 'category-analytics')?.category).toBe('analytics');
    expect(resolveCategoryEvidence(exportData, 'category-missing')).toBeNull();
  });

  it('summarizes request, edge, technology, and category selections', () => {
    expect(selectionSummary({ kind: 'request', requestId: 12 })).toBe('Request #12');
    expect(selectionSummary({ kind: 'edge', edgeId: 14 })).toBe('Edge #14');
    expect(selectionSummary({ kind: 'technology', ruleId: 'tech-react' })).toBe(
      'Technology rule tech-react',
    );
    expect(selectionSummary({ kind: 'category', ruleId: 'category-analytics' })).toBe(
      'Category rule category-analytics',
    );
  });
});
