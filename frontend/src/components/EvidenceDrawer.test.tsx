import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type {
  CapturedRequest,
  GraphEdge,
  GraphNode,
  ScanExportResponse,
  ScanPage,
  TechnologyDetection,
  ThirdPartyCategory,
} from '../types/api';
import { EvidenceDrawer } from './EvidenceDrawer';

function makePage(overrides: Partial<ScanPage> = {}): ScanPage {
  return {
    id: 1,
    url: 'http://127.0.0.1:8001/',
    norm_key: 'http://127.0.0.1:8001/',
    title: 'Home — Fixture',
    depth: 0,
    status: 'visited',
    visited_at: null,
    links_json: ['http://127.0.0.1:8001/about'],
    ...overrides,
  };
}

function makeRequest(overrides: Partial<CapturedRequest> = {}): CapturedRequest {
  return {
    id: 12,
    page_id: 1,
    url: 'http://127.0.0.1:8001/static/app.js',
    method: 'GET',
    resource_type: 'script',
    status_code: 200,
    started_ms: 15,
    duration_ms: 20,
    size_bytes: 800,
    failed: false,
    failure_text: null,
    blocked: false,
    redirected_from_id: null,
    page_url: 'http://127.0.0.1:8001/',
    page_title: 'Home — Fixture',
    ...overrides,
  };
}

function makeNode(
  overrides: Partial<GraphNode> &
    Pick<GraphNode, 'id' | 'node_type' | 'stable_key' | 'label'>,
): GraphNode {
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
  label: 'Home — Fixture',
});
const resourceNode = makeNode({
  id: 2,
  node_type: 'resource',
  stable_key: 'resource:http://127.0.0.1:8001/static/app.js',
  label: 'http://127.0.0.1:8001/static/app.js',
});

const request = makeRequest();
const linkEdge = makeEdge({
  id: 10,
  source_id: 1,
  target_id: 1,
  relation: 'PAGE_LINKS_TO',
  evidence_page_id: 1,
  metadata: { count: 2 },
});
const requestEdge = makeEdge({
  id: 11,
  source_id: 1,
  target_id: 2,
  relation: 'PAGE_REQUESTED',
  request_id: 12,
  metadata: { count: 3 },
});

const technologyDetection: TechnologyDetection = {
  rule_id: 'tech-wordpress',
  rule_version: '1.0.0',
  name: 'WordPress',
  category: 'cms',
  description: 'Content management system.',
  confidence: 'high',
  interpretation: 'inferred',
  evidence_total: 2,
  evidence: [
    {
      kind: 'html_marker',
      page_id: 1,
      request_id: null,
      field: 'meta_generator',
      observed_value: 'WordPress 6.4',
      matched_pattern: '^WordPress(?:\\s|$)',
    },
    {
      kind: 'script_url',
      page_id: null,
      request_id: 12,
      field: null,
      observed_value: '/wp-content/app.js',
      matched_pattern: '/wp-content/',
    },
  ],
};

const analyticsCategory: ThirdPartyCategory = {
  category: 'analytics',
  description: 'Observed contact with an analytics service.',
  rule_id: 'category-analytics',
  rule_version: '1.0.0',
  confidence: 'medium',
  interpretation: 'inferred',
  domains: [
    {
      hostname: 'www.google-analytics.com',
      registrable_domain: 'google-analytics.com',
      matched_domain: 'google-analytics.com',
      page_ids: [1],
      request_ids: [12],
    },
  ],
  page_ids: [1],
  request_count: 1,
};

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
    nodes: [pageNode, resourceNode],
    edges: [linkEdge, requestEdge],
  },
  intelligence: {
    technology_catalog_versions: ['1.0.0'],
    category_catalog_version: '1.0.0',
    technologies: [technologyDetection],
    api_patterns: [],
    categories: [analyticsCategory],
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

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === 'string') {
    return input;
  }
  if (input instanceof URL) {
    return input.toString();
  }
  return input.url;
}

type FetchMock = ReturnType<typeof vi.fn<typeof fetch>>;

function stubFetch(responder: () => Response | Promise<Response> = () => jsonResponse(exportData)): FetchMock {
  const fetchMock = vi.fn<typeof fetch>((input) => {
    void input;
    try {
      return Promise.resolve(responder());
    } catch (error) {
      return Promise.reject(error instanceof Error ? error : new Error(String(error)));
    }
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

function deferred<T>(): {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason?: unknown) => void;
} {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('EvidenceDrawer', () => {
  it('stays hidden without a selection and shows loading until export data arrives', async () => {
    const pending = deferred<Response>();
    const fetchMock = stubFetch(() => pending.promise);
    const { rerender } = render(
      <EvidenceDrawer
        scanId="scan-1"
        selection={null}
        onClose={vi.fn()}
        onSelectRequest={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );
    expect(screen.queryByRole('dialog', { name: 'Evidence' })).not.toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();

    rerender(
      <EvidenceDrawer
        scanId="scan-1"
        selection={{ kind: 'request', requestId: 12 }}
        onClose={vi.fn()}
        onSelectRequest={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );
    expect(screen.getByRole('dialog', { name: 'Evidence' })).toBeInTheDocument();
    expect(screen.getByText('Request #12')).toBeInTheDocument();
    expect(await screen.findByText('Loading evidence…')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(requestUrl(fetchMock.mock.calls[0]?.[0] as RequestInfo)).toBe(
      '/api/scans/scan-1/export',
    );

    pending.resolve(jsonResponse(exportData));
    expect(await screen.findByText('Request fields')).toBeInTheDocument();
    expect(screen.queryByText('Loading evidence…')).not.toBeInTheDocument();
  });

  it('shows request fields, the causing page, and referencing graph edges', async () => {
    const onSelectEdge = vi.fn<(edgeId: number) => void>();
    const fetchMock = stubFetch();
    render(
      <EvidenceDrawer
        scanId="scan-1"
        selection={{ kind: 'request', requestId: 12 }}
        onClose={vi.fn()}
        onSelectRequest={vi.fn()}
        onSelectEdge={onSelectEdge}
      />,
    );

    const dialog = await screen.findByRole('dialog', { name: 'Evidence' });
    await waitFor(() => expect(within(dialog).getByText('Request fields')).toBeInTheDocument());

    expect(within(dialog).getByText('#12')).toBeInTheDocument();
    expect(within(dialog).getAllByText('200').length).toBeGreaterThanOrEqual(2);
    expect(within(dialog).getByText('GET')).toBeInTheDocument();
    expect(within(dialog).getByText('script')).toBeInTheDocument();
    expect(within(dialog).getByText('http://127.0.0.1:8001/static/app.js')).toBeInTheDocument();
    expect(within(dialog).getByText('15 ms')).toBeInTheDocument();
    expect(within(dialog).getByText('20 ms')).toBeInTheDocument();
    expect(within(dialog).getByText('800 B')).toBeInTheDocument();
    expect(within(dialog).getByText('Home — Fixture')).toBeInTheDocument();
    expect(within(dialog).getByText('Page ID')).toBeInTheDocument();
    expect(within(dialog).getByText('Page status')).toBeInTheDocument();
    expect(within(dialog).getByText('Page depth')).toBeInTheDocument();
    expect(within(dialog).getByText('http://127.0.0.1:8001/')).toBeInTheDocument();

    expect(
      within(dialog).getByText('Graph edges referencing this request (1)'),
    ).toBeInTheDocument();
    expect(within(dialog).getByText(/Page requested/)).toBeInTheDocument();
    expect(within(dialog).getByText(/PAGE_REQUESTED/)).toBeInTheDocument();
    expect(within(dialog).getByText(/Edge #11 · count ×3/)).toBeInTheDocument();

    fireEvent.click(
      within(dialog).getByRole('button', { name: 'View evidence for edge 11' }),
    );
    expect(onSelectEdge).toHaveBeenCalledWith(11);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('shows edge evidence with request evidence and navigates to the request', async () => {
    const onSelectRequest = vi.fn<(requestId: number) => void>();
    const fetchMock = stubFetch();
    render(
      <EvidenceDrawer
        scanId="scan-1"
        selection={{ kind: 'edge', edgeId: 11 }}
        onClose={vi.fn()}
        onSelectRequest={onSelectRequest}
        onSelectEdge={vi.fn()}
      />,
    );

    const dialog = await screen.findByRole('dialog', { name: 'Evidence' });
    await waitFor(() => expect(within(dialog).getByText('Edge evidence')).toBeInTheDocument());
    expect(within(dialog).getByText('Edge #11')).toBeInTheDocument();
    expect(within(dialog).getByText(/Page requested/)).toBeInTheDocument();
    expect(within(dialog).getByText(/×3/)).toBeInTheDocument();
    expect(
      within(dialog).getByText('Home — Fixture (Page, Node #1)'),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(
        'http://127.0.0.1:8001/static/app.js (Resource, Node #2)',
      ),
    ).toBeInTheDocument();
    expect(within(dialog).getByText('Evidence request')).toBeInTheDocument();
    expect(within(dialog).getByText('#12')).toBeInTheDocument();
    expect(within(dialog).queryByText('Evidence page')).not.toBeInTheDocument();

    fireEvent.click(within(dialog).getByRole('button', { name: 'View request evidence' }));
    expect(onSelectRequest).toHaveBeenCalledWith(12);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('shows page evidence for page-backed edges and handles missing references', async () => {
    const missingPageExport: ScanExportResponse = {
      ...exportData,
      pages: [],
      graph: {
        nodes: [pageNode],
        edges: [linkEdge],
      },
    };
    const fetchMock = stubFetch(() => jsonResponse(exportData));
    render(
      <EvidenceDrawer
        scanId="scan-1"
        selection={{ kind: 'edge', edgeId: 10 }}
        onClose={vi.fn()}
        onSelectRequest={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );
    const dialog = await screen.findByRole('dialog', { name: 'Evidence' });
    await waitFor(() => expect(within(dialog).getByText('Evidence page')).toBeInTheDocument());
    expect(within(dialog).getByText('Page ID')).toBeInTheDocument();
    expect(within(dialog).getByText('#1')).toBeInTheDocument();
    expect(within(dialog).getByText('Links discovered')).toBeInTheDocument();
    expect(within(dialog).queryByText('Evidence request')).not.toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);

    cleanup();
    stubFetch(() => jsonResponse(missingPageExport));
    render(
      <EvidenceDrawer
        scanId="scan-1"
        selection={{ kind: 'edge', edgeId: 10 }}
        onClose={vi.fn()}
        onSelectRequest={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );
    const secondDialog = await screen.findByRole('dialog', { name: 'Evidence' });
    expect(
      await within(secondDialog).findByText(
        'Page #1 was not found in this scan export.',
      ),
    ).toBeInTheDocument();
  });

  it('shows a not-found message for unknown edge and request selections', async () => {
    stubFetch();
    const { rerender } = render(
      <EvidenceDrawer
        scanId="scan-1"
        selection={{ kind: 'edge', edgeId: 999 }}
        onClose={vi.fn()}
        onSelectRequest={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );
    const dialog = await screen.findByRole('dialog', { name: 'Evidence' });
    expect(
      await within(dialog).findByText('No evidence was found for edge #999.'),
    ).toBeInTheDocument();

    rerender(
      <EvidenceDrawer
        scanId="scan-1"
        selection={{ kind: 'request', requestId: 999 }}
        onClose={vi.fn()}
        onSelectRequest={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );
    expect(
      await within(dialog).findByText('No evidence was found for request #999.'),
    ).toBeInTheDocument();
  });

  it('shows export errors as plain text and retries', async () => {
    let attempts = 0;
    const fetchMock = stubFetch(() => {
      attempts += 1;
      if (attempts === 1) {
        return jsonResponse(
          {
            error: {
              code: 'SCAN_NOT_FOUND',
              message: 'Scan <img src=x onerror="window.__xss = 1"> was not found.',
            },
          },
          404,
        );
      }
      return jsonResponse(exportData);
    });
    render(
      <EvidenceDrawer
        scanId="scan-1"
        selection={{ kind: 'request', requestId: 12 }}
        onClose={vi.fn()}
        onSelectRequest={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );

    const dialog = await screen.findByRole('dialog', { name: 'Evidence' });
    const alert = await within(dialog).findByRole('alert');
    expect(within(alert).getByText('Scan not found')).toBeInTheDocument();
    expect(
      within(alert).getByText('Scan <img src=x onerror="window.__xss = 1"> was not found.'),
    ).toBeInTheDocument();
    expect(alert.querySelector('img')).toBeNull();

    fireEvent.click(within(dialog).getByRole('button', { name: 'Retry evidence' }));
    expect(await within(dialog).findByText('Request fields')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
  });

  it('closes with the close button, Escape, and backdrop, and restores focus', async () => {
    stubFetch();
    const onClose = vi.fn();
    const trigger = document.createElement('button');
    trigger.textContent = 'Trigger';
    document.body.appendChild(trigger);
    trigger.focus();
    const { rerender } = render(
      <EvidenceDrawer
        scanId="scan-1"
        selection={{ kind: 'request', requestId: 12 }}
        onClose={onClose}
        onSelectRequest={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );
    const dialog = await screen.findByRole('dialog', { name: 'Evidence' });
    await within(dialog).findByText('Request fields');
    expect(screen.getByRole('button', { name: 'Close evidence drawer' })).toHaveFocus();

    fireEvent.click(screen.getByRole('button', { name: 'Close evidence drawer' }));
    expect(onClose).toHaveBeenCalledTimes(1);

    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(2);

    const backdrop = dialog.parentElement?.querySelector('[aria-hidden="true"]');
    expect(backdrop).not.toBeNull();
    fireEvent.click(backdrop as Element);
    expect(onClose).toHaveBeenCalledTimes(3);

    rerender(
      <EvidenceDrawer
        scanId="scan-1"
        selection={null}
        onClose={onClose}
        onSelectRequest={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );
    expect(screen.queryByRole('dialog', { name: 'Evidence' })).not.toBeInTheDocument();
    expect(trigger).toHaveFocus();
    trigger.remove();
  });

  it('shows technology evidence with rule details and request navigation', async () => {
    const onSelectRequest = vi.fn<(requestId: number) => void>();
    stubFetch();
    render(
      <EvidenceDrawer
        scanId="scan-1"
        selection={{ kind: 'technology', ruleId: 'tech-wordpress' }}
        onClose={vi.fn()}
        onSelectRequest={onSelectRequest}
        onSelectEdge={vi.fn()}
      />,
    );

    const dialog = await screen.findByRole('dialog', { name: 'Evidence' });
    await waitFor(() =>
      expect(within(dialog).getByText('Technology evidence')).toBeInTheDocument(),
    );
    expect(within(dialog).getByText('Technology rule tech-wordpress')).toBeInTheDocument();
    expect(within(dialog).getByText('Inferred')).toBeInTheDocument();
    expect(within(dialog).getByText('WordPress')).toBeInTheDocument();
    expect(within(dialog).getByText('tech-wordpress')).toBeInTheDocument();
    expect(within(dialog).getAllByText('1.0.0').length).toBeGreaterThanOrEqual(2);
    expect(within(dialog).getByText('High')).toBeInTheDocument();
    expect(within(dialog).getByText('2 of 2')).toBeInTheDocument();
    expect(within(dialog).getByText('Exact evidence (2)')).toBeInTheDocument();
    expect(within(dialog).getByText(/HTML marker · field meta_generator/)).toBeInTheDocument();
    expect(within(dialog).getByText('WordPress 6.4')).toBeInTheDocument();
    expect(within(dialog).getByText('^WordPress(?:\\s|$)')).toBeInTheDocument();
    expect(within(dialog).getByText('Page #1 · Home — Fixture')).toBeInTheDocument();
    expect(within(dialog).getByText('/wp-content/app.js')).toBeInTheDocument();
    expect(
      within(dialog).getByText(
        'Request #12 · GET http://127.0.0.1:8001/static/app.js',
      ),
    ).toBeInTheDocument();

    fireEvent.click(
      within(dialog).getByRole('button', { name: 'View evidence for request 12' }),
    );
    expect(onSelectRequest).toHaveBeenCalledWith(12);
  });

  it('shows category evidence with contacting pages, domains, and request navigation', async () => {
    const onSelectRequest = vi.fn<(requestId: number) => void>();
    stubFetch();
    render(
      <EvidenceDrawer
        scanId="scan-1"
        selection={{ kind: 'category', ruleId: 'category-analytics' }}
        onClose={vi.fn()}
        onSelectRequest={onSelectRequest}
        onSelectEdge={vi.fn()}
      />,
    );

    const dialog = await screen.findByRole('dialog', { name: 'Evidence' });
    await waitFor(() => expect(within(dialog).getByText('Category evidence')).toBeInTheDocument());
    expect(within(dialog).getByText('Category rule category-analytics')).toBeInTheDocument();
    expect(within(dialog).getByText('Inferred')).toBeInTheDocument();
    expect(within(dialog).getByText('Analytics')).toBeInTheDocument();
    expect(within(dialog).getByText('category-analytics')).toBeInTheDocument();
    expect(within(dialog).getByText('Medium')).toBeInTheDocument();
    expect(within(dialog).getByText('Observed contact with an analytics service.')).toBeInTheDocument();
    expect(within(dialog).getByText('Domain evidence (1)')).toBeInTheDocument();
    expect(
      within(dialog).getAllByText('www.google-analytics.com').length,
    ).toBeGreaterThanOrEqual(1);
    expect(within(dialog).getAllByText('google-analytics.com').length).toBeGreaterThanOrEqual(1);
    expect(within(dialog).getAllByText('Page #1 · Home — Fixture').length).toBeGreaterThanOrEqual(1);
    expect(
      within(dialog).getByText(
        'Request #12 · GET http://127.0.0.1:8001/static/app.js',
      ),
    ).toBeInTheDocument();

    fireEvent.click(
      within(dialog).getByRole('button', { name: 'View evidence for request 12' }),
    );
    expect(onSelectRequest).toHaveBeenCalledWith(12);
  });

  it('shows a not-found message for unknown technology and category rules', async () => {
    stubFetch();
    const { rerender } = render(
      <EvidenceDrawer
        scanId="scan-1"
        selection={{ kind: 'technology', ruleId: 'tech-does-not-exist' }}
        onClose={vi.fn()}
        onSelectRequest={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );
    const dialog = await screen.findByRole('dialog', { name: 'Evidence' });
    expect(
      await within(dialog).findByText(
        'No evidence was found for technology rule tech-does-not-exist.',
      ),
    ).toBeInTheDocument();

    rerender(
      <EvidenceDrawer
        scanId="scan-1"
        selection={{ kind: 'category', ruleId: 'category-does-not-exist' }}
        onClose={vi.fn()}
        onSelectRequest={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );
    expect(
      await within(dialog).findByText(
        'No evidence was found for category rule category-does-not-exist.',
      ),
    ).toBeInTheDocument();
  });

  it('renders untrusted intelligence evidence as plain text only', async () => {
    const maliciousName = '<img src=x onerror="window.__xss = 1">Tech';
    const maliciousCategory = '<script>window.__xss = 2</script>';
    const maliciousObserved = '<svg onload="window.__xss = 3">value';
    const maliciousPattern = '<iframe src="javascript:window.__xss=4">pattern';
    const maliciousDetection: TechnologyDetection = {
      ...technologyDetection,
      name: maliciousName,
      description: maliciousCategory,
      evidence_total: 1,
      evidence: [
        {
          kind: '<b>html_marker</b>',
          page_id: null,
          request_id: null,
          field: '<i>field</i>',
          observed_value: maliciousObserved,
          matched_pattern: maliciousPattern,
        },
      ],
    };
    const maliciousCategoryDetection: ThirdPartyCategory = {
      ...analyticsCategory,
      category: '<iframe>category</iframe>',
      description: maliciousCategory,
      domains: [
        {
          hostname: maliciousName,
          registrable_domain: maliciousCategory,
          matched_domain: maliciousObserved,
          page_ids: [1],
          request_ids: [12],
        },
      ],
    };
    const maliciousExport: ScanExportResponse = {
      ...exportData,
      intelligence: {
        ...exportData.intelligence,
        technologies: [maliciousDetection],
        categories: [maliciousCategoryDetection],
      },
    };
    stubFetch(() => jsonResponse(maliciousExport));
    const { container } = render(
      <EvidenceDrawer
        scanId="scan-1"
        selection={{ kind: 'technology', ruleId: 'tech-wordpress' }}
        onClose={vi.fn()}
        onSelectRequest={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );
    const dialog = await screen.findByRole('dialog', { name: 'Evidence' });
    await within(dialog).findByText('Technology evidence');
    expect(within(dialog).getAllByText(maliciousName).length).toBeGreaterThanOrEqual(1);
    expect(within(dialog).getByText(maliciousCategory)).toBeInTheDocument();
    expect(within(dialog).getByText(maliciousObserved)).toBeInTheDocument();
    expect(within(dialog).getByText(maliciousPattern)).toBeInTheDocument();
    expect(container.querySelector('a, img, script, svg, iframe')).toBeNull();
    expect(dialog.querySelector('[title]')).toBeNull();
    expect(document.querySelector('img, script, svg, iframe')).toBeNull();
  });

  it('renders untrusted request and edge values as plain text only', async () => {
    const maliciousTitle = '<img src=x onerror="window.__xss = 1">Title';
    const maliciousUrl = '<script>window.__xss = 2</script>';
    const maliciousLabel = '<svg onload="window.__xss = 3">node';
    const maliciousFailure = '<iframe src="javascript:window.__xss=4">failed';
    const maliciousRequest = makeRequest({
      id: 50,
      page_id: 3,
      url: maliciousUrl,
      resource_type: '<b>script</b>',
      status_code: null,
      failed: true,
      failure_text: maliciousFailure,
      page_url: maliciousUrl,
      page_title: maliciousTitle,
    });
    const maliciousPage = makePage({
      id: 3,
      url: maliciousUrl,
      title: maliciousTitle,
    });
    const maliciousNode = makeNode({
      id: 3,
      node_type: 'resource',
      stable_key: 'resource:x',
      label: maliciousLabel,
    });
    const maliciousEdge = makeEdge({
      id: 70,
      source_id: 3,
      target_id: 3,
      relation: 'PAGE_REQUESTED',
      request_id: 50,
    });
    const maliciousExport: ScanExportResponse = {
      ...exportData,
      pages: [maliciousPage],
      requests: [maliciousRequest],
      graph: { nodes: [maliciousNode], edges: [maliciousEdge] },
    };
    stubFetch(() => jsonResponse(maliciousExport));
    const { container } = render(
      <EvidenceDrawer
        scanId="scan-1"
        selection={{ kind: 'request', requestId: 50 }}
        onClose={vi.fn()}
        onSelectRequest={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );
    const dialog = await screen.findByRole('dialog', { name: 'Evidence' });
    await within(dialog).findByText('Request fields');
    expect(within(dialog).getAllByText(maliciousUrl).length).toBeGreaterThanOrEqual(1);
    expect(within(dialog).getAllByText(maliciousTitle).length).toBeGreaterThanOrEqual(1);
    expect(within(dialog).getByText(maliciousFailure)).toBeInTheDocument();
    expect(
      within(dialog).getByText(new RegExp(`${maliciousLabel} \\(Resource, Node #3\\)`)),
    ).toBeInTheDocument();
    expect(within(dialog).getByText('<b>script</b>')).toBeInTheDocument();
    expect(container.querySelector('a, img, script, svg, iframe')).toBeNull();
    expect(dialog.querySelector('[title]')).toBeNull();
    expect(document.querySelector('img, script, svg, iframe')).toBeNull();
  });
});
