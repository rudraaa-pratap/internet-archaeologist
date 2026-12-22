import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type {
  ApiPatternCluster,
  ScanIntelligenceResponse,
  TechnologyDetection,
  ThirdPartyCategory,
  UnclassifiedThirdPartyDomain,
} from '../types/api';
import { IntelligencePanel } from './IntelligencePanel';

const technology: TechnologyDetection = {
  rule_id: 'tech-wordpress',
  rule_version: '1.0.0',
  name: 'WordPress',
  category: 'cms',
  description: 'Content management system.',
  confidence: 'high',
  interpretation: 'inferred',
  evidence_total: 3,
  evidence: [
    {
      kind: 'html_marker',
      page_id: 1,
      request_id: null,
      field: 'meta_generator',
      observed_value: 'WordPress 6.4',
      matched_pattern: '^WordPress',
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

const apiCluster: ApiPatternCluster = {
  host: 'api.mystery.example',
  path_pattern: '/api/users/{id}',
  interpretation: 'inferred',
  request_count: 3,
  request_ids: [6, 7, 8],
  methods: ['GET', 'POST'],
  page_ids: [1, 2],
  status_counts: [
    { status_code: 200, count: 1 },
    { status_code: 404, count: 1 },
    { status_code: 500, count: 1 },
  ],
  content_types: ['application/json'],
  sample_urls: [
    'https://api.mystery.example/api/users/123?token=[REDACTED]&lang=en',
    'https://api.mystery.example/api/users/456?lang=fr',
  ],
  unique_url_count: 4,
  duration_ms_count: 2,
  duration_ms_total: 30,
  duration_ms_min: 10,
  duration_ms_max: 20,
};

const category: ThirdPartyCategory = {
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
      page_ids: [1, 2],
      request_ids: [6, 7],
    },
  ],
  page_ids: [1, 2],
  request_count: 2,
};

const unclassified: UnclassifiedThirdPartyDomain = {
  hostname: 'api.mystery.example',
  registrable_domain: 'mystery.example',
  page_ids: [1, 2],
  request_ids: [6, 7, 8],
  interpretation: 'unknown',
  note: 'No category rule matched this observed third-party domain.',
};

function makeIntelligence(
  overrides: Partial<ScanIntelligenceResponse> = {},
): ScanIntelligenceResponse {
  return {
    scan_id: 'scan-1',
    status: 'completed',
    technology_catalog_versions: ['1.0.0'],
    category_catalog_version: '1.0.0',
    technologies: [technology],
    api_patterns: [apiCluster],
    categories: [category],
    unclassified: [unclassified],
    ...overrides,
  };
}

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

function stubFetch(responder: () => Response | Promise<Response>): FetchMock {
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

describe('IntelligencePanel', () => {
  it('fetches only for terminal scans and shows loading then results', async () => {
    const pending = deferred<Response>();
    const fetchMock = stubFetch(() => pending.promise);
    const onSelectTechnology = vi.fn();
    const onSelectCategory = vi.fn();
    const { rerender } = render(
      <IntelligencePanel
        scanId={null}
        scanStatus={null}
        onSelectTechnology={onSelectTechnology}
        onSelectCategory={onSelectCategory}
      />,
    );
    expect(fetchMock).not.toHaveBeenCalled();
    expect(
      screen.getByText(
        'Run a scan to see inferred technologies, API patterns, and third-party categories here.',
      ),
    ).toBeInTheDocument();

    rerender(
      <IntelligencePanel
        scanId="scan-1"
        scanStatus="running"
        onSelectTechnology={onSelectTechnology}
        onSelectCategory={onSelectCategory}
      />,
    );
    expect(fetchMock).not.toHaveBeenCalled();
    expect(
      screen.getByText(/Intelligence results appear when the scan finishes/),
    ).toBeInTheDocument();

    rerender(
      <IntelligencePanel
        scanId="scan-1"
        scanStatus="completed"
        onSelectTechnology={onSelectTechnology}
        onSelectCategory={onSelectCategory}
      />,
    );
    expect(await screen.findByText('Loading intelligence…')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(requestUrl(fetchMock.mock.calls[0]?.[0] as RequestInfo)).toBe(
      '/api/scans/scan-1/intelligence',
    );

    await act(async () => {
      pending.resolve(jsonResponse(makeIntelligence()));
      await pending.promise;
    });
    await waitFor(() =>
      expect(screen.queryByText('Loading intelligence…')).not.toBeInTheDocument(),
    );
    const region = screen.getByRole('region', { name: 'Intelligence' });
    expect(within(region).getByText('Technologies (1)')).toBeInTheDocument();
    expect(within(region).getByRole('button', { name: /WordPress/ })).toBeInTheDocument();
  });

  it('renders inferred and unknown labels, clusters, categories, and page contact info', async () => {
    stubFetch(() => jsonResponse(makeIntelligence()));
    const onSelectTechnology = vi.fn<(ruleId: string) => void>();
    const onSelectCategory = vi.fn<(ruleId: string) => void>();
    const { rerender } = render(
      <IntelligencePanel
        scanId="scan-1"
        scanStatus="completed"
        onSelectTechnology={onSelectTechnology}
        onSelectCategory={onSelectCategory}
      />,
    );

    const region = screen.getByRole('region', { name: 'Intelligence' });
    await waitFor(() =>
      expect(within(region).getByText('Technologies (1)')).toBeInTheDocument(),
    );
    expect(within(region).getAllByText('Inferred').length).toBeGreaterThanOrEqual(3);
    expect(within(region).getByText('Unknown')).toBeInTheDocument();
    expect(
      within(region).getByText('Technology catalogs: 1.0.0 · Category catalog: 1.0.0'),
    ).toBeInTheDocument();

    const techButton = within(region).getByRole('button', { name: /WordPress/ });
    expect(techButton).toHaveTextContent('cms · confidence High');
    expect(techButton).toHaveTextContent('evidence ×3');
    expect(techButton).toHaveTextContent('Rule tech-wordpress v1.0.0');
    fireEvent.click(techButton);
    expect(onSelectTechnology).toHaveBeenCalledWith('tech-wordpress');

    expect(within(region).getByText('API patterns (1)')).toBeInTheDocument();
    expect(within(region).getByText('api.mystery.example/api/users/{id}')).toBeInTheDocument();
    expect(within(region).getByText(/200 ×1, 404 ×1, 500 ×1/)).toBeInTheDocument();
    expect(within(region).getByText('GET, POST')).toBeInTheDocument();
    expect(within(region).getByText('application/json')).toBeInTheDocument();
    expect(within(region).getByText('Page #1, Page #2')).toBeInTheDocument();
    expect(within(region).getByText('Observed URLs (showing 2 of 4 unique)')).toBeInTheDocument();
    expect(
      within(region).getByText(
        'https://api.mystery.example/api/users/123?token=[REDACTED]&lang=en',
      ),
    ).toBeInTheDocument();
    expect(
      within(region).getByText('https://api.mystery.example/api/users/456?lang=fr'),
    ).toBeInTheDocument();

    expect(within(region).getByText('Third-party categories (1)')).toBeInTheDocument();
    const categoryButton = within(region).getByRole('button', { name: /Analytics/ });
    expect(categoryButton).toHaveTextContent('Observed contact with an analytics service.');
    expect(categoryButton).toHaveTextContent('Contacted by: Page #1, Page #2');
    expect(categoryButton).toHaveTextContent('www.google-analytics.com');
    expect(categoryButton).toHaveTextContent('Rule category-analytics v1.0.0');
    fireEvent.click(categoryButton);
    expect(onSelectCategory).toHaveBeenCalledWith('category-analytics');

    expect(
      within(region).getByText('Unclassified third-party domains (1)'),
    ).toBeInTheDocument();
    expect(within(region).getAllByText('api.mystery.example').length).toBeGreaterThanOrEqual(1);
    expect(
      within(region).getByText('Registrable domain: mystery.example'),
    ).toBeInTheDocument();
    expect(
      within(region).getByText(/Contacted by: Page #1, Page #2 · Requests: #6, #7, #8/),
    ).toBeInTheDocument();
    expect(
      within(region).getByText('No category rule matched this observed third-party domain.'),
    ).toBeInTheDocument();

    rerender(
      <IntelligencePanel
        scanId="scan-1"
        scanStatus="completed"
        selectedSelection={{ kind: 'technology', ruleId: 'tech-wordpress' }}
        onSelectTechnology={onSelectTechnology}
        onSelectCategory={onSelectCategory}
      />,
    );
    expect(within(region).getByRole('button', { name: /WordPress/ })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
  });

  it('shows empty-state messages for every intelligence section', async () => {
    stubFetch(() =>
      jsonResponse(
        makeIntelligence({
          technology_catalog_versions: [],
          technologies: [],
          api_patterns: [],
          categories: [],
          unclassified: [],
        }),
      ),
    );
    render(
      <IntelligencePanel
        scanId="scan-1"
        scanStatus="completed"
        onSelectTechnology={vi.fn()}
        onSelectCategory={vi.fn()}
      />,
    );
    const region = screen.getByRole('region', { name: 'Intelligence' });
    await waitFor(() =>
      expect(within(region).getByText('Technologies (0)')).toBeInTheDocument(),
    );
    expect(
      within(region).getByText('No technology matches were inferred from the retained observations.'),
    ).toBeInTheDocument();
    expect(within(region).getByText('No XHR or fetch request clusters were observed.')).toBeInTheDocument();
    expect(
      within(region).getByText(
        'No curated third-party categories matched observed third-party domains.',
      ),
    ).toBeInTheDocument();
    expect(
      within(region).getByText('No unclassified third-party domains were observed.'),
    ).toBeInTheDocument();
    expect(within(region).getByText(/Technology catalogs: none matched/)).toBeInTheDocument();
  });

  it('shows an error and retries', async () => {
    let attempts = 0;
    const fetchMock = stubFetch(() => {
      attempts += 1;
      if (attempts === 1) {
        return jsonResponse(
          {
            error: {
              code: 'SCAN_NOT_FOUND',
              message: 'Scan <img src=x onerror="window.__xss = 1"> not found.',
            },
          },
          404,
        );
      }
      return jsonResponse(makeIntelligence());
    });
    render(
      <IntelligencePanel
        scanId="scan-1"
        scanStatus="completed"
        onSelectTechnology={vi.fn()}
        onSelectCategory={vi.fn()}
      />,
    );
    const region = screen.getByRole('region', { name: 'Intelligence' });
    const alert = await within(region).findByRole('alert');
    expect(within(alert).getByText('Scan not found')).toBeInTheDocument();
    expect(alert.querySelector('img')).toBeNull();

    fireEvent.click(within(region).getByRole('button', { name: 'Retry intelligence' }));
    expect(await within(region).findByText('Technologies (1)')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(within(region).queryByRole('alert')).not.toBeInTheDocument();
  });

  it('aborts an in-flight request on unmount', async () => {
    const pending = deferred<Response>();
    let capturedSignal: AbortSignal | undefined;
    const fetchMock = vi.fn<typeof fetch>((input, init) => {
      void input;
      capturedSignal = init?.signal ?? undefined;
      return pending.promise;
    });
    vi.stubGlobal('fetch', fetchMock);
    const { unmount } = render(
      <IntelligencePanel
        scanId="scan-1"
        scanStatus="completed"
        onSelectTechnology={vi.fn()}
        onSelectCategory={vi.fn()}
      />,
    );
    await screen.findByText('Loading intelligence…');
    expect(capturedSignal?.aborted).toBe(false);
    unmount();
    expect(capturedSignal?.aborted).toBe(true);
  });

  it('renders untrusted intelligence values as plain text only', async () => {
    const maliciousName = '<img src=x onerror="window.__xss = 1">Tech';
    const maliciousCategory = '<script>window.__xss = 2</script>';
    const maliciousUrl = '<svg onload="window.__xss = 3">url';
    const maliciousNote = '<iframe src="javascript:window.__xss=4">note';
    const maliciousHost = '<b>api.mystery.example</b>';
    const maliciousIntelligence = makeIntelligence({
      technologies: [
        {
          ...technology,
          name: maliciousName,
          description: maliciousCategory,
          evidence_total: 1,
        },
      ],
      api_patterns: [{ ...apiCluster, sample_urls: [maliciousUrl] }],
      categories: [
        {
          ...category,
          description: maliciousCategory,
          domains: [{ ...category.domains[0]!, hostname: maliciousHost }],
        },
      ],
      unclassified: [
        {
          ...unclassified,
          hostname: maliciousHost,
          note: maliciousNote,
        },
      ],
    });
    stubFetch(() => jsonResponse(maliciousIntelligence));
    const { container } = render(
      <IntelligencePanel
        scanId="scan-1"
        scanStatus="completed"
        onSelectTechnology={vi.fn()}
        onSelectCategory={vi.fn()}
      />,
    );
    const region = screen.getByRole('region', { name: 'Intelligence' });
    await waitFor(() =>
      expect(within(region).getByText('Technologies (1)')).toBeInTheDocument(),
    );
    expect(within(region).getAllByText(maliciousName).length).toBeGreaterThanOrEqual(1);
    expect(within(region).getAllByText(maliciousCategory).length).toBeGreaterThanOrEqual(1);
    expect(within(region).getByText(maliciousUrl)).toBeInTheDocument();
    expect(within(region).getByText(maliciousNote)).toBeInTheDocument();
    expect(within(region).getAllByText(maliciousHost).length).toBeGreaterThanOrEqual(1);
    expect(container.querySelector('a, img, script, svg, iframe, b')).toBeNull();
    expect(region.querySelector('[title]')).toBeNull();
    expect(document.querySelector('img, script, svg, iframe')).toBeNull();
  });
});
