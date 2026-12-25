import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { GraphEdge, GraphNode, ScanGraphResponse } from '../types/api';
import { GraphView } from './GraphView';

interface FakeElement {
  id: string;
  classes: Record<string, boolean>;
  data: (
    nameOrObject?: string | Record<string, unknown>,
    value?: unknown,
  ) => unknown;
  toggleClass: (name: string, flag?: boolean) => void;
  nonempty: () => boolean;
  remove: () => void;
}

interface FakeHandler {
  event: string;
  selector: string | undefined;
  handler: (event: unknown) => void;
}

interface FakeElementDefinition {
  data?: Record<string, unknown> & { id?: string };
  classes?: string;
}

interface FakeCore {
  options: unknown;
  elements: Map<string, FakeElement>;
  handlers: FakeHandler[];
  destroyed: boolean;
  layoutRuns: number;
  layoutOptions: unknown[];
  on: (event: string, selectorOrHandler: unknown, maybeHandler?: unknown) => void;
  batch: (callback: () => void) => void;
  getElementById: (id: string) => FakeElement;
  add: (additions: FakeElementDefinition | FakeElementDefinition[]) => FakeElement[];
  layout: (options: unknown) => { run: () => void };
  destroy: () => void;
  emitTapNode: (id: string) => void;
  emitTapEdge: (id: string) => void;
  emitTapBackground: () => void;
}

const { cytoscapeMock, cyInstances } = vi.hoisted(() => {
  const instances: FakeCore[] = [];

  const makeElement = (
    id: string,
    exists: () => boolean,
    onRemove: () => void,
    raw?: FakeElementDefinition,
  ): FakeElement => {
    const stored: Record<string, unknown> = { ...(raw?.data ?? {}) };
    const element: FakeElement = {
      id,
      classes: {},
      data(nameOrObject, value) {
        if (typeof nameOrObject === 'string') {
          if (value === undefined) {
            return stored[nameOrObject];
          }
          stored[nameOrObject] = value;
          return element;
        }
        if (typeof nameOrObject === 'object' && nameOrObject !== null) {
          Object.assign(stored, nameOrObject);
          return element;
        }
        return { ...stored };
      },
      toggleClass(name, flag) {
        if (flag === undefined) {
          element.classes[name] = !element.classes[name];
        } else {
          element.classes[name] = flag;
        }
      },
      nonempty() {
        return exists();
      },
      remove() {
        onRemove();
      },
    };
    if (raw?.classes !== undefined) {
      for (const name of raw.classes.split(/\s+/)) {
        if (name.length > 0) {
          element.classes[name] = true;
        }
      }
    }
    return element;
  };

  const mock = vi.fn((options: unknown) => {
    const elements = new Map<string, FakeElement>();
    const rawElements =
      (options as { elements?: FakeElementDefinition[] }).elements ?? [];
    for (const raw of rawElements) {
      const id = raw.data?.id;
      if (typeof id === 'string') {
        elements.set(
          id,
          makeElement(id, () => elements.has(id), () => elements.delete(id), raw),
        );
      }
    }

    const handlers: FakeHandler[] = [];
    const core: FakeCore = {
      options,
      elements,
      handlers,
      destroyed: false,
      layoutRuns: 0,
      layoutOptions: [],
      on(event, selectorOrHandler, maybeHandler) {
        if (typeof selectorOrHandler === 'function') {
          handlers.push({
            event,
            selector: undefined,
            handler: selectorOrHandler as (event: unknown) => void,
          });
        } else if (typeof maybeHandler === 'function') {
          handlers.push({
            event,
            selector: String(selectorOrHandler),
            handler: maybeHandler as (event: unknown) => void,
          });
        }
      },
      batch(callback) {
        callback();
      },
      getElementById(id) {
        const existing = elements.get(id);
        if (existing !== undefined) {
          return existing;
        }
        return makeElement(id, () => false, () => {});
      },
      add(additions) {
        const rawList = Array.isArray(additions) ? additions : [additions];
        const added: FakeElement[] = [];
        for (const raw of rawList) {
          const id = raw.data?.id;
          if (typeof id === 'string' && !elements.has(id)) {
            const element = makeElement(
              id,
              () => elements.has(id),
              () => elements.delete(id),
              raw,
            );
            elements.set(id, element);
            added.push(element);
          }
        }
        return added;
      },
      layout(layoutOptions) {
        const layout = {
          run() {
            core.layoutRuns += 1;
            core.layoutOptions.push(layoutOptions);
          },
        };
        return layout;
      },
      destroy() {
        core.destroyed = true;
      },
      emitTapNode(id) {
        const event = { target: { id: () => id } };
        for (const entry of handlers) {
          if (entry.event === 'tap' && (entry.selector === 'node' || entry.selector === undefined)) {
            entry.handler(event);
          }
        }
      },
      emitTapEdge(id) {
        const event = { target: { id: () => id } };
        for (const entry of handlers) {
          if (entry.event === 'tap' && (entry.selector === 'edge' || entry.selector === undefined)) {
            entry.handler(event);
          }
        }
      },
      emitTapBackground() {
        const event = { target: core };
        for (const entry of handlers) {
          if (entry.event === 'tap' && entry.selector === undefined) {
            entry.handler(event);
          }
        }
      },
    };
    instances.push(core);
    return core;
  });

  return { cytoscapeMock: mock, cyInstances: instances };
});

vi.mock('cytoscape', () => ({ default: cytoscapeMock }));

type FetchMock = ReturnType<typeof vi.fn<typeof fetch>>;

function makeNode(
  id: number,
  nodeType: GraphNode['node_type'],
  stableKey: string,
  label: string,
  metadata: GraphNode['metadata'],
): GraphNode {
  return {
    id,
    node_type: nodeType,
    stable_key: stableKey,
    label,
    metadata,
  };
}

function makeEdge(
  id: number,
  sourceId: number,
  targetId: number,
  relation: GraphEdge['relation'],
  metadata: GraphEdge['metadata'] = { count: 1 },
  evidence: Pick<GraphEdge, 'request_id' | 'evidence_page_id'> = {
    request_id: null,
    evidence_page_id: null,
  },
): GraphEdge {
  return {
    id,
    source_id: sourceId,
    target_id: targetId,
    relation,
    metadata,
    ...evidence,
  };
}

const homePage = makeNode(1, 'page', 'page:http://127.0.0.1:8001/', 'Home — Fixture', {
  url: 'http://127.0.0.1:8001/',
  norm_key: 'http://127.0.0.1:8001/',
  depth: 0,
  status: 'visited',
});

const aboutPage = makeNode(
  2,
  'page',
  'page:http://127.0.0.1:8001/about',
  'About — Fixture',
  {
    url: 'http://127.0.0.1:8001/about',
    norm_key: 'http://127.0.0.1:8001/about',
    depth: 1,
    status: 'visited',
  },
);

const firstPartyDomain = makeNode(3, 'domain', 'domain:127.0.0.1', '127.0.0.1', {
  hostnames: ['127.0.0.1'],
  is_first_party: true,
});

const thirdPartyDomain = makeNode(4, 'domain', 'domain:localhost', 'localhost', {
  hostnames: ['localhost'],
  is_first_party: false,
});

const appScript = makeNode(
  5,
  'resource',
  'resource:http://127.0.0.1:8001/static/app.js',
  'http://127.0.0.1:8001/static/app.js',
  {
    url: 'http://127.0.0.1:8001/static/app.js',
    norm_key: 'http://127.0.0.1:8001/static/app.js',
    resource_types: ['script'],
    hostname: '127.0.0.1',
    registrable_domain: '127.0.0.1',
    is_first_party: true,
  },
);

const logoImage = makeNode(
  6,
  'resource',
  'resource:http://127.0.0.1:8001/static/logo.png',
  'http://127.0.0.1:8001/static/logo.png',
  {
    url: 'http://127.0.0.1:8001/static/logo.png',
    norm_key: 'http://127.0.0.1:8001/static/logo.png',
    resource_types: ['image'],
    hostname: '127.0.0.1',
    registrable_domain: '127.0.0.1',
    is_first_party: true,
  },
);

const trackerScript = makeNode(
  7,
  'resource',
  'resource:http://localhost:8001/tracker.js',
  'http://localhost:8001/tracker.js',
  {
    url: 'http://localhost:8001/tracker.js',
    norm_key: 'http://localhost:8001/tracker.js',
    resource_types: ['script'],
    hostname: 'localhost',
    registrable_domain: 'localhost',
    is_first_party: false,
  },
);

const overviewNodes = [homePage, aboutPage, firstPartyDomain, thirdPartyDomain];

const overviewEdges: GraphEdge[] = [
  makeEdge(11, 1, 1, 'PAGE_LINKS_TO', { count: 1 }, { request_id: null, evidence_page_id: 1 }),
  makeEdge(12, 1, 2, 'PAGE_LINKS_TO', { count: 1 }, { request_id: null, evidence_page_id: 1 }),
  makeEdge(13, 2, 1, 'PAGE_LINKS_TO', { count: 1 }, { request_id: null, evidence_page_id: 2 }),
  makeEdge(14, 1, 3, 'DOMAIN_USED_BY_PAGE', { count: 7 }, { request_id: 101, evidence_page_id: null }),
  makeEdge(15, 1, 4, 'DOMAIN_USED_BY_PAGE', { count: 1 }, { request_id: 102, evidence_page_id: null }),
  makeEdge(16, 2, 3, 'DOMAIN_USED_BY_PAGE', { count: 4 }, { request_id: 103, evidence_page_id: null }),
];

const firstPartyResourceNodes = [appScript, logoImage];
const firstPartyResourceEdges: GraphEdge[] = [
  makeEdge(17, 1, 5, 'PAGE_REQUESTED', { count: 2 }, { request_id: 201, evidence_page_id: null }),
  makeEdge(18, 2, 5, 'PAGE_REQUESTED', { count: 1 }, { request_id: 202, evidence_page_id: null }),
  makeEdge(19, 1, 6, 'PAGE_REQUESTED', { count: 1 }, { request_id: 203, evidence_page_id: null }),
  makeEdge(20, 5, 3, 'RESOURCE_HOSTED_ON', { count: 3 }, { request_id: 204, evidence_page_id: null }),
  makeEdge(21, 6, 3, 'RESOURCE_HOSTED_ON', { count: 1 }, { request_id: 205, evidence_page_id: null }),
];

const thirdPartyResourceNodes = [trackerScript];
const thirdPartyResourceEdges: GraphEdge[] = [
  makeEdge(22, 1, 7, 'PAGE_REQUESTED', { count: 1 }, { request_id: 301, evidence_page_id: null }),
  makeEdge(23, 7, 4, 'RESOURCE_HOSTED_ON', { count: 1 }, { request_id: 302, evidence_page_id: null }),
];

function filterGraphByParty(
  nodes: GraphNode[],
  edges: GraphEdge[],
  firstParty: boolean,
): { nodes: GraphNode[]; edges: GraphEdge[] } {
  const filteredNodes = nodes.filter(
    (node) => node.node_type === 'page' || node.metadata.is_first_party === firstParty,
  );
  const nodeIds = new Set(filteredNodes.map((node) => node.id));
  return {
    nodes: filteredNodes,
    edges: edges.filter((edge) => nodeIds.has(edge.source_id) && nodeIds.has(edge.target_id)),
  };
}

function graphForUrl(url: string): ScanGraphResponse {
  const parsed = new URL(url, 'http://localhost');
  const view = parsed.searchParams.get('view') === 'expanded' ? 'expanded' : 'overview';
  const domain = parsed.searchParams.get('domain');
  const firstPartyParam = parsed.searchParams.get('first_party');
  const resourceType = parsed.searchParams.get('resource_type');

  if (view === 'expanded') {
    const chosenDomain = domain === 'localhost' ? 'localhost' : '127.0.0.1';
    let nodes =
      chosenDomain === 'localhost'
        ? [...overviewNodes, ...thirdPartyResourceNodes]
        : [...overviewNodes, ...firstPartyResourceNodes];
    let edges =
      chosenDomain === 'localhost'
        ? [...overviewEdges, ...thirdPartyResourceEdges]
        : [...overviewEdges, ...firstPartyResourceEdges];

    if (firstPartyParam === 'true' || firstPartyParam === 'false') {
      const filtered = filterGraphByParty(nodes, edges, firstPartyParam === 'true');
      nodes = filtered.nodes;
      edges = filtered.edges;
    }
    if (resourceType !== null) {
      nodes = nodes.filter(
        (node) =>
          node.node_type !== 'resource' ||
          (node.metadata.resource_types ?? []).includes(resourceType),
      );
      const nodeIds = new Set(nodes.map((node) => node.id));
      edges = edges.filter((edge) => nodeIds.has(edge.source_id) && nodeIds.has(edge.target_id));
    }

    return {
      scan_id: 'scan-1',
      status: 'completed',
      view: 'expanded',
      domain: chosenDomain,
      nodes,
      edges,
    };
  }

  let nodes = [...overviewNodes];
  let edges = [...overviewEdges];
  if (firstPartyParam === 'true' || firstPartyParam === 'false') {
    const filtered = filterGraphByParty(nodes, edges, firstPartyParam === 'true');
    nodes = filtered.nodes;
    edges = filtered.edges;
  }
  return {
    scan_id: 'scan-1',
    status: 'completed',
    view: 'overview',
    domain: null,
    nodes,
    edges,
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

function stubFetch(
  responder: (url: string) => Response | Promise<Response> = (url) =>
    jsonResponse(graphForUrl(url)),
): FetchMock {
  const fetchMock = vi.fn<typeof fetch>((input) => {
    try {
      return Promise.resolve(responder(requestUrl(input)));
    } catch (error) {
      return Promise.reject(error instanceof Error ? error : new Error(String(error)));
    }
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

function urls(fetchMock: FetchMock): string[] {
  return fetchMock.mock.calls.map(([input]) => requestUrl(input));
}

function latestCy(): FakeCore {
  const instance = cyInstances.at(-1);
  if (instance === undefined) {
    throw new Error('Expected a Cytoscape instance to be created');
  }
  return instance;
}

function countValue(container: HTMLElement, label: string): string | null {
  const term = within(container).getByText(label);
  return term.nextElementSibling?.textContent ?? null;
}

async function waitForGraph(
  fetchMock: FetchMock,
  callCount: number,
  summary: string,
): Promise<void> {
  await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(callCount));
  await waitFor(() =>
    expect(screen.queryByText('Loading graph…')).not.toBeInTheDocument(),
  );
  expect(await screen.findByText(summary)).toBeInTheDocument();
}

beforeEach(() => {
  cytoscapeMock.mockClear();
  cyInstances.length = 0;
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('GraphView', () => {
  it('waits for a terminal scan status and scan id before fetching the overview', async () => {
    const fetchMock = stubFetch();
    const { rerender } = render(<GraphView scanId={null} scanStatus={null} />);

    expect(screen.getByText('Run a scan to see its graph here.')).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();

    rerender(<GraphView scanId="scan-1" scanStatus="running" />);
    expect(
      screen.getByText(
        'Live graph updates as pages are observed. Waiting for the first page…',
      ),
    ).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();

    rerender(<GraphView scanId="scan-1" scanStatus="completed" />);
    await waitForGraph(fetchMock, 1, '4 nodes · 6 edges');
    expect(urls(fetchMock)).toEqual(['/api/scans/scan-1/graph?view=overview']);
    expect(screen.getByRole('region', { name: 'Graph' })).toBeInTheDocument();
  });

  it('grows the live overview graph incrementally and preserves Cytoscape identity', async () => {
    const fetchMock = stubFetch();
    const liveOne: ScanGraphResponse = {
      scan_id: 'scan-1',
      status: 'running',
      view: 'overview',
      domain: null,
      nodes: [homePage, firstPartyDomain],
      edges: [
        makeEdge(14, 1, 3, 'DOMAIN_USED_BY_PAGE', { count: 1 }, {
          request_id: 101,
          evidence_page_id: null,
        }),
      ],
    };
    const liveTwo: ScanGraphResponse = {
      scan_id: 'scan-1',
      status: 'running',
      view: 'overview',
      domain: null,
      nodes: overviewNodes,
      edges: overviewEdges,
    };
    const updatedHome: GraphNode = { ...homePage, label: 'Home — Updated' };
    const liveThree: ScanGraphResponse = {
      scan_id: 'scan-1',
      status: 'running',
      view: 'overview',
      domain: null,
      nodes: [updatedHome, ...overviewNodes.slice(1)],
      edges: overviewEdges.map((edge) =>
        edge.id === 14 ? { ...edge, metadata: { count: 9 } } : edge,
      ),
    };

    const { rerender } = render(
      <GraphView scanId="scan-1" scanStatus="running" liveGraph={liveOne} />,
    );
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.getByText('2 nodes · 1 edge')).toBeInTheDocument();
    expect(
      screen.getByText(
        'Live overview graph — updating as pages are observed. Filters and expanded domains are available after the scan finishes.',
      ),
    ).toBeInTheDocument();
    expect(screen.queryByLabelText('View')).not.toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'Interactive graph canvas' })).toBeInTheDocument();

    const cy = latestCy();
    expect(cyInstances).toHaveLength(1);
    expect(Array.from(cy.elements.keys())).toEqual(['1', '3', 'edge-14']);

    act(() => {
      cy.emitTapNode('3');
    });
    const details = screen.getByRole('complementary', { name: 'Selected node details' });
    expect(
      within(details).getByRole('heading', { name: '127.0.0.1' }),
    ).toBeInTheDocument();
    expect(within(details).queryByRole('button', { name: 'Expand domain' })).not.toBeInTheDocument();

    act(() => {
      cy.emitTapNode('1');
    });
    expect(within(details).getByRole('heading', { name: 'Home — Fixture' })).toBeInTheDocument();

    rerender(<GraphView scanId="scan-1" scanStatus="running" liveGraph={liveTwo} />);
    expect(screen.getByText('4 nodes · 6 edges')).toBeInTheDocument();
    expect(cyInstances).toHaveLength(1);
    expect(cy.destroyed).toBe(false);
    expect(cy.layoutRuns).toBe(1);
    expect(cy.elements.size).toBe(10);
    expect(cy.getElementById('1').classes['graph-selected']).toBe(true);
    expect(cy.getElementById('2').nonempty()).toBe(true);
    expect(cy.getElementById('edge-13').nonempty()).toBe(true);

    rerender(<GraphView scanId="scan-1" scanStatus="running" liveGraph={liveThree} />);
    expect(cyInstances).toHaveLength(1);
    expect(cy.layoutRuns).toBe(1);
    expect(cy.getElementById('1').data('label')).toBe('Home — Updated');
    expect(cy.getElementById('edge-14').data('count')).toBe(9);
    expect(
      within(details).getByRole('heading', { name: 'Home — Updated' }),
    ).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();

    rerender(
      <GraphView
        scanId="scan-1"
        scanStatus="completed"
        liveGraph={{ ...liveTwo, status: 'completed' }}
      />,
    );
    await waitForGraph(fetchMock, 1, '4 nodes · 6 edges');
    expect(urls(fetchMock)).toEqual(['/api/scans/scan-1/graph?view=overview']);
  });

  it('renders the configured graph elements, legend, node selection, and details', async () => {
    const fetchMock = stubFetch();
    render(<GraphView scanId="scan-1" scanStatus="completed" />);
    await waitForGraph(fetchMock, 1, '4 nodes · 6 edges');

    const cy = latestCy();
    const options = cy.options as {
      elements: Array<{ data: Record<string, unknown>; classes?: string }>;
      style: Array<{ selector: string; style: Record<string, unknown> }>;
      layout: { name: string };
    };
    expect(options.layout.name).toBe('grid');
    expect(options.elements).toHaveLength(10);
    expect(options.elements.find((element) => element.data.id === '4')?.classes).toBe(
      'graph-node-third-party',
    );

    const selectorStyle = (selector: string) =>
      options.style.find((rule) => rule.selector === selector)?.style;
    const pageColor = selectorStyle('node[nodeType = "page"]')?.['background-color'];
    const domainColor = selectorStyle('node[nodeType = "domain"]')?.['background-color'];
    const resourceColor = selectorStyle('node[nodeType = "resource"]')?.['background-color'];
    expect(new Set([pageColor, domainColor, resourceColor]).size).toBe(3);
    expect(selectorStyle('node.graph-node-third-party')?.['border-style']).toBe('dashed');
    expect(selectorStyle('node.graph-selected')?.['border-width']).toBe(5);
    expect(selectorStyle('edge.graph-edge-selected')?.['line-color']).toBe('#0f172a');

    expect(screen.getByRole('img', { name: 'Interactive graph canvas' })).toBeInTheDocument();
    expect(screen.getByRole('group', { name: 'Graph legend' })).toBeInTheDocument();

    const details = screen.getByRole('complementary', { name: 'Selected node details' });
    expect(
      within(details).getByText(
        'Select a node in the graph or a search result to see its counts and connected pages.',
      ),
    ).toBeInTheDocument();

    act(() => {
      cy.emitTapNode('1');
    });

    expect(within(details).getByRole('heading', { name: 'Home — Fixture' })).toBeInTheDocument();
    expect(within(details).getByText('Page')).toBeInTheDocument();
    expect(countValue(details, 'Linked pages')).toBe('1');
    expect(countValue(details, 'Domains used')).toBe('2');
    expect(countValue(details, 'Observed requests')).toBe('8');
    expect(within(details).getByText('This page links to it · 1 link')).toBeInTheDocument();
    expect(within(details).getByText('It links to this page · 1 link')).toBeInTheDocument();
    expect(within(details).getByText('Edges (5)')).toBeInTheDocument();
    expect(within(details).getByText('http://127.0.0.1:8001/')).toBeInTheDocument();
    expect(within(details).getByText('visited')).toBeInTheDocument();
    expect(details.querySelector('a, img, script')).toBeNull();
    expect(cy.getElementById('1').classes['graph-selected']).toBe(true);

    act(() => {
      cy.emitTapNode('3');
    });
    expect(cy.getElementById('1').classes['graph-selected']).toBe(false);
    expect(cy.getElementById('3').classes['graph-selected']).toBe(true);
    expect(within(details).getByRole('heading', { name: '127.0.0.1' })).toBeInTheDocument();
    expect(within(details).getByText('Domain · First-party')).toBeInTheDocument();
    expect(countValue(details, 'Connected pages')).toBe('2');
    expect(countValue(details, 'Observed requests')).toBe('11');
    expect(within(details).getByText('Home — Fixture')).toBeInTheDocument();
    expect(within(details).getByText('Page uses this domain · 7 requests')).toBeInTheDocument();
    expect(within(details).getByText('Page uses this domain · 4 requests')).toBeInTheDocument();

    act(() => {
      cy.emitTapBackground();
    });
    expect(cy.getElementById('3').classes['graph-selected']).toBe(false);
    expect(
      within(details).getByText(
        'Select a node in the graph or a search result to see its counts and connected pages.',
      ),
    ).toBeInTheDocument();
  });

  it('selects edges from the canvas and incident edge list', async () => {
    const fetchMock = stubFetch();
    const onSelectEdge = vi.fn<(edgeId: number) => void>();
    const { rerender } = render(
      <GraphView
        scanId="scan-1"
        scanStatus="completed"
        selectedEdgeId={12}
        onSelectEdge={onSelectEdge}
      />,
    );
    await waitForGraph(fetchMock, 1, '4 nodes · 6 edges');

    const cy = latestCy();
    expect(cy.getElementById('edge-12').classes['graph-edge-selected']).toBe(true);
    expect(cy.getElementById('edge-11').classes['graph-edge-selected']).toBe(false);

    act(() => {
      cy.emitTapEdge('edge-14');
    });
    expect(onSelectEdge).toHaveBeenLastCalledWith(14);

    rerender(
      <GraphView
        scanId="scan-1"
        scanStatus="completed"
        selectedEdgeId={14}
        onSelectEdge={onSelectEdge}
      />,
    );
    expect(cy.getElementById('edge-14').classes['graph-edge-selected']).toBe(true);
    expect(cy.getElementById('edge-12').classes['graph-edge-selected']).toBe(false);

    act(() => {
      cy.emitTapNode('1');
    });
    const details = screen.getByRole('complementary', { name: 'Selected node details' });
    fireEvent.click(within(details).getByRole('button', { name: 'View evidence for edge 14' }));
    expect(onSelectEdge).toHaveBeenLastCalledWith(14);
  });

  it('searches nodes, highlights matches, dims other nodes, and selects matches', async () => {
    const fetchMock = stubFetch();
    render(<GraphView scanId="scan-1" scanStatus="completed" />);
    await waitForGraph(fetchMock, 1, '4 nodes · 6 edges');

    const cy = latestCy();
    const search = screen.getByLabelText('Search nodes');

    fireEvent.change(search, { target: { value: 'about' } });
    expect(screen.getByText('1 matching node.')).toBeInTheDocument();
    expect(cy.getElementById('2').classes['graph-search-match']).toBe(true);
    expect(cy.getElementById('1').classes['graph-search-dimmed']).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: 'About — Fixture (Page)' }));
    const details = screen.getByRole('complementary', { name: 'Selected node details' });
    expect(within(details).getByRole('heading', { name: 'About — Fixture' })).toBeInTheDocument();
    expect(cy.getElementById('2').classes['graph-selected']).toBe(true);

    fireEvent.change(search, { target: { value: 'third-party domain' } });
    expect(screen.getByText('1 matching node.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'localhost (Domain)' })).toBeInTheDocument();
    expect(cy.getElementById('4').classes['graph-search-match']).toBe(true);
    expect(cy.getElementById('2').classes['graph-search-dimmed']).toBe(true);

    fireEvent.change(search, { target: { value: 'nothing-here' } });
    expect(screen.getByText('No nodes match “nothing-here”.')).toBeInTheDocument();
    expect(cy.getElementById('2').classes['graph-search-dimmed']).toBe(false);
    expect(cy.getElementById('2').classes['graph-search-match']).toBe(false);
  });

  it('filters by first-party and third-party and clears active filters', async () => {
    const fetchMock = stubFetch();
    render(<GraphView scanId="scan-1" scanStatus="completed" />);
    await waitForGraph(fetchMock, 1, '4 nodes · 6 edges');

    expect(screen.getByLabelText('Resource type')).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Clear filters' })).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Party'), { target: { value: 'third' } });
    await waitForGraph(fetchMock, 2, '3 nodes · 4 edges');
    expect(screen.getByLabelText('Party')).toHaveValue('third');
    expect(screen.getByRole('button', { name: 'Clear filters' })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Party'), { target: { value: 'first' } });
    await waitForGraph(fetchMock, 3, '3 nodes · 5 edges');
    expect(screen.getByLabelText('Party')).toHaveValue('first');

    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    await waitForGraph(fetchMock, 4, '4 nodes · 6 edges');
    expect(screen.getByLabelText('Party')).toHaveValue('all');
    expect(screen.queryByRole('button', { name: 'Clear filters' })).not.toBeInTheDocument();

    expect(urls(fetchMock)).toEqual([
      '/api/scans/scan-1/graph?view=overview',
      '/api/scans/scan-1/graph?view=overview&first_party=false',
      '/api/scans/scan-1/graph?view=overview&first_party=true',
      '/api/scans/scan-1/graph?view=overview',
    ]);
  });

  it('switches to expanded domain view and applies and resets resource type filters', async () => {
    const fetchMock = stubFetch();
    render(<GraphView scanId="scan-1" scanStatus="completed" />);
    await waitForGraph(fetchMock, 1, '4 nodes · 6 edges');

    const overviewCy = latestCy();
    expect(screen.getByLabelText('View')).toHaveValue('overview');
    expect(screen.getByLabelText('Domain')).toBeDisabled();

    fireEvent.change(screen.getByLabelText('View'), { target: { value: 'expanded' } });
    await waitForGraph(fetchMock, 2, '6 nodes · 11 edges');
    expect(overviewCy.destroyed).toBe(true);
    expect(screen.getByLabelText('View')).toHaveValue('expanded');
    expect(screen.getByLabelText('Domain')).toBeEnabled();
    expect(screen.getByLabelText('Domain')).toHaveValue('127.0.0.1');
    const resourceSelect = screen.getByLabelText('Resource type');
    expect(resourceSelect).toBeEnabled();
    expect(Array.from((resourceSelect as HTMLSelectElement).options).map((option) => option.value)).toEqual([
      '',
      'image',
      'script',
    ]);

    fireEvent.change(resourceSelect, { target: { value: 'image' } });
    await waitForGraph(fetchMock, 3, '5 nodes · 8 edges');
    expect(screen.getByLabelText('Resource type')).toHaveValue('image');
    expect(screen.getByRole('button', { name: 'Clear filters' })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Domain'), { target: { value: 'localhost' } });
    await waitForGraph(fetchMock, 4, '5 nodes · 8 edges');
    expect(screen.getByLabelText('Domain')).toHaveValue('localhost');
    expect(screen.getByLabelText('Resource type')).toHaveValue('');
    expect(
      Array.from((screen.getByLabelText('Resource type') as HTMLSelectElement).options).map(
        (option) => option.value,
      ),
    ).toEqual(['', 'script']);

    fireEvent.change(screen.getByLabelText('View'), { target: { value: 'overview' } });
    await waitForGraph(fetchMock, 5, '4 nodes · 6 edges');
    expect(screen.getByLabelText('View')).toHaveValue('overview');
    expect(screen.getByLabelText('Domain')).toBeDisabled();
    expect(screen.getByLabelText('Resource type')).toBeDisabled();

    expect(urls(fetchMock)).toEqual([
      '/api/scans/scan-1/graph?view=overview',
      '/api/scans/scan-1/graph?view=expanded&domain=127.0.0.1',
      '/api/scans/scan-1/graph?view=expanded&domain=127.0.0.1&resource_type=image',
      '/api/scans/scan-1/graph?view=expanded&domain=localhost',
      '/api/scans/scan-1/graph?view=overview',
    ]);
  });

  it('expands a selected domain node, shows connected resources, and resets resource type', async () => {
    const fetchMock = stubFetch();
    render(<GraphView scanId="scan-1" scanStatus="completed" />);
    await waitForGraph(fetchMock, 1, '4 nodes · 6 edges');

    act(() => {
      latestCy().emitTapNode('4');
    });
    const details = screen.getByRole('complementary', { name: 'Selected node details' });
    expect(within(details).getByRole('heading', { name: 'localhost' })).toBeInTheDocument();
    expect(within(details).getByText('Domain · Third-party')).toBeInTheDocument();
    expect(within(details).getByText('Page uses this domain · 1 request')).toBeInTheDocument();

    fireEvent.click(within(details).getByRole('button', { name: 'Expand domain' }));
    await waitForGraph(fetchMock, 2, '5 nodes · 8 edges');
    expect(screen.getByLabelText('View')).toHaveValue('expanded');
    expect(screen.getByLabelText('Domain')).toHaveValue('localhost');

    const expandedLet = (): HTMLElement =>
      screen.getByRole('complementary', { name: 'Selected node details' });

    const expandedCy = latestCy();
    act(() => {
      expandedCy.emitTapNode('7');
    });
    let expandedDetails = expandedLet();
    expect(
      within(expandedDetails).getByRole('heading', {
        name: 'http://localhost:8001/tracker.js',
      }),
    ).toBeInTheDocument();
    expect(within(expandedDetails).getByText('Resource · Third-party')).toBeInTheDocument();
    expect(countValue(expandedDetails, 'Requesting pages')).toBe('1');
    expect(countValue(expandedDetails, 'Observed requests')).toBe('1');
    expect(
      within(expandedDetails).getByText('Page requests this resource · 1 request'),
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Resource type'), { target: { value: 'script' } });
    await waitForGraph(fetchMock, 3, '5 nodes · 8 edges');
    expect(screen.getByLabelText('Resource type')).toHaveValue('script');

    expandedDetails = expandedLet();
    act(() => {
      expandedCy.emitTapNode('4');
    });
    fireEvent.click(within(expandedDetails).getByRole('button', { name: 'Expand domain' }));
    await waitForGraph(fetchMock, 4, '5 nodes · 8 edges');
    expect(screen.getByLabelText('Resource type')).toHaveValue('');

    expect(urls(fetchMock)).toEqual([
      '/api/scans/scan-1/graph?view=overview',
      '/api/scans/scan-1/graph?view=expanded&domain=localhost',
      '/api/scans/scan-1/graph?view=expanded&domain=localhost&resource_type=script',
      '/api/scans/scan-1/graph?view=expanded&domain=localhost',
    ]);
  });

  it('offers a blast-radius action for selected domain nodes', async () => {
    const fetchMock = stubFetch();
    const onShowBlastRadius = vi.fn();
    render(
      <GraphView
        scanId="scan-1"
        scanStatus="completed"
        onShowBlastRadius={onShowBlastRadius}
      />,
    );
    await waitForGraph(fetchMock, 1, '4 nodes · 6 edges');

    act(() => {
      latestCy().emitTapNode('4');
    });
    const details = screen.getByRole('complementary', { name: 'Selected node details' });
    fireEvent.click(within(details).getByRole('button', { name: 'Show blast radius' }));
    expect(onShowBlastRadius).toHaveBeenCalledWith('localhost');

    act(() => {
      latestCy().emitTapNode('1');
    });
    expect(
      within(screen.getByRole('complementary', { name: 'Selected node details' })).queryByRole(
        'button',
        { name: 'Show blast radius' },
      ),
    ).not.toBeInTheDocument();
  });

  it('shows an empty state for filtered graphs and clears filters', async () => {
    const fetchMock = stubFetch((url) => {
      const parsed = new URL(url, 'http://localhost');
      if (parsed.searchParams.get('first_party') === 'true') {
        return jsonResponse({
          scan_id: 'scan-1',
          status: 'completed',
          view: 'overview',
          domain: null,
          nodes: [],
          edges: [],
        });
      }
      return jsonResponse(graphForUrl(url));
    });
    render(<GraphView scanId="scan-1" scanStatus="completed" />);
    await waitForGraph(fetchMock, 1, '4 nodes · 6 edges');

    fireEvent.change(screen.getByLabelText('Party'), { target: { value: 'first' } });
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(
      await screen.findByText(
        'No nodes match the current filters. Clear filters to see the full graph.',
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole('img', { name: 'Interactive graph canvas' })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    await waitForGraph(fetchMock, 3, '4 nodes · 6 edges');
    expect(screen.getByLabelText('Party')).toHaveValue('all');
    expect(urls(fetchMock)).toEqual([
      '/api/scans/scan-1/graph?view=overview',
      '/api/scans/scan-1/graph?view=overview&first_party=true',
      '/api/scans/scan-1/graph?view=overview',
    ]);
  });

  it('shows graph API errors as plain text and recovers with Retry graph', async () => {
    let callCount = 0;
    const fetchMock = stubFetch((url) => {
      callCount += 1;
      if (callCount === 1) {
        return jsonResponse(
          {
            error: {
              code: 'UNKNOWN_DOMAIN',
              message: 'Domain <img src=x onerror="window.__xss = 1"> was not found.',
            },
          },
          400,
        );
      }
      return jsonResponse(graphForUrl(url));
    });
    render(<GraphView scanId="scan-1" scanStatus="completed" />);

    const alert = await screen.findByRole('alert');
    expect(within(alert).getByText('Unknown domain')).toBeInTheDocument();
    expect(
      within(alert).getByText('Domain <img src=x onerror="window.__xss = 1"> was not found.'),
    ).toBeInTheDocument();
    expect(within(alert).getByText('Code: UNKNOWN_DOMAIN')).toBeInTheDocument();
    expect(alert.querySelector('img')).toBeNull();
    expect(screen.queryByText('4 nodes · 6 edges')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Retry graph' }));
    await waitForGraph(fetchMock, 2, '4 nodes · 6 edges');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(urls(fetchMock)).toEqual([
      '/api/scans/scan-1/graph?view=overview',
      '/api/scans/scan-1/graph?view=overview',
    ]);
  });

  it('renders untrusted labels, URLs, and search text as plain text only', async () => {
    const maliciousLabel = '<img src=x onerror="window.__xss = 1">Home';
    const maliciousUrl = '<script>window.__xss = 2</script>';
    const graph: ScanGraphResponse = {
      scan_id: 'scan-1',
      status: 'completed',
      view: 'overview',
      domain: null,
      nodes: [
        makeNode(1, 'page', 'page:http://127.0.0.1:8001/', maliciousLabel, {
          url: maliciousUrl,
          depth: 0,
          status: 'visited',
        }),
      ],
      edges: [],
    };
    const fetchMock = stubFetch(() => jsonResponse(graph));
    const { container } = render(<GraphView scanId="scan-1" scanStatus="completed" />);
    await waitForGraph(fetchMock, 1, '1 node · 0 edges');

    expect(latestCy().options).toMatchObject({
      elements: [
        {
          data: {
            id: '1',
            label: maliciousLabel,
          },
        },
      ],
    });

    fireEvent.change(screen.getByLabelText('Search nodes'), { target: { value: 'Home' } });
    expect(screen.getByRole('button', { name: `${maliciousLabel} (Page)` })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Search nodes'), {
      target: { value: '<svg onload="window.__xss = 3">' },
    });
    expect(
      screen.getByText('No nodes match “<svg onload="window.__xss = 3">”.'),
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Search nodes'), { target: { value: 'Home' } });
    fireEvent.click(screen.getByRole('button', { name: `${maliciousLabel} (Page)` }));
    const details = screen.getByRole('complementary', { name: 'Selected node details' });
    expect(within(details).getByRole('heading', { name: maliciousLabel })).toBeInTheDocument();
    expect(within(details).getByText(maliciousUrl)).toBeInTheDocument();
    expect(container.querySelector('img, script, svg, a')).toBeNull();
    expect(document.querySelector('img, script, svg')).toBeNull();
  });

  it('destroys the Cytoscape instance when unmounted', async () => {
    const fetchMock = stubFetch();
    const { unmount } = render(<GraphView scanId="scan-1" scanStatus="completed" />);
    await waitForGraph(fetchMock, 1, '4 nodes · 6 edges');

    const cy = latestCy();
    unmount();
    expect(cy.destroyed).toBe(true);
  });
});
