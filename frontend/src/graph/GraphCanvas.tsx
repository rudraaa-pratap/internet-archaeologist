import { useEffect, useRef } from 'react';
import cytoscape from 'cytoscape';
import type { ScanGraphResponse } from '../types/api';
import { toCytoscapeElements, type GraphElementDefinition } from './graphModel';

const GRAPH_STYLES: cytoscape.StylesheetJson = [
  {
    selector: 'node',
    style: {
      'background-color': '#78716c',
      'border-color': '#fffdf8',
      'border-width': 2,
      'label': 'data(label)',
      'color': '#1f1a15',
      'font-family': 'SF Mono, Menlo, Consolas, monospace',
      'font-size': 9,
      'text-valign': 'bottom',
      'text-halign': 'center',
      'text-margin-y': 6,
      'text-wrap': 'wrap',
      'text-max-width': '130px',
      'text-background-color': '#fffdf8',
      'text-background-opacity': 0.92,
      'text-background-padding': '2px',
      'width': 34,
      'height': 34,
      'overlay-opacity': 0,
    },
  },
  {
    selector: 'node[nodeType = "page"]',
    style: {
      'background-color': '#0f5f5c',
      'shape': 'round-rectangle',
    },
  },
  {
    selector: 'node[nodeType = "domain"]',
    style: {
      'background-color': '#b45309',
      'shape': 'diamond',
    },
  },
  {
    selector: 'node[nodeType = "resource"]',
    style: {
      'background-color': '#6d28d9',
      'shape': 'round-rectangle',
    },
  },
  {
    selector: 'node.graph-node-third-party',
    style: {
      'border-color': '#b91c1c',
      'border-style': 'dashed',
    },
  },
  {
    selector: 'node.graph-search-match',
    style: {
      'border-color': '#d97706',
      'border-style': 'solid',
      'border-width': 4,
    },
  },
  {
    selector: 'node.graph-selected',
    style: {
      'border-color': '#0f172a',
      'border-style': 'solid',
      'border-width': 5,
    },
  },
  {
    selector: 'node.graph-search-dimmed',
    style: {
      'opacity': 0.22,
    },
  },
  {
    selector: 'edge',
    style: {
      'width': 'mapData(count, 1, 7, 1, 4)',
      'line-color': '#a8a29e',
      'target-arrow-color': '#a8a29e',
      'target-arrow-shape': 'triangle',
      'curve-style': 'bezier',
      'arrow-scale': 0.8,
      'opacity': 0.7,
      'overlay-opacity': 0,
    },
  },
  {
    selector: 'edge[relation = "PAGE_LINKS_TO"]',
    style: {
      'line-color': '#0f766e',
      'target-arrow-color': '#0f766e',
    },
  },
  {
    selector: 'edge[relation = "DOMAIN_USED_BY_PAGE"]',
    style: {
      'line-color': '#b45309',
      'target-arrow-color': '#b45309',
    },
  },
  {
    selector: 'edge[relation = "PAGE_REQUESTED"]',
    style: {
      'line-color': '#7c3aed',
      'target-arrow-color': '#7c3aed',
    },
  },
  {
    selector: 'edge[relation = "RESOURCE_HOSTED_ON"]',
    style: {
      'line-color': '#a8a29e',
      'target-arrow-color': '#a8a29e',
    },
  },
  {
    selector: 'edge.graph-edge-selected',
    style: {
      'width': 4,
      'line-color': '#0f172a',
      'target-arrow-color': '#0f172a',
      'opacity': 1,
      'z-index': 10,
    },
  },
];

const GRAPH_LAYOUT: cytoscape.GridLayoutOptions = {
  name: 'grid',
  fit: true,
  padding: 24,
  avoidOverlap: true,
  avoidOverlapPadding: 18,
  condense: false,
  cols: 4,
  nodeDimensionsIncludeLabels: true,
};

function readCytoscapeId(target: unknown): string | null {
  if (typeof target !== 'object' || target === null || !('id' in target)) {
    return null;
  }
  const idFunction: unknown = (target as { id?: unknown }).id;
  if (typeof idFunction !== 'function') {
    return null;
  }
  const raw: unknown = Reflect.apply(idFunction, target, []);
  return typeof raw === 'string' ? raw : null;
}

function readCytoscapeNodeId(target: unknown): number | null {
  const raw = readCytoscapeId(target);
  if (raw === null) {
    return null;
  }
  const parsed = Number(raw);
  return Number.isInteger(parsed) ? parsed : null;
}

function readCytoscapeEdgeId(target: unknown): number | null {
  const raw = readCytoscapeId(target);
  if (raw === null) {
    return null;
  }
  const match = /^edge-(\d+)$/.exec(raw);
  if (match === null) {
    return null;
  }
  const parsed = Number(match[1]);
  return Number.isInteger(parsed) ? parsed : null;
}

interface GraphCanvasProps {
  graph: ScanGraphResponse;
  selectedNodeId: number | null;
  selectedEdgeId: number | null;
  searchMatchIds: Set<number> | null;
  onSelectNode: (nodeId: number | null) => void;
  onSelectEdge: (edgeId: number) => void;
}

export function GraphCanvas({
  graph,
  selectedNodeId,
  selectedEdgeId,
  searchMatchIds,
  onSelectNode,
  onSelectEdge,
}: GraphCanvasProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<cytoscape.Core | null>(null);
  const previousElementIdsRef = useRef<Set<string>>(new Set());
  const initialGraphRef = useRef(graph);
  const onSelectRef = useRef(onSelectNode);
  const onSelectEdgeRef = useRef(onSelectEdge);

  useEffect(() => {
    onSelectRef.current = onSelectNode;
  }, [onSelectNode]);

  useEffect(() => {
    onSelectEdgeRef.current = onSelectEdge;
  }, [onSelectEdge]);

  useEffect(() => {
    const container = containerRef.current;
    if (container === null) {
      return;
    }

    const initialElements = toCytoscapeElements(initialGraphRef.current);
    const cy = cytoscape({
      container,
      elements: initialElements as cytoscape.ElementDefinition[],
      style: GRAPH_STYLES,
      layout: GRAPH_LAYOUT,
      minZoom: 0.2,
      maxZoom: 4,
    });

    cy.on('tap', 'node', (event: cytoscape.EventObject) => {
      const nodeId = readCytoscapeNodeId(event.target);
      if (nodeId !== null) {
        onSelectRef.current(nodeId);
      }
    });
    cy.on('tap', 'edge', (event: cytoscape.EventObject) => {
      const edgeId = readCytoscapeEdgeId(event.target);
      if (edgeId !== null) {
        onSelectEdgeRef.current(edgeId);
      }
    });
    cy.on('tap', (event: cytoscape.EventObject) => {
      if (event.target === cy) {
        onSelectRef.current(null);
      }
    });

    previousElementIdsRef.current = new Set(
      initialElements.map((element) => element.data.id),
    );
    cyRef.current = cy;

    return () => {
      cy.destroy();
      cyRef.current = null;
      previousElementIdsRef.current = new Set();
    };
  }, []);

  useEffect(() => {
    const cy = cyRef.current;
    if (cy === null) {
      return;
    }

    const elements = toCytoscapeElements(graph);
    const desiredIds = new Set(elements.map((element) => element.data.id));
    const previousIds = previousElementIdsRef.current;
    const toAdd: GraphElementDefinition[] = [];

    for (const element of elements) {
      const id = element.data.id;
      if (previousIds.has(id)) {
        const existing = cy.getElementById(id);
        if (existing.nonempty()) {
          existing.data(element.data as unknown as Record<string, unknown>);
          existing.toggleClass(
            'graph-node-third-party',
            element.classes === 'graph-node-third-party',
          );
          continue;
        }
      }
      toAdd.push(element);
    }

    for (const id of previousIds) {
      if (!desiredIds.has(id)) {
        const existing = cy.getElementById(id);
        if (existing.nonempty()) {
          existing.remove();
        }
      }
    }

    if (toAdd.length > 0) {
      cy.batch(() => {
        cy.add(toAdd as cytoscape.ElementDefinition[]);
      });
      cy.layout(GRAPH_LAYOUT).run();
    }

    previousElementIdsRef.current = desiredIds;
  }, [graph]);

  useEffect(() => {
    const cy = cyRef.current;
    if (cy === null) {
      return;
    }
    const hasMatches = searchMatchIds !== null && searchMatchIds.size > 0;
    cy.batch(() => {
      for (const node of graph.nodes) {
        const element = cy.getElementById(String(node.id));
        if (element.nonempty()) {
          const isSelected = selectedNodeId === node.id;
          const isMatch = searchMatchIds !== null && searchMatchIds.has(node.id);
          element.toggleClass('graph-selected', isSelected);
          element.toggleClass('graph-search-match', isMatch);
          element.toggleClass('graph-search-dimmed', hasMatches && !isMatch);
        }
      }
      for (const edge of graph.edges) {
        const element = cy.getElementById(`edge-${edge.id}`);
        if (element.nonempty()) {
          element.toggleClass('graph-edge-selected', selectedEdgeId === edge.id);
        }
      }
    });
  }, [graph, selectedNodeId, selectedEdgeId, searchMatchIds]);

  return (
    <div
      ref={containerRef}
      role="img"
      aria-label="Interactive graph canvas"
      className="graph-canvas-shell h-[520px] w-full"
    />
  );
}
