import { useEffect, useRef, useState } from 'react';
import cytoscape, { type Core, type Position } from 'cytoscape';
import { placeGroupedOverview } from './groupedOverview';
import type { GraphElement, GraphView, LayoutMode } from './graphModel';

function placeClusterNeighbors(cy: Core, added: string[], center: Position) {
  const addedIds = new Set(added);
  // Read bounds after Cytoscape applies the added nodes' styles, before batching position writes.
  const boxOptions = { includeLabels: true, includeOverlays: false };
  const clearance = 8;
  const occupied = cy.nodes().filter((node) => !node.isParent() && !addedIds.has(node.id()))
    .map((node) => node.boundingBox(boxOptions));
  const positions = new Map<string, Position>();
  let ring = 1;
  let slot = 0;
  for (const id of added) {
    const node = cy.getElementById(id);
    if (node.isParent()) continue;
    const original = node.position();
    const bounds = node.boundingBox(boxOptions);
    while (true) {
      const slots = 6 * ring;
      const angle = Math.PI / 2 + slot * 2 * Math.PI / slots;
      const radius = 105 + (ring - 1) * 88;
      const position = {
        x: center.x + radius * Math.cos(angle),
        y: center.y + radius * Math.sin(angle) * 0.55,
      };
      if (++slot === slots) {
        ring += 1;
        slot = 0;
      }
      const x = position.x - original.x;
      const y = position.y - original.y;
      const translated = { ...bounds, x1: bounds.x1 + x, x2: bounds.x2 + x, y1: bounds.y1 + y, y2: bounds.y2 + y };
      if (occupied.some((box) =>
        translated.x1 < box.x2 + clearance && translated.x2 > box.x1 - clearance &&
        translated.y1 < box.y2 + clearance && translated.y2 > box.y1 - clearance
      )) continue;
      occupied.push(translated);
      positions.set(id, position);
      break;
    }
  }
  cy.batch(() => {
    for (const [id, position] of positions) cy.getElementById(id).position(position);
  });
}

export function GraphCanvas({ elements, focus, onSelect, onExpand, anchor, expandedClusterPage, layout, pathIds }: {
  elements: GraphElement[];
  focus: string;
  onSelect: (id: string) => void;
  onExpand: (id: string) => void;
  anchor: string;
  expandedClusterPage?: GraphView['nodes'];
  layout: LayoutMode;
  pathIds: ReadonlySet<string>;
}) {
  const container = useRef<HTMLDivElement>(null);
  const graph = useRef<Core | null>(null);
  const select = useRef(onSelect);
  const expand = useRef(onExpand);
  const appliedLayout = useRef<LayoutMode>();
  const fittedCluster = useRef<{ nodes: GraphView['nodes']; anchor: string }>();
  const worker = useRef<Worker>();
  const [forceState, setForceState] = useState<'idle' | 'loading' | 'error'>('idle');
  useEffect(() => {
    select.current = onSelect;
    expand.current = onExpand;
  }, [onSelect, onExpand]);

  useEffect(() => {
    if (!container.current) return;
    const host = container.current;
    const cy = cytoscape({
      container: host,
      minZoom: .08,
      maxZoom: 4,
      hideEdgesOnViewport: true,
      textureOnViewport: true,
      selectionType: 'additive',
      boxSelectionEnabled: true,
    });
    graph.current = cy;

    let compact = host.clientWidth < 500;
    const restyle = () => {
      const css = getComputedStyle(document.documentElement);
      const color = (token: string) => css.getPropertyValue(token).trim();
      cy.style([
        { selector: 'node', style: {
          'background-color': color('--muted'), label: 'data(label)',
          color: color('--ink'), 'font-size': compact ? 11 : 13, 'text-valign': 'bottom',
          'text-margin-y': 5, 'text-wrap': 'ellipsis', 'text-max-width': compact ? '79px' : '145px',
          'min-zoomed-font-size': 7, width: 29, height: 29,
        } },
        { selector: 'node.cluster-expanded', style: {
          'font-size': compact ? 11 : 15, 'min-zoomed-font-size': compact ? 7 : 6,
        } },
        { selector: 'node.grouped-overview', style: {
          width: compact ? 21 : 29, height: compact ? 21 : 29,
          'font-size': 14, 'text-max-width': compact ? '102px' : '145px', 'min-zoomed-font-size': 7,
          'text-outline-color': color('--surface'), 'text-outline-width': 1.5,
        } },
        { selector: 'node.grouped-overview:child', style: {
          width: compact ? 12 : 18, height: compact ? 12 : 18,
          'font-size': compact ? 9 : 11, 'text-halign': 'right',
          'text-valign': 'center', 'text-margin-x': 4, 'text-margin-y': 0,
          'text-max-width': compact ? '32px' : '64px', 'text-outline-width': 0,
        } },
        { selector: 'node[kind = "domain"]', style: { shape: 'round-rectangle', 'background-color': color('--accent') } },
        { selector: 'node[kind = "ip"]', style: { shape: 'ellipse', 'background-color': color('--accent') } },
        { selector: 'node[kind = "service"], node[kind = "application"]', style: { shape: 'rectangle', 'background-color': color('--success') } },
        { selector: 'node[kind = "target"]', style: { shape: 'diamond', 'background-color': color('--accent') } },
        { selector: 'node[kind = "cve_cluster"], node[kind = "finding_cluster"]', style: { shape: 'hexagon', 'background-color': color('--warning') } },
        { selector: 'node[severity = "critical"]', style: { 'background-color': color('--danger') } },
        { selector: 'node[?kev]', style: { 'border-width': 3, 'border-color': color('--danger') } },
        { selector: 'node[?stale]', style: { 'border-width': 2, 'border-style': 'dashed', 'border-color': color('--ink') } },
        { selector: 'edge', style: {
          'line-color': color('--muted'), 'target-arrow-color': color('--muted'),
          'target-arrow-shape': 'triangle', 'curve-style': 'bezier', width: 1.2, opacity: .8,
        } },
        { selector: 'edge.grouped-overview', style: { opacity: compact ? .28 : .5 } },
        { selector: 'node:selected', style: { 'border-width': 3, 'border-color': color('--accent') } },
        { selector: 'edge:selected', style: { width: 3, 'line-color': color('--accent'), opacity: .8 } },
        { selector: 'node[kind = "host"]', style: {
          shape: 'round-rectangle', 'background-color': color('--accent-bg'),
          'border-color': color('--accent'), 'border-width': 1, 'border-style': 'dashed',
          'text-valign': 'top', 'text-margin-y': -9, padding: '22px',
        } },
        { selector: 'node.grouped-overview:parent', style: {
          padding: '10px', 'text-margin-y': -3, 'compound-sizing-wrt-labels': 'include',
        } },
        { selector: 'node[kind = "vulnerability"]', style: { shape: 'ellipse', 'background-color': color('--warning') } },
        { selector: '.dim, .path-dim', style: { opacity: .19 } },
        { selector: 'edge.path-active', style: { width: 3, opacity: 1, 'line-color': color('--accent'), 'target-arrow-color': color('--accent') } },
        { selector: 'node.path-active', style: { 'border-width': 3, 'border-color': color('--accent') } },

      ]);
    };
    restyle();
    const observer = new MutationObserver(restyle);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    cy.on('tap', 'node, edge', ({ target }) => select.current(target.id()));
    cy.on('dbltap', 'node', ({ target }) => expand.current(target.id()));
    cy.on('mouseover', 'node', ({ target }) => {
      cy.elements().not(target.closedNeighborhood()).addClass('dim');
    });
    cy.on('mouseout', 'node', () => cy.elements('.dim').removeClass('dim'));
    let width = host.clientWidth;
    let height = host.clientHeight;
    const resize = new ResizeObserver(() => {
      if (width === host.clientWidth && height === host.clientHeight) return;
      width = host.clientWidth;
      height = host.clientHeight;
      cy.resize();
      const nextCompact = width < 500;
      if (compact !== nextCompact) {
        compact = nextCompact;
        restyle();
        // Compact styles change the space each member needs, so repack at the breakpoint.
        if (cy.nodes('.grouped-overview').nonempty()) {
          placeGroupedOverview(cy, 42);
          return;
        }
      }
      if (cy.nodes().length) cy.fit(undefined, 42);
    });
    resize.observe(host);
    return () => {
      worker.current?.terminate();
      worker.current = undefined;
      appliedLayout.current = undefined;
      fittedCluster.current = undefined;
      observer.disconnect();
      resize.disconnect();
      cy.destroy();
      graph.current = null;
    };
  }, []);

  useEffect(() => {
    const cy = graph.current;
    if (!cy) return;
    const initial = cy.nodes().empty();
    const refitCluster = expandedClusterPage !== fittedCluster.current?.nodes && Boolean(expandedClusterPage?.length);
    fittedCluster.current = expandedClusterPage ? { nodes: expandedClusterPage, anchor } : undefined;
    const ids = new Set(elements.map((element) => element.data.id));
    const added: string[] = [];
    cy.batch(() => {
      if (initial) {
        cy.add(elements);
        return;
      }
      // Keep retained nodes mounted and at their previous positions.
      cy.elements().filter((element) => !ids.has(element.id())).remove();
      for (const element of elements) {
        const present = cy.getElementById(element.data.id);
        if (present.empty()) {
          cy.add(element);
          if (element.group === 'nodes') added.push(element.data.id);
        } else if (element.group === 'nodes') {
          const node = present.nodes().first();
          const parent = element.data.parent ?? null;
          if ((node.parent().first().id() ?? null) !== parent) node.move({ parent });
          node.data('label', element.data.label);
        } else {
          const edge = present.edges().first();
          if (edge.source().id() !== element.data.source || edge.target().id() !== element.data.target) {
            edge.move({ source: element.data.source, target: element.data.target });
          }
        }
      }
    });
    if (expandedClusterPage?.length) cy.nodes().addClass('cluster-expanded');
    else if (cy.nodes('.cluster-expanded').length) cy.nodes().removeClass('cluster-expanded');
    if (!initial && appliedLayout.current === layout) {
      if (cy.nodes('.grouped-overview').nonempty()) cy.elements().addClass('grouped-overview');
      const selected = cy.getElementById(anchor);
      const center = selected.isNode() ? selected.position() : { x: 0, y: 0 };
      if (refitCluster) {
        placeClusterNeighbors(cy, added, center);
        cy.fit(undefined, 24);
        return;
      }
      cy.batch(() => {
        for (const [index, id] of added.entries()) {
          const ring = index < 6 ? 0 : index < 18 ? 1 : 2;
          const position = index - (ring === 0 ? 0 : ring === 1 ? 6 : 18);
          const angle = position * 2 * Math.PI / (6 * (ring + 1));
          const radius = 125 * (ring + 1);
          cy.getElementById(id).position({
            x: center.x + radius * Math.cos(angle),
            y: center.y + radius * Math.sin(angle),
          });
        }
      });
      return;
    }

    appliedLayout.current = layout;
    worker.current?.terminate();
    worker.current = undefined;
    const dense = elements.length >= 500;
    const groupedOverview = layout === 'hierarchy' && !dense && cy.nodes(':parent').nonempty();
    cy.elements().toggleClass('grouped-overview', groupedOverview);
    if (groupedOverview) {
      placeGroupedOverview(cy, 42);
    } else {
      cy.layout({
        name: layout === 'concentric' ? 'concentric' : dense ? 'grid' : 'breadthfirst',
        animate: false,
        padding: 42,
        directed: true,
        spacingFactor: 1.6,
        nodeDimensionsIncludeLabels: !dense,
        avoidOverlap: true,
      }).run();
    }

    setForceState(layout === 'force' ? 'loading' : 'idle');
    if (layout === 'force') {
      const task = new Worker(new URL('./forceLayout.worker.ts', import.meta.url), { type: 'module' });
      worker.current = task;
      task.onmessage = ({ data }: MessageEvent<Record<string, Position>>) => {
        if (worker.current !== task) return;
        cy.batch(() => {
          cy.nodes().forEach((node) => {
            if (!node.isParent() && data[node.id()]) node.position(data[node.id()]);
          });
        });
        const cluster = fittedCluster.current;
        const clusterNode = cluster && cy.getElementById(cluster.anchor);
        if (cluster && clusterNode?.isNode()) {
          const nearby = cluster.nodes.filter(({ id }) => cy.getElementById(id).isNode()).map(({ id }) => id);
          placeClusterNeighbors(cy, nearby, clusterNode.position());
        }
        cy.fit(undefined, clusterNode?.isNode() ? 24 : 42);
        setForceState('idle');
        worker.current = undefined;
        task.terminate();
      };
      task.onerror = () => {
        if (worker.current === task) {
          worker.current = undefined;
          setForceState('error');
        }
        task.terminate();
      };
      task.postMessage(elements);
    }
  }, [elements, layout, anchor, expandedClusterPage]);

  useEffect(() => {
    const cy = graph.current;
    if (!cy) return;
    cy.batch(() => {
      cy.elements().removeClass('path-dim path-active');
      if (pathIds.size) {
        cy.elements().forEach((element) => {
          element.addClass(pathIds.has(element.id()) ? 'path-active' : 'path-dim');
        });
      }
    });
  }, [elements, pathIds]);

  useEffect(() => {
    const cy = graph.current;
    if (!cy) return;
    cy.elements(':selected').unselect();
    if (focus) {
      const element = cy.getElementById(focus);
      element.select();
      if (element.isNode()) {
        const { x, y } = element.renderedPosition();
        if (x < 0 || y < 0 || x > cy.width() || y > cy.height()) cy.center(element);
      }
    }
  }, [focus]);

  const zoom = (scale: number) => {
    const cy = graph.current;
    if (cy) cy.zoom({ level: cy.zoom() * scale, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
  };

  return (
    <div className="graph-viewport">
      {forceState !== 'idle' && <p className="graph-layout-status" role={forceState === 'error' ? 'alert' : 'status'}>
        {forceState === 'error' ? 'Không thể tính bố cục lực hút.' : 'Đang tính bố cục lực hút…'}
      </p>}
      <div ref={container} className="graph-canvas" role="img" aria-label="Đồ thị nút và quan hệ" />
      <div className="graph-zoom" aria-label="Thu phóng đồ thị">
        <button type="button" className="btn btn-sm" onClick={() => zoom(1.3)} aria-label="Phóng to">+</button>
        <button type="button" className="btn btn-sm" onClick={() => zoom(1 / 1.3)} aria-label="Thu nhỏ">−</button>
        <button type="button" className="btn btn-sm" onClick={() => graph.current?.fit(undefined, 42)}>Vừa khung</button>
      </div>
    </div>
  );
}
