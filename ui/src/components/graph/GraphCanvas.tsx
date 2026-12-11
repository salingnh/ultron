import { useEffect, useRef } from 'react';
import cytoscape, { type Core, type ElementDefinition } from 'cytoscape';

export function GraphCanvas({ elements, focus, onSelect }: {
  elements: ElementDefinition[];
  focus: string;
  onSelect: (id: string) => void;
}) {
  const container = useRef<HTMLDivElement>(null);
  const graph = useRef<Core | null>(null);
  const select = useRef(onSelect);
  useEffect(() => { select.current = onSelect; }, [onSelect]);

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
        { selector: 'node:selected', style: { 'border-width': 3, 'border-color': color('--accent') } },
        { selector: 'edge:selected', style: { width: 3, 'line-color': color('--accent') } },
        { selector: '.dim', style: { opacity: .19 } },
      ]);
    };
    restyle();
    const observer = new MutationObserver(restyle);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    cy.on('tap', 'node, edge', ({ target }) => select.current(target.id()));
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
      }
      if (cy.nodes().length) cy.fit(undefined, 42);
    });
    resize.observe(host);
    return () => {
      observer.disconnect();
      resize.disconnect();
      cy.destroy();
      graph.current = null;
    };
  }, []);

  useEffect(() => {
    const cy = graph.current;
    if (!cy) return;
    cy.batch(() => {
      cy.elements().remove();
      cy.add(elements);
    });
    const dense = elements.length >= 500;
    cy.layout({
      name: dense ? 'grid' : 'breadthfirst',
      animate: false,
      padding: 42,
      directed: true,
      spacingFactor: 1.6,
      nodeDimensionsIncludeLabels: !dense,
      avoidOverlap: true,
    }).run();
  }, [elements]);

  useEffect(() => {
    const cy = graph.current;
    if (!cy) return;
    cy.elements(':selected').unselect();
    if (focus) {
      const element = cy.getElementById(focus);
      element.select();
      if (element.isNode()) cy.center(element);
    }
  }, [elements, focus]);

  const zoom = (scale: number) => {
    const cy = graph.current;
    if (cy) cy.zoom({ level: cy.zoom() * scale, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
  };

  return (
    <div className="graph-viewport">
      <div ref={container} className="graph-canvas" role="img" aria-label="Đồ thị nút và quan hệ" />
      <div className="graph-zoom" aria-label="Thu phóng đồ thị">
        <button type="button" className="btn btn-sm" onClick={() => zoom(1.3)} aria-label="Phóng to">+</button>
        <button type="button" className="btn btn-sm" onClick={() => zoom(1 / 1.3)} aria-label="Thu nhỏ">−</button>
        <button type="button" className="btn btn-sm" onClick={() => graph.current?.fit(undefined, 42)}>Vừa khung</button>
      </div>
    </div>
  );
}
