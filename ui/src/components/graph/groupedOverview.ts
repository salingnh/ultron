import type { Core, NodeSingular, Position } from 'cytoscape';

interface Tile {
  width: number;
  height: number;
  nodes: { node: NodeSingular; offset: Position }[];
}

const boundsOptions = { includeLabels: true, includeOverlays: false, includeUnderlays: false };

function tileForNode(node: NodeSingular): Tile {
  const bounds = node.boundingBox(boundsOptions);
  const position = node.position();
  return {
    width: bounds.w,
    height: bounds.h,
    nodes: [{ node, offset: { x: position.x - bounds.x1, y: position.y - bounds.y1 } }],
  };
}

function tileForGroup(group: NodeSingular, members: Tile[], shape: number): Tile {
  const gap = 4;
  const cellWidth = Math.max(...members.map(({ width }) => width)) + gap;
  const cellHeight = Math.max(...members.map(({ height }) => height)) + gap;
  const columns = Math.min(members.length, Math.max(1,
    Math.round(Math.sqrt(members.length * shape * cellHeight / cellWidth)),
  ));
  const label = group.boundingBox({ ...boundsOptions, includeNodes: false });
  const padding = Number.parseFloat(group.style('padding')) + 2;
  const titleHeight = label.h + Math.abs(Number.parseFloat(group.style('text-margin-y'))) + 2;
  const contentWidth = columns * cellWidth - gap;
  const width = Math.max(contentWidth + 2 * padding, label.w);
  return {
    width,
    height: Math.ceil(members.length / columns) * cellHeight - gap + 2 * padding + titleHeight,
    nodes: members.flatMap(({ nodes, height }, index) => nodes.map(({ node, offset }) => ({
      node,
      offset: {
        x: (width - contentWidth) / 2 + index % columns * cellWidth + offset.x,
        y: padding + titleHeight + Math.floor(index / columns) * cellHeight + (cellHeight - gap - height) / 2 + offset.y,
      },
    }))),
  };
}

function wrap(tiles: Tile[], lineWidth: number, gap: number) {
  const rows: { tiles: Tile[]; width: number; height: number }[] = [];
  for (const tile of tiles) {
    let row = rows.at(-1);
    if (!row || row.width + gap + tile.width > lineWidth) {
      row = { tiles: [], width: 0, height: 0 };
      rows.push(row);
    }
    row.width += (row.tiles.length ? gap : 0) + tile.width;
    row.height = Math.max(row.height, tile.height);
    row.tiles.push(tile);
  }
  return {
    rows,
    width: Math.max(0, ...rows.map(({ width }) => width)),
    height: rows.reduce((height, row) => height + row.height, 0) + Math.max(0, rows.length - 1) * gap,
  };
}

export function placeGroupedOverview(cy: Core, padding: number) {
  const topLevel: Tile[] = [];
  const groups: { group: NodeSingular; members: Tile[] }[] = [];
  cy.nodes(':orphan').forEach((node) => {
    if (node.isParent()) groups.push({ group: node, members: node.children().map(tileForNode) });
    else topLevel.push(tileForNode(node));
  });

  const width = Math.max(1, cy.width() - 2 * padding);
  const height = Math.max(1, cy.height() - 2 * padding);
  const gap = 8;
  let best: { rows: ReturnType<typeof wrap>['rows']; width: number; scale: number } | undefined;
  // Try a few member grid shapes and row widths using the same constraints as fit().
  // Top-level nodes stay above the compound groups, in API order.
  for (const shape of [1.5, 2.5, 4]) {
    const hosts = groups.map(({ group, members }) => tileForGroup(group, members, shape));
    const area = [...topLevel, ...hosts].reduce((total, tile) => total + (tile.width + gap) * (tile.height + gap), 0);
    const idealWidth = Math.sqrt(area * width / height);
    for (const factor of [0.8, 0.9, 1, 1.1, 1.2, 1.35]) {
      const lineWidth = idealWidth * factor;
      const assets = wrap(topLevel, lineWidth, gap);
      const grouped = wrap(hosts, lineWidth, gap);
      const packedWidth = Math.max(assets.width, grouped.width);
      const packedHeight = assets.height + grouped.height + (assets.rows.length ? gap : 0);
      const scale = Math.min(width / packedWidth, height / packedHeight);
      if (!best || scale > best.scale) {
        best = { rows: [...assets.rows, ...grouped.rows], width: packedWidth, scale };
      }
    }
  }

  if (!best) return;
  const { rows, width: packedWidth } = best;
  cy.batch(() => {
    let y = 0;
    for (const row of rows) {
      let x = (packedWidth - row.width) / 2;
      for (const tile of row.tiles) {
        for (const { node, offset } of tile.nodes) node.position({ x: x + offset.x, y: y + offset.y });
        x += tile.width + gap;
      }
      y += row.height + gap;
    }
  });
  cy.fit(undefined, padding);
}
