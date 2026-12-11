import type { ElementDefinition } from 'cytoscape';
import type { apiClient } from '../../api/client';

export type GraphView = Awaited<ReturnType<typeof apiClient.getGraph>>;
export type GraphPath = Awaited<ReturnType<typeof apiClient.getGraphPaths>>['paths'][number];
export type GraphNode = GraphView['nodes'][number] | GraphPath['nodes'][number];
export type GraphEdge = GraphView['edges'][number] | GraphPath['edges'][number];
export type GraphElement = ElementDefinition & { data: ElementDefinition['data'] & { id: string } };
export type LayoutMode = 'hierarchy' | 'force' | 'concentric';

export function graphLabel(node: GraphNode): string {
  if (node.type === 'cve_cluster') return node.counts.total + ' CVE';
  if (node.type === 'finding_cluster') return node.total + ' finding';
  if (node.type === 'finding') return 'Finding';
  if (node.type === 'target') return 'Mục tiêu: ' + node.label;
  return node.label;
}

export function buildGraph(
  nodes: GraphNode[],
  edges: GraphEdge[],
  collapsed: ReadonlySet<string>,
  grouping: boolean,
): GraphElement[] {
  const groups = new Map<string, { label: string; count?: number; critical?: number; kev?: number }>();
  const parent = new Map<string, string>();
  const byId = new Map(nodes.map((node) => [node.id, node]));
  const byAnchor = new Map(edges.filter((edge) => 'match_id' in edge).map((edge) => [edge.to, edge.from]));
  if (grouping) {
    for (const node of nodes) {
      if (node.type !== 'asset' || !node.group_key) continue;
      const key = 'host:' + node.group_key;
      const label = node.group_key.slice(node.group_key.indexOf(':') + 1);
      const previous = groups.get(key);
      groups.set(key, {
        label,
        count: node.group_cve_counts?.total ?? previous?.count,
        critical: node.group_cve_counts?.critical ?? previous?.critical,
        kev: node.group_cve_counts?.kev ?? previous?.kev,
      });
      parent.set(node.id, key);
    }
    for (const node of nodes) {
      if (node.type === 'cve_cluster' || node.type === 'finding_cluster') {
        const key = parent.get(node.anchor);
        if (key) parent.set(node.id, key);
      }
    }
    for (const node of nodes) {
      if (node.type !== 'vulnerability') continue;
      const anchor = byAnchor.get(node.id);
      const owner = anchor ? byId.get(anchor) : undefined;
      const key = owner?.type === 'cve_cluster' ? parent.get(owner.anchor) : undefined;
      if (key) parent.set(node.id, key);
    }
  }
  const hidden = (id: string) => {
    const host = parent.get(id);
    return host && collapsed.has(host) ? host : undefined;
  };
  const ids = new Set([...groups.keys(), ...nodes.filter((node) => !hidden(node.id)).map(({ id }) => id)]);
  return [
    ...Array.from(groups.entries(), ([id, group]) => ({
      group: 'nodes' as const,
      data: {
        id, kind: 'host', label: collapsed.has(id) && group.count !== undefined
          ? group.label + ' · ' + group.count + ' CVE' : group.label,
        severity: group.critical ? 'critical' : '',
        kev: Boolean(group.kev),
      },
    })),
    ...nodes.filter((node) => !hidden(node.id)).map((node) => ({
      group: 'nodes' as const,
      data: {
        id: node.id, label: graphLabel(node), kind: node.kind, parent: parent.get(node.id),
        ...(node.type === 'asset' ? { stale: node.stale } : {}),
        ...(node.type === 'cve_cluster' ? {
          kev: node.counts.kev > 0, severity: node.counts.critical ? 'critical' : '',
        } : {}),
        ...(node.type === 'vulnerability' ? { kev: node.kev } : {}),
      },
    })),
    ...edges.flatMap((edge) => {
      const source = hidden(edge.from) ?? edge.from;
      const target = hidden(edge.to) ?? edge.to;
      if (!ids.has(source) || !ids.has(target) || source === target) return [];
      return [{ group: 'edges' as const, data: { id: edge.id, source, target } }];
    }),
  ];
}
