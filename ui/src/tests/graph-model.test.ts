import { describe, expect, it } from 'vitest';
import { buildGraph, graphLabel, type GraphNode, type GraphEdge } from '../components/graph/graphModel';

function asset(id: string, group?: string): GraphNode {
  return {
    id, type: 'asset', kind: 'application', label: id, asset_id: id, canonical_key: id,
    campaign_ids: [], first_seen: '2026-12-11T00:00:00Z', last_seen: '2026-12-11T00:00:00Z',
    stale: false, finding_counts: {}, group_key: group,
    group_cve_counts: { critical: 9, high: 50, medium: 60, low: 27, none: 0, kev: 5, total: 146 },
  };
}

const edges: GraphEdge[] = [
  { id: 'internal', type: 'AFFECTED_BY', from: 'one', to: 'two', aggregated_count: 7 },
  { id: 'external', type: 'AFFECTED_BY', from: 'one', to: 'outside', aggregated_count: 3 },
];

describe('knowledge graph grouping', () => {
  it('distinguishes a declared target from a discovered asset with the same label', () => {
    const target: GraphNode = {
      id: 'target:' + 'a'.repeat(64), type: 'target', kind: 'target', label: 'seed.example', target_kind: 'domain',
      project_target_versions: [1], campaign_ids: [], first_seen: '2026-12-11T00:00:00Z',
    };
    expect(graphLabel(target)).toBe('Mục tiêu: seed.example');
    expect(graphLabel(asset(target.label))).toBe('seed.example');
  });

  it('uses one distinct host total and keeps the external edge when the group collapses', () => {
    const host = 'host:dns:example.test';
    const nodes = [asset('one', 'dns:example.test'), asset('two', 'dns:example.test'), asset('outside')];
    const expanded = buildGraph(nodes, edges, new Set(), true);
    expect(expanded.find(({ data }) => data.id === 'one')?.data.parent).toBe(host);
    expect(expanded.find(({ data }) => data.id === 'two')?.data.parent).toBe(host);

    const collapsed = buildGraph(nodes, edges, new Set([host]), true);
    expect(collapsed.map(({ data }) => data.id)).toEqual([host, 'outside', 'external']);
    expect(collapsed[0].data.label).toBe('example.test · 146 CVE');
    expect(collapsed[2].data).toMatchObject({ id: 'external', source: host, target: 'outside' });
  });

  it('keeps explicit nodes and original endpoints when host grouping is disabled', () => {
    const view = buildGraph([asset('one', 'dns:example.test'), asset('outside')], edges, new Set(), false);
    expect(view.map(({ data }) => data.id)).toEqual(['one', 'outside', 'external']);
    expect(view[2].data.source).toBe('one');
  });
});
