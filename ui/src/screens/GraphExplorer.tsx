import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Search, SlidersHorizontal, X } from 'lucide-react';
import { apiClient, toUiError } from '../api/client';
import type { CampaignSummary, Project, ScanJob, UiError, VulnerabilityCandidate } from '../api/types';
import { CopyableId } from '../components/CopyableId';
import { ErrorDisplay } from '../components/ErrorDisplay';
import { GraphCanvas } from '../components/graph/GraphCanvas';
import { buildGraph, graphLabel as label } from '../components/graph/graphModel';
import type { GraphView, GraphNode, GraphEdge, LayoutMode } from '../components/graph/graphModel';
import { useGraphExpansion } from '../components/graph/useGraphExpansion';
import { ProvenancePanel } from '../components/ProvenancePanel';
import { TruncatedBanner } from '../components/TruncatedBanner';
import { VulnerabilityPanel } from '../components/VulnerabilityPanel';
import { rankCandidates } from '../utils/cveCandidates';
import './GraphExplorer.css';

const kinds: Record<string, string> = {
  target: 'Mục tiêu', domain: 'Tên miền', ip: 'IP', service: 'Dịch vụ', application: 'Ứng dụng',
  url: 'URL', email: 'Email', oci_image: 'Ảnh OCI', repo: 'Kho mã', repo_snapshot: 'Bản chụp mã',
  artifact: 'Hiện vật', package: 'Gói', cloud_resource: 'Tài nguyên đám mây', k8s_workload: 'Khối lượng K8s',
  cve_cluster: 'Cụm CVE', finding_cluster: 'Cụm finding',
};

const filters = [
  ['node_kinds', 'Loại nút', Object.keys(kinds)],
  ['edge_types', 'Loại quan hệ', ['SUBDOMAIN_OF', 'RESOLVES_TO', 'EXPOSES', 'SERVES', 'HAS_ENDPOINT',
    'HAS_ARTIFACT', 'CONTAINS_PACKAGE', 'DISCOVERED_FROM', 'SNAPSHOT_OF', 'ALIAS_OF', 'AFFECTED_BY', 'HAS_FINDING']],
  ['severity', 'Mức nghiêm trọng', ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNRATED', 'NONE']],
  ['finding_status', 'Trạng thái finding', ['CANDIDATE', 'CORROBORATED', 'VERIFIED', 'FALSE_POSITIVE',
    'ACCEPTED_RISK', 'FIXED', 'REGRESSED']],
] as const;

function GraphDetails({ node, edge, allNodes, historical, onClose, controls }: {
  node?: GraphNode; edge?: GraphEdge; allNodes: GraphNode[]; historical: boolean; onClose: () => void; controls?: ReactNode;
}) {
  const asset = node?.type === 'cve_cluster'
    ? allNodes.find((item) => item.id === node.anchor && item.type === 'asset')
    : undefined;
  const assetId = !historical && asset?.type === 'asset' ? asset.asset_id : undefined;
  const jobId = edge && 'source_job_id' in edge ? edge.source_job_id : undefined;
  const [job, setJob] = useState<ScanJob>();
  useEffect(() => {
    if (!jobId) return;
    let active = true;
    apiClient.getJob(jobId).then((value) => { if (active) setJob(value); }, () => {});
    return () => { active = false; };
  }, [jobId]);
  const endpointLabel = (id: string) => {
    const item = allNodes.find((candidate) => candidate.id === id);
    return item ? label(item) : id;
  };
  const [candidatePage, setCandidatePage] = useState<{ items: VulnerabilityCandidate[]; cursor?: string }>();
  const [candidateId, setCandidateId] = useState<string>();
  const [error, setError] = useState<UiError>();
  const [loading, setLoading] = useState(false);
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    if (!assetId) return;
    let active = true;
    apiClient.listAssetVulnerabilities(assetId, { limit: 200 }).then((page) => {
      if (active) setCandidatePage({ items: rankCandidates(page.items), cursor: page.next_cursor });
    }, (err) => { if (active) setError(toUiError(err)); });
    return () => { active = false; };
  }, [assetId, retry]);
  const loadMore = async () => {
    if (!assetId || !candidatePage?.cursor) return;
    setLoading(true);
    try {
      const page = await apiClient.listAssetVulnerabilities(assetId, { limit: 200, cursor: candidatePage.cursor });
      setCandidatePage({ items: rankCandidates([...candidatePage.items, ...page.items]), cursor: page.next_cursor });
    } catch (err) {
      setError(toUiError(err));
    } finally {
      setLoading(false);
    }
  };
  const candidate = candidatePage?.items.find((item) => item.vulnerability_id === candidateId) ?? candidatePage?.items[0];
  if (!node && !edge) return <p className="graph-empty-detail">Chọn nút hoặc cạnh để xem chi tiết.</p>;
  return (
    <div className="graph-details">
      <div className="graph-details-heading">
        <strong>{node ? label(node) : edge?.type}</strong>
        <button type="button" className="btn btn-sm" aria-label="Đóng chi tiết" onClick={onClose}><X size={16} /></button>
      </div>
      {controls}
      {node?.type === 'asset' && <>
        <CopyableId value={node.canonical_key} />
        <p>{kinds[node.kind]} · {node.campaign_ids.length} lượt chạy</p>
        <p>Quan sát gần nhất {new Date(node.last_seen).toLocaleString('vi-VN')}</p>
        {Object.entries(node.finding_counts).map(([status, count]) => <p key={status}>{status} · {count}</p>)}
      </>}
      {node?.type === 'vulnerability' && <>
        <CopyableId value={node.vulnerability_id} />
        {node.cvss_base !== undefined && <p>CVSS {node.cvss_base}</p>}
        {node.epss !== undefined && <p>EPSS {node.epss}</p>}
        {node.finding_id && <Link to={'/findings/' + encodeURIComponent(node.finding_id)}>Xem finding</Link>}
      </>}
      {node?.type === 'finding' && <Link to={'/findings/' + encodeURIComponent(node.finding_id)}>Xem finding</Link>}
      {node?.type === 'target' && <CopyableId value={node.canonical_key || node.label} />}
      {node?.type === 'finding_cluster' && Object.entries(node.counts).map(([status, count]) => <p key={status}>{status} · {count}</p>)}
      {node?.type === 'cve_cluster' && <>
        <p>{node.counts.critical} Nghiêm trọng · {node.counts.high} Cao · {node.counts.kev} KEV</p>
        {error && <ErrorDisplay error={error} onRetry={() => { setError(undefined); setRetry(retry + 1); }} />}
        {assetId && !candidatePage && !error && <p role="status">Đang nạp ứng viên CVE…</p>}
        {candidate && asset?.type === 'asset' && <VulnerabilityPanel
          data={{ candidate, assetId: asset.asset_id, assetKey: asset.canonical_key, siblings: candidatePage?.items }}
          onSelectCandidate={(item) => setCandidateId(item.vulnerability_id)} onClose={onClose}
        />}
        {candidatePage?.cursor && <button type="button" className="btn btn-sm" onClick={loadMore} disabled={loading}>Tải thêm ứng viên</button>}
      </>}
      {edge && ('source_job_id' in edge
        ? <ProvenancePanel data={{
            jobId: edge.source_job_id, observedAt: edge.observed_at, confidence: 'confidence' in edge ? edge.confidence : undefined,
            sourceAsset: endpointLabel(edge.from), targetAsset: endpointLabel(edge.to),
            tool: job?.provider, version: job?.provider_version, adapterVersion: job?.adapter_version,
            predicate: edge.type,
          }} onClose={onClose} />
        : 'aggregated_count' in edge && <p>{edge.aggregated_count} mục trong cụm</p>)}
    </div>
  );
}

export default function GraphExplorer() {
  const [params, setParams] = useSearchParams();
  const projectId = params.get('project_id') ?? '';
  const campaigns = params.getAll('campaign_id');
  const focus = params.get('focus') ?? '';
  const [projects, setProjects] = useState<Project[]>([]);
  const [runs, setRuns] = useState<CampaignSummary[]>([]);
  const [data, setData] = useState<GraphView>();
  const [error, setError] = useState<UiError>();
  const [scopeError, setScopeError] = useState<UiError>();
  const [loading, setLoading] = useState(false);
  const [more, setMore] = useState(false);
  const [pageError, setPageError] = useState<UiError>();
  const [retry, setRetry] = useState(0);
  const [filterOpen, setFilterOpen] = useState(false);
  const [search, setSearch] = useState(params.get('q') ?? '');
  const activeSearch = params.get('q') ?? '';
  const request = new URLSearchParams(params);
  for (const field of ['focus', 'layout', 'collapsed', 'path', 'path_index']) request.delete(field);
  const requestKey = request.toString();
  const hasScope = Boolean(projectId || campaigns.length);
  const selectedLayout = params.get('layout');
  const layout: LayoutMode = selectedLayout === 'force' || selectedLayout === 'concentric' ? selectedLayout : 'hierarchy';
  const grouping = params.get('group_by') !== 'asset';
  const destination = params.get('path') ?? '';
  const scoped = new URLSearchParams();
  for (const field of ['project_id', 'campaign_id', 'as_of', 'edge_types']) {
    for (const value of params.getAll(field)) scoped.append(field, value);
  }
  const interactions = useGraphExpansion(scoped.toString(), destination, requestKey);
  const requestedPath = Number(params.get('path_index') ?? 0);
  const pathIndex = interactions.paths?.paths[requestedPath] ? requestedPath : 0;
  const highlighted = interactions.paths?.paths[pathIndex];
  const collapseKey = params.getAll('collapsed').join('|');
  const collapsed = useMemo(() => new Set(collapseKey ? collapseKey.split('|') : []), [collapseKey]);

  useEffect(() => {
    let active = true;
    async function loadProjects() {
      const items: Project[] = [];
      let cursor: string | undefined;
      do {
        const page = await apiClient.listProjects({ cursor, limit: 100 });
        items.push(...page.items);
        cursor = page.next_cursor;
      } while (cursor && active);
      if (active) setProjects(items);
    }
    loadProjects().catch((err) => { if (active) setScopeError(toUiError(err)); });
    return () => { active = false; };
  }, [retry]);

  const runProject = projectId || data?.project_id || '';
  useEffect(() => {
    let active = true;
    if (!runProject) return;
    async function loadRuns() {
      const items: CampaignSummary[] = [];
      let cursor: string | undefined;
      do {
        const page = await apiClient.listProjectCampaigns(runProject, { cursor, limit: 100 });
        for (const item of page.items) if (item.campaign) items.push(item.campaign);
        cursor = page.next_cursor;
      } while (cursor && active);
      if (active) setRuns(items);
    }
    loadRuns().catch((err) => { if (active) setScopeError(toUiError(err)); });
    return () => { active = false; };
  }, [runProject, retry]);

  useEffect(() => {
    const controller = new AbortController();
    if (!hasScope) return;
    setLoading(true);
    setData(undefined);
    setError(undefined);
    setPageError(undefined);
    apiClient.getGraph(new URLSearchParams(requestKey), controller.signal).then(
      (result) => { if (!controller.signal.aborted) setData(result); },
      (err) => { if (!controller.signal.aborted) setError(toUiError(err, '/graph')); },
    ).finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [requestKey, hasScope, retry]);

  const update = (key: string, values: string[]) => {
    const next = new URLSearchParams(params);
    next.delete(key);
    for (const value of values) if (value) next.append(key, value);
    if (!['focus', 'layout', 'collapsed', 'path', 'path_index'].includes(key)) {
      for (const field of ['focus', 'collapsed', 'path', 'path_index']) next.delete(field);
    }
    if (key === 'path') next.delete('path_index');
    if (key === 'project_id') {
      next.delete('campaign_id');
      setRuns([]);
    }
    setParams(next);
  };

  const { nodes, edges } = useMemo(() => {
    const nodeMap = new Map<string, GraphNode>();
    const edgeMap = new Map<string, GraphEdge>();
    const add = (fragment: { nodes: GraphNode[]; edges: GraphEdge[] }) => {
      for (const node of fragment.nodes) nodeMap.set(node.id, node);
      for (const edge of fragment.edges) edgeMap.set(edge.id, edge);
    };
    if (data) add(data);
    for (const [id, entry] of Object.entries(interactions.pages)) {
      if (id.startsWith('cve-cluster:')) add(entry.pages[entry.index]);
      else for (const page of entry.pages.slice(0, entry.index + 1)) add(page);
    }
    if (highlighted) add(highlighted);
    return { nodes: [...nodeMap.values()], edges: [...edgeMap.values()] };
  }, [data, highlighted, interactions.pages]);
  const allElements = useMemo(() => buildGraph(nodes, edges, collapsed, grouping), [nodes, edges, collapsed, grouping]);
  const maxNodes = data?.limits_applied.max_nodes ?? 2000;
  const maxEdges = data?.limits_applied.max_edges ?? 5000;
  const elements = useMemo(() => {
    const visibleNodes = allElements.filter((item) => item.group === 'nodes').slice(0, maxNodes);
    const visibleIds = new Set(visibleNodes.map(({ data }) => data.id));
    const visibleEdges = allElements.filter((item) => item.group === 'edges'
      && visibleIds.has(item.data.source || '') && visibleIds.has(item.data.target || '')).slice(0, maxEdges);
    return [...visibleNodes, ...visibleEdges];
  }, [allElements, maxNodes, maxEdges]);
  const pathIds = useMemo(() => {
    const ids = new Set(highlighted ? [...highlighted.nodes, ...highlighted.edges].map(({ id }) => id) : []);
    for (const item of elements) {
      if (item.group === 'edges' && ids.has(item.data.id)) {
        if (item.data.source) ids.add(item.data.source);
        if (item.data.target) ids.add(item.data.target);
      }
    }
    for (const item of elements) if (ids.has(item.data.id) && item.data.parent) ids.add(item.data.parent);
    return ids;
  }, [elements, highlighted]);
  const searchFocus = activeSearch && nodes.find((item) => item.type === 'asset')?.id;
  const node = nodes.find((item) => item.id === focus);
  const edge = edges.find((item) => item.id === focus);
  const host = elements.find((item) => item.data.id === focus && item.data.kind === 'host');
  const expandable = Boolean(host || node?.type === 'asset' || node?.type === 'cve_cluster');
  const pathable = node?.type === 'asset' || node?.type === 'cve_cluster' || node?.type === 'finding_cluster';
  const pageState = interactions.pages[focus];
  const expansionPage = pageState?.pages[pageState.index];
  const seen = pageState?.pages.slice(0, pageState.index + 1).reduce((sum, page) => sum + page.nodes.length, 0) ?? 0;
  const pendingExpansion = interactions.pendingNode === focus;
  const expandNode = (id: string) => {
    const current = nodes.find((item) => item.id === id);
    if (id.startsWith('host:') || current?.type === 'asset' || current?.type === 'cve_cluster') {
      update('focus', [id]);
      void interactions.expand(id);
    }
  };
  const found = search.trim() && search.trim() !== params.get('q')
    ? nodes.filter((item) => label(item).toLowerCase().includes(search.trim().toLowerCase())).slice(0, 8) : [];
  const loadPage = async () => {
    if (!data?.next_cursor || more) return;
    setMore(true);
    setPageError(undefined);
    const query = new URLSearchParams(requestKey);
    query.set('cursor', data.next_cursor);
    try {
      const page = await apiClient.getGraph(query);
      setData((current) => current !== data ? current : {
        ...page,
        nodes: [...data.nodes, ...page.nodes],
        edges: [...data.edges, ...page.edges],
        truncated: page.truncated || data.truncation_reasons.includes('edges'),
        truncation_reasons: [...new Set([...page.truncation_reasons,
          ...data.truncation_reasons.filter((reason) => reason === 'edges')])],
      });
    } catch (err) {
      setPageError(toUiError(err, '/graph'));
    } finally {
      setMore(false);
    }
  };

  const limits = data?.limits_applied;
  const closeDetail = () => update('focus', []);
  const showPath = () => {
    const next = new URLSearchParams(params);
    next.set('path', focus);
    next.delete('path_index');
    if (matchMedia('(max-width: 900px)').matches) next.delete('focus');
    setParams(next);
  };
  const detailControls = <>
          {(expandable || pathable) && <div className="graph-actions">
            {host && <button type="button" className="btn btn-sm" onClick={() => update('collapsed',
              collapsed.has(focus) ? [...collapsed].filter((key) => key !== focus) : [...collapsed, focus])}>
              {collapsed.has(focus) ? 'Mở nhóm' : 'Thu gọn nhóm'}
            </button>}
            {expandable && <button type="button" className="btn btn-sm" disabled={pendingExpansion}
              onClick={() => void interactions.expand(focus)}>
              {pendingExpansion ? 'Đang nạp…' : pageState ? 'Thu gọn hàng xóm' : 'Mở rộng'}
            </button>}
            {pathable && <button type="button" className="btn btn-sm" onClick={showPath}>Đường từ seed</button>}
          </div>}
          {pageState && expansionPage && <div className="graph-expansion-paging">
            <span>Trang {pageState.index + 1} · {expansionPage.nodes.length}
              {expansionPage.total_items !== undefined && ' / ' + expansionPage.total_items}
            </span>
            {pageState.index > 0 && <button type="button" className="btn btn-sm" disabled={pendingExpansion}
              onClick={() => void interactions.expand(focus, 'prev')}>Trang trước</button>}
            {expansionPage.next_cursor && <button type="button" className="btn btn-sm" disabled={pendingExpansion}
              onClick={() => void interactions.expand(focus, 'next')}>
              {expansionPage.total_items === undefined ? 'Trang sau' : '+' + Math.max(0, expansionPage.total_items - seen)}
            </button>}
            <small>Tối đa {expansionPage.limits_applied.page_size} nút mỗi trang · {expansionPage.limits_applied.timeout_ms} ms</small>
            {!expansionPage.nodes.length && !expansionPage.truncated && <p>Không có hàng xóm trong phạm vi này.</p>}
            {expansionPage.truncated && expansionPage.truncation_reasons.some((reason) => reason !== 'nodes') &&
              <TruncatedBanner truncated customMessage={
                (expansionPage.truncation_reasons.includes('timeout') ? 'Truy vấn hết thời gian. ' : '')
                + 'Tối đa ' + expansionPage.limits_applied.max_edges + ' cạnh mỗi trang.'
              } />}
          </div>}
  </>;
  return (
    <section className="graph-explorer">
      <header>
        <h1>Đồ thị tri thức</h1>
        <div className="graph-controls">
          <label>Dự án<select value={runProject} onChange={(event) => update('project_id', [event.target.value])}>
            <option value="">Chọn dự án</option>
            {projects.map((project) => <option key={project.project_id} value={project.project_id}>{project.name}</option>)}
          </select></label>
          <details className="graph-runs">
            <summary>{campaigns.length ? campaigns.length + ' lượt chạy' : 'Tất cả lượt chạy'}</summary>
            <div>{runs.map((run) => <label key={run.campaign_id}>
              <input type="checkbox" checked={campaigns.includes(run.campaign_id)}
                disabled={campaigns.length >= 5 && !campaigns.includes(run.campaign_id)}
                onChange={(e) => update('campaign_id', e.target.checked
                  ? [...campaigns, run.campaign_id] : campaigns.filter((id) => id !== run.campaign_id))} />
              {run.name}
            </label>)}</div>
          </details>
          <label>Thời điểm
            <input type="datetime-local" value={params.get('as_of')?.slice(0, 16) ?? ''}
              onChange={(event) => update('as_of', [event.target.value ? event.target.value + ':00Z' : ''])} aria-label="Thời điểm UTC" />
          </label>
          <form className="graph-search" role="search" onSubmit={(event) => { event.preventDefault(); update('q', [search.trim()]); }}>
            <input aria-label="Tìm tài sản hoặc CVE" value={search} onChange={(e) => setSearch(e.target.value)} maxLength={128}
              placeholder="Tìm tài sản hoặc CVE" />
            <button className="btn btn-sm" type="submit" aria-label="Tìm trên máy chủ"><Search size={16} /></button>
            {found && found.length > 0 && <div className="graph-search-results">{found.map((item) =>
              <button className="btn btn-sm" key={item.id} type="button" onClick={() => { update('focus', [item.id]); setSearch(''); }}>{label(item)}</button>)}</div>}
          </form>
          <button type="button" className="btn graph-filter-toggle" aria-expanded={filterOpen} onClick={() => setFilterOpen(!filterOpen)}>
            <SlidersHorizontal size={16} /> Lọc
          </button>
        </div>
      </header>
      {scopeError && <ErrorDisplay error={scopeError} onRetry={() => { setScopeError(undefined); setRetry(retry + 1); }} />}
      <div className="graph-columns">
        <aside className={'graph-filters' + (filterOpen ? ' graph-sheet-open' : '')} aria-label="Bộ lọc đồ thị">
          <div className="graph-details-heading"><strong>Bộ lọc</strong>
            <button className="btn btn-sm graph-filter-toggle" type="button" onClick={() => setFilterOpen(false)} aria-label="Đóng bộ lọc"><X size={16} /></button>
          </div>
          {filters.map(([key, title, values], index) => {
            const explicit = params.getAll(key);
            const selected: readonly string[] = explicit.length ? explicit : values;
            return (
              <details key={key} open={index === 0 || undefined}>
                <summary>{title}</summary>
                {values.map((value) => (
                  <label key={value}>
                    <input type="checkbox" checked={selected.includes(value)}
                      disabled={selected.length === 1 && selected.includes(value)}
                      onChange={(event) => update(key,
                        event.target.checked ? [...selected, value] : selected.filter((item) => item !== value))} />
                    {key === 'node_kinds' ? kinds[value] : value}
                  </label>
                ))}
              </details>
            );
          })}
          <label> Bố cục
            <select value={layout} onChange={(event) => update('layout', [event.target.value])}>
              <option value="hierarchy">Phân tầng</option>
              <option value="force">Lực hút</option>
              <option value="concentric">Đồng tâm</option>
            </select>
          </label>
          <label><input type="checkbox" checked={grouping} onChange={(event) => update('group_by', [event.target.checked ? 'host' : 'asset'])} /> Nhóm theo máy chủ</label>
          <label><input type="checkbox" checked={params.get('kev') === 'true'} onChange={(event) => update('kev', event.target.checked ? ['true'] : [])} /> Chỉ KEV</label>
        </aside>
        <div className="graph-main">
          {error && <ErrorDisplay error={error} onRetry={() => setRetry(retry + 1)} />}
          {interactions.error && <ErrorDisplay error={interactions.error} />}
          {interactions.pendingPath && <p role="status" className="graph-limits">Đang nạp đường nguồn gốc…</p>}
          {destination && interactions.paths && <div className="graph-path-controls">
            {interactions.paths.paths.length > 0
              ? <label>Đường từ seed <select aria-label="Đường từ seed" value={pathIndex}
                  onChange={(event) => update('path_index', [event.target.value])}>
                  {interactions.paths.paths.map((_, index) => <option key={index} value={index}>Đường {index + 1}</option>)}
                </select></label>
              : <span role="status">Chưa tìm thấy đường từ seed.</span>}
            <button type="button" className="btn btn-sm" onClick={() => update('path', [])}>Bỏ tô đường</button>
            {interactions.paths.truncated && <TruncatedBanner truncated customMessage={
              (interactions.paths.truncation_reasons.includes('timeout') ? 'Truy vấn hết thời gian. ' : '')
              + 'Tối đa ' + interactions.paths.limits_applied.max_depth + ' bước, '
              + interactions.paths.limits_applied.max_paths + ' đường và '
              + interactions.paths.limits_applied.timeout_ms + ' ms.'
            } />}
          </div>}
          {pageError && <ErrorDisplay error={pageError} onRetry={loadPage} />}
          {allElements.length > elements.length && <TruncatedBanner truncated customMessage={
            'Khung xem hiển thị tối đa ' + maxNodes + ' nút và ' + maxEdges + ' cạnh.'
          } />}
          {data?.truncated && <TruncatedBanner truncated customMessage={
            (data.truncation_reasons.includes('timeout') ? 'Truy vấn hết thời gian. ' : 'Kết quả được giới hạn. ')
            + (limits ? 'Tối đa ' + limits.max_nodes + ' nút, ' + limits.max_edges + ' cạnh mỗi trang và ' + limits.timeout_ms + ' ms.' : '')
          } />}
          {!hasScope ? <div className="graph-state">Chọn dự án để mở đồ thị.</div>
            : loading ? <div className="graph-state graph-skeleton" role="status">Đang nạp đồ thị…</div>
            : !error && data && data.nodes.length === 0 && !data.truncated ?
              <div className="graph-state">Chưa có tài sản phù hợp. <Link to="/activity">Xem hoạt động</Link></div>
              : elements.length > 0 && <GraphCanvas key={requestKey} elements={elements} focus={focus || searchFocus || ''}
                onSelect={(id) => update('focus', [id])} onExpand={expandNode} anchor={interactions.anchor || destination}
                layout={layout} pathIds={pathIds} />}
          {data && <div className="graph-legend" aria-label="Chú giải">
            <span>{elements.filter((item) => item.group === 'nodes').length} nút · {elements.filter((item) => item.group === 'edges').length} cạnh</span>
            {([...new Set(data.nodes.map((item) => item.kind))]).map((kind) => <span key={kind} data-kind={kind}>{(kinds[kind] ?? kind)}</span>)}
            {data.next_cursor && <button className="btn btn-sm" type="button" disabled={more} onClick={loadPage}>Tải trang tiếp</button>}
          </div>}
          {limits && <small className="graph-limits">Trang {limits.page_size} nút · Trần {limits.max_edges} cạnh · {limits.timeout_ms} ms</small>}
        </div>
        <aside className={'graph-inspector' + (node || edge || host ? ' graph-sheet-open' : '')} aria-label="Chi tiết đồ thị">
          {host ? <>
            <div className="graph-details-heading">
              <strong>{host.data.label}</strong>
              <button type="button" className="btn btn-sm" aria-label="Đóng chi tiết" onClick={closeDetail}><X size={16} /></button>
            </div>
            {detailControls}
          </> : <GraphDetails key={focus} node={node} edge={edge} allNodes={nodes} historical={Boolean(params.get('as_of'))} onClose={closeDetail} controls={detailControls} />}
        </aside>
      </div>
    </section>
  );
}
