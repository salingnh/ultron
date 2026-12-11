import type { components } from '../api/schema';
import type { ServiceRowData } from '../api/types';
import { CopyableId } from '../components/CopyableId';
import { ServiceTable } from '../components/ServiceTable';
import type { GraphView } from '../components/graph/graphModel';

export type TableSort = 'product' | 'version';
const sortText = new Intl.Collator('vi', { numeric: true, sensitivity: 'base' });

function parseServiceCanonicalKey(key: string): { host: string; port: string; transport: string } {
  // Format: service:<ip>:<port>/<tcp|udp> or service:[<ipv6>]:<port>/<tcp|udp>
  const body = key.startsWith('service:') ? key.slice('service:'.length) : key;
  const slashIdx = body.lastIndexOf('/');
  const transport = slashIdx >= 0 ? body.slice(slashIdx + 1) : '';
  const hostPort = slashIdx >= 0 ? body.slice(0, slashIdx) : body;
  const colonIdx = hostPort.lastIndexOf(':');
  if (colonIdx < 0) {
    return { host: hostPort, port: '—', transport: transport || '—' };
  }
  const rawHost = hostPort.slice(0, colonIdx);
  const port = hostPort.slice(colonIdx + 1);
  return {
    host: rawHost.replace(/^\[|\]$/g, ''),
    port: port || '—',
    transport: transport || '—',
  };
}

export function GraphTables({ data, view, search, sort, descending, onSort, onFocus }: {
  data: GraphView;
  view: 'services' | 'assets';
  search: string;
  sort: TableSort;
  descending: boolean;
  onSort: (column: TableSort) => void;
  onFocus: (nodeId: string, expand?: boolean) => void;
}) {
  const query = search.trim().toLowerCase();
  const assets = data.nodes.filter((node): node is components['schemas']['GraphAssetNode'] =>
    node.type === 'asset' && (!query || (view === 'assets'
      ? [node.canonical_key, node.kind, node.exposure, node.criticality]
      : [node.canonical_key, node.product, node.version, node.cpe]
    ).some((field) => field?.toLowerCase().includes(query)))
  );
  if (view === 'services') {
    const clusters = new Map(data.nodes.flatMap((node) => node.type === 'cve_cluster' ? [[node.anchor, node]] : []));
    const rows = assets.filter((asset) => asset.kind === 'service' || asset.kind === 'application').map((asset): ServiceRowData => {
      const address = asset.kind === 'service' ? parseServiceCanonicalKey(asset.canonical_key) : applicationAddress(asset.canonical_key);
      const counts = clusters.get(asset.id)?.counts;
      return {
        asset, ...address, protocol: address.transport, product: asset.product ?? '', version: asset.version ?? '', cpe: asset.cpe ?? '',
        candidates: [], candidateCount: counts?.total ?? 0, kevCount: counts?.kev ?? 0, truncatedCandidates: false,
        criticalCount: counts?.critical, highCount: counts?.high,
      };
    }).sort((left, right) => {
      const valueA = left[sort];
      const valueB = right[sort];
      if (valueA && valueB) return sortText.compare(valueA, valueB) * (descending ? -1 : 1);
      return Number(Boolean(valueB)) - Number(Boolean(valueA));
    });
    return <ServiceTable rows={rows} onFocusInGraph={(assetId) => onFocus('asset:' + assetId)}
      sort={{ column: sort, descending, onSort }}
      onOpenCandidates={(row) => {
        const cluster = clusters.get('asset:' + row.asset.asset_id);
        if (cluster) onFocus(cluster.id, true);
      }} />;
  }
  if (!assets.length) return <div className="graph-state">Không tìm thấy tài sản nào phù hợp.</div>;
  return <div className="table-container" role="region" aria-label="Cuộn bảng tài sản" tabIndex={0}>
    <table className="data-table" aria-label="Bảng tài sản số">
      <thead><tr>
        <th>Khóa chuẩn (Canonical Key)</th><th>Loại</th><th>Môi trường (Exposure)</th>
        <th>Mức quan trọng</th><th>Quan sát lần đầu</th><th>Quan sát gần nhất</th><th>Nguồn gốc</th>
      </tr></thead>
      <tbody>{assets.map((asset) => <tr key={asset.id}>
        <td><CopyableId value={asset.canonical_key} /><CopyableId value={asset.asset_id} prefix="ID" /></td>
        <td><span className="brand-badge">{asset.kind}</span></td>
        <td>{asset.exposure ? <span className={`status-chip ${asset.exposure === 'internet' ? 'warning' : 'neutral'}`}>
          {asset.exposure}</span> : '—'}</td>
        <td>{asset.criticality ? <span className="brand-badge">{asset.criticality}</span> : '—'}</td>
        <td><time dateTime={asset.first_seen}>{new Date(asset.first_seen).toLocaleDateString('vi-VN')}</time></td>
        <td><time dateTime={asset.last_seen}>{new Date(asset.last_seen).toLocaleDateString('vi-VN')}</time></td>
        <td><button type="button" className="btn btn-sm" onClick={() => onFocus(asset.id, true)}>Nguồn gốc</button></td>
      </tr>)}</tbody>
    </table>
  </div>;
}

function applicationAddress(key: string) {
  const address = key.replace(/^(app|application):/, '');
  try {
    const url = new URL(address);
    const transport = url.protocol.slice(0, -1);
    return { host: url.hostname, port: url.port || ({ http: '80', https: '443' }[transport] ?? '—'), transport };
  } catch {
    return { host: address, port: '—', transport: '—' };
  }
}
