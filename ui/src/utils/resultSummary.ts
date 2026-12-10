import type { ScanJob } from '../api/types';

export type JobResultSummary = NonNullable<ScanJob['result_summary']>;

/**
 * Single lookup table mapping M27 Observation predicates to plain Vietnamese labels.
 * Unknown predicates fall back to `<count> <raw_predicate>` and are never hidden.
 */
export const PREDICATE_LABELS_VI: Record<string, string> = {
  'net.port_state': 'dịch vụ mở',
  'service.protocol': 'giao thức',
  'service.product': 'sản phẩm/phiên bản',
  'service.banner': 'banner dịch vụ',
  'http.technology': 'công nghệ',
  'http.status': 'phản hồi HTTP',
  'http.title': 'tiêu đề web',
  'http.headers': 'header HTTP',
  'tls.certificate': 'chứng chỉ TLS',
  'tls.server': 'cấu hình TLS',
  'dns.record': 'bản ghi DNS',
  'dns.resolves': 'phân giải DNS',
  'dns.wildcard': 'wildcard DNS',
  'web.discovered_by': 'URL phát hiện',
  'net.asn': 'thông tin ASN',
  'net.cdn': 'CDN/WAF',
  'artifact.digest': 'digest artifact',
  'artifact.sbom': 'bản kiểm kê SBOM',
  'package.installed': 'gói phần mềm',
  'osint.mentioned_in': 'nguồn OSINT',
  'osint.lookalike_of': 'tên miền giả mạo',
  'asset.seen': 'tài sản ghi nhận',
};

export const NEW_ASSET_KIND_LABELS_VI: Record<string, string> = {
  domain: 'tên miền mới',
  ip: 'IP mới',
  service: 'dịch vụ mới',
  application: 'ứng dụng mới',
  url: 'URL mới',
  vulnerability: 'lỗ hổng mới',
  oci_image: 'image mới',
  artifact: 'artifact mới',
  package: 'gói mới',
};

/**
 * Builds a single plain-Vietnamese summary line from `job.result_summary`.
 * Returns `null` when `result_summary` is absent so older jobs show no line and never guess.
 */
export function formatResultSummaryLine(summary?: JobResultSummary | null): string | null {
  if (!summary) return null;

  const countParts = Object.entries(summary.counts ?? {})
    .filter(([, count]) => typeof count === 'number' && count > 0)
    .map(([predicate, count]) => {
      const label = PREDICATE_LABELS_VI[predicate];
      return label ? `${count} ${label}` : `${count} ${predicate}`;
    });

  if (countParts.length > 0) {
    return countParts.join(' · ');
  }

  const assetParts = Object.entries(summary.new_assets ?? {})
    .filter(([, count]) => typeof count === 'number' && count > 0)
    .map(([kind, count]) => {
      const label = NEW_ASSET_KIND_LABELS_VI[kind];
      return label ? `${count} ${label}` : `${count} ${kind} mới`;
    });

  if (assetParts.length > 0) {
    return assetParts.join(' · ');
  }

  return 'Không có phát hiện mới';
}

export function formatNewAssetsLine(summary?: JobResultSummary | null): string | null {
  if (!summary) return null;
  const parts = Object.entries(summary.new_assets ?? {})
    .filter(([, count]) => typeof count === 'number' && count > 0)
    .map(([kind, count]) => {
      const label = NEW_ASSET_KIND_LABELS_VI[kind];
      return label ? `${count} ${label}` : `${count} ${kind} mới`;
    });
  return parts.length > 0 ? parts.join(' · ') : null;
}

export interface ResultSummaryBadges {
  coverageIncomplete: boolean;
  limitationsCount: number;
  quarantinedCount: number;
}

export function getResultSummaryBadges(summary?: JobResultSummary | null): ResultSummaryBadges {
  if (!summary) {
    return { coverageIncomplete: false, limitationsCount: 0, quarantinedCount: 0 };
  }
  return {
    coverageIncomplete: summary.coverage?.complete === false,
    limitationsCount: summary.coverage?.limitations.total ?? 0,
    quarantinedCount: summary.quarantined ?? 0,
  };
}
