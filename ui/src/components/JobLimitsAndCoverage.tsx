import type { CoverageLimitationItem, ScanJob } from '../api/types';

function formatDestination(item: CoverageLimitationItem): string | null {
  const parts: string[] = [];
  if (item.destination?.host) {
    parts.push(`host: ${item.destination.host}`);
  }
  if (item.destination?.address) {
    parts.push(`IP: ${item.destination.address}`);
  }
  if (item.destination?.ports && item.destination.ports.length > 0) {
    const portList = item.destination.ports.join(', ');
    const totalSuffix =
      typeof item.destination.ports_total === 'number' &&
      item.destination.ports_total > item.destination.ports.length
        ? ` (tổng ${item.destination.ports_total})`
        : '';
    parts.push(`cổng: ${portList}${totalSuffix}`);
  } else if (typeof item.destination?.ports_total === 'number') {
    parts.push(`tổng cổng: ${item.destination.ports_total}`);
  }
  if (item.subjects && item.subjects.length > 0) {
    parts.push(`đối tượng: ${item.subjects.join(', ')}`);
  }
  return parts.length > 0 ? parts.join(' · ') : null;
}

interface JobLimitsAndCoverageProps {
  job: ScanJob;
}

/**
 * Displays tool-applied effective limits (`job.effective_limits`) and
 * per-host/port coverage limitations (`job.result_summary.coverage.limitations`).
 */
export function JobLimitsAndCoverage({ job }: JobLimitsAndCoverageProps) {
  const effective = job.effective_limits;
  const hasEffective =
    effective != null &&
    (effective.rate_limit !== undefined || effective.concurrency !== undefined);

  const limitations = job.result_summary?.coverage?.limitations;
  const hasLimitations = limitations != null && (limitations.total > 0 || limitations.items.length > 0);

  if (!hasEffective && !hasLimitations) {
    return null;
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      {hasEffective && effective && (
        <div
          style={{
            padding: 8,
            backgroundColor: 'var(--subtle)',
            border: '1px solid var(--line)',
            borderRadius: 'var(--radius-sm)',
            display: 'flex',
            flexDirection: 'column',
            gap: 4,
            fontSize: 'var(--text-xs)',
          }}
        >
          <div style={{ fontWeight: 600, color: 'var(--ink)' }}>Giới hạn hiệu lực công cụ đã nhận</div>
          <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', color: 'var(--muted)' }}>
            {effective.rate_limit !== undefined && (
              <span>
                Tốc độ (rate_limit): <strong className="mono tabular" style={{ color: 'var(--ink)' }}>{effective.rate_limit}</strong>
              </span>
            )}
            {effective.concurrency !== undefined && (
              <span>
                Đồng thời (concurrency): <strong className="mono tabular" style={{ color: 'var(--ink)' }}>{effective.concurrency}</strong>
              </span>
            )}
          </div>
        </div>
      )}

      {hasLimitations && limitations && (
        <div
          style={{
            padding: 8,
            backgroundColor: 'var(--warning-bg)',
            border: '1px solid var(--warning)',
            borderRadius: 'var(--radius-sm)',
            display: 'flex',
            flexDirection: 'column',
            gap: 6,
            fontSize: 'var(--text-xs)',
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <span style={{ fontWeight: 600, color: 'var(--warning)' }}>
              Chi tiết giới hạn phủ sóng ({limitations.total})
            </span>
            {limitations.truncated && (
              <span className="mono" style={{ color: 'var(--warning)', fontWeight: 600 }}>
                hiển thị {limitations.items.length}/{limitations.total}
              </span>
            )}
          </div>

          {limitations.items.length > 0 ? (
            <ul style={{ margin: 0, paddingLeft: 16, display: 'flex', flexDirection: 'column', gap: 6 }}>
              {limitations.items.map((item, idx) => {
                const dest = formatDestination(item);
                return (
                  <li key={`${item.code}-${idx}`} style={{ color: 'var(--ink)' }}>
                    <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                      <span className="brand-badge mono" style={{ fontSize: '10.5px' }}>
                        {item.code}
                      </span>
                      {dest && <span className="mono" style={{ color: 'var(--muted)' }}>{dest}</span>}
                    </div>
                    <div style={{ marginTop: 2 }}>{item.message}</div>
                  </li>
                );
              })}
            </ul>
          ) : (
            <div style={{ color: 'var(--ink)' }}>
              Lịch sử chỉ ghi nhận tổng {limitations.total} giới hạn; chi tiết host/cổng bị bỏ qua không có sẵn cho job cũ này.
            </div>
          )}
        </div>
      )}
    </div>
  );
}
