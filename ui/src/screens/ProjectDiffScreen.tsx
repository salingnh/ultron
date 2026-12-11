import React, { useCallback, useEffect, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import { ChevronLeft, GitCompare, AlertTriangle } from 'lucide-react';
import { apiClient, toUiError } from '../api/client';
import type { CampaignSummary, ProjectDiff, UiError } from '../api/types';
import { ErrorDisplay } from '../components/ErrorDisplay';
import { SeverityChip, StatusChip } from '../components/StatusChip';
import { formatIsoDateTime } from '../utils/projectFormat';

export const ProjectDiffScreen: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const [searchParams, setSearchParams] = useSearchParams();

  const [campaigns, setCampaigns] = useState<CampaignSummary[]>([]);
  const [campaignId, setCampaignId] = useState<string>(searchParams.get('campaign_id') ?? '');
  const [baseCampaignId, setBaseCampaignId] = useState<string>(
    searchParams.get('base_campaign_id') ?? ''
  );
  const [diff, setDiff] = useState<ProjectDiff | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<UiError | null>(null);

  const loadRunsAndDiff = useCallback(
    async (projectId: string, cid?: string, bcid?: string) => {
      try {
        setLoading(true);
        setError(null);
        const [runsRes, diffRes] = await Promise.all([
          apiClient.listProjectCampaigns(projectId, { limit: 100, include_skipped: false }),
          apiClient.diffProjectCampaigns(projectId, {
            ...(cid ? { campaign_id: cid } : {}),
            ...(bcid ? { base_campaign_id: bcid } : {}),
          }),
        ]);
        const summaries = runsRes.items
          .filter((item) => item.kind === 'campaign' && item.campaign)
          .map((item) => item.campaign!);
        setCampaigns(summaries);
        setDiff(diffRes);
        setCampaignId(diffRes.campaign.campaign_id);
        setBaseCampaignId(diffRes.base.campaign_id);
      } catch (err: unknown) {
        setError(toUiError(err, `/projects/${projectId}/diff`));
      } finally {
        setLoading(false);
      }
    },
    []
  );

  useEffect(() => {
    if (!id) return;
    void loadRunsAndDiff(
      id,
      searchParams.get('campaign_id') ?? undefined,
      searchParams.get('base_campaign_id') ?? undefined
    );
  }, [id, searchParams, loadRunsAndDiff]);

  const handleApplySelection = (e: React.FormEvent) => {
    e.preventDefault();
    const next = new URLSearchParams();
    if (campaignId) next.set('campaign_id', campaignId);
    if (baseCampaignId) next.set('base_campaign_id', baseCampaignId);
    setSearchParams(next);
  };

  return (
    <div>
      <div className="filter-bar">
        <div>
          <div style={{ marginBottom: 8 }}>
            <Link
              to={id ? `/projects/${id}` : '/projects'}
              className="btn btn-sm"
              style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}
            >
              <ChevronLeft size={14} /> Quay lại chi tiết dự án
            </Link>
          </div>
          <h1 style={{ fontSize: 'var(--text-xl)', fontWeight: 700, color: 'var(--ink)' }}>
            So sánh lượt chạy (Project Diff)
          </h1>
          <p style={{ fontSize: 'var(--text-sm)', color: 'var(--muted)', marginTop: 2 }}>
            Đối chiếu độ phủ, tài sản, dịch vụ, phiên bản và phát hiện giữa hai lượt chạy của dự án.
          </p>
        </div>

        {campaigns.length >= 2 && (
          <form onSubmit={handleApplySelection} className="filter-group" style={{ flexWrap: 'wrap' }}>
            <select
              className="form-select"
              aria-label="Lượt đích (campaign)"
              value={campaignId}
              onChange={(e) => setCampaignId(e.target.value)}
            >
              {campaigns.map((c) => (
                <option key={c.campaign_id} value={c.campaign_id}>
                  Lượt #{c.run_no} ({c.status})
                </option>
              ))}
            </select>
            <span style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>so với</span>
            <select
              className="form-select"
              aria-label="Lượt gốc (base)"
              value={baseCampaignId}
              onChange={(e) => setBaseCampaignId(e.target.value)}
            >
              {campaigns.map((c) => (
                <option key={c.campaign_id} value={c.campaign_id}>
                  Gốc #{c.run_no} ({c.status})
                </option>
              ))}
            </select>
            <button type="submit" className="btn btn-primary">
              <GitCompare size={14} /> So sánh
            </button>
          </form>
        )}
      </div>

      {error && (
        <div style={{ marginBottom: 16 }}>
          <ErrorDisplay error={error} />
        </div>
      )}

      {loading ? (
        <div className="card" style={{ padding: 32, textAlign: 'center', color: 'var(--muted)' }}>
          Đang tính toán khác biệt giữa hai lượt chạy...
        </div>
      ) : diff ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {diff.truncated && (
            <div
              className="card"
              role="note"
              style={{
                backgroundColor: 'var(--warning-bg)',
                borderColor: 'var(--warning)',
                color: 'var(--warning)',
                display: 'flex',
                alignItems: 'center',
                gap: 8,
                fontSize: 'var(--text-xs)',
              }}
            >
              <AlertTriangle size={16} />
              <span>
                Kết quả đã bị cắt bớt theo giới hạn hiển thị (tối đa 200 mục mỗi nhóm); hãy xem số đếm tổng ở từng nhóm.
              </span>
            </div>
          )}

          {/* Coverage & Sides */}
          <div className="form-layout-2col">
            <div className="card">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
                <strong>Lượt đang xem: #{diff.campaign.run_no}</strong>
                <StatusChip status={diff.campaign.status} size="sm" />
                <span className="brand-badge">Mục tiêu v{diff.campaign.target_version}</span>
              </div>
              <div className="mono tabular" style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
                Tạo lúc: {formatIsoDateTime(diff.campaign.created_at)}
              </div>
              <div style={{ marginTop: 8, fontSize: 'var(--text-xs)' }}>
                Phủ sóng: <strong>{diff.coverage.campaign.subjects_covered}</strong> đối tượng ·{' '}
                <strong>{diff.coverage.campaign.jobs_succeeded}</strong> job đạt ·{' '}
                <strong>{diff.coverage.campaign.jobs_incomplete}</strong> job chưa đủ phủ sóng
              </div>
            </div>

            <div className="card">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
                <strong>Lượt gốc (Base): #{diff.base.run_no}</strong>
                <StatusChip status={diff.base.status} size="sm" />
                <span className="brand-badge">Mục tiêu v{diff.base.target_version}</span>
              </div>
              <div className="mono tabular" style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
                Tạo lúc: {formatIsoDateTime(diff.base.created_at)}
              </div>
              <div style={{ marginTop: 8, fontSize: 'var(--text-xs)' }}>
                Phủ sóng: <strong>{diff.coverage.base.subjects_covered}</strong> đối tượng ·{' '}
                <strong>{diff.coverage.base.jobs_succeeded}</strong> job đạt ·{' '}
                <strong>{diff.coverage.base.jobs_incomplete}</strong> job chưa đủ phủ sóng
              </div>
            </div>
          </div>

          {/* Symmetric buckets: Assets & Services */}
          <div className="form-layout-2col">
            <BucketCard title="Tài sản (Assets)" bucket={diff.assets} />
            <BucketCard title="Dịch vụ (Services)" bucket={diff.services} />
          </div>

          {/* Versions */}
          <div className="card">
            <div className="card-title" style={{ marginBottom: 10 }}>
              <span>Thay đổi phiên bản (Versions)</span>
              <span className="brand-badge">
                Đổi: {diff.versions.counts.changed} · Chưa phủ ở lượt này: {diff.versions.counts.base_uncovered}
              </span>
            </div>
            {diff.versions.changed.length === 0 && diff.versions.base_uncovered.length === 0 ? (
              <div style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>Không có thay đổi phiên bản.</div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 'var(--text-xs)' }}>
                {diff.versions.changed.map((v, i) => (
                  <div key={`vc-${i}`} className="mono">
                    <strong>{v.canonical_key}</strong> ({v.predicate}): {v.previous ?? '—'} → {v.current}
                  </div>
                ))}
                {diff.versions.base_uncovered.map((v, i) => (
                  <div key={`vu-${i}`} className="mono" style={{ color: 'var(--muted)' }}>
                    [Chưa phủ ở lượt mới] {v.canonical_key} ({v.predicate}): {v.current}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Findings */}
          <div className="card">
            <div className="card-title" style={{ marginBottom: 10, flexWrap: 'wrap', gap: 8 }}>
              <span>Phát hiện (Findings)</span>
              <span className="brand-badge">Mới: {diff.findings.counts.new}</span>
              <span className="brand-badge">Mở: {diff.findings.counts.open}</span>
              <span className="brand-badge">Đã khắc phục: {diff.findings.counts.fixed}</span>
              <span className="brand-badge">Tái phát: {diff.findings.counts.regressed}</span>
              <span className="brand-badge">Chưa xác minh: {diff.findings.counts.unverified}</span>
              <span className="brand-badge">Chưa phủ ở lượt mới: {diff.findings.counts.base_uncovered}</span>
            </div>

            {(
              [
                ['Mới phát hiện', diff.findings.new],
                ['Tái phát (Regressed)', diff.findings.regressed],
                ['Đã khắc phục (Fixed)', diff.findings.fixed],
                ['Vẫn mở (Open)', diff.findings.open],
                ['Chưa xác minh (Unverified)', diff.findings.unverified],
                ['Chưa phủ ở lượt mới (Base uncovered)', diff.findings.base_uncovered],
              ] as const
            ).map(([label, list]) =>
              list.length > 0 ? (
                <div key={label} style={{ marginBottom: 10 }}>
                  <div style={{ fontSize: 'var(--text-xs)', fontWeight: 700, marginBottom: 4 }}>{label}</div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    {list.map((f) => (
                      <div
                        key={f.finding_id}
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: 8,
                          flexWrap: 'wrap',
                          fontSize: 'var(--text-xs)',
                          padding: '6px 8px',
                          border: '1px solid var(--line)',
                          borderRadius: 'var(--radius-sm)',
                        }}
                      >
                        <SeverityChip severity={f.severity} size="sm" />
                        <StatusChip status={f.status} kind="finding" size="sm" />
                        <Link to={`/findings/${f.finding_id}`} style={{ fontWeight: 600 }}>
                          {f.title || f.rule_id}
                        </Link>
                        <span className="mono" style={{ color: 'var(--muted)' }}>
                          {f.asset_key}
                        </span>
                        {f.tag && <span className="brand-badge">{f.tag}</span>}
                      </div>
                    ))}
                  </div>
                </div>
              ) : null
            )}
          </div>

          {/* Intel between */}
          <div className="card" style={{ fontSize: 'var(--text-xs)' }}>
            <strong>Thông tin tình báo giữa hai lượt (intel_between):</strong>{' '}
            <span className="mono tabular">{diff.intel_between.count}</span> mục
          </div>
        </div>
      ) : null}
    </div>
  );
};

interface BucketCardProps {
  title: string;
  bucket: ProjectDiff['assets'];
}

const BucketCard: React.FC<BucketCardProps> = ({ title, bucket }) => {
  const sections = [
    { key: 'new', label: `Mới (${bucket.counts.new})`, items: bucket.new },
    { key: 'gone', label: `Không còn thấy (${bucket.counts.gone})`, items: bucket.gone },
    { key: 'base_uncovered', label: `Chưa phủ ở lượt gốc (${bucket.counts.base_uncovered})`, items: bucket.base_uncovered },
    { key: 'uncovered', label: `Chưa phủ ở lượt mới (${bucket.counts.uncovered})`, items: bucket.uncovered },
  ];

  return (
    <div className="card">
      <div className="card-title" style={{ marginBottom: 10 }}>
        <span>{title}</span>
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 'var(--text-xs)' }}>
        {sections.map((sec) => (
          <div key={sec.key}>
            <div style={{ fontWeight: 700, marginBottom: 2 }}>{sec.label}</div>
            {sec.items.length === 0 ? (
              <div style={{ color: 'var(--muted)' }}>—</div>
            ) : (
              <ul style={{ margin: 0, paddingLeft: 16 }}>
                {sec.items.map((item, idx) => (
                  <li key={`${sec.key}-${idx}`} className="mono">
                    {item.canonical_key} <span style={{ color: 'var(--muted)' }}>({item.kind})</span>
                    {item.tag ? ` [${item.tag}]` : ''}
                  </li>
                ))}
              </ul>
            )}
          </div>
        ))}
      </div>
    </div>
  );
};
