import React, { useState } from 'react';
import { Edit3 } from 'lucide-react';
import { apiClient, toUiError } from '../api/client';
import type { Project, UiError } from '../api/types';
import { FINDING_SEVERITY_OPTIONS } from '../utils/findings';
import { ErrorDisplay, InlineFieldError } from './ErrorDisplay';

type Severity = NonNullable<Project['severity_min_report']>;

export const TriageSettingsCard: React.FC<{
  project: Project;
  onSaved: (updated: Project) => void;
}> = ({ project, onSaved }) => {
  const [editing, setEditing] = useState(false);
  const [severity, setSeverity] = useState<Severity | ''>('');
  const [confidence, setConfidence] = useState('');
  const [confidenceError, setConfidenceError] = useState<string | undefined>(undefined);
  const [error, setError] = useState<UiError | null>(null);
  const [saving, setSaving] = useState(false);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    const value = confidence.trim() === '' ? null : Number(confidence);
    if (value !== null && !(value >= 0 && value <= 1)) {
      setConfidenceError('Độ tin cậy phải là số từ 0 đến 1.');
      return;
    }
    setConfidenceError(undefined);
    setError(null);
    try {
      setSaving(true);
      onSaved(
        await apiClient.updateProject(project.project_id, {
          severity_min_report: severity || null,
          ai_confirm_min_confidence: value,
        })
      );
      setEditing(false);
    } catch (err: unknown) {
      setError(toUiError(err, `/projects/${project.project_id}`));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="card">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
        <div className="card-title">
          <span>Ngưỡng phân loại finding</span>
        </div>
        {project.status !== 'CLOSED' && !editing && (
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              setSeverity(project.severity_min_report ?? '');
              setConfidence(project.ai_confirm_min_confidence?.toString() ?? '');
              setConfidenceError(undefined);
              setError(null);
              setEditing(true);
            }}
          >
            <Edit3 size={13} /> Sửa ngưỡng
          </button>
        )}
      </div>

      {editing ? (
        <form onSubmit={save} noValidate>
          {error && <ErrorDisplay error={error} />}
          <div className="form-field">
            <label className="form-label" htmlFor="triage-severity-min">
              Mức tối thiểu trong danh sách finding (severity_min_report)
            </label>
            <select
              id="triage-severity-min"
              className="form-select"
              value={severity}
              onChange={(e) => setSeverity(e.target.value as Severity | '')}
            >
              <option value="">Hiện mọi mức</option>
              {FINDING_SEVERITY_OPTIONS.map((option) => (
                <option key={option} value={option}>
                  {option}
                </option>
              ))}
            </select>
          </div>
          <div className="form-field">
            <label className="form-label" htmlFor="triage-ai-confidence">
              Độ tin cậy tối thiểu để AI tự xác nhận (ai_confirm_min_confidence, 0–1)
            </label>
            <input
              id="triage-ai-confidence"
              type="number"
              min="0"
              max="1"
              step="0.01"
              className="form-input"
              placeholder="Để trống = AI không tự xác nhận"
              value={confidence}
              onChange={(e) => setConfidence(e.target.value)}
            />
            <InlineFieldError clientError={confidenceError} />
            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)', marginTop: 4 }}>
              AI không bao giờ tự xác nhận finding thuộc CISA KEV.
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-sm" onClick={() => setEditing(false)} disabled={saving}>
              Hủy
            </button>
            <button type="submit" className="btn btn-sm btn-primary" disabled={saving}>
              Lưu ngưỡng
            </button>
          </div>
        </form>
      ) : (
        <div style={{ fontSize: 'var(--text-xs)', display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div>
            <strong>Mức tối thiểu hiển thị:</strong> {project.severity_min_report ?? 'Hiện mọi mức'}
          </div>
          <div>
            <strong>AI tự xác nhận:</strong>{' '}
            {project.ai_confirm_min_confidence == null
              ? 'Tắt'
              : `Độ tin cậy từ ${project.ai_confirm_min_confidence} (không áp dụng cho KEV)`}
          </div>
        </div>
      )}
    </div>
  );
};
