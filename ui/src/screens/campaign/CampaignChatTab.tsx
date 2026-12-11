import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { apiClient, generateIdempotencyKey, toUiError } from '../../api/client';
import type { CampaignChatCitation, CampaignChatEntry, CampaignChatTranscript, UiError } from '../../api/types';
import { ErrorDisplay } from '../../components/ErrorDisplay';
import { useCampaignContext } from '../../utils/outlet';
import { campaignPath, projectPath } from '../../utils/routes';

const KIND_LABELS: Record<CampaignChatCitation['kind'], string> = {
  campaign: 'Lượt chạy',
  policy: 'Chính sách',
  activity: 'Hoạt động',
  job: 'Job',
  finding: 'Finding',
  asset: 'Tài sản',
};

function citationPath(projectId: string, campaignId: string, { kind, id }: CampaignChatCitation): string {
  const run = (tab: Parameters<typeof campaignPath>[2]) => campaignPath(projectId, campaignId, tab);
  switch (kind) {
    case 'job':
      return `${run('jobs')}?job_id=${encodeURIComponent(id)}`;
    case 'finding':
      return `${run('results')}?finding_id=${encodeURIComponent(id)}`;
    case 'asset':
      return `${projectPath(projectId, 'graph')}?focus=${encodeURIComponent(`asset:${id}`)}&expand=1`;
    case 'activity':
      return `${run('progress')}#${encodeURIComponent(id)}`;
    case 'policy':
      return run('policy');
    default:
      return run('progress');
  }
}

/** The answer is model output over target-derived data: text nodes only, `[n]` becomes a link. */
const AnswerText: React.FC<{ entry: CampaignChatEntry; path: (citation: CampaignChatCitation) => string }> = ({
  entry,
  path,
}) => (
  <p style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
    {entry.answer.split(/(\[\d+\])/).map((part, index) => {
      const marker = /^\[(\d+)\]$/.exec(part);
      const citation = marker ? entry.citations[Number(marker[1]) - 1] : undefined;
      return citation ? (
        <Link key={index} to={path(citation)}>{part}</Link>
      ) : (
        <React.Fragment key={index}>{part}</React.Fragment>
      );
    })}
  </p>
);

const usd = (value: number) => `$${value.toFixed(2)}`;

export const CampaignChatTab: React.FC = () => {
  const { campaign } = useCampaignContext();
  const campaignId = campaign.campaign_id;
  const projectId = campaign.project_id;
  const [transcript, setTranscript] = useState<CampaignChatTranscript | null>(null);
  const [loadError, setLoadError] = useState<UiError | null>(null);
  const [question, setQuestion] = useState('');
  const [sending, setSending] = useState(false);
  const [sendError, setSendError] = useState<UiError | null>(null);
  // A resend of the same question reuses its key, so a lost response is not paid for twice.
  const attempt = useRef<{ question: string; key: string } | null>(null);

  const load = useCallback(async () => {
    try {
      setLoadError(null);
      setTranscript(await apiClient.getCampaignChat(campaignId));
    } catch (err: unknown) {
      setLoadError(toUiError(err, `/campaigns/${campaignId}/chat`));
    }
  }, [campaignId]);

  useEffect(() => {
    void load();
  }, [load]);

  if (loadError) return <ErrorDisplay error={loadError} onRetry={() => void load()} />;
  if (!transcript) {
    return (
      <div className="state-box">
        <div className="state-title">Đang nạp hội thoại...</div>
      </div>
    );
  }

  const { max_cost_usd_per_day: cap, spent_today_usd: spent } = transcript.budget;
  const blocked =
    cap <= 0
      ? 'Chat đang tắt cho dự án này (trần chi phí bằng 0).'
      : spent >= cap
      ? 'Đã hết trần chi phí chat hôm nay. Tăng trần hoặc chờ sang ngày mới (UTC).'
      : null;
  const path = (citation: CampaignChatCitation) => citationPath(projectId, campaignId, citation);

  const send = async (event: React.FormEvent) => {
    event.preventDefault();
    const text = question.trim();
    if (!text || sending || blocked) return;
    if (attempt.current?.question !== text) attempt.current = { question: text, key: generateIdempotencyKey() };
    try {
      setSending(true);
      setSendError(null);
      const { entry, budget } = await apiClient.askCampaignChat(campaignId, text, attempt.current.key);
      attempt.current = null;
      setTranscript((current) => current && { ...current, budget, items: [...current.items, entry] });
      setQuestion('');
    } catch (err: unknown) {
      setSendError(toUiError(err, `/campaigns/${campaignId}/chat`));
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h2 className="card-title">Hỏi agent</h2>
          <p style={{ color: 'var(--muted)', fontSize: 'var(--text-xs)' }}>
            Chỉ hỏi đáp trên dữ liệu đã ghi của lượt chạy này; không điều khiển agent. Mỗi ý trả lời kèm bản ghi
            nguồn.
          </p>
        </div>
        <div data-testid="chat-budget" style={{ fontSize: 'var(--text-xs)', textAlign: 'right' }}>
          Chi phí chat hôm nay của dự án: <strong className="tabular">{usd(spent)} / {usd(cap)}</strong>
          <br />
          <Link to={projectPath(projectId, 'settings')}>Cài đặt dự án</Link>
        </div>
      </div>

      {transcript.truncated && (
        <p style={{ color: 'var(--muted)', fontSize: 'var(--text-xs)' }}>Chỉ hiện các câu hỏi gần nhất.</p>
      )}
      {transcript.items.length === 0 ? (
        <p style={{ color: 'var(--muted)', fontSize: 'var(--text-sm)' }}>Chưa có câu hỏi nào.</p>
      ) : (
        <ol aria-label="Hội thoại" style={{ listStyle: 'none', padding: 0, display: 'grid', gap: 12 }}>
          {transcript.items.map((entry) => (
            <li key={entry.chat_id} style={{ borderTop: '1px solid var(--line)', paddingTop: 10 }}>
              <p style={{ fontWeight: 600, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{entry.question}</p>
              <AnswerText entry={entry} path={path} />
              {entry.citations.length > 0 && (
                <ul style={{ listStyle: 'none', padding: 0, fontSize: 'var(--text-xs)' }}>
                  {entry.citations.map((citation, index) => (
                    <li key={`${citation.kind}:${citation.id}`} style={{ overflowWrap: 'anywhere' }}>
                      {index + 1}. {KIND_LABELS[citation.kind]}{' '}
                      <Link className="mono" to={path(citation)}>{citation.id}</Link>
                    </li>
                  ))}
                </ul>
              )}
              <p style={{ color: 'var(--muted)', fontSize: 'var(--text-xs)' }}>
                {new Date(entry.created_at).toLocaleString('vi-VN')} · {entry.actor.id} · {entry.model} · $
                {entry.cost_usd.toFixed(4)}
              </p>
            </li>
          ))}
        </ol>
      )}

      <form onSubmit={send} style={{ marginTop: 12 }}>
        <label className="form-label" htmlFor="chat-question">Câu hỏi</label>
        <textarea
          id="chat-question"
          className="input-search"
          style={{ width: '100%', minHeight: 72, padding: 8, resize: 'vertical' }}
          maxLength={2000}
          placeholder="Ví dụ: Vì sao có job bị từ chối?"
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
        />
        {blocked && <p role="status">{blocked}</p>}
        {sendError && <ErrorDisplay error={sendError} />}
        <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 8 }}>
          <button type="submit" className="btn btn-primary" disabled={sending || !question.trim() || Boolean(blocked)}>
            {sending ? 'Đang trả lời...' : 'Hỏi'}
          </button>
        </div>
      </form>
    </div>
  );
};
