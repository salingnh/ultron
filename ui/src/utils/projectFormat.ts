import type { ProjectFire, ProjectSchedule, Targets } from '../api/types';

export function formatScheduleSummary(schedule?: ProjectSchedule | null): string {
  if (!schedule) return 'Thủ công (không có lịch)';
  const tz = schedule.timezone || 'Asia/Ho_Chi_Minh';
  if (schedule.kind === 'interval') {
    return `Mỗi ${schedule.every_minutes ?? '?'} phút (${tz})`;
  }
  if (schedule.kind === 'daily') {
    return `Hàng ngày lúc ${schedule.at ?? '--:--'} (${tz})`;
  }
  const dayNames: Record<number, string> = {
    1: 'T2',
    2: 'T3',
    3: 'T4',
    4: 'T5',
    5: 'T6',
    6: 'T7',
    7: 'CN',
  };
  const days = (schedule.days_of_week ?? []).map((d) => dayNames[d] ?? String(d)).join(', ');
  return `Hàng tuần (${days || '-'}) lúc ${schedule.at ?? '--:--'} (${tz})`;
}

export function formatOnExpiryLabel(onExpiry: 'skip_new_runs' | 'cancel_active'): string {
  return onExpiry === 'cancel_active'
    ? 'Hủy chiến dịch đang mở (cancel_active)'
    : 'Bỏ qua lượt mới (skip_new_runs)';
}

export function formatFireSkipReason(reason?: ProjectFire['reason']): string {
  switch (reason) {
    case 'overlap':
      return 'Bỏ qua vì còn chiến dịch trước đang mở (overlap)';
    case 'missed':
      return 'Bỏ qua do quá cửa sổ lịch (missed)';
    case 'authorization_expired':
      return 'Bỏ qua vì ủy quyền đã hết hạn (authorization_expired)';
    case 'authorization_denied':
      return 'Bỏ qua vì ủy quyền không hợp lệ (authorization_denied)';
    case 'policy_invalid':
      return 'Bỏ qua vì chính sách RoE không hợp lệ (policy_invalid)';
    default:
      return reason || 'Không rõ lý do';
  }
}

export function targetsToTextFields(targets?: Targets): {
  domainsText: string;
  ipsText: string;
  keywordsText: string;
} {
  const t = (targets ?? {}) as {
    domains?: string[];
    ips?: string[];
    keywords?: string[];
  };
  return {
    domainsText: (t.domains ?? []).join('\n'),
    ipsText: (t.ips ?? []).join('\n'),
    keywordsText: (t.keywords ?? []).join('\n'),
  };
}

export function formatIsoDateTime(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('vi-VN', { hour12: false });
}
