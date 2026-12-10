import type { UiError } from '../api/types';
import { TARGET_AUTH_RULE_VI } from './targetAuthRules';

const SCHEMA_DUMP_PATTERNS = [
  /violates\s+[^\s]*schema\.json/i,
  /does not satisfy the contract/i,
  /'pattern'\s*:/,
  /is not valid under any of the given schemas/i,
  /is valid under each of/i,
  /#\/\$defs\//,
];

const PROJECT_RULE_VI: Record<string, string> = {
  project_run_active:
    'Dự án đang có một chiến dịch chưa kết thúc; hãy chờ chiến dịch hiện tại hoàn thành hoặc hủy trước khi chạy lượt mới.',
  project_not_active: 'Dự án đang ở trạng thái tạm dừng (PAUSED); hãy kích hoạt lại trước khi chạy.',
  project_closed: 'Dự án đã đóng vĩnh viễn (CLOSED) và không thể chỉnh sửa hoặc chạy thêm.',
  authorization_expired:
    'Giấy phép ủy quyền (authorization.valid_until) đã hết hạn; cần gia hạn ngày hết hạn trước khi chạy mới.',
};

const INTERNET_TARGETS_POLICY_DENIED_SUMMARY =
  'Mục tiêu không đáp ứng điều kiện ủy quyền cho profile internet nên bị từ chối quét chủ động (chỉ giữ thụ động). Hãy kiểm tra lại mục tiêu và danh sách authorized_suffixes trong RoE.';

export function summarizeOperatorError(uiError: UiError): {
  summary: string;
  technicalDetail?: string;
} {
  const raw = (uiError.message || '').trim();
  const projectRuleSummary = uiError.rule ? PROJECT_RULE_VI[uiError.rule] : undefined;
  if (projectRuleSummary) {
    return {
      summary: projectRuleSummary,
      technicalDetail: raw || undefined,
    };
  }
  const ruleSummary =
    uiError.code === 'POLICY_DENIED' && uiError.rule
      ? (TARGET_AUTH_RULE_VI as Record<string, string | undefined>)[uiError.rule]
      : undefined;
  if (ruleSummary) {
    return {
      summary: ruleSummary,
      technicalDetail: raw || undefined,
    };
  }
  const isInternetTargetRefusal =
    uiError.code === 'POLICY_DENIED' && Boolean(uiError.field?.startsWith('/targets'));

  if (isInternetTargetRefusal) {
    return {
      summary: INTERNET_TARGETS_POLICY_DENIED_SUMMARY,
      technicalDetail: raw,
    };
  }

  const isSchemaDump = SCHEMA_DUMP_PATTERNS.some((re) => re.test(raw));
  const isVeryLong = raw.length > 220 || raw.includes('\n');

  if (!isSchemaDump && !isVeryLong) {
    return { summary: raw };
  }

  let summary: string;
  if (/graph read model violates/i.test(raw) || (uiError.path && /\/graph(?:\?|$)/.test(uiError.path))) {
    summary =
      'Không thể dựng đồ thị tài sản vì dữ liệu trả về từ máy chủ không khớp hợp đồng (schema).';
  } else if (/violates\s+[^\s]*schema/i.test(raw)) {
    summary = 'Dữ liệu phản hồi từ máy chủ không khớp hợp đồng (schema).';
  } else if (/does not satisfy/i.test(raw)) {
    summary = 'Yêu cầu không hợp lệ theo hợp đồng API.';
  } else if (uiError.status !== undefined && uiError.status >= 500) {
    summary = 'Máy chủ gặp lỗi nội bộ khi xử lý yêu cầu.';
  } else {
    summary = `${raw.slice(0, 180).trimEnd()}…`;
  }

  return {
    summary,
    technicalDetail: raw,
  };
}
