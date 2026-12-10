import type { UiError } from '../api/types';

const SCHEMA_DUMP_PATTERNS = [
  /violates\s+[^\s]*schema\.json/i,
  /does not satisfy the contract/i,
  /'pattern'\s*:/,
  /is not valid under any of the given schemas/i,
  /is valid under each of/i,
  /#\/\$defs\//,
];

function summarizeInternetTargetPolicyDenied(raw: string): string {
  if (/wildcard/i.test(raw)) {
    return 'Mục tiêu bị từ chối quét chủ động trên profile internet vì thuộc vùng DNS wildcard (chỉ giữ thụ động). Hãy dùng tên miền cụ thể không qua wildcard hoặc chuyển sang profile lab.';
  }
  if (/CNAME chain.*cannot be checked/i.test(raw)) {
    return 'Không thể kiểm tra chuỗi CNAME của mục tiêu nên hệ thống từ chối quét chủ động trên profile internet (chỉ giữ thụ động). Hãy kiểm tra phân giải DNS của tên miền rồi thử lại.';
  }
  if (/resolved through|CNAME/i.test(raw)) {
    return 'Mục tiêu bị từ chối quét chủ động trên profile internet vì chuỗi CNAME phân giải ra ngoài danh sách hậu tố được ủy quyền (authorized_suffixes). Hãy bổ sung hậu tố đích nếu thuộc phạm vi ủy quyền hoặc loại bỏ mục tiêu này.';
  }
  if (/outside the authorized suffixes/i.test(raw)) {
    return 'Mục tiêu nằm ngoài danh sách hậu tố tên miền được ủy quyền (authorized_suffixes) nên bị từ chối quét chủ động trên profile internet (chỉ giữ thụ động). Hãy kiểm tra lại mục tiêu hoặc cập nhật authorized_suffixes.';
  }
  if (/no authorized DNS|no provenance|seed IP\/CIDR/i.test(raw)) {
    return 'Địa chỉ IP mục tiêu không thuộc dải IP/CIDR đã nhập và chưa có bản ghi phân giải DNS hợp lệ thuộc authorized_suffixes nên bị từ chối quét chủ động trên profile internet (chỉ giữ thụ động).';
  }
  return 'Mục tiêu không đáp ứng điều kiện ủy quyền cho profile internet nên bị từ chối quét chủ động (chỉ giữ thụ động). Hãy kiểm tra lại mục tiêu và danh sách authorized_suffixes trong RoE.';
}

export function summarizeOperatorError(uiError: UiError): {
  summary: string;
  technicalDetail?: string;
} {
  const raw = (uiError.message || '').trim();
  const isInternetTargetRefusal =
    uiError.code === 'POLICY_DENIED' &&
    Boolean(uiError.field?.startsWith('/targets') || /passive-only/i.test(raw));

  if (isInternetTargetRefusal) {
    return {
      summary: summarizeInternetTargetPolicyDenied(raw),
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
