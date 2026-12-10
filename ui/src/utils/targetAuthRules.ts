import type { TargetAuthorizationRule } from '../api/types';

export const TARGET_AUTH_RULE_VI: Record<TargetAuthorizationRule, string> = {
  authorization_missing:
    'Thiếu thông tin ủy quyền RoE (owner, date, reference, authorized_suffixes) bắt buộc cho profile internet.',
  target_passive_only:
    'Mục tiêu không thuộc danh sách hậu tố được ủy quyền (authorized_suffixes) nên bị từ chối quét chủ động (chỉ giữ thụ động).',
  target_cname_outside_authorization:
    'Bản ghi CNAME của mục tiêu trỏ tới tên miền nằm ngoài danh sách hậu tố được ủy quyền (authorized_suffixes).',
  target_cname_lookup_failed:
    'Không tra cứu được bản ghi CNAME của mục tiêu để xác minh ủy quyền.',
  wildcard_dns:
    'Phát hiện wildcard DNS trên mục tiêu; bị chặn quét chủ động để tránh mở rộng ngoài phạm vi.',
  target_wildcard_unknown:
    'Không xác minh được trạng thái wildcard DNS của mục tiêu nên bị từ chối quét chủ động.',
  target_unresolvable:
    'Mục tiêu không phân giải được DNS khi thực thi job.',
  target_lookup_failed:
    'Tra cứu DNS mục tiêu gặp lỗi khi thực thi job.',
};

export function describeEnforcedAt(enforcedAt: ('create' | 'job')[]): string {
  return enforcedAt
    .map((stage) => (stage === 'create' ? 'Kiểm tra khi tạo chiến dịch' : 'Kiểm tra khi thực thi job'))
    .join(', ');
}
