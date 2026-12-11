export const PROJECT_TABS = [
  ['overview', 'Tổng quan'],
  ['campaigns', 'Lượt chạy'],
  ['assets', 'Tài sản'],
  ['graph', 'Đồ thị quan hệ'],
  ['findings', 'Findings'],
  ['diff', 'So sánh lượt chạy'],
  ['settings', 'Cài đặt'],
] as const;

export const CAMPAIGN_TABS = [
  ['progress', 'Tiến trình'],
  ['flow', 'Luồng agent'],
  ['jobs', 'Jobs'],
  ['results', 'Kết quả & xác nhận'],
  ['chat', 'Hỏi agent'],
  ['policy', 'Chính sách & ngân sách'],
] as const;

export type ProjectTab = (typeof PROJECT_TABS)[number][0];
export type CampaignTab = (typeof CAMPAIGN_TABS)[number][0];

export function projectPath(projectId: string, tab: ProjectTab = 'overview'): string {
  return `/projects/${encodeURIComponent(projectId)}/${tab}`;
}

export function campaignPath(projectId: string, campaignId: string, tab: CampaignTab = 'progress'): string {
  return `/projects/${encodeURIComponent(projectId)}/campaigns/${encodeURIComponent(campaignId)}/${tab}`;
}
