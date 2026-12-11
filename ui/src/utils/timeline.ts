import type { ActivityEntry, ScanJob } from '../api/types';

export type TimelineRow =
  | { at: string; entry: ActivityEntry; job?: undefined }
  | { at: string; job: ScanJob; entry?: undefined };

/** Activity entries and jobs, newest first. A job sits at its latest known state change. */
export function mergeTimeline(entries: ActivityEntry[], jobs: ScanJob[], since: number | null): TimelineRow[] {
  const rows: TimelineRow[] = entries.map((entry) => ({ at: entry.at, entry }));
  for (const job of jobs) {
    const at = job.finished_at ?? job.started_at ?? job.created_at;
    if (since === null || Date.parse(at) >= since) rows.push({ at, job });
  }
  return rows.sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
}
