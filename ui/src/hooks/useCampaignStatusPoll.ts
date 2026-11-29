import { useEffect, useRef } from 'react';
import type { Campaign } from '../api/types';

const NON_TERMINAL_STATUSES = new Set(['CREATED', 'RUNNING', 'WAITING', 'PAUSED']);

/**
 * Poll campaign list while any campaign is non-terminal, matching
 * CampaignDetailScreen because backend campaign.status transitions
 * do not emit a dedicated outbox SSE event.
 */
export function useCampaignStatusPoll(
  campaigns: Campaign[],
  refresh: () => void,
  intervalMs: number = 3000
): void {
  const refreshRef = useRef(refresh);
  refreshRef.current = refresh;
  const hasActive = campaigns.some((c) => NON_TERMINAL_STATUSES.has(c.status));

  useEffect(() => {
    if (!hasActive) return;
    const timer = setInterval(() => {
      refreshRef.current();
    }, intervalMs);
    return () => clearInterval(timer);
  }, [hasActive, intervalMs]);
}
