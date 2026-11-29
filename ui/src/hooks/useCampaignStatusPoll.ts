import { useEffect, useRef } from 'react';
import type { Campaign } from '../api/types';

const NON_TERMINAL_STATUSES = new Set(['CREATED', 'RUNNING', 'WAITING', 'PAUSED']);

/**
 * Poll campaign list while any campaign is non-terminal and the tab is visible,
 * matching CampaignDetailScreen because backend campaign.status transitions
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

    let timer: ReturnType<typeof setInterval> | null = null;
    const isVisible = () =>
      typeof document === 'undefined' || document.visibilityState !== 'hidden';

    const start = () => {
      if (timer !== null || !isVisible()) return;
      timer = setInterval(() => {
        refreshRef.current();
      }, intervalMs);
    };

    const stop = () => {
      if (timer === null) return;
      clearInterval(timer);
      timer = null;
    };

    const onVisibilityChange = () => {
      if (isVisible()) {
        refreshRef.current();
        start();
      } else {
        stop();
      }
    };

    start();
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onVisibilityChange);
    }

    return () => {
      stop();
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', onVisibilityChange);
      }
    };
  }, [hasActive, intervalMs]);
}
