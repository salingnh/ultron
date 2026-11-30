import type { ServedModel } from '../api/types';

/**
 * One line of "what answered this session" for the Activity screen (item 95).
 *
 * `served` (SessionFinished.served, from the session's own `model_usage`) names the upstream
 * model and gateway endpoint that actually replied; `groups` (Budget.models) is the routing
 * group(s) the session asked for. Neither value is hard-coded — both come from activity.v2.
 */
export interface ServedModelLine {
  /** Uppercased routing group label, when known (Budget.models). */
  group?: string;
  /** Upstream model the gateway served (ServedModel.model). */
  model?: string;
  /** Gateway endpoint that answered (ServedModel.endpoint). */
  endpoint?: string;
  /** Number of calls that endpoint served in the session (ServedModel.calls). */
  calls?: number;
  /** Full display string, e.g. "OPENCODE-GO → opencode_go/deepseek-v4.1-flash (opencode-go) × 5". */
  text: string;
}

function groupLabel(groups: string[] | null | undefined): string | undefined {
  if (!groups || groups.length === 0) return undefined;
  // De-dupe while keeping first-seen order; the group is operator config, uppercased for the badge.
  return Array.from(new Set(groups)).join(', ').toUpperCase();
}

/**
 * Build the per-session served-model lines.
 *
 * - `served` present: one line per endpoint (several when more than one endpoint served the
 *   session), each "GROUP → model (endpoint) × calls"; the group prefix is dropped if unknown.
 * - `served` absent (no call went through the gateway, or an older row): a single line showing
 *   only the routing group, when known.
 * - nothing known: no lines.
 */
export function formatServedModels(
  served: ServedModel[] | null | undefined,
  groups: string[] | null | undefined
): ServedModelLine[] {
  const group = groupLabel(groups);
  if (served && served.length > 0) {
    return served.map((s) => ({
      group,
      model: s.model,
      endpoint: s.endpoint,
      calls: s.calls,
      text: `${group ? `${group} → ` : ''}${s.model} (${s.endpoint}) × ${s.calls}`,
    }));
  }
  if (group) {
    return [{ group, text: group }];
  }
  return [];
}
