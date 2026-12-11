import type { VulnerabilityCandidate } from '../api/types';

type CandidateScore = Pick<VulnerabilityCandidate, 'kev' | 'epss' | 'cvss_base' | 'vulnerability_id'>;

export type CandidateSortKey = 'rank' | 'epss' | 'cvss' | 'cve_asc' | 'cve_desc';

export interface CandidateCountSummary {
  total: number;
  kevCount: number;
  criticalCount: number;
  highCount: number;
}

function numericScore(value: number | null | undefined): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : -1;
}

/**
 * Resolves effective CVSS severity label for counting CRITICAL/HIGH candidates.
 * Uses contract `cvss_severity` when present; falls back to CVSS v3 thresholds only when absent.
 */
export function resolveCandidateSeverity(
  candidate: Pick<VulnerabilityCandidate, 'cvss_severity' | 'cvss_base'>
): string | null {
  if (candidate.cvss_severity) {
    return candidate.cvss_severity.toUpperCase();
  }
  if (typeof candidate.cvss_base === 'number' && Number.isFinite(candidate.cvss_base)) {
    if (candidate.cvss_base >= 9.0) return 'CRITICAL';
    if (candidate.cvss_base >= 7.0) return 'HIGH';
    if (candidate.cvss_base >= 4.0) return 'MEDIUM';
    if (candidate.cvss_base > 0) return 'LOW';
    return 'NONE';
  }
  return null;
}

function compareCandidates(a: CandidateScore, b: CandidateScore, first: 'cvss_base' | 'epss'): number {
  const kev = Number(Boolean(b.kev)) - Number(Boolean(a.kev));
  if (kev !== 0) return kev;
  const primary = numericScore(b[first]) - numericScore(a[first]);
  if (primary !== 0) return primary;
  const second = first === 'cvss_base' ? 'epss' : 'cvss_base';
  const secondary = numericScore(b[second]) - numericScore(a[second]);
  return secondary || a.vulnerability_id.localeCompare(b.vulnerability_id);
}

export function compareCandidatesByRank(a: CandidateScore, b: CandidateScore): number {
  return compareCandidates(a, b, 'epss');
}

function compareGraphCandidates(a: CandidateScore, b: CandidateScore): number {
  return compareCandidates(a, b, 'cvss_base');
}

/**
 * Returns a new candidate array ordered by KEV -> EPSS -> CVSS -> CVE ID.
 */
export function rankCandidates<T extends CandidateScore>(candidates: readonly T[]): T[] {
  return [...candidates].sort(compareCandidatesByRank);
}

/**
 * Sorts candidate list according to the selected VulnerabilityPanel sort key.
 */
export function sortCandidates<T extends CandidateScore>(
  candidates: readonly T[],
  sortKey: CandidateSortKey
): T[] {
  if (sortKey === 'rank') {
    return [...candidates].sort(compareGraphCandidates);
  }
  return [...candidates].sort((a, b) => {
    switch (sortKey) {
      case 'epss': {
        const diff = numericScore(b.epss) - numericScore(a.epss);
        return diff !== 0 ? diff : compareGraphCandidates(a, b);
      }
      case 'cvss': {
        const diff = numericScore(b.cvss_base) - numericScore(a.cvss_base);
        return diff !== 0 ? diff : compareGraphCandidates(a, b);
      }
      case 'cve_asc':
        return a.vulnerability_id.localeCompare(b.vulnerability_id);
      case 'cve_desc':
        return b.vulnerability_id.localeCompare(a.vulnerability_id);
    }
  });
}

/**
 * Computes total, KEV, CRITICAL, and HIGH candidate counts for a service row.
 */
export function summarizeCandidateCounts(
  candidates: readonly VulnerabilityCandidate[]
): CandidateCountSummary {
  let kevCount = 0;
  let criticalCount = 0;
  let highCount = 0;
  for (const cand of candidates) {
    if (cand.kev) kevCount += 1;
    const sev = resolveCandidateSeverity(cand);
    if (sev === 'CRITICAL') criticalCount += 1;
    else if (sev === 'HIGH') highCount += 1;
  }
  return {
    total: candidates.length,
    kevCount,
    criticalCount,
    highCount,
  };
}
