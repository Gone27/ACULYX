import { sha256Hex } from '../sieve/mask';
import type { Lead, LeadPotential } from '../types';

// The displayed score is rounded. Use the band decided from the raw value
// to exclude abstentions even when a rounded value lands on a threshold.
function advisoryScore(lead: Lead): number | null {
  const result = lead.mlShadowAssessment;
  if (result?.status !== 'scored' || result.shadowOnly !== true ||
      (result.reviewPriority !== 'standard' && result.reviewPriority !== 'elevated') ||
      !Number.isFinite(result.score) || result.score < 0 || result.score > 1) return null;
  return result.score;
}

export type LeadSortMode = 'worker_priority' | 'severity' | 'recency' | 'ml_advisory';
export type LeadStatusFilter = 'all' | 'active' | 'resolved' | 'false_positive';

export interface LeadStatusCounts {
  total: number;
  active: number;
  resolved: number;
  falsePositive: number;
}

export interface LeadFilterSortOptions {
  query?: string;
  family?: string;
  tier?: string;
  scope?: string;
  status?: LeadStatusFilter;
  newOnly?: boolean;
  checkpoint?: ReadonlyMap<string, string> | null;
  chainOnly?: boolean;
  sortMode?: LeadSortMode;
}

const SEVERITY_WEIGHT: Record<LeadPotential, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

/**
 * Deterministic fingerprint of security-material fields so `New Only` detects both
 * unseen lead IDs and material state changes (scope, tier, verdict, triage, chains, evidence).
 */
export function computeLeadMaterialFingerprint(lead: Lead): string {
  const payload = {
    scopeStatus: lead.scopeStatus,
    tier: lead.tier,
    potential: lead.potential,
    triageState: lead.triageState ?? '',
    verdictStatus: lead.verdict?.status ?? '',
    preview: lead.evidence?.preview ?? '',
    location: lead.evidence?.location ?? '',
    chains: lead.chainIds ? [...lead.chainIds].sort() : [],
  };
  return sha256Hex(JSON.stringify(payload)).slice(0, 16);
}

/**
 * Parses either a legacy array of string IDs or v2 `[id, fingerprint][]` checkpoint payload.
 */
export function parseNoveltyCheckpointPayload(raw: unknown): Map<string, string> | null {
  if (raw === null || raw === undefined) return null;
  if (Array.isArray(raw) && raw.every((id) => typeof id === 'string')) {
    return new Map(raw.map((id) => [id, '']));
  }
  if (typeof raw === 'object' && (raw as { version?: unknown }).version === 2) {
    const entries = (raw as { entries?: unknown }).entries;
    if (!Array.isArray(entries)) return null;
    const out = new Map<string, string>();
    for (const entry of entries) {
      if (
        Array.isArray(entry) &&
        entry.length === 2 &&
        typeof entry[0] === 'string' &&
        typeof entry[1] === 'string'
      ) {
        out.set(entry[0], entry[1]);
      }
    }
    return out;
  }
  return null;
}

export function buildNoveltyCheckpointPayload(leads: readonly Lead[]): {
  map: Map<string, string>;
  serialized: { version: 2; entries: Array<[string, string]> };
} {
  const map = new Map<string, string>();
  for (const lead of leads) {
    map.set(lead.id, computeLeadMaterialFingerprint(lead));
  }
  return {
    map,
    serialized: { version: 2, entries: Array.from(map.entries()) },
  };
}

export function classifyLeadNovelty(
  lead: Lead,
  checkpoint: ReadonlyMap<string, string> | null,
): 'no-checkpoint' | 'new' | 'changed' | 'unchanged' {
  if (checkpoint === null) return 'no-checkpoint';
  const saved = checkpoint.get(lead.id);
  if (saved === undefined) return 'new';
  if (saved.length > 0 && saved !== computeLeadMaterialFingerprint(lead)) return 'changed';
  return 'unchanged';
}

export function summarizeLeadStatuses(leads: readonly Lead[]): LeadStatusCounts {
  let active = 0;
  let resolved = 0;
  let falsePositive = 0;
  for (const lead of leads) {
    if (lead.triageState === 'resolved') {
      resolved++;
    } else if (lead.triageState === 'false_positive') {
      falsePositive++;
    } else {
      active++;
    }
  }
  return { total: leads.length, active, resolved, falsePositive };
}

export function filterAndSortLeads(leads: readonly Lead[], options: LeadFilterSortOptions = {}): Lead[] {
  const q = (options.query ?? '').toLowerCase().trim();
  const fam = options.family ?? 'all';
  const tier = options.tier ?? 'all';
  const scope = options.scope ?? 'all';
  const status = options.status ?? 'all';
  const newOnly = options.newOnly === true;
  const checkpoint = options.checkpoint ?? null;
  const chainOnly = options.chainOnly === true;
  const sortMode = options.sortMode ?? 'worker_priority';

  return leads
    .filter((lead) => {
      if (q.length > 0) {
        const matchTitle = lead.title.toLowerCase().includes(q);
        const matchRule = lead.ruleId.toLowerCase().includes(q);
        const matchTag = lead.tags.some((t) => t.toLowerCase().includes(q));
        if (!matchTitle && !matchRule && !matchTag) return false;
      }
      if (fam !== 'all' && lead.family !== fam) return false;
      if (tier !== 'all' && lead.tier !== tier) return false;
      if (scope !== 'all' && lead.scopeStatus !== scope) return false;
      if (status === 'active' && (lead.triageState === 'resolved' || lead.triageState === 'false_positive')) {
        return false;
      }
      if (status === 'resolved' && lead.triageState !== 'resolved') return false;
      if (status === 'false_positive' && lead.triageState !== 'false_positive') return false;
      if (newOnly) {
        const kind = classifyLeadNovelty(lead, checkpoint);
        if (kind !== 'new' && kind !== 'changed') return false;
      }
      if (chainOnly && (!lead.chainIds || lead.chainIds.length === 0)) return false;
      return true;
    })
    .sort((a, b) => {
      if (a.pinned === true && b.pinned !== true) return -1;
      if (b.pinned === true && a.pinned !== true) return 1;
      if (sortMode === 'ml_advisory') {
        const aScore = advisoryScore(a);
        const bScore = advisoryScore(b);
        if (aScore !== null && bScore !== null && aScore !== bScore) return bScore - aScore;
        if (aScore !== null && bScore === null) return -1;
        if (bScore !== null && aScore === null) return 1;
        const priorityDelta = (b.priority ?? 0) - (a.priority ?? 0);
        if (priorityDelta !== 0) return priorityDelta;
        return b.timestamp - a.timestamp || a.id.localeCompare(b.id);
      }
      if (sortMode === 'severity') {
        const sevDelta = (SEVERITY_WEIGHT[b.potential] ?? 0) - (SEVERITY_WEIGHT[a.potential] ?? 0);
        if (sevDelta !== 0) return sevDelta;
        const prioDelta = (b.priority ?? 0) - (a.priority ?? 0);
        if (prioDelta !== 0) return prioDelta;
        return b.timestamp - a.timestamp || a.id.localeCompare(b.id);
      }
      if (sortMode === 'recency') {
        const timeDelta = b.timestamp - a.timestamp;
        if (timeDelta !== 0) return timeDelta;
        const prioDelta = (b.priority ?? 0) - (a.priority ?? 0);
        if (prioDelta !== 0) return prioDelta;
        return a.id.localeCompare(b.id);
      }
      // Default: preserve worker's deterministic priority ordering
      const priorityDelta = (b.priority ?? 0) - (a.priority ?? 0);
      if (priorityDelta !== 0) return priorityDelta;
      return b.timestamp - a.timestamp || a.id.localeCompare(b.id);
    });
}

/**
 * Resolves ID-anchored focus across list re-renders and re-sorting.
 */
export function resolveFocusedLeadId(filtered: readonly Lead[], currentFocusedId: string | null): string | null {
  if (currentFocusedId === null) return null;
  return filtered.some((lead) => lead.id === currentFocusedId) ? currentFocusedId : null;
}

export function stepFocusedLeadId(
  filtered: readonly Lead[],
  currentFocusedId: string | null,
  delta: 1 | -1,
): string | null {
  if (filtered.length === 0) return null;
  const first = filtered[0];
  if (first === undefined) return null;
  if (currentFocusedId === null) {
    return first.id;
  }
  const idx = filtered.findIndex((lead) => lead.id === currentFocusedId);
  if (idx < 0) return first.id;
  const next = delta > 0
    ? Math.min(filtered.length - 1, idx + 1)
    : Math.max(0, idx - 1);
  return filtered[next]?.id ?? null;
}
