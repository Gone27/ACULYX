import type { Lead, LeadPotential, EvidenceTier, VerdictStatus } from '../types';

const POTENTIAL_WEIGHTS: Record<LeadPotential, number> = {
  critical: 100,
  high: 70,
  medium: 40,
  low: 15,
  info: 5,
};

const CONFIDENCE_FACTORS: Record<EvidenceTier, number> = {
  observed: 1.0,
  strong: 0.8,
  weak: 0.35,
  whisper: 0.1,
};

/**
 * Self-check outcome multiplier. A lead the tool has verified floats up; one it has ruled out sinks to zero.
 * Leads without a verdict (not yet verified) are neutral.
 */
const VERDICT_FACTORS: Record<VerdictStatus, number> = {
  confirmed: 1.5,
  likely: 1.0,
  uncertain: 0.6,
  informational: 0.3,
  false_positive: 0,
};

const SCOPE_FACTORS: Record<Lead['scopeStatus'], number> = {
  'in-scope': 1.0,
  unknown: 0.5,
  'out-of-scope': 0.0,
};

/**
 * Calculates lead priority score according to formula:
 * potentialWeight * confidenceFactor * scopeFactor * novelty * chainBoost * verdictFactor
 */
export function calculateLeadPriority(
  lead: Lead,
  inChain: boolean = false,
  isNew: boolean = false
): number {
  if (lead.triageState === 'false_positive') return 0;
  const potentialWeight = POTENTIAL_WEIGHTS[lead.potential] ?? 5;
  const confidenceFactor = CONFIDENCE_FACTORS[lead.tier] ?? 0.5;
  const scopeFactor = SCOPE_FACTORS[lead.scopeStatus] ?? 0.5;

  const noveltyMultiplier = isNew || lead.novelty === true ? 1.2 : 1.0;
  const chainMultiplier = inChain || (lead.chainIds !== undefined && lead.chainIds.length > 0) ? 1.5 : 1.0;

  const verdictFactor = lead.verdict !== undefined ? (VERDICT_FACTORS[lead.verdict.status] ?? 1.0) : 1.0;

  const priority = potentialWeight * confidenceFactor * scopeFactor * noveltyMultiplier * chainMultiplier * verdictFactor;
  return Math.round(priority * 100) / 100;
}

export interface LeadPriorityExplanation {
  score: number;
  factors: string[];
  discounts: string[];
  summary: string;
}

/**
 * Produces plain-English priority factors and discounts matching `calculateLeadPriority`.
 */
export function explainLeadPriority(
  lead: Lead,
  inChain: boolean = false,
  isNew: boolean = false,
): LeadPriorityExplanation {
  const score = calculateLeadPriority(lead, inChain, isNew);
  if (lead.triageState === 'false_positive') {
    return {
      score: 0,
      factors: [],
      discounts: ['Marked false positive (priority set to 0)'],
      summary: 'Priority 0 — Marked false positive',
    };
  }
  const factors: string[] = [`${lead.potential} potential (${POTENTIAL_WEIGHTS[lead.potential] ?? 5})`];
  const discounts: string[] = [];

  if (lead.tier === 'observed' || lead.tier === 'strong') {
    factors.push(`${lead.tier} evidence (×${CONFIDENCE_FACTORS[lead.tier]})`);
  } else {
    discounts.push(`${lead.tier} evidence (×${CONFIDENCE_FACTORS[lead.tier] ?? 0.5})`);
  }

  if (lead.scopeStatus === 'in-scope') {
    factors.push('in-scope (×1.0)');
  } else if (lead.scopeStatus === 'out-of-scope') {
    discounts.push('out-of-scope (×0.0)');
  } else {
    discounts.push('unknown scope (×0.5)');
  }

  if (inChain || (lead.chainIds !== undefined && lead.chainIds.length > 0)) {
    factors.push('chain link (×1.5)');
  }
  if (isNew || lead.novelty === true) {
    factors.push('session novelty (×1.2)');
  }
  if (lead.verdict !== undefined) {
    const vFactor = VERDICT_FACTORS[lead.verdict.status] ?? 1.0;
    if (vFactor > 1.0) {
      factors.push(`verdict ${lead.verdict.status} (×${vFactor})`);
    } else if (vFactor < 1.0) {
      discounts.push(`verdict ${lead.verdict.status} (×${vFactor})`);
    }
  }
  const parts = [...factors, ...discounts.map((d) => `discount: ${d}`)];
  return {
    score,
    factors,
    discounts,
    summary: `Priority ${score}: ${parts.join(', ')}`,
  };
}

/**
 * Ranks an array of leads in descending order of calculated priority.
 * Dynamically recomputes priority on every call so mutated scope, triage state,
 * or vulnerability chains always update rankings and exported priority.
 */
export function rankLeads(leads: Lead[]): Lead[] {
  return [...leads]
    .map(lead => {
      const priority = calculateLeadPriority(lead);
      return { ...lead, priority };
    })
    .sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0));
}
