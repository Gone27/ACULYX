import type { ChainRule, Lead } from '../types';
import { registrableDomain } from '../../rules/headers/subdomain-trust';

export const MAX_CHAIN_NEIGHBORS = 20;

export interface ChainLinkSummary {
  leadId: string;
  neighborIds: string[];
  omittedNeighborsCount: number;
  reasons: string[];
}

export function extractApex(originOrUrl: string): string {
  try {
    let hostname = originOrUrl;
    if (originOrUrl.startsWith('http://') || originOrUrl.startsWith('https://')) {
      hostname = new URL(originOrUrl).hostname;
    }
    const reg = registrableDomain(hostname);
    return reg !== null && reg.length > 0 ? reg : hostname;
  } catch {
    return originOrUrl;
  }
}

export const CHAINS: ChainRule[] = [
  {
    id: 'CH-001',
    needs: ['open-redirect-param', 'oauth-flow'],
    sameApex: true,
    potential: 'high',
    next: ['Verify OAuth token/code leakage via open redirect parameter chaining'],
  },
  {
    id: 'CH-002',
    needs: ['cors-reflection', 'api-endpoint'],
    sameOrigin: true,
    potential: 'critical',
    next: ['Test authenticated cross-origin data extraction on sensitive API endpoint'],
  },
  {
    id: 'CH-003',
    needs: ['csp-bypass', 'reflected-input'],
    sameOrigin: true,
    potential: 'high',
    next: ['Construct script gadget payload via allowlisted CDN and reflected input'],
  },
  {
    id: 'CH-004',
    needs: ['sourcemap', 'internal-paths'],
    sameOrigin: true,
    potential: 'medium',
    next: ['Inspect unbundled source tree for hidden administrative routes and secrets'],
  },
  {
    id: 'CH-005',
    needs: ['missing-csrf', 'state-changing-form'],
    sameOrigin: true,
    potential: 'medium',
    next: ['Verify SameSite cookie behavior on cross-site form submission'],
  },
  {
    id: 'CH-006',
    needs: ['cloud-bucket', 'excessive-data'],
    sameOrigin: true,
    potential: 'high',
    next: ['Cross-reference exposed bucket identifiers with excessive data leak keys'],
  },
  {
    id: 'CH-007',
    needs: ['cacheable-auth', 'pii-exposure'],
    sameOrigin: true,
    potential: 'medium',
    next: ['Test web cache deception on authenticated endpoints containing PII'],
  },
];

export interface ChainEvaluationResult {
  leads: Lead[];
  activeChains: { chain: ChainRule; matchedLeads: Lead[] }[];
  linkSummaries?: Record<string, ChainLinkSummary>;
}

function stableSortGroupLeads(group: readonly Lead[]): Lead[] {
  return [...group].sort((a, b) => {
    const prio = (b.priority ?? 0) - (a.priority ?? 0);
    if (prio !== 0) return prio;
    const ts = b.timestamp - a.timestamp;
    if (ts !== 0) return ts;
    return a.ruleId.localeCompare(b.ruleId) || a.id.localeCompare(b.id);
  });
}

export function buildChainLinkSummary(
  activeChains: ReadonlyArray<{ chain: ChainRule; matchedLeads: Lead[] }>,
): Record<string, ChainLinkSummary> {
  const byLead = new Map<string, { neighbors: Set<string>; reasons: Set<string> }>();

  for (const { chain, matchedLeads } of activeChains) {
    const boundaryReason = chain.sameOrigin === true
      ? `${chain.id} (${chain.needs.join(' + ')}) on identical origin`
      : chain.sameApex === true
        ? `${chain.id} (${chain.needs.join(' + ')}) under shared registrable domain`
        : `${chain.id} (${chain.needs.join(' + ')})`;
    for (const lead of matchedLeads) {
      let acc = byLead.get(lead.id);
      if (!acc) {
        acc = { neighbors: new Set<string>(), reasons: new Set<string>() };
        byLead.set(lead.id, acc);
      }
      acc.reasons.add(boundaryReason);
      for (const peer of matchedLeads) {
        if (peer.id !== lead.id) acc.neighbors.add(peer.id);
      }
    }
  }

  const summaries: Record<string, ChainLinkSummary> = {};
  for (const [leadId, acc] of byLead) {
    const sorted = Array.from(acc.neighbors).sort();
    summaries[leadId] = {
      leadId,
      neighborIds: sorted.slice(0, MAX_CHAIN_NEIGHBORS),
      omittedNeighborsCount: Math.max(0, sorted.length - MAX_CHAIN_NEIGHBORS),
      reasons: Array.from(acc.reasons).sort(),
    };
  }
  return summaries;
}

export function evaluateChains(leads: Lead[]): ChainEvaluationResult {
  // Clone leads and sort deterministically so matching never depends on input array permutation
  const updatedLeads = leads.map(l => ({ ...l, tags: [...l.tags], chainIds: [...(l.chainIds !== undefined ? l.chainIds : [])] }));
  const activeChains: { chain: ChainRule; matchedLeads: Lead[] }[] = [];

  for (const chain of CHAINS) {
    const requiredNeeds = chain.needs;
    if (requiredNeeds.length === 0) continue;

    // Filter leads that match at least one need and are not out-of-scope
    const candidateLeads = stableSortGroupLeads(
      updatedLeads.filter(lead =>
        lead.scopeStatus !== 'out-of-scope' &&
        requiredNeeds.some(need => lead.tags.includes(need) || lead.ruleId === need)
      ),
    );

    // Group leads by validated origin/domain boundary (defaulting to exact origin unless sameApex explicitly enabled for in-scope peers)
    let groups: Lead[][] = [];
    if (chain.sameApex === true && chain.sameOrigin !== true) {
      const apexMap = new Map<string, Lead[]>();
      for (const lead of candidateLeads) {
        const apex = lead.scopeStatus === 'in-scope' ? extractApex(lead.origin) : lead.origin;
        const list = apexMap.get(apex);
        if (list !== undefined) {
          list.push(lead);
        } else {
          apexMap.set(apex, [lead]);
        }
      }
      groups = Array.from(apexMap.values());
    } else {
      const originMap = new Map<string, Lead[]>();
      for (const lead of candidateLeads) {
        const list = originMap.get(lead.origin);
        if (list !== undefined) {
          list.push(lead);
        } else {
          originMap.set(lead.origin, [lead]);
        }
      }
      groups = Array.from(originMap.values());
    }

    // Evaluate each sorted group deterministically against chain requirements
    for (const group of groups) {
      const matchedGroupLeads: Lead[] = [];
      let allNeedsSatisfied = true;

      for (const need of requiredNeeds) {
        const found = group.find(
          lead => (lead.tags.includes(need) || lead.ruleId === need) && !matchedGroupLeads.includes(lead)
        );
        if (found) {
          matchedGroupLeads.push(found);
        } else {
          allNeedsSatisfied = false;
          break;
        }
      }

      if (allNeedsSatisfied) {
        activeChains.push({ chain, matchedLeads: matchedGroupLeads });

        // Correlate member leads and attach chainId without inflating certainty tiers or confidence.
        // Chain association affects review priority only via ranking multipliers.
        for (const lead of matchedGroupLeads) {
          if (!lead.chainIds) {
            lead.chainIds = [];
          }
          if (!lead.chainIds.includes(chain.id)) {
            lead.chainIds.push(chain.id);
          }
        }
      }
    }
  }

  return {
    leads: updatedLeads,
    activeChains,
    linkSummaries: buildChainLinkSummary(activeChains),
  };
}
