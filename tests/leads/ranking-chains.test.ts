import { describe, it, expect } from 'vitest';
import { calculateLeadPriority, rankLeads } from '../../src/leads/ranking/ranking';
import { evaluateChains, CHAINS } from '../../src/leads/chains/chains';
import { verifyLeadPassive } from '../../src/leads/verify/passive';
import type { Lead } from '../../src/leads/types';
import { maskSecret, maskLocation } from '../../src/leads/sieve/mask';

function createMockLead(overrides: Partial<Lead> = {}): Lead {
  return {
    id: 'LD-TEST-' + Math.random().toString(36).slice(2, 8),
    ruleId: 'SEC-001',
    family: 'F1',
    tier: 'observed',
    potential: 'high',
    confidence: 0.8,
    title: 'Test Lead',
    needs: ['manual confirmation'],
    doesNotProve: ['exploitability'],
    evidence: {
      preview: maskSecret('AKIAIOSFODNN7EXAMPLE'),
      location: maskLocation('https://example.com/app.js'),
    },
    tags: ['aws', 'secret'],
    scopeStatus: 'in-scope',
    timestamp: Date.now(),
    origin: 'https://example.com',
    url: 'https://example.com/app.js',
    sourceSensor: 'S2',
    ...overrides,
  };
}

describe('Lead Ranking Formula', () => {
  it('computes expected priority for in-scope observed critical lead', () => {
    const lead = createMockLead({
      potential: 'critical',
      tier: 'observed',
      confidence: 1.0,
      scopeStatus: 'in-scope',
    });
    // crit: 100 * observed: 1.0 * in-scope: 1.0 * novelty: 1.0 * chain: 1.0 = 100
    const priority = calculateLeadPriority(lead, false, false);
    expect(priority).toBe(100);
  });

  it('assigns zero priority to out-of-scope leads', () => {
    const lead = createMockLead({
      potential: 'critical',
      scopeStatus: 'out-of-scope',
    });
    const priority = calculateLeadPriority(lead, false, false);
    expect(priority).toBe(0);
  });

  it('boosts priority with novelty and chain correlation', () => {
    const lead = createMockLead({
      potential: 'high', // 70
      tier: 'strong', // 0.8
      scopeStatus: 'in-scope', // 1.0
    });
    // Base: 70 * 0.8 * 1.0 = 56
    const basePriority = calculateLeadPriority(lead, false, false);
    expect(basePriority).toBe(56);

    // With novelty (1.2): 56 * 1.2 = 67.2
    const novelPriority = calculateLeadPriority(lead, false, true);
    expect(novelPriority).toBeCloseTo(67.2, 1);

    // With chain boost (1.5) and novelty: 56 * 1.2 * 1.5 = 100.8
    const chainedNovelPriority = calculateLeadPriority(lead, true, true);
    expect(chainedNovelPriority).toBeCloseTo(100.8, 1);
  });

  it('dynamically recalculates priority in rankLeads and does not retain stale priority values', () => {
    // Lead with stale high priority (95), but triageState changed to false_positive
    const staleFpLead = createMockLead({
      id: 'lead-fp',
      priority: 95,
      triageState: 'false_positive',
    });
    // Normal medium lead with lower priority (40)
    const activeLead = createMockLead({
      id: 'lead-active',
      priority: 40,
      potential: 'medium',
      tier: 'observed',
      scopeStatus: 'in-scope',
    });

    const ranked = rankLeads([staleFpLead, activeLead]);
    // The active lead should be ranked first because staleFpLead is false_positive (priority 0)
    expect(ranked[0]?.id).toBe('lead-active');
    expect(ranked[1]?.id).toBe('lead-fp');
    expect(ranked[1]?.priority).toBe(0);
  });
});

describe('Chains Correlator Engine', () => {
  it('defines 7 standard chain rules CH-001 through CH-007', () => {
    expect(CHAINS.length).toBeGreaterThanOrEqual(7);
    const ids = CHAINS.map(c => c.id);
    expect(ids).toContain('CH-001');
    expect(ids).toContain('CH-002');
    expect(ids).toContain('CH-003');
    expect(ids).toContain('CH-004');
    expect(ids).toContain('CH-005');
    expect(ids).toContain('CH-006');
    expect(ids).toContain('CH-007');
  });

  it('attaches chain metadata and priority boost without inflating tier, confidence, or verdict across chains', () => {
    const chainFixtures: Array<{ chainId: string; leadA: Lead; leadB: Lead }> = [
      {
        chainId: 'CH-001',
        leadA: createMockLead({
          id: 'ch1-a', ruleId: 'PAR-002', tags: ['open-redirect-param'],
          tier: 'whisper', confidence: 0.65, origin: 'https://auth.example.com',
        }),
        leadB: createMockLead({
          id: 'ch1-b', ruleId: 'AUTH-001', tags: ['oauth-flow'],
          tier: 'observed', confidence: 0.95, origin: 'https://login.example.com',
        }),
      },
      {
        chainId: 'CH-002',
        leadA: createMockLead({
          id: 'ch2-a', ruleId: 'COR-001', tags: ['cors-reflection'],
          tier: 'weak', confidence: 0.65, origin: 'https://api.example.com',
        }),
        leadB: createMockLead({
          id: 'ch2-b', ruleId: 'END-001', tags: ['api-endpoint'],
          tier: 'observed', confidence: 0.9, origin: 'https://api.example.com',
        }),
      },
      {
        chainId: 'CH-003',
        leadA: createMockLead({
          id: 'ch3-a', ruleId: 'CSP-101', tags: ['csp-bypass'],
          tier: 'strong', confidence: 0.8, origin: 'https://app.example.com',
        }),
        leadB: createMockLead({
          id: 'ch3-b', ruleId: 'PAR-003', tags: ['reflected-input'],
          tier: 'whisper', confidence: 0.6, origin: 'https://app.example.com',
        }),
      },
    ];

    for (const { chainId, leadA, leadB } of chainFixtures) {
      const verdictBeforeA = verifyLeadPassive(leadA);
      const verdictBeforeB = verifyLeadPassive(leadB);
      const priorityBeforeA = calculateLeadPriority(leadA);

      const result = evaluateChains([leadA, leadB]);
      expect(result.activeChains.some((c) => c.chain.id === chainId)).toBe(true);

      const afterA = result.leads.find((l) => l.id === leadA.id);
      const afterB = result.leads.find((l) => l.id === leadB.id);
      expect(afterA?.chainIds).toContain(chainId);
      expect(afterB?.chainIds).toContain(chainId);

      // Priority-only invariant: tier, confidence, and verdict MUST remain unchanged
      expect(afterA?.tier).toBe(leadA.tier);
      expect(afterA?.confidence).toBe(leadA.confidence);
      expect(afterB?.tier).toBe(leadB.tier);
      expect(afterB?.confidence).toBe(leadB.confidence);
      if (afterA && afterB) {
        expect(verifyLeadPassive(afterA).status).toBe(verdictBeforeA.status);
        expect(verifyLeadPassive(afterB).status).toBe(verdictBeforeB.status);
        expect(calculateLeadPriority(afterA)).toBeGreaterThan(priorityBeforeA);
      }
    }
  });
});
