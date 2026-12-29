import { describe, expect, it } from 'vitest';
import { maskLocation, maskSecret } from '../../src/leads/sieve/mask';
import { explainLeadPriority, rankLeads } from '../../src/leads/ranking/ranking';
import {
  buildNoveltyCheckpointPayload,
  classifyLeadNovelty,
  filterAndSortLeads,
  parseNoveltyCheckpointPayload,
  resolveFocusedLeadId,
  stepFocusedLeadId,
  summarizeLeadStatuses,
} from '../../src/leads/ranking/queue-view';
import type { Lead, LeadPotential, EvidenceTier } from '../../src/leads/types';

function makeLead(id: string, overrides: Partial<Lead> = {}): Lead {
  return {
    id,
    ruleId: 'SEC-001',
    family: 'F1',
    tier: 'observed',
    potential: 'high',
    confidence: 0.9,
    title: `Lead ${id}`,
    needs: ['Verify'],
    doesNotProve: ['Exposure'],
    evidence: { preview: maskSecret(`secret-${id}-value`), location: maskLocation(`https://app.example/${id}.js`) },
    tags: ['test'],
    scopeStatus: 'in-scope',
    timestamp: 10_000,
    origin: 'https://app.example',
    url: `https://app.example/${id}`,
    sourceSensor: 'S2',
    ...overrides,
  };
}

describe('V5 Plan C: Queue ranking, status filters, material novelty, and ID focus', () => {
  it('verifies 30-queue parity between worker ranking and default UI queue view', () => {
    const potentials: LeadPotential[] = ['critical', 'high', 'medium', 'low', 'info'];
    const tiers: EvidenceTier[] = ['observed', 'strong', 'weak', 'whisper'];

    for (let q = 0; q < 30; q++) {
      const queue: Lead[] = [];
      for (let i = 0; i < 15; i++) {
        const potential = potentials[(q + i) % potentials.length] ?? 'info';
        const tier = tiers[(q * 3 + i) % tiers.length] ?? 'observed';
        const scopeStatus = i % 4 === 0 ? 'unknown' : 'in-scope';
        queue.push(
          makeLead(`Q${q}-${String(i).padStart(2, '0')}`, {
            potential,
            tier,
            scopeStatus,
            timestamp: 100_000 - i * 10,
            chainIds: (q + i) % 5 === 0 ? ['CH-1'] : undefined,
          }),
        );
      }

      const workerRanked = rankLeads(queue);
      // Use deterministic tie-breaker matching panel comparator on exact priority ties
      const expectedTop10 = [...workerRanked]
        .sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0) || b.timestamp - a.timestamp || a.id.localeCompare(b.id))
        .slice(0, 10)
        .map((l) => l.id);

      const uiTop10 = filterAndSortLeads(workerRanked, { sortMode: 'worker_priority' })
        .slice(0, 10)
        .map((l) => l.id);

      expect(uiTop10).toEqual(expectedTop10);
    }
  });

  it('supports severity and recency sorts while keeping pinned items first', () => {
    const olderCrit = makeLead('L-CRIT-OLD', {
      potential: 'critical',
      tier: 'whisper',
      priority: 10,
      timestamp: 1000,
    });
    const newerLow = makeLead('L-LOW-NEW', {
      potential: 'low',
      tier: 'observed',
      priority: 15,
      timestamp: 9000,
    });
    const pinnedInfo = makeLead('L-PIN', {
      potential: 'info',
      priority: 5,
      pinned: true,
      timestamp: 500,
    });

    expect(filterAndSortLeads([olderCrit, newerLow, pinnedInfo], { sortMode: 'worker_priority' }).map((l) => l.id)).toEqual([
      'L-PIN',
      'L-LOW-NEW',
      'L-CRIT-OLD',
    ]);
    expect(filterAndSortLeads([olderCrit, newerLow, pinnedInfo], { sortMode: 'severity' }).map((l) => l.id)).toEqual([
      'L-PIN',
      'L-CRIT-OLD',
      'L-LOW-NEW',
    ]);
    expect(filterAndSortLeads([olderCrit, newerLow, pinnedInfo], { sortMode: 'recency' }).map((l) => l.id)).toEqual([
      'L-PIN',
      'L-LOW-NEW',
      'L-CRIT-OLD',
    ]);
  });

  it('tracks explicit resolved and false_positive filters and counts', () => {
    const items = [
      makeLead('A1'),
      makeLead('A2', { triageState: 'triaged' }),
      makeLead('R1', { triageState: 'resolved' }),
      makeLead('FP1', { triageState: 'false_positive', triageReason: 'wrong-context' }),
    ];

    expect(summarizeLeadStatuses(items)).toEqual({
      total: 4,
      active: 2,
      resolved: 1,
      falsePositive: 1,
    });
    expect(filterAndSortLeads(items, { status: 'active' }).map((l) => l.id)).toEqual(['A1', 'A2']);
    expect(filterAndSortLeads(items, { status: 'resolved' }).map((l) => l.id)).toEqual(['R1']);
    expect(filterAndSortLeads(items, { status: 'false_positive' }).map((l) => l.id)).toEqual(['FP1']);
  });

  it('detects both new IDs and material changes across checkpoints', () => {
    const base = makeLead('L1', { scopeStatus: 'unknown', tier: 'weak' });
    const { serialized } = buildNoveltyCheckpointPayload([base]);
    const parsed = parseNoveltyCheckpointPayload(serialized);
    expect(parsed).not.toBeNull();

    expect(classifyLeadNovelty(base, parsed)).toBe('unchanged');
    const changed = makeLead('L1', { scopeStatus: 'in-scope', tier: 'strong' });
    expect(classifyLeadNovelty(changed, parsed)).toBe('changed');
    const brandNew = makeLead('L2');
    expect(classifyLeadNovelty(brandNew, parsed)).toBe('new');

    expect(
      filterAndSortLeads([base, changed, brandNew], {
        newOnly: true,
        checkpoint: parsed,
      }).map((l) => l.id),
    ).toEqual(['L1', 'L2']);
  });

  it('explains priority factors and discounts in plain English and preserves ID focus', () => {
    const discounted = makeLead('L-DISC', { scopeStatus: 'unknown', tier: 'weak', chainIds: ['CH-1'] });
    const exp = explainLeadPriority(discounted, true);
    expect(exp.factors).toContain('chain link (×1.5)');
    expect(exp.discounts).toContain('weak evidence (×0.35)');
    expect(exp.discounts).toContain('unknown scope (×0.5)');
    expect(exp.summary).toContain('discount:');

    const fpExp = explainLeadPriority(makeLead('L-FP', { triageState: 'false_positive' }));
    expect(fpExp.score).toBe(0);
    expect(fpExp.summary).toContain('false positive');

    const reordered = [makeLead('L-2'), makeLead('L-1')];
    expect(resolveFocusedLeadId(reordered, 'L-1')).toBe('L-1');
    expect(resolveFocusedLeadId(reordered, 'L-GONE')).toBeNull();
    expect(stepFocusedLeadId(reordered, 'L-2', 1)).toBe('L-1');
    expect(stepFocusedLeadId(reordered, 'L-1', -1)).toBe('L-2');
  });

  it('supports experimental ml_advisory sort while keeping pinned first and falling back cleanly', () => {
    const pinnedLow = makeLead('L-PIN', {
      pinned: true,
      priority: 1,
      mlShadowAssessment: {
        reviewPriority: 'standard',
        score: 0.1,
        status: 'scored',
        modelVersion: '1.2.0',
        featureSchemaVersion: '1.0.0',
        reasons: [],
        label: 'ML shadow review hint — not a verified exposure',
        shadowOnly: true,
      },
    });
    const highMl = makeLead('L-ML-HIGH', {
      priority: 10,
      mlShadowAssessment: {
        reviewPriority: 'elevated',
        score: 0.91,
        status: 'scored',
        modelVersion: '1.2.0',
        featureSchemaVersion: '1.0.0',
        reasons: ['High/critical potential hypothesis'],
        label: 'ML shadow review hint — not a verified exposure',
        shadowOnly: true,
      },
    });
    const lowMl = makeLead('L-ML-LOW', {
      priority: 50,
      mlShadowAssessment: {
        reviewPriority: 'standard',
        score: 0.25,
        status: 'scored',
        modelVersion: '1.2.0',
        featureSchemaVersion: '1.0.0',
        reasons: [],
        label: 'ML shadow review hint — not a verified exposure',
        shadowOnly: true,
      },
    });
    const fallbackLead = makeLead('L-FALLBACK', {
      priority: 99,
      mlShadowAssessment: {
        reviewPriority: 'uncertain',
        score: 0.5,
        status: 'fallback',
        modelVersion: 'fallback-deterministic',
        featureSchemaVersion: '1.0.0',
        reasons: ['Fallback'],
        label: 'ML shadow review hint — not a verified exposure',
        shadowOnly: true,
      },
    });
    const unscoredLead = makeLead('L-UNSCORED', { priority: 20 });
    const scored = highMl.mlShadowAssessment;
    if (!scored) throw new Error('Expected fixture assessment');
    const abstained = makeLead('L-ABSTAINED', {
      priority: 30, mlShadowAssessment: { ...scored, reviewPriority: 'uncertain', score: 0.62 },
    });
    const invalid = makeLead('L-INVALID', { priority: 40, mlShadowAssessment: { ...scored, score: 2 } });
    expect(filterAndSortLeads([lowMl, abstained, invalid, fallbackLead, unscoredLead], {
      sortMode: 'ml_advisory',
    }).map(row => row.id)).toEqual(['L-ML-LOW', 'L-FALLBACK', 'L-INVALID', 'L-ABSTAINED', 'L-UNSCORED']);

    expect(
      filterAndSortLeads([unscoredLead, lowMl, fallbackLead, highMl, pinnedLow], {
        sortMode: 'ml_advisory',
      }).map((l) => l.id),
    ).toEqual(['L-PIN', 'L-ML-HIGH', 'L-ML-LOW', 'L-FALLBACK', 'L-UNSCORED']);
  });
});
