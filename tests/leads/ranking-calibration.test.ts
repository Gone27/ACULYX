import { describe, it, expect } from 'vitest';
import { calculateLeadPriority, rankLeads } from '../../src/leads/ranking/ranking';
import { verifyLeadPassive } from '../../src/leads/verify';
import { detectSecrets } from '../../src/leads/detectors/f1-secrets';
import { detectEndpoints } from '../../src/leads/detectors/f2-endpoints';
import { detectAuthLeads } from '../../src/leads/detectors/f4-auth';
import { detectBodyLeads } from '../../src/leads/detectors/f7-body';
import { maskSecret, maskLocation } from '../../src/leads/sieve/mask';
import type { Lead } from '../../src/leads/types';

function makeLead(overrides: Partial<Lead> = {}): Lead {
  return {
    id: 'LD-TEST-1',
    ruleId: 'SEC-001',
    family: 'F1',
    tier: 'observed',
    potential: 'high',
    confidence: 0.9,
    title: 'Test lead',
    needs: ['verify live applicability'],
    doesNotProve: ['active exploit'],
    evidence: {
      preview: maskSecret('test_preview_token_123456'),
      location: maskLocation('https://app.example/app.js'),
    },
    tags: [],
    scopeStatus: 'in-scope',
    timestamp: 1_700_000_000_000,
    origin: 'https://app.example',
    url: 'https://app.example/app.js',
    sourceSensor: 'S2',
    ...overrides,
  };
}

describe('P2 Lead Ranking Monotonicity, Scope Gating & Chain Invariants', () => {
  it('ranks leads monotonically by potential, evidence tier, and scope status', () => {
    const crit = makeLead({ id: 'crit', potential: 'critical' });
    const high = makeLead({ id: 'high', potential: 'high' });
    const med = makeLead({ id: 'med', potential: 'medium' });
    const low = makeLead({ id: 'low', potential: 'low' });
    const info = makeLead({ id: 'info', potential: 'info' });

    const rankedPotentials = rankLeads([info, low, med, high, crit]).map((l) => l.id);
    expect(rankedPotentials).toEqual(['crit', 'high', 'med', 'low', 'info']);

    const obs = makeLead({ id: 'obs', tier: 'observed' });
    const strong = makeLead({ id: 'strong', tier: 'strong' });
    const weak = makeLead({ id: 'weak', tier: 'weak' });
    const whisper = makeLead({ id: 'whisper', tier: 'whisper' });

    const rankedTiers = rankLeads([whisper, weak, strong, obs]).map((l) => l.id);
    expect(rankedTiers).toEqual(['obs', 'strong', 'weak', 'whisper']);

    const inScope = makeLead({ id: 'in', scopeStatus: 'in-scope' });
    const unknownScope = makeLead({ id: 'unk', scopeStatus: 'unknown' });
    const outScope = makeLead({ id: 'out', scopeStatus: 'out-of-scope' });

    const rankedScopes = rankLeads([outScope, unknownScope, inScope]).map((l) => l.id);
    expect(rankedScopes).toEqual(['in', 'unk', 'out']);
    expect(calculateLeadPriority(outScope)).toBe(0);
  });

  it('sinks false_positive leads to 0 priority and honors novelty & chain priority multipliers', () => {
    const fpLead = makeLead({ triageState: 'false_positive', chainIds: ['C-1'], novelty: true });
    expect(calculateLeadPriority(fpLead)).toBe(0);

    const base = makeLead({ potential: 'high', tier: 'strong', scopeStatus: 'in-scope' });
    const novel = makeLead({ ...base, novelty: true });
    const chained = makeLead({ ...base, chainIds: ['CHAIN-1'] });
    const both = makeLead({ ...base, novelty: true, chainIds: ['CHAIN-1'] });

    expect(calculateLeadPriority(novel)).toBeGreaterThan(calculateLeadPriority(base));
    expect(calculateLeadPriority(chained)).toBeGreaterThan(calculateLeadPriority(base));
    expect(calculateLeadPriority(both)).toBeGreaterThan(calculateLeadPriority(chained));
  });

  it('never lets chain correlation or unknown/out-of-scope bypass passive certainty caps', () => {
    const awsExample = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const secretLead = detectSecrets(
      `const awsKey = "${awsExample}";`,
      'https://app.example/app.js',
      'in-scope',
    ).find((l) => l.ruleId === 'SEC-001');
    expect(secretLead).toBeDefined();

    if (secretLead) {
      const chainedSecret: Lead = { ...secretLead, chainIds: ['CHAIN-EXPLOIT'] };
      const verdict = verifyLeadPassive(chainedSecret);
      expect(verdict.status).not.toBe('confirmed');
      expect(calculateLeadPriority(chainedSecret)).toBeGreaterThan(calculateLeadPriority(secretLead));
    }

    // Active-only rule stays uncertain passively even when in a chain
    const mapLead = makeLead({
      ruleId: 'MAP-001',
      family: 'F2',
      tier: 'observed',
      confidence: 0.95,
      needs: [],
      chainIds: ['CHAIN-MAP'],
    });
    const mapVerdict = verifyLeadPassive(mapLead);
    expect(mapVerdict.status).toBe('uncertain');

    // Out-of-scope AUTH-003 (registered in PASSIVE_RULE_REGISTRY) cannot confirm and retains scope warning
    const oosAuth = makeLead({
      ruleId: 'AUTH-003',
      family: 'F4',
      tier: 'observed',
      confidence: 0.95,
      needs: [],
      scopeStatus: 'out-of-scope',
    });
    const oosVerdict = verifyLeadPassive(oosAuth);
    expect(oosVerdict.status).not.toBe('confirmed');
    expect(oosVerdict.securityAssessment).toBe('unreviewed');
    expect(oosVerdict.missing.some((m) => m.toLowerCase().includes('out of scope'))).toBe(true);
  });

  it('calibrates F1, F2, F4, and F7 detector corpora (positives, benign lookalikes, and endpoint dedupe)', () => {
    // F2 endpoint discovery + deduplication + benign non-route strings
    const js = `
      fetch('/api/v1/users');
      axios.get('/api/v1/users');
      fetch('/admin/export/audit');
      const plainLabel = 'just/plain/words';
      const documentationExample = '/api/admin-guide';
      const debugExample = '/internal/debug';
    `;
    const endpoints = detectEndpoints(js, 'https://app.example/bundle.js', 'in-scope');
    const paths = endpoints.flatMap((l) => l.evidence.extractedNames ?? []);
    expect(paths.filter((p) => p === '/api/v1/users')).toHaveLength(1);
    expect(paths).toContain('/admin/export/audit');
    expect(paths).not.toContain('/api/admin-guide');
    expect(paths).not.toContain('/internal/debug');
    expect(endpoints.some((l) => l.potential === 'high' && l.tags.includes('admin'))).toBe(true);

    // F4 auth benign HTTPS CSRF-protected form vs insecure form
    const safeForm = detectAuthLeads({
      url: 'https://app.example/settings',
      forms: [{
        action: 'https://app.example/settings/save',
        method: 'POST',
        inputs: [
          { type: 'hidden', name: 'csrf_token', value: 'tok123' },
          { type: 'password', name: 'new_pwd' },
        ],
      }],
    }, 'in-scope');
    expect(safeForm.some((l) => l.ruleId === 'AUTH-002' || l.ruleId === 'AUTH-003')).toBe(false);

    // F7 positive vs benign lookalike
    const safeHtml = '<html><body><p>Welcome back, user status is normal.</p></body></html>';
    expect(detectBodyLeads(safeHtml, 'https://app.example/index.html', 'in-scope')).toEqual([]);

    const traceHtml = '<pre>Traceback (most recent call last):\n  File "/srv/app/views.py", line 42, in index</pre>';
    const bodyLeads = detectBodyLeads(traceHtml, 'https://app.example/err', 'in-scope');
    expect(bodyLeads.some((l) => l.ruleId === 'ERR-001')).toBe(true);
    for (const lead of [...endpoints, ...bodyLeads]) {
      expect(verifyLeadPassive(lead).status).not.toBe('confirmed');
    }
  });
});
