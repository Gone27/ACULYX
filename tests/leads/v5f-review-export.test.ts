import { describe, expect, it } from 'vitest';
import { getExplanationForRule, readExplanation } from '../../src/leads/explanation';
import { evaluateChains, MAX_CHAIN_NEIGHBORS, buildChainLinkSummary } from '../../src/leads/chains/chains';
import {
  buildSanitizedCaseEnvelope,
  escapeFormulaCell,
  formatLeadsReportCsv,
  formatLeadsReportSarif,
  formatSanitizedCaseMarkdown,
} from '../../src/leads/export/export';
import { exportNavigationHar, importNavigationHar } from '../../src/leads/export/har';
import { maskLocation, maskSecret } from '../../src/leads/sieve/mask';
import type { Lead } from '../../src/leads/types';
import type { Hop } from '../../src/shared/types';

function mkLead(id: string, overrides: Partial<Lead> = {}): Lead {
  return {
    id,
    ruleId: 'CORS-001',
    family: 'F7',
    tier: 'strong',
    potential: 'high',
    confidence: 0.85,
    title: `Lead ${id}`,
    needs: ['Verify origin check'],
    doesNotProve: ['Account takeover'],
    evidence: {
      preview: maskSecret(`secret_${id}`),
      location: maskLocation(`https://api.example/${id}`),
    },
    tags: ['cors-reflection'],
    scopeStatus: 'in-scope',
    timestamp: 1_700_000_000_000,
    origin: 'https://api.example',
    url: `https://api.example/${id}`,
    sourceSensor: 'S1',
    ...overrides,
  };
}

describe('V5 Plan F: Explanations, Chain Neighbor Limits, Sanitized Case/SARIF/CSV Exports, and HAR Interop', () => {
  it('provides curated explanations for all major rules plus safe generic fallback while preserving strict readExplanation validation', () => {
    expect(getExplanationForRule('AUTH-001').kind).toBe('auth-boundary-clue');
    expect(getExplanationForRule('SINK-001').kind).toBe('dom-sink-flow');
    expect(getExplanationForRule('CORS-001').kind).toBe('policy-misconfiguration');
    expect(getExplanationForRule('UNKNOWN-999').kind).toBe('generic-hypothesis');
    expect(readExplanation({ version: 1, kind: 'auth-boundary-clue' }, 'AUTH-001')?.kind).toBe('auth-boundary-clue');
    expect(readExplanation({ version: 1, kind: 'auth-boundary-clue' }, 'ERR-001')).toBeUndefined();
  });

  it('produces permutation-stable chains, blocks cross-origin CH-006 joins, and caps neighbor lists at 20 with omitted counts', () => {
    const a1 = mkLead('LD-1', { ruleId: 'COR-001', tags: ['cors-reflection'], origin: 'https://api.example', priority: 50 });
    const a2 = mkLead('LD-2', { ruleId: 'END-001', family: 'F2', tags: ['api-endpoint'], origin: 'https://api.example', priority: 90 });

    const r1 = evaluateChains([a1, a2]);
    const r2 = evaluateChains([a2, a1]);
    expect(r1.activeChains.map((c) => c.chain.id)).toEqual(r2.activeChains.map((c) => c.chain.id));
    expect(r1.linkSummaries?.['LD-1']?.reasons[0]).toContain('CH-002');
    expect(r1.linkSummaries?.['LD-1']?.neighborIds).toEqual(['LD-2']);

    // CH-006 must NOT join unrelated origins globally
    const bucketA = mkLead('B1', { ruleId: 'CLD-001', tags: ['cloud-bucket'], origin: 'https://app-one.example' });
    const leakB = mkLead('L1', { ruleId: 'EXC-001', tags: ['excessive-data'], origin: 'https://app-two.example' });
    expect(evaluateChains([bucketA, leakB]).activeChains).toHaveLength(0);

    // 25 peer neighbors in one active chain -> capped at 20 + omittedNeighborsCount === 5
    const hub = mkLead('HUB');
    const peers = Array.from({ length: 25 }, (_, i) => mkLead(`P-${String(i).padStart(2, '0')}`));
    const summaryMap = buildChainLinkSummary([
      {
        chain: { id: 'CH-002', needs: ['cors-reflection'], sameOrigin: true, potential: 'critical', next: [] },
        matchedLeads: [hub, ...peers],
      },
    ]);
    expect(summaryMap['HUB']?.neighborIds).toHaveLength(MAX_CHAIN_NEIGHBORS);
    expect(summaryMap['HUB']?.omittedNeighborsCount).toBe(5);
  });

  it('maps SARIF and CSV from sanitized case envelopes and prevents spreadsheet formula injection', () => {
    const tricky = mkLead('TRICKY', {
      title: '=HYPERLINK("http://evil.invalid","Click")',
      ruleId: 'SEC-001',
      chainIds: ['CH-002'],
    });
    const env = buildSanitizedCaseEnvelope(tricky);
    expect(env.case.componentAlias).toMatch(/^component-[0-9a-f]{8}$/);
    expect(env.case.policySource).toBe('active-scope-profile');
    expect(env.case.analystAssertion).toBe('unconfirmed-hypothesis');

    const sarif = JSON.parse(formatLeadsReportSarif([tricky])) as {
      runs: Array<{ results: Array<{ level: string; properties: { sanitizedCase: { componentAlias: string } } }> }>;
    };
    expect(sarif.runs[0]?.results[0]?.level).toBe('warning');
    expect(sarif.runs[0]?.results[0]?.properties.sanitizedCase.componentAlias).toBe(env.case.componentAlias);

    const md = formatSanitizedCaseMarkdown(tricky);
    expect(md).toContain('Component alias:');
    expect(md).toContain('Owner / retest / assertion:');

    expect(escapeFormulaCell('=1+1')).toBe('"\'=1+1"');
    expect(escapeFormulaCell('+SUM(A1:A2)')).toBe('"\'+SUM(A1:A2)"');
    const csv = formatLeadsReportCsv([tricky]);
    expect(csv).toContain('"\'=HYPERLINK');
  });

  it('re-imports sanitized HAR safely with partial coverage, header normalization, and no fabricated score', () => {
    const hops: Hop[] = [
      {
        requestId: 'req-1',
        url: 'https://secret.example/callback?code=RAW_CODE',
        status: 200,
        requestMethod: 'GET',
        timestamp: 1_700_000_000_000,
        capturedAt: 'onResponseStarted',
        fromCache: false,
        isHstsUpgrade: false,
        headersDiffer: false,
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'x-content-type-options': 'nosniff',
        },
        rawHeaders: [],
      },
    ];
    const harJson = JSON.stringify(exportNavigationHar(hops, '2.0.6', '1.0'));
    const imported = importNavigationHar(harJson);
    expect(imported.valid).toBe(true);
    expect(imported.partialCoverage).toBe(true);
    expect(imported.scoreAvailable).toBe(false);
    expect(imported.scoreUnavailableReason).toContain('unavailable');
    expect(imported.entries).toHaveLength(1);
    expect(imported.entries[0]?.headers['content-type']).toEqual(['application/json']);

    // Handles duplicate headers, Unicode/markup, and skips invalid entries safely
    const messyHar = JSON.stringify({
      log: {
        entries: [
          {
            startedDateTime: '2026-12-01T00:00:00Z',
            request: { method: 'POST' },
            response: {
              status: 200,
              headers: [
                { name: 'X-Custom', value: '<script>alert(1)</script> — naïve' },
                { name: 'x-custom', value: '=CMD()' },
              ],
              content: { mimeType: 'text/html' },
            },
          },
          { request: { method: 'BOGUS' }, response: { status: 999 } },
        ],
      },
    });
    const messyRes = importNavigationHar(messyHar);
    expect(messyRes.entries).toHaveLength(1);
    expect(messyRes.entries[0]?.headers['x-custom']).toEqual(['<script>alert(1)</script> — naïve', '=CMD()']);
    expect(messyRes.omittedHops).toBe(1);
    expect(importNavigationHar('{broken json').valid).toBe(false);
  });
});
