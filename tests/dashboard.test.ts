import { describe, expect, it } from 'vitest';
import { dashboardSnapshot, type DashboardInput } from '../src/sidepanel/dashboard';
import type { TabState } from '../src/shared/types';
import type { Lead } from '../src/leads/types';

function fixture(): DashboardInput & { page: TabState } {
  return {
    access: 'allowed', resolved: true, failed: false, hostname: 'example.test',
    leads: [], media: [], mediaIncomplete: false,
    page: {
      grade: 'A', score: 93, updatedAt: 100, findings: [], hops: [{ status: 200 }],
      coverage: { hopsCaptured: 1, hopsExpected: 1, hasCache: false, hasServiceWorker: false },
    } as unknown as TabState,
  };
}

describe('Overview status and recommendations', () => {
  it.each([
    ['checking', 'loading', 'none'], ['unsupported', 'unsupported', 'none'],
    ['permission', 'permission', 'permission'], ['denied', 'permission', 'permission'],
    ['off', 'paused', 'settings'], ['conflict', 'paused', 'settings'],
    ['broad-missing', 'paused', 'settings'], ['error', 'stale', 'retry'],
  ] as const)('gives %s precedence over old results', (access, kind, action) => {
    expect(dashboardSnapshot({ ...fixture(), access })).toMatchObject({ kind, action, assessed: false, rows: [] });
  });

  it('requires both responses and a complete review before reporting no matches', () => {
    const input = fixture();
    expect(dashboardSnapshot(input).kind).toBe('reviewed');
    expect(dashboardSnapshot({ ...input, resolved: false }).kind).toBe('loading');
    expect(dashboardSnapshot({ ...input, failed: true }).kind).toBe('stale');
    expect(dashboardSnapshot({ ...input, page: null }).kind).toBe('collecting');
    expect(dashboardSnapshot({ ...input, mediaIncomplete: true }).kind).toBe('partial');
    const page = input.page;
    for (const change of [{ hasCache: true }, { hasServiceWorker: true }, { hopsExpected: 2 }, { blindSpots: ['missing'] }]) {
      expect(dashboardSnapshot({ ...input, page: { ...page, coverage: { ...page.coverage, ...change } } }).kind).toBe('partial');
    }
    page.hops = page.hops.map(hop => ({ ...hop, status: 304 }));
    expect(dashboardSnapshot(input).kind).toBe('partial');
    page.coverage.hopsCaptured = 0;
    expect(dashboardSnapshot(input).kind).toBe('collecting');
  });

  it('withholds a completed result for missing responses and incomplete diagnostics', () => {
    const input = fixture();
    input.page.captureFindings = [{ severity: 'info', outcome: 'not-observed' }] as TabState['findings'];
    expect(dashboardSnapshot(input).kind).toBe('partial');
    input.page.captureFindings = [];
    input.page.coverage.hopsCaptured = input.page.coverage.hopsExpected = 2;
    expect(dashboardSnapshot(input).kind).toBe('partial');
    input.page.coverage.isRestricted = true;
    expect(dashboardSnapshot(input).kind).toBe('unsupported');
  });

  it('combines evidence in severity and confidence order and skips closed leads', () => {
    const input = fixture();
    input.page.findings = [{ title: 'Missing protection', severity: 'medium', impact: 'Check configuration' }] as TabState['findings'];
    input.leads = [
      { id: 'low', potential: 'low', confidence: 1 }, { id: 'maybe', potential: 'high', confidence: 0.5 },
      { id: 'closed', potential: 'critical', triageState: 'resolved' },
      { id: 'ignored', potential: 'critical', triageState: 'false_positive' },
    ] as unknown as Lead[];
    input.media = [{ id: 'file', mediaObservation: {}, potential: 'high', confidence: 0.9 }] as Lead[];
    const model = dashboardSnapshot(input);
    expect(model.rows.map(row => row.id)).toEqual(['file', 'maybe', '0', 'low']);
    expect(model.high).toBe(2);
    expect(model.action).toBe('findings');
    expect(model.rows[2]?.reason).toBe('Check configuration');
  });
});
