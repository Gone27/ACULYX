import { describe, expect, it } from 'vitest';
import {
  buildSanitizedCaseEnvelope,
  escapeFormulaCell,
  formatLeadsReportCsv,
  generateNameOnlyWordlist,
  generateObservedPathWordlist,
  generateObservedParameterWordlist,
  mediaCoverageReport,
  formatLeadsReportJson,
  formatSanitizedCaseJson,
  formatSanitizedCaseMarkdown,
} from '../../src/leads/export/export';
import { generateObservedPostmanCollection } from '../../src/leads/export/handoff';
import type { MediaCoverageSummary } from '../../src/leads/media-contracts';
import type { Lead, Masked } from '../../src/leads/types';

const lead: Lead = {
  id: 'session-linking-id-abc',
  ruleId: 'F5-001',
  family: 'F5',
  tier: 'strong',
  potential: 'high',
  confidence: 0.91,
  title: 'Reflected input hypothesis',
  needs: ['Confirm with a controlled test'],
  doesNotProve: ['No impact established'],
  evidence: {
    preview: 'private page excerpt with secret=CANARY' as Masked<string>,
    location: '/search?q=private' as Masked<string>,
    sanitizedExcerpt: 'CANARY_PAGE_EXCERPT',
  },
  tags: [],
  scopeStatus: 'unknown',
  timestamp: 1700000000123,
  origin: 'https://private.example.test',
  url: 'https://private.example.test/search?q=secret-value',
  sourceSensor: 'S2',
};

describe('sanitized single-case export', () => {
  it('builds the canonical envelope and omits private URLs, timestamps, IDs and excerpts by default', () => {
    const envelope = buildSanitizedCaseEnvelope(lead);
    const json = formatSanitizedCaseJson(lead);
    const markdown = formatSanitizedCaseMarkdown(lead);
    const serialized = json + markdown;

    expect(envelope.schemaVersion).toBe(1);
    expect(envelope.case.rule).toBe('F5-001');
    expect(envelope.case.scope).toBe('unknown');
    expect(envelope.case.uncertainty).toContain('No impact established');
    for (const forbidden of [
      'session-linking-id-abc', 'private.example.test', 'secret-value',
      '1700000000123', 'CANARY_PAGE_EXCERPT', 'private page excerpt',
    ]) expect(serialized).not.toContain(forbidden);
    expect(markdown).toContain('Unconfirmed lead hypothesis');
    expect(markdown).toContain('Confirm with a controlled test');
  });

  it('preserves the pre-existing JSON array format for existing callers', () => {
    const parsed = JSON.parse(formatLeadsReportJson([lead])) as unknown;
    expect(Array.isArray(parsed)).toBe(true);
    expect(parsed).toHaveLength(1);
    expect((parsed as Array<Record<string, unknown>>)[0]).toHaveProperty('id');
  });
});

it('excludes private path values, session identifiers and malformed coverage fields', () => {
  const marker = 'violet-orchard';
  const paths = ['/reset/' + marker, '/x%3Fq=' + marker, '/public?q=' + marker];
  const params = ['q=' + marker];
  const item = { ...lead, scopeStatus: 'in-scope' as const, chainIds: [marker],
    evidence: { ...lead.evidence, extractedNames: paths } } as Lead;
  const coverage = { overflow: { incomplete: marker, droppedByClass: {} } } as unknown as MediaCoverageSummary;
  const outputs = [
    formatSanitizedCaseJson(item), formatSanitizedCaseMarkdown(item),
    generateNameOnlyWordlist(params, paths), generateObservedParameterWordlist(params),
    generateObservedPathWordlist(paths), generateObservedPostmanCollection([item]),
    JSON.stringify(mediaCoverageReport(coverage)),
  ];
  for (const output of outputs) expect(output).not.toContain(marker);
});

it('removes other hosts, email and extra properties from minimized cases', () => {
  const item = { ...lead, title: 'Contact person+ops@external.test at support.customer.test/private',
    extra: 'CANARY_IDENTITY', explainExtra: { person: 'pia.kim@example.test' } };
  for (const output of [formatSanitizedCaseJson(item), formatSanitizedCaseMarkdown(item), formatLeadsReportCsv([item])]) {
    expect(output).not.toMatch(/person\+ops|external\.test|customer\.test|private|CANARY_IDENTITY|pia\.kim/);
  }
});

it('omits repeated source locations from case text and guards padded CSV cells', () => {
  const item = { ...lead, title: 'At PRIVATE.example.test', needs: ['See https://private.example.test/report'] };
  for (const output of [formatSanitizedCaseJson(item), formatSanitizedCaseMarkdown(item), formatLeadsReportCsv([item])]) {
    expect(output.toLowerCase()).not.toContain('private.example.test');
  }
  for (const text of ['  =value', '\nvalue', '\uFEFF@value']) expect(escapeFormulaCell(text).startsWith('"\'')).toBe(true);
});
