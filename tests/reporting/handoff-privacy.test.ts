import { expect, it } from 'vitest';
import { buildAuditBundle, buildCliReport, computeFindingDiff, formatSarif, formatMarkdown, cliErrorMessage, redactHeaders, selectHarInput, verifyAuditBundle } from '../../src/cli';
import { exportNavigationHar } from '../../src/leads/export/har';
import { normalizeHeaders } from '../../src/rules/utils';
import { isCleanClipboardLocation } from '../../src/shared/reporting/clipboard';
import { ReportBuilder, redactAllSecrets } from '../../src/shared/reporting/report-builder';

it.each(['Authorization', 'Proxy-Authorization', 'X-API-Key', 'Private-Token', 'X-CSRF-Token',
  'X-XSRF-Token', 'X-Amz-Security-Token', 'X-Goog-Api-Key', 'X-Access-Token', 'ApiKey'])(
  'protects %s in imported headers, browser capture and report text', name => {
    const value = 'fixture private-marker';
    const headers = [{ name, value }, { name: name.toLowerCase(), value }];
    const url = 'https://example.test/';
    const har = { log: { entries: [{ request: { url }, response: { status: 200, headers } }] } };
    for (const result of [normalizeHeaders(headers), redactHeaders({ [name]: value }), selectHarInput(har, url),
      redactAllSecrets('Report: ' + name + ': ' + value + '\nPublic text')]) {
      expect(JSON.stringify(result)).not.toContain('private-marker');
    }
  });

it('redacts nested query values and network-path credentials in free text', () => {
  const safe = redactAllSecrets('Link: <//user:private-marker@example.test/file?info[part]=private-marker>');
  expect(safe).not.toContain('private-marker');
  expect(safe).toContain('example.test/file');
});

it('blocks unsafe clipboard locations without silently changing the address', () => {
  expect(isCleanClipboardLocation('https://example.test/docs')).toBe(true);
  for (const value of ['https://user:pw@example.test/', 'file:///test', 'https://example.test/reset/value',
    'https://example.test/?id=abc', 'https://example.test/#frag', 'https://example.test/%3Fsig=value',
    'https://example.test/%2523frag', 'https://example.test/[token]', 'https://example.test/old/../clean',
    'https://example.test/line\nbreak', 'https://example.test/%', null]) {
    expect(isCleanClipboardLocation(value)).toBe(false);
  }
});

it('limits navigation HAR metadata to version strings', () => {
  expect(JSON.stringify(exportNavigationHar([], 'private-marker', 'private-marker'))).not.toContain('private-marker');
  expect(exportNavigationHar([], '2.0.6', '1.0').log._aculyx).toMatchObject({ version: '2.0.6', ruleset: '1.0' });
});

it('drops arbitrary header names and values from a serialized offline bundle', () => {
  const marker = 'violet-orchard';
  const headers = { 'X-violet-orchard': marker, 'X-Frame-Options': marker,
    'X-Content-Type-Options': 'nosniff', 'Cache-Control': marker, 'Set-Cookie': marker };
  const report = buildCliReport({ url: 'https://demo.invalid/', headers: {} });
  const bundle = buildAuditBundle(report, headers);
  expect(bundle.redactedHeaders).toEqual({ 'x-content-type-options': 'nosniff', 'set-cookie': '[redacted]' });
  expect(JSON.stringify(bundle)).not.toContain(marker);
  expect(verifyAuditBundle(bundle)).toBe(true);
});

it('excludes synthetic identity fields outside the CLI report schema', () => {
  const marker = 'min.cho@example.test';
  const input = { url: 'https://demo.invalid/ordinary', headers: {}, privateNote: marker };
  const report = buildCliReport(input);
  expect(report.findings.length).toBeGreaterThan(0);
  const extended = {
    ...report, privateNote: marker,
    findings: report.findings.map(row => ({ ...row, analyst: marker, nested: { owner: marker } })),
    subdomainTrust: {
      hasEscalationPath: false, customer: marker, vectors: [{ id: 'sample', label: 'Sample', detail: 'Sample',
        risk: 'low' as const, present: false, contact: marker }],
    },
  };
  const empty = { ...report, findings: [] };
  const bundle = buildAuditBundle(extended, {});
  for (const value of [report, formatMarkdown(extended), formatSarif(extended), bundle,
    computeFindingDiff(extended, empty), computeFindingDiff(empty, extended), computeFindingDiff(extended, extended)]) {
    expect(JSON.stringify(value)).not.toContain(marker);
  }
  expect(verifyAuditBundle(bundle)).toBe(true);
  expect(bundle.target).toContain('/ordinary');
});

it('keeps unknown draft metadata and local identifiers out of serialized reports', () => {
  const draft = {
    id: 'violet-orchard', internal: { note: 'violet-orchard' }, target: 'https://demo.invalid/?q=violet-orchard',
    title: 'Fixture', severity: 'info' as const, reviewState: 'unreviewed' as const, summary: '',
    reproductionSteps: [], preconditions: [], expectedBehavior: '', observedBehavior: '', impact: '',
    evidence: '', remediation: '', limitations: [], cweId: 'violet-orchard',
  };
  const output = ReportBuilder.formatReportAsJson(draft);
  expect(output).not.toContain('violet-orchard');
  expect(JSON.parse(output)).toMatchObject({ title: 'Fixture', severity: 'info' });
  expect(draft.internal.note).toBe('violet-orchard');
});

it('keeps input fragments, filesystem paths and arguments out of error output', () => {
  for (const error of [new SyntaxError('violet-orchard'), new Error('Unknown argument: violet-orchard'),
    new Error('Header violet-orchard must have a string value.'),
    Object.assign(new Error('violet-orchard'), { code: 'ENOENT' })]) {
    expect(cliErrorMessage(error)).not.toContain('violet-orchard');
  }
  expect(cliErrorMessage(new Error('--format requires a value.'))).toBe('--format requires a value.');
});
