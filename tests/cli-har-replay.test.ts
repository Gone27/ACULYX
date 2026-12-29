import { expect, it } from 'vitest';
import { validateReplayCapture, validReplayDate, validReplayUrl } from '../scripts/replay-privacy';
import { buildAuditBundle, buildCliReport, computeFindingDiff, formatMarkdown, formatSarif, selectHarInput } from '../src/cli';
import { exportNavigationHar } from '../src/leads/export/har';
import type { Hop } from '../src/shared/types';
import { readFileSync } from 'node:fs';
const fixture = readFileSync(new URL('./fixtures/cli-sample.har', import.meta.url), 'utf8');

it('replays the frozen local HAR through the public CLI importer and detector engine', () => {
  const har = JSON.parse(fixture) as { log: { entries: Array<{ request: { url: string } }> } };
  const run = () => har.log.entries.map(({ request }) => {
    const report = buildCliReport(selectHarInput(har, request.url));
    expect(report.importSource).toBe('imported HAR');
    return report.findings.map(f => f.ruleId).sort();
  });
  expect(run()).toEqual(run());
  expect(run()).toEqual([[]]); // This pinned hardened response has no expected findings.
});

it('round-trips a redacted navigation and omits legacy hops with unknown methods', () => {
  const sample: Hop = {
    requestId: 'private-id', requestMethod: 'POST', url: 'https://private.example/customer?sig=secret-value',
    headers: { 'content-type': 'text/html; private-value', 'x-frame-options': 'DENY', authorization: 'private-value' },
    rawHeaders: [{ name: 'Set-Cookie', value: 'private-value' }], fromCache: false, isHstsUpgrade: false,
    timestamp: 1000, capturedAt: 'onResponseStarted', headersDiffer: false, status: 201,
  };
  const legacy = { ...sample };
  delete legacy.requestMethod;
  const har = exportNavigationHar([sample, legacy], 'fixture', 'fixture-rules');
  expect(har.log.entries).toHaveLength(1);
  expect(har.log._aculyx.omittedHops).toBe(1);
  expect(JSON.stringify(har)).not.toMatch(/private|secret-value|customer/);
  expect(har.log.entries[0]?.request.method).toBe('POST');
  const report = buildCliReport(selectHarInput(har, 'https://capture.invalid/hop/1'));
  expect(report.importSource).toBe('imported ACULYX HAR with partial header coverage');
  expect(report.freshCapture).toBe(false);
  expect(report.score).toBeNull();
  expect(report.grade).toBeNull();
  expect(report.findings).toEqual([]);
  expect(formatMarkdown(report)).toContain('assessment unavailable');
  expect(formatSarif(report).runs[0]?.properties.score).toBeNull();
  expect(buildAuditBundle(report, {}).importSource).toBe(report.importSource);
  expect(() => computeFindingDiff(report, report)).toThrow(/coverage/);
});

it('matches exact HAR inputs before redacting selectors, embedded locations and private headers', () => {
  const target = 'https://user:pass-marker@example.test/docs?sig=query-marker#fragment-marker';
  const har = { log: { entries: [
    { request: { url: target }, response: { status: 201, headers: [
      { name: 'Location', value: target }, { name: 'Link', value: '<' + target + '>; rel=alternate' },
      { name: 'Cookie', value: 'id=cookie-marker' }, { name: 'X-Api-Key', value: 'api-marker' },
      { name: 'Proxy-Authorization', value: 'proxy-marker' },
    ] } },
    { request: { url: target.replace('query-marker', 'other') }, response: { status: 204, headers: [] } },
  ] } };
  const input = selectHarInput(har, target);
  expect(input.status).toBe(201);
  const report = buildCliReport(input);
  const bundle = buildAuditBundle(report, input.headers);
  expect(report.target).toContain('example.test/docs');
  expect(bundle.freshCapture).toBe(false);
  expect(formatSarif(report).runs[0]?.properties.freshCapture).toBe(false);
  for (const output of [report, formatMarkdown(report), formatSarif(report), bundle]) {
    expect(JSON.stringify(output)).not.toMatch(/(?:query|fragment|pass|cookie|api|proxy)-marker/);
  }
  expect(() => selectHarInput({ log: { entries: [] } }, target)).toThrow(/^No HAR response matched the selected URL\.$/);
});

it('removes network-path credentials and bracketed query values from imported headers', () => {
  const url = 'https://example.test/';
  const har = { log: { entries: [{ request: { url }, response: { status: 200, headers: [
    { name: 'Location', value: '//user-marker@example.test/abc' },
    { name: 'Link', value: '<//user:pass-marker@example.test/file?auth[signature]=query-marker>; rel=alternate' },
    { name: 'Refresh', value: '0; URL=//user:pass-marker@example.test/foo' },
  ] } }] } };
  const input = selectHarInput(har, url);
  expect(input.headers.location).toBe('//example.test/abc');
  expect(input.headers.link).toContain('example.test/file');
  expect(JSON.stringify(input.headers)).not.toContain('-marker');
  expect(JSON.stringify(buildAuditBundle(buildCliReport(input), input.headers))).not.toContain('-marker');
});

it('rejects private fields even in HAR entries outside the selected benchmark case', () => {
  const clean = { request: { url: 'https://example.test/' }, response: { status: 200, headers: [] } };
  const corpus = (extra: object) => ({ log: { entries: [clean, { ...clean, ...extra }] } });
  expect(() => validateReplayCapture(JSON.parse(fixture))).not.toThrow();
  expect(() => validateReplayCapture(corpus({}))).not.toThrow();
  for (const extra of [{ comment: 'marker' }, { _private: 'marker' }, { cache: { page: 'marker' } },
    { timings: { wait: 'marker' } }, { serverIPAddress: 'marker' }]) {
    expect(() => validateReplayCapture(corpus(extra))).toThrow();
  }
  for (const request of [
    { url: 'https://example.test/?sig=marker' }, { url: 'https://user:pass@example.test/' },
    { headers: [{ name: 'Authorization', value: 'marker' }] }, { cookies: [{ name: 'id' }] },
    { postData: { text: 'marker' } },
  ]) {
    expect(() => validateReplayCapture(corpus({ request: { ...clean.request, ...request } }))).toThrow();
  }
  for (const response of [
    { headers: [{ name: 'X-Internal-User', value: 'marker' }] },
    { headers: [{ name: 'Private-Token', value: 'marker' }] },
    { headers: [{ name: 'Cache-Control', value: 'no-cache', comment: 'marker' }] },
    { headers: [{ name: 'Cache-Control', value: 'no-cache\nmarker' }] },
    { headers: [{ name: 'Content-Security-Policy', value: "script-src 'nonce-marker'" }] },
    { headers: [{ name: 'Set-Cookie', value: 'id=marker' }] },
    { headers: [{ name: 'Link', value: '</file?sig=marker>' }] },
    { headers: [{ name: 'Link', value: '<//user:marker@example.test/file>' }] },
    { redirectURL: '//user:marker@example.test/file' },
    { content: { text: 'marker' } }, { cookies: [{ name: 'id' }] },
  ]) {
    expect(() => validateReplayCapture(corpus({ response: { ...clean.response, ...response } }))).toThrow();
  }
});

it('requires canonical, credential-free fixture URLs and real calendar dates', () => {
  expect(validReplayDate('2024-02-29')).toBe(true);
  expect(validReplayUrl('https://example.test/')).toBe(true);
  for (const value of ['2026-02-29', '2026-04-31', '2026-13-01', 'not-a-date', null]) expect(validReplayDate(value)).toBe(false);
  for (const value of ['file:///report', '//example.test/', 'https://example.test/#', 'https://test@example.test/',
    'https://example.test/?a=1', 'https://example.test/\\page', undefined]) expect(validReplayUrl(value)).toBe(false);
});
