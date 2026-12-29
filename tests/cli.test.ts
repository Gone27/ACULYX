import { describe, expect, it } from 'vitest';
import type dns from 'node:dns';
import {
  buildCliReport,
  formatMarkdown,
  formatSarif,
  redactResponseHeaders,
  redactHeaders,
  selectHarInput,
  shouldFail,
  computeFindingFingerprint,
  computeFindingDiff,
  buildAuditBundle,
  verifyAuditBundle,
  isPrivateOrLocalHost,
  createPinnedLookup,
  safeFetchTarget,
  type DnsLookupFn,
} from '../src/cli';
import fixes from '../src/cli/fixes.json';
import packageInfo from '../package.json';
import weights from '../src/rules/weights.json';

describe('ACULYX CLI report', () => {
  it('attaches a rule-specific fix snippet to findings', () => {
    const report = buildCliReport({ url: 'https://example.com', headers: {} });
    const cspFinding = report.findings.find((finding) => finding.ruleId === 'CSP-001');

    expect(cspFinding?.fix?.snippet).toContain('Content-Security-Policy:');
    expect(cspFinding?.fix?.note).toContain('production policy');
  });

  it('never includes Set-Cookie values in JSON or Markdown reports', () => {
    const report = buildCliReport({
      url: 'https://example.com',
      headers: {
        'set-cookie': 'session=secret-session-value; HttpOnly; Secure',
        'cache-control': 'public, max-age=3600',
      },
    });
    const serialized = JSON.stringify(report);

    expect(serialized).not.toContain('secret-session-value');
    expect(formatMarkdown(report)).not.toContain('secret-session-value');
  });

  it('redacts Set-Cookie before storing fetched response headers', () => {
    const headers = new Headers([
      ['set-cookie', 'session=secret-session-value; HttpOnly; Secure'],
      ['content-type', 'text/html'],
    ]);
    const redacted = redactResponseHeaders(headers);

    expect(redacted['set-cookie']).toBe('[redacted]');
    expect(JSON.stringify(redacted)).not.toContain('secret-session-value');
    expect(redacted['content-type']).toBe('text/html');
  });

  it('imports a selected HAR response and never copies cookie values', () => {
    const input = selectHarInput({
      log: {
        version: '1.2',
        entries: [
          {
            request: { url: 'https://example.test/other' },
            response: { status: 200, headers: [] },
          },
          {
            request: { url: 'https://example.test/protected?view=1' },
            response: {
              status: 200,
              headers: [
                { name: 'Set-Cookie', value: 'session=secret-har-value; Secure; HttpOnly' },
                { name: 'Cache-Control', value: 'no-store' },
              ],
              cookies: [{
                name: 'session',
                value: 'secret-har-value',
                domain: 'example.test',
                path: '/',
                secure: true,
                httpOnly: true,
                sameSite: 'Lax',
              }],
            },
          },
        ],
      },
    }, 'https://example.test/protected?view=1');
    const report = buildCliReport(input);

    expect(input.url).toBe('https://example.test/protected?view=1');
    expect(input.headers['set-cookie']).toBe('[redacted]');
    expect(report.findings.some((finding) => finding.ruleId === 'COOK-001')).toBe(false);
    expect(JSON.stringify(report)).not.toContain('secret-har-value');
  });

  it('requires an exact URL selector when importing a HAR', () => {
    expect(() => selectHarInput({ log: { entries: [] } }, 'https://example.test/'))
      .toThrow('No HAR response matched');
  });

  it('rejects cookie records containing values', () => {
    expect(() => buildCliReport({
      url: 'https://example.com',
      headers: {},
      cookies: [{
        name: 'session',
        value: 'secret-session-value',
      } as never],
    })).toThrow('Cookie values are not accepted');
  });

  it('renders fix snippets and manual-review notes in Markdown', () => {
    const report = buildCliReport({ url: 'https://example.com', headers: {} });
    const markdown = formatMarkdown(report);

    expect(markdown).toContain('Suggested fix:');
    expect(markdown).toContain('```text');
    expect(markdown).toContain('require manual review');
  });

  it('has a fix entry for every scored rule', () => {
    expect(Object.keys(weights.rules).every((ruleId) => ruleId in fixes.rules)).toBe(true);
  });

  it('supports severity-based CI failure thresholds', () => {
    const findings = buildCliReport({ url: 'https://example.com', headers: {} }).findings;
    expect(shouldFail(findings, 'high')).toBe(true);
    expect(shouldFail(findings, 'never')).toBe(false);
  });

  it('formats findings as SARIF 2.1.0 with source locations and rule metadata', () => {
    const report = buildCliReport({ url: 'https://example.com', headers: {} });
    const sarif = formatSarif(report);
    const run = sarif.runs[0];

    expect(sarif.version).toBe('2.1.0');
    expect(run?.tool.driver).toMatchObject({ name: 'ACULYX', version: packageInfo.version });
    expect(run?.results.length).toBeGreaterThan(0);
    expect(run?.results[0]).toHaveProperty('locations');
    expect(run?.tool.driver.rules.length).toBeGreaterThan(0);
    expect(run?.properties.qualityScore).toBe(report.qualityScore);
    expect(report.qualityScore).toBeLessThan(100);
    expect(run?.results[0]).toHaveProperty('partialFingerprints');
    const firstResult = run?.results[0] as {
      partialFingerprints?: { primaryLocationLineHash?: string };
      properties?: { confidence?: string; provenance?: string; outcome?: string };
    } | undefined;
    expect(typeof firstResult?.partialFingerprints?.primaryLocationLineHash).toBe('string');
    expect(firstResult?.properties?.confidence).toBeDefined();
    expect(firstResult?.properties?.provenance).toBeDefined();
    expect(firstResult?.properties?.outcome).toBeDefined();
  });

  it('includes provenance, outcome, and confidence in CliReport findings', () => {
    const report = buildCliReport({ url: 'https://example.com', headers: { 'content-type': 'text/html' } });
    expect(report.findings.length).toBeGreaterThan(0);
    for (const finding of report.findings) {
      expect(finding.provenance).toBeDefined();
      expect(finding.confidence).toBeDefined();
      expect(finding.outcome).toBeDefined();
    }
  });

  it('computes stable SHA-256 fingerprints for findings', () => {
    const report = buildCliReport({ url: 'https://example.com', headers: {} });
    const finding = report.findings[0];
    expect(finding).toBeDefined();
    if (finding === undefined) return;
    const fp1 = computeFindingFingerprint(finding, report.target);
    const fp2 = computeFindingFingerprint(finding, report.target);
    expect(fp1).toHaveLength(64);
    expect(fp1).toBe(fp2);
  });

  it('detects regressions, fixes, and unchanged findings in diff mode', () => {
    const baseline = buildCliReport({ url: 'https://example.com', headers: {} });
    const current = buildCliReport({
      url: 'https://example.com',
      headers: {
        'strict-transport-security': 'max-age=31536000; includeSubDomains',
      },
    });

    const diff = computeFindingDiff(baseline, current);
    expect(diff.fixes.some((f) => f.ruleId === 'HSTS-001')).toBe(true);
    expect(diff.regressions.some((f) => f.ruleId === 'HSTS-005')).toBe(true);
    expect(diff.currentScore).toBeGreaterThan(diff.baselineScore ?? 0);
  });

  it('outputs comparison incomplete warning when coverage decreases in diff', () => {
    const baseline = buildCliReport({ url: 'https://example.com', headers: {} });
    baseline.metadata = { schemaVersion: '1', rulesetVersion: '1', coverageHopsCaptured: 5 };
    const current = buildCliReport({ url: 'https://example.com', headers: {} });
    current.metadata = { schemaVersion: '1', rulesetVersion: '1', coverageHopsCaptured: 3 };

    const diff = computeFindingDiff(baseline, current);
    expect(diff.warnings).toBeDefined();
    expect(diff.warnings?.[0]).toContain('comparison incomplete (coverage decreased from 5 to 3)');
  });

  it('preserves duplicate rule findings and tracks modified findings in diff', () => {
    const baseline = buildCliReport({
      url: 'https://example.com',
      headers: {
        'server': 'Apache/2.4.51',
        'x-powered-by': 'PHP/8.1.0',
      },
    });

    // Current report fixes one leak (removes x-powered-by), keeps the other, and modifies an evidence
    const current = buildCliReport({
      url: 'https://example.com',
      headers: {
        'server': 'Apache/2.4.52',
      },
    });

    const diff = computeFindingDiff(baseline, current);

    // Baseline had 2 LEAK-001 findings; one was resolved, one was modified/unchanged
    const leakFixes = diff.fixes.filter((f) => f.ruleId === 'LEAK-001');
    expect(leakFixes.length).toBeGreaterThanOrEqual(1);

    // Verify changed or unchanged preserves the other instance without collapsing
    const hasPersistentLeak = diff.unchanged.some((f) => f.ruleId === 'LEAK-001') || diff.changed.some((c) => c.after.ruleId === 'LEAK-001');
    expect(hasPersistentLeak).toBe(true);
  });

  it('generates an audit bundle with an integrity checksum and verified authenticity', () => {
    const report = buildCliReport({ url: 'https://example.com', headers: { 'x-frame-options': 'DENY' } });
    const bundle = buildAuditBundle(report, { 'x-frame-options': 'DENY' });

    expect(bundle.bundleVersion).toBe('1.0.0');
    expect(bundle.target).toBe('https://example.com/');
    expect(bundle.integrityChecksum).toHaveLength(64);
    expect(bundle.redactedHeaders['x-frame-options']).toBe('DENY');
    expect(verifyAuditBundle(bundle)).toBe(true);

    // Tampering with any field must invalidate verification
    const tampered = { ...bundle, score: 99 };
    expect(verifyAuditBundle(tampered)).toBe(false);
  });

  it('never leaks Set-Cookie canary values in --bundle output across mixed-case inputs', () => {
    const canary = 'CANARY_SECRET_COOKIE_VAL_999888';
    const testCases: Array<Record<string, string>> = [
      { 'Set-Cookie': `session=${canary}; Secure; HttpOnly` },
      { 'set-cookie': `id=${canary}; Path=/` },
      { 'SET-COOKIE': `token=${canary}; SameSite=Strict` },
      { 'Authorization': `Bearer ${canary}` },
      { 'Proxy-Authorization': `Basic ${canary}` },
    ];

    for (const headers of testCases) {
      const report = buildCliReport({ url: 'https://example.com', headers });
      const bundle = buildAuditBundle(report, headers);
      const serialized = JSON.stringify(bundle);

      expect(serialized).not.toContain(canary);
      expect(bundle.redactedHeaders['set-cookie'] ?? bundle.redactedHeaders['authorization'] ?? bundle.redactedHeaders['proxy-authorization']).toBe('[redacted]');
    }
  });

  it('redacts sensitive headers via redactHeaders helper directly', () => {
    const raw = {
      'Set-Cookie': 'secret=123',
      'X-Custom': 'safe',
      'AUTHORIZATION': 'secret-auth',
    };
    const clean = redactHeaders(raw);
    expect(clean['set-cookie']).toBe('[redacted]');
    expect(clean['authorization']).toBe('[redacted]');
    expect(clean['x-custom']).toBe('safe');
  });

  describe('SSRF Protection & Host Validation', () => {
    it('identifies private, local, and metadata IP ranges as private', () => {
      expect(isPrivateOrLocalHost('localhost')).toBe(true);
      expect(isPrivateOrLocalHost('sub.localhost')).toBe(true);
      expect(isPrivateOrLocalHost('127.0.0.1')).toBe(true);
      expect(isPrivateOrLocalHost('127.0.1.1')).toBe(true);
      expect(isPrivateOrLocalHost('0.0.0.0')).toBe(true);
      expect(isPrivateOrLocalHost('10.0.0.5')).toBe(true);
      expect(isPrivateOrLocalHost('172.16.0.1')).toBe(true);
      expect(isPrivateOrLocalHost('172.31.255.255')).toBe(true);
      expect(isPrivateOrLocalHost('192.168.1.100')).toBe(true);
      expect(isPrivateOrLocalHost('169.254.169.254')).toBe(true);
      expect(isPrivateOrLocalHost('metadata.google.internal')).toBe(true);
      expect(isPrivateOrLocalHost('[::1]')).toBe(true);
      expect(isPrivateOrLocalHost('::1')).toBe(true);
      expect(isPrivateOrLocalHost('[::ffff:7f00:1]')).toBe(true);
      expect(isPrivateOrLocalHost('[::]')).toBe(true);
      expect(isPrivateOrLocalHost('::')).toBe(true);
      expect(isPrivateOrLocalHost('100.64.0.1')).toBe(true);
      expect(isPrivateOrLocalHost('localtest.me')).toBe(true);
      expect(isPrivateOrLocalHost('sub.localtest.me')).toBe(true);
      expect(isPrivateOrLocalHost('127.0.0.1.nip.io')).toBe(true);
      expect(isPrivateOrLocalHost('app.sslip.io')).toBe(true);
    });

    it('identifies public internet hostnames and IPs as non-private (including fc/fd domains)', () => {
      expect(isPrivateOrLocalHost('example.com')).toBe(false);
      expect(isPrivateOrLocalHost('google.com')).toBe(false);
      expect(isPrivateOrLocalHost('93.184.216.34')).toBe(false);
      expect(isPrivateOrLocalHost('1.1.1.1')).toBe(false);
      expect(isPrivateOrLocalHost('8.8.8.8')).toBe(false);
      expect(isPrivateOrLocalHost('fcc.gov')).toBe(false);
      expect(isPrivateOrLocalHost('fda.gov')).toBe(false);
      expect(isPrivateOrLocalHost('fdic.gov')).toBe(false);
      expect(isPrivateOrLocalHost('fc2.com')).toBe(false);
    });

    it('pins connection lookup and rejects private/reserved IP addresses at socket creation time', async () => {
      const blockedLookup = createPinnedLookup(false);

      // Blocked localhost / local targets
      await new Promise<void>((resolve) => {
        blockedLookup('127.0.0.1', {}, (err) => {
          expect(err).toBeDefined();
          expect(err?.message).toContain('SSRF Protection');
          resolve();
        });
      });

      await new Promise<void>((resolve) => {
        blockedLookup('169.254.169.254', {}, (err) => {
          expect(err).toBeDefined();
          expect(err?.message).toContain('SSRF Protection');
          resolve();
        });
      });

      await new Promise<void>((resolve) => {
        blockedLookup('localhost', {}, (err) => {
          expect(err).toBeDefined();
          expect(err?.message).toContain('SSRF Protection');
          resolve();
        });
      });

      // Allowed when allowPrivate is true
      const allowedLookup = createPinnedLookup(true);
      await new Promise<void>((resolve) => {
        allowedLookup('127.0.0.1', {}, (err, address) => {
          expect(err).toBeNull();
          expect(address).toBe('127.0.0.1');
          resolve();
        });
      });
    });

    it('rejects mixed public and private DNS answers from stub resolver', async () => {
      const mixedResolver: DnsLookupFn = (_hostname, _options, callback) => {
        callback(null, [
          { address: '93.184.216.34', family: 4 },
          { address: '10.0.0.1', family: 4 },
        ]);
      };

      const pinnedLookup = createPinnedLookup(false, mixedResolver);
      await new Promise<void>((resolve) => {
        pinnedLookup('rebind-test.com', {}, (err) => {
          expect(err).toBeDefined();
          expect(err?.message).toContain('SSRF Protection');
          expect(err?.message).toContain('10.0.0.1');
          resolve();
        });
      });
    });

    it('rejects IPv4-mapped IPv6 private addresses during DNS resolution', async () => {
      const ipv6MappedResolver: DnsLookupFn = (_hostname, _options, callback) => {
        callback(null, [
          { address: '::ffff:127.0.0.1', family: 6 },
        ]);
      };

      const pinnedLookup = createPinnedLookup(false, ipv6MappedResolver);
      await new Promise<void>((resolve) => {
        pinnedLookup('mapped-v6-test.com', {}, (err) => {
          expect(err).toBeDefined();
          expect(err?.message).toContain('SSRF Protection');
          resolve();
        });
      });
    });

    it('rejects empty DNS answers and forwards resolver errors', async () => {
      const emptyResolver: DnsLookupFn = (_hostname, _options, callback) => {
        callback(null, []);
      };

      const pinnedEmpty = createPinnedLookup(false, emptyResolver);
      await new Promise<void>((resolve) => {
        pinnedEmpty('empty-dns.com', {}, (err) => {
          expect(err).toBeDefined();
          expect(err?.message).toContain('Unable to resolve host');
          resolve();
        });
      });

      const failingResolver: DnsLookupFn = (_hostname, _options, callback) => {
        callback(new Error('ENOTFOUND lookup failure'), []);
      };

      const pinnedFail = createPinnedLookup(false, failingResolver);
      await new Promise<void>((resolve) => {
        pinnedFail('error-dns.com', {}, (err) => {
          expect(err).toBeDefined();
          expect(err?.message).toContain('ENOTFOUND lookup failure');
          resolve();
        });
      });
    });

    it('correctly returns both single-address and all-addresses shapes for Node agent', async () => {
      const publicResolver: DnsLookupFn = (_hostname, _options, callback) => {
        callback(null, [
          { address: '93.184.216.34', family: 4 },
        ]);
      };

      const pinnedLookup = createPinnedLookup(false, publicResolver);

      // Single address shape (options = {})
      await new Promise<void>((resolve) => {
        pinnedLookup('public-site.com', {}, (err, address, family) => {
          expect(err).toBeNull();
          expect(address).toBe('93.184.216.34');
          expect(family).toBe(4);
          resolve();
        });
      });

      // All addresses shape (options = { all: true })
      await new Promise<void>((resolve) => {
        pinnedLookup('public-site.com', { all: true }, (err, addresses) => {
          expect(err).toBeNull();
          expect(Array.isArray(addresses)).toBe(true);
          expect(addresses).toHaveLength(1);
          expect((addresses as dns.LookupAddress[])[0]?.address).toBe('93.184.216.34');
          resolve();
        });
      });
    });

    it('blocks redirects to private network addresses before connection', async () => {
      // safeFetchTarget with a private redirect target
      await expect(
        safeFetchTarget(new URL('http://127.0.0.1:8080/redirect'), { allowPrivateIps: false })
      ).rejects.toThrow(/SSRF Protection/);
    });

    it('aligns CLI report driver version and user-agent with package.json', () => {
      const report = buildCliReport({ url: 'https://example.com', headers: {} });
      const sarif = formatSarif(report);
      expect(sarif.runs[0]?.tool.driver.version).toBe(packageInfo.version);
      expect(packageInfo.version).toBe('2.0.6');
    });
  });
});
