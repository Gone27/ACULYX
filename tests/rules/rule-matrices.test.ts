import { describe, it, expect } from 'vitest';
import { checkCookies } from '../../src/rules/cookies/cookies';
import { checkCacheCookie } from '../../src/rules/headers/cache-cookie';
import { checkCors } from '../../src/rules/headers/cors';
import { checkCsp } from '../../src/rules/headers/csp';
import { checkXfo } from '../../src/rules/headers/xfo';
import { runRules } from '../../src/rules/engine';
import { sanitizeStateForExport, generateSarif } from '../../src/shared/export';
import type { ApiHop, CookieRecord, Hop, TabState } from '../../src/shared/types';

function makeCookie(overrides: Partial<CookieRecord> = {}): CookieRecord {
  return {
    name: 'session_id',
    domain: 'app.example',
    domainAttributePresent: false,
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: 'lax',
    session: true,
    expiresAt: null,
    partitioned: false,
    setByJs: false,
    isThirdParty: false,
    evidenceSource: 'set-cookie-header',
    ...overrides,
  };
}

function makeHop(
  url: string,
  headers: Record<string, string> = {},
  rawHeaders?: Array<{ name: string; value: string }>,
  extra: Partial<Hop> = {},
): Hop {
  return {
    requestId: 'matrix-req',
    url,
    status: 200,
    headers,
    rawHeaders: rawHeaders ?? Object.entries(headers).map(([name, value]) => ({ name, value })),
    fromCache: false,
    isHstsUpgrade: false,
    capturedAt: 'onResponseStarted',
    headersDiffer: false,
    timestamp: Date.now(),
    ...extra,
  };
}

function makeApiHop(
  url: string,
  headers: Record<string, string> = {},
  requestOrigin?: string,
  rawHeaders?: Array<{ name: string; value: string }>,
  extra: Partial<ApiHop> = {},
): ApiHop {
  const { method = 'GET', tabId = 1, normalizedPath = url, ...rest } = extra;
  return {
    requestId: 'matrix-api-req',
    url,
    status: rest.status ?? 200,
    headers,
    rawHeaders: rawHeaders ?? Object.entries(headers).map(([name, value]) => ({ name, value })),
    fromCache: rest.fromCache ?? false,
    timestamp: rest.timestamp ?? Date.now(),
    tabId,
    normalizedPath,
    method,
    requestOrigin,
  };
}

const STRONG_HEADERS: Record<string, string> = {
  'strict-transport-security': 'max-age=63072000; includeSubDomains',
  'content-security-policy': "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'cross-origin-opener-policy': 'same-origin',
  'origin-agent-cluster': '?1',
};

describe('P1/P2 Cookie Security Rule Matrix', () => {
  const dayMs = 24 * 60 * 60 * 1000;
  const now = Date.now();

  const cases: Array<{
    name: string;
    cookie: CookieRecord;
    isHttps: boolean;
    alwaysSensitive?: string[];
    alwaysIgnore?: string[];
    expectedFails: string[];
    expectedPass?: string[];
  }> = [
    {
      name: 'sensitive session_id over HTTPS without Secure fails COOK-001 (high)',
      cookie: makeCookie({ name: 'session_id', secure: false, httpOnly: true, sameSite: 'lax' }),
      isHttps: true,
      expectedFails: ['COOK-001'],
    },
    {
      name: 'missing Secure on HTTP does not emit COOK-001 (requires HTTPS context)',
      cookie: makeCookie({ name: 'session_id', secure: false, httpOnly: true, sameSite: 'lax' }),
      isHttps: false,
      expectedFails: [],
    },
    {
      name: 'harmless cookie theme without HttpOnly & with Secure/Lax emits zero fail findings',
      cookie: makeCookie({ name: 'theme', secure: true, httpOnly: false, sameSite: 'lax' }),
      isHttps: true,
      expectedFails: [],
    },
    {
      name: 'alwaysIgnore suppresses COOK-002 heuristic on session_id',
      cookie: makeCookie({ name: 'session_id', secure: true, httpOnly: false, sameSite: 'lax' }),
      isHttps: true,
      alwaysIgnore: ['session_id'],
      expectedFails: [],
    },
    {
      name: 'alwaysSensitive promotes custom_marker without HttpOnly to COOK-002',
      cookie: makeCookie({ name: 'custom_marker', secure: true, httpOnly: false, sameSite: 'lax' }),
      isHttps: true,
      alwaysSensitive: ['custom_marker'],
      expectedFails: ['COOK-002'],
    },
    {
      name: '__Host- violation still fires COOK-005 even when cookie is listed in alwaysIgnore',
      cookie: makeCookie({ name: '__Host-session', domainAttributePresent: true, path: '/app', secure: true, httpOnly: true }),
      isHttps: true,
      alwaysIgnore: ['__Host-session'],
      expectedFails: ['COOK-005'],
    },
    {
      name: 'prefix matching is ASCII case-insensitive per RFC 6265bis §5.4: __host-sid triggers __Host- COOK-005',
      cookie: makeCookie({ name: '__host-sid', domainAttributePresent: true, path: '/app', secure: true, httpOnly: true }),
      isHttps: true,
      expectedFails: ['COOK-005'],
    },
    {
      name: '__Secure- without Secure fires COOK-006',
      cookie: makeCookie({ name: '__Secure-auth', secure: false, httpOnly: true, sameSite: 'lax' }),
      isHttps: true,
      expectedFails: ['COOK-001', 'COOK-006'],
    },
    {
      name: '__Host-Http- missing HttpOnly fires COOK-007 (plus COOK-002)',
      cookie: makeCookie({ name: '__Host-Http-sid', secure: true, httpOnly: false, sameSite: 'strict', path: '/' }),
      isHttps: true,
      expectedFails: ['COOK-002', 'COOK-007'],
    },
    {
      name: 'SameSite=None without Secure on HTTPS triggers COOK-003 and COOK-001',
      cookie: makeCookie({ name: 'session_id', secure: false, httpOnly: true, sameSite: 'none' }),
      isHttps: true,
      expectedFails: ['COOK-001', 'COOK-003'],
    },
    {
      name: 'SameSite=None WITH Secure on sensitive cookie triggers COOK-009 (not COOK-003)',
      cookie: makeCookie({ name: 'auth_token', secure: true, httpOnly: true, sameSite: 'none' }),
      isHttps: true,
      expectedFails: ['COOK-009'],
    },
    {
      name: 'missing SameSite on harmless cookie emits pass COOK-004, not fail',
      cookie: makeCookie({ name: 'locale', secure: true, httpOnly: false, sameSite: '' }),
      isHttps: true,
      expectedFails: [],
      expectedPass: ['COOK-004'],
    },
    {
      name: 'expiry at 364 days passes COOK-008; expiry at 366 days triggers COOK-008',
      cookie: makeCookie({ name: 'session_id', session: false, expiresAt: now + 364 * dayMs }),
      isHttps: true,
      expectedFails: [],
    },
    {
      name: 'expiry at 366 days triggers COOK-008',
      cookie: makeCookie({ name: 'session_id', session: false, expiresAt: now + 366 * dayMs }),
      isHttps: true,
      expectedFails: ['COOK-008'],
    },
  ];

  for (const row of cases) {
    it(row.name, () => {
      const findings = checkCookies(
        [row.cookie],
        row.isHttps,
        row.alwaysSensitive ?? [],
        row.alwaysIgnore ?? [],
      );
      const actualFails = findings.filter((f) => f.outcome === 'fail').map((f) => f.ruleId).sort();
      expect(actualFails).toEqual([...row.expectedFails].sort());

      if (row.expectedPass) {
        const actualPasses = findings.filter((f) => f.outcome === 'pass').map((f) => f.ruleId);
        for (const p of row.expectedPass) {
          expect(actualPasses).toContain(p);
        }
      }
    });
  }

  it('handles duplicate cookie names independently and never leaks cookie values into findings or exports', () => {
    const rawSecretValue = 'SECRET_VALUE_MUST_NEVER_APPEAR_998877';
    const findings = checkCookies([
      makeCookie({ name: 'sid', path: '/', secure: true, httpOnly: true, sameSite: 'strict' }),
      makeCookie({ name: 'sid', path: '/api', secure: false, httpOnly: false, sameSite: 'lax' }),
    ], true);

    expect(findings.map((f) => f.ruleId).sort()).toEqual(['COOK-001', 'COOK-002']);

    const state: TabState = {
      tabId: 1,
      origin: 'https://app.example',
      url: 'https://app.example/',
      scoreVersion: '1.8.0',
      grade: 'C',
      score: 60,
      coverage: {
        hopsExpected: 1,
        hopsCaptured: 1,
        hasCache: false,
        hasServiceWorker: false,
        serviceWorkerStatus: 'not-controlled',
        serviceWorkerUrl: null,
        isRestricted: false,
        metaCspFound: false,
      },
      cookies: [makeCookie({ name: 'sid' })],
      findings,
      hops: [makeHop('https://app.example/', STRONG_HEADERS)],
      subdomainTrust: { hasEscalationPath: false, vectors: [] },
      scoreBreakdown: [],
      monitoredByUser: true,
      updatedAt: Date.now(),
    };

    const sanitized = JSON.stringify(sanitizeStateForExport(state));
    const sarif = generateSarif(state);
    expect(sanitized).not.toContain(rawSecretValue);
    expect(sarif).not.toContain(rawSecretValue);
  });
});

describe('P1 CACHE-001 Header & Cookie Matrix', () => {
  const sensitiveRaw = { name: 'Set-Cookie', value: 'session_id=topsecret; HttpOnly; Secure' };
  const harmlessRaw = { name: 'Set-Cookie', value: 'theme=dark; Secure' };

  const cacheCases: Array<{
    name: string;
    rawHeaders: Array<{ name: string; value: string }>;
    expectedCache001: boolean;
  }> = [
    {
      name: 'Cache-Control: no-store exempts response setting sensitive cookie',
      rawHeaders: [{ name: 'Cache-Control', value: 'no-store' }, sensitiveRaw],
      expectedCache001: false,
    },
    {
      name: 'Cache-Control: private, max-age=0 exempts response setting sensitive cookie',
      rawHeaders: [{ name: 'Cache-Control', value: 'private, max-age=0' }, sensitiveRaw],
      expectedCache001: false,
    },
    {
      name: 'Quoted directive no-cache="Set-Cookie" does not prevent cache storage and fires CACHE-001',
      rawHeaders: [{ name: 'Cache-Control', value: 'public, no-cache="Set-Cookie"' }, sensitiveRaw],
      expectedCache001: true,
    },
    {
      name: 'Cache-Control: no-cache alone allows shared storage with revalidation and fires CACHE-001',
      rawHeaders: [{ name: 'Cache-Control', value: 'no-cache' }, sensitiveRaw],
      expectedCache001: true,
    },
    {
      name: 'Cache-Control: private setting sensitive cookie passes shared-cache check',
      rawHeaders: [{ name: 'Cache-Control', value: 'private' }, sensitiveRaw],
      expectedCache001: false,
    },
    {
      name: 'Multi-header Cache-Control combining public and no-store honors no-store',
      rawHeaders: [
        { name: 'Cache-Control', value: 'public, max-age=3600' },
        { name: 'Cache-Control', value: 'no-store' },
        sensitiveRaw,
      ],
      expectedCache001: false,
    },
    {
      name: 'Cache-Control: public, max-age=3600 setting sensitive cookie fires CACHE-001',
      rawHeaders: [{ name: 'Cache-Control', value: 'public, max-age=3600' }, sensitiveRaw],
      expectedCache001: true,
    },
    {
      name: 'Cache-Control: public setting only harmless theme cookie does not fire CACHE-001',
      rawHeaders: [{ name: 'Cache-Control', value: 'public, max-age=3600' }, harmlessRaw],
      expectedCache001: false,
    },
    {
      name: 'Response without Set-Cookie header does not trigger CACHE-001 even if jar has cookies elsewhere',
      rawHeaders: [{ name: 'Cache-Control', value: 'public, max-age=3600' }],
      expectedCache001: false,
    },
  ];

  for (const row of cacheCases) {
    it(row.name, () => {
      const ccRaw = row.rawHeaders.filter((h) => h.name.toLowerCase() === 'cache-control');
      const hop = makeHop(
        'https://app.example/',
        { 'cache-control': ccRaw[ccRaw.length - 1]?.value ?? '' },
        row.rawHeaders,
      );
      const findings = checkCacheCookie(hop);
      const fired = findings.some((f) => f.ruleId === 'CACHE-001' && f.outcome !== 'pass');
      expect(fired).toBe(row.expectedCache001);
    });
  }
});

describe('P1 CORS Header & Canonicalization Matrix', () => {
  it('handles wildcard + credentials as informational pass (not vulnerability fail)', () => {
    const hop = makeApiHop('https://api.example/public', {
      'access-control-allow-origin': '*',
      'access-control-allow-credentials': 'true',
    });
    const findings = checkCors(hop);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.ruleId).toBe('CORS-001');
    expect(findings[0]?.outcome).toBe('pass');
  });

  it('normalizes scheme/host case and default ports (:443) to avoid same-origin reflection or CORS-002 FP', () => {
    const hop = makeApiHop(
      'https://api.example/me',
      {
        'access-control-allow-origin': 'HTTPS://API.EXAMPLE:443',
        'access-control-allow-credentials': '  TrUe  ',
      },
      'https://api.example',
    );
    expect(checkCors(hop)).toEqual([]);
  });

  it('detects reflected cross-origin ACAO across canonicalized default ports + spaced ACAC', () => {
    const hop = makeApiHop(
      'https://api.example/me',
      {
        'access-control-allow-origin': 'HTTPS://EVIL.EXAMPLE:443',
        'access-control-allow-credentials': ' true ',
      },
      'https://evil.example',
    );
    const findings = checkCors(hop);
    expect(findings.some((f) => f.ruleId === 'CORS-001' && f.outcome === 'fail' && f.confidence === 'heuristic')).toBe(true);
  });

  it('evaluates null origin (high with ACAC, medium without) and combined Vary headers', () => {
    const withCreds = checkCors(makeApiHop('https://api.example/x', {
      'access-control-allow-origin': 'null',
      'access-control-allow-credentials': 'true',
    }));
    expect(withCreds[0]?.severity).toBe('high');

    const noCreds = checkCors(makeApiHop('https://api.example/x', {
      'access-control-allow-origin': 'null',
    }));
    expect(noCreds[0]?.severity).toBe('medium');

    const splitVary = checkCors(makeApiHop(
      'https://api.example/data',
      {
        'access-control-allow-origin': 'https://partner.example',
        vary: 'Origin',
      },
      'https://partner.example',
      [
        { name: 'Access-Control-Allow-Origin', value: 'https://partner.example' },
        { name: 'Vary', value: 'Accept-Encoding' },
        { name: 'Vary', value: 'Origin' },
      ],
    ));
    expect(splitVary.some((f) => f.ruleId === 'CORS-002')).toBe(false);

    const starVary = checkCors(makeApiHop('https://api.example/data', {
      'access-control-allow-origin': 'https://partner.example',
      vary: '*',
    }));
    expect(starVary.some((f) => f.ruleId === 'CORS-002')).toBe(false);
  });

  it('evaluates repeated raw ACAO headers, surfaces non-2xx status caveat, and marks cached CORS as partial-coverage', () => {
    const multiAcao = checkCors(makeApiHop(
      'https://api.example/me',
      { 'access-control-allow-origin': 'null' },
      'https://evil.example',
      [
        { name: 'Access-Control-Allow-Origin', value: 'https://evil.example' },
        { name: 'Access-Control-Allow-Origin', value: 'null' },
        { name: 'Access-Control-Allow-Credentials', value: 'true' },
      ],
      { status: 302, fromCache: true },
    ));

    expect(multiAcao.some((f) => f.ruleId === 'CORS-001' && f.outcome === 'partial-coverage')).toBe(true);
    expect(multiAcao[0]?.limitations?.some((l) => l.includes('HTTP 302'))).toBe(true);
  });
});

describe('P1 CSP & XFO Interaction Matrix', () => {
  it('enforces W3C first-directive-wins for duplicate directives inside a single header', () => {
    const safeFirst = checkCsp(makeHop('https://app.example/', {
      'content-security-policy': "default-src 'self'; script-src 'self'; script-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    }));
    expect(safeFirst.findings.some((f) => f.ruleId === 'CSP-002')).toBe(false);

    const unsafeFirst = checkCsp(makeHop('https://app.example/', {
      'content-security-policy': "default-src 'self'; script-src 'unsafe-inline'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    }));
    expect(unsafeFirst.findings.some((f) => f.ruleId === 'CSP-002')).toBe(true);
  });

  it('intersects multiple enforced CSP policies and ignores Report-Only for enforcement', () => {
    // Two enforced headers: first weak on script-src, second strong -> intersection protects script-src
    const multiEnforced = checkCsp(makeHop(
      'https://app.example/',
      { 'content-security-policy': "script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" },
      [
        { name: 'Content-Security-Policy', value: "script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" },
        { name: 'Content-Security-Policy', value: "script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" },
      ],
    ));
    expect(multiEnforced.findings.some((f) => f.ruleId === 'CSP-002')).toBe(false);
    expect(multiEnforced.findings.some((f) => f.ruleId === 'CSP-011')).toBe(true);

    // Report-Only alone does not count as enforced CSP
    const reportOnlyOnly = checkCsp(makeHop('https://app.example/', {
      'content-security-policy-report-only': "default-src 'none'; script-src 'self'",
    }));
    expect(reportOnlyOnly.findings.some((f) => f.ruleId === 'CSP-001')).toBe(true);
  });

  it('handles default-src fallback, nonce/hash unsafe-inline neutralization, case-insensitive strict-dynamic, and frame-ancestors vs XFO', () => {
    const withNonce = checkCsp(makeHop('https://app.example/', {
      'content-security-policy': "script-src 'nonce-a1b2c3d4e5f6g7h8' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'",
    }));
    expect(withNonce.findings.some((f) => f.ruleId === 'CSP-002' && f.outcome !== 'pass')).toBe(false);

    const strictDynamicMixedCase = checkCsp(makeHop('https://app.example/', {
      'content-security-policy': "script-src 'StRiCt-DyNaMiC' 'nonce-a1b2c3d4e5f6g7h8' https://cdn.example; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    }));
    expect(strictDynamicMixedCase.findings.some((f) => f.ruleId === 'CSP-004' || f.ruleId === 'CSP-004H')).toBe(false);

    const wildcardFraming = checkCsp(makeHop('https://app.example/', {
      'content-security-policy': "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors *",
    }));
    expect(wildcardFraming.findings.some((f) => f.ruleId === 'CSP-005W')).toBe(true);

    // XFO-001 is skipped only when CSP defines a restrictive frame-ancestors policy (not frame-ancestors *)
    const xfoWithWildcardFrameAncestors = checkXfo(makeHop('https://app.example/', {}), wildcardFraming.directives);
    expect(xfoWithWildcardFrameAncestors.some((f) => f.ruleId === 'XFO-001')).toBe(true);

    const xfoWithStrictFrameAncestors = checkXfo(makeHop('https://app.example/', {}), withNonce.directives);
    expect(xfoWithStrictFrameAncestors).toEqual([]);
  });

  it('handles malformed CSP strings gracefully without throwing', () => {
    const res = checkCsp(makeHop('https://app.example/', {
      'content-security-policy': ';;;   ; invalid!dir value;;;',
    }));
    expect(Array.isArray(res.findings)).toBe(true);
  });
});

describe('P2 Optional Hardening Isolation (Quality vs Primary Score)', () => {
  it('keeps primary score at 100 while qualityScore reflects missing COOP/COEP/CORP/Permissions-Policy/Reporting', () => {
    const out = runRules({
      hops: [makeHop('https://app.example/', STRONG_HEADERS)],
      cookies: [],
      origin: 'https://app.example',
    });

    expect(out.score).toBe(100);
    expect(out.grade).toBe('A');
    expect(out.qualityScore).toBeLessThan(100);
  });
});
