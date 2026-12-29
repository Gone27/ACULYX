import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  executeHunterProbe,
  executeHunterProbeWithBody,
  executeHunterCorsProbe,
  getHunterLedger,
  clearHunterLedger,
} from '../../src/leads/hunter/hunter';
import { interpretCorsProbes } from '../../src/leads/verify/active';
import { ScopeEngine } from '../../src/shared/scope/engine';
import { migrateSettings } from '../../src/shared/settings';
import type { HunterProbeRequest, HunterConfig } from '../../src/leads/types';
import { GRAPHQL_INTROSPECTION_BODY, GRAPHQL_INTROSPECTION_OPERATION } from '../../src/leads/hunter/graphql-contract';

describe('Hunter Active Tier Scope Gating & Safety', () => {
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
    clearHunterLedger();
  });

  const sampleConfig: HunterConfig = {
    enabled: true,
    maxRequestsPerSecond: 100,
    programHeaderName: 'X-Bug-Bounty-Researcher',
    programHeaderValue: 'ACULYX-Hunter-Test',
  };

  it('allows only the exact GraphQL introspection POST and omits credentials', async () => {
    let init: RequestInit | undefined;
    globalThis.fetch = (_input, requestInit) => {
      init = requestInit;
      return Promise.resolve(new Response('{"data":{"__schema":{}}}', { headers: { 'content-type': 'application/json' } }));
    };
    const request: HunterProbeRequest = {
      targetUrl: 'https://in-scope.example.com/graphql',
      method: 'POST', operation: GRAPHQL_INTROSPECTION_OPERATION, body: GRAPHQL_INTROSPECTION_BODY,
      headers: { Authorization: 'must-not-be-forwarded' }, reason: 'fixed introspection',
    };
    const allowed = await executeHunterProbeWithBody(request, 'in-scope', sampleConfig, true, 4096);
    expect(allowed.entry.response?.status).toBe(200);
    expect(init?.method).toBe('POST');
    expect(init?.body).toBe(GRAPHQL_INTROSPECTION_BODY);
    expect(init?.credentials).toBe('omit');
    expect(init?.redirect).toBe('manual');
    expect((init?.headers as Record<string, string>).Authorization).toBeUndefined();

    const blocked = await executeHunterProbeWithBody({ ...request, body: '{"query":"mutation { deleteAll }"}' }, 'in-scope', sampleConfig, true, 4096);
    expect(blocked.entry.response).toBeUndefined();
    expect(blocked.entry.resultNotes).toContain('POST is reserved');
  });

  it('strictly blocks out-of-scope targets before making any request', async () => {
    const probe: HunterProbeRequest = {
      targetUrl: 'https://out-of-scope.example.com/api/test',
      method: 'GET',
      reason: 'Confirm endpoint presence',
    };

    const result = await executeHunterProbe(probe, 'out-of-scope', sampleConfig, true);
    expect(result.scopeStatus).toBe('out-of-scope');
    expect(result.resultNotes).toMatch(/blocked|out-of-scope/i);
    expect(result.response).toBeUndefined();
  });

  it('strictly blocks unknown scope targets', async () => {
    const probe: HunterProbeRequest = {
      targetUrl: 'https://unknown.example.com/api/test',
      method: 'GET',
      reason: 'Confirm endpoint presence',
    };

    const result = await executeHunterProbe(probe, 'unknown', sampleConfig, true);
    expect(result.scopeStatus).toBe('unknown');
    expect(result.resultNotes).toMatch(/blocked/i);
  });

  it('rejects forbidden HTTP methods like POST/PUT', async () => {
    const probe: HunterProbeRequest = {
      targetUrl: 'https://in-scope.example.com/api/test',
      method: 'POST',
      reason: 'Active payload injection',
    };

    const result = await executeHunterProbe(probe, 'in-scope', sampleConfig, true);
    expect(result.resultNotes).toMatch(/prohibited|disallowed|method/i);
  });

  it('strictly blocks probes not explicitly confirmed by the user', async () => {
    const probe: HunterProbeRequest = {
      targetUrl: 'https://in-scope.example.com/api/test',
      method: 'GET',
      reason: 'Confirm endpoint presence',
    };

    const result = await executeHunterProbe(probe, 'in-scope', sampleConfig, false);
    expect(result.confirmedByUser).toBe(false);
    expect(result.resultNotes).toMatch(/confirmed by the user/i);
  });

  it('blocks targets evaluated against profiles with malformed rule types from resolving in-scope', async () => {
    const rawMalformedProfile = {
      id: 'malformed-prof',
      name: 'Corrupted Profile',
      rules: [
        { pattern: 'victim.com', type: 'exlude' }, // Misspelled exclude
      ],
    };
    const migrated = migrateSettings({
      schemaVersion: 2,
      scopeProfiles: [rawMalformedProfile],
      activeScopeProfileId: 'malformed-prof',
    });
    const profile = migrated.scopeProfiles?.[0];
    const engine = new ScopeEngine(profile);
    const evalResult = engine.evaluate('https://victim.com/api');

    // Must NOT resolve to in-scope
    expect(evalResult.status).not.toBe('in-scope');

    // Hunter probe strictly blocked
    const probe: HunterProbeRequest = {
      targetUrl: 'https://victim.com/api',
      method: 'GET',
      reason: 'Active probe verification',
    };
    const result = await executeHunterProbe(probe, evalResult.status, sampleConfig, true);
    expect(result.scopeStatus).not.toBe('in-scope');
    expect(result.resultNotes).toMatch(/blocked/i);
  });

  it('executeHunterCorsProbe sends credentials=omit and redirect=manual, and emits non-confirmatory signal when Origin reflects with ACAC=true', async () => {
    const fetchCalls: Array<{ url: string; init?: RequestInit | undefined }> = [];
    globalThis.fetch = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const reqUrl = typeof input === 'string' ? input : (input instanceof URL ? input.toString() : input.url);
      fetchCalls.push({ url: reqUrl, init });
      const reqHeaders = (init?.headers ?? {}) as Record<string, string>;
      const sentOrigin = reqHeaders.Origin ?? reqHeaders.origin ?? '';
      return Promise.resolve(new Response('ok', {
        status: 200,
        headers: {
          'access-control-allow-origin': sentOrigin === 'https://evil.tld' ? 'https://evil.tld' : 'https://trusted.example',
          'access-control-allow-credentials': 'true',
        },
      }));
    });

    const results = await executeHunterCorsProbe('https://api.target.example/v1/me', 'in-scope', sampleConfig, true);
    expect(fetchCalls.length).toBeGreaterThanOrEqual(2);
    for (const call of fetchCalls) {
      expect(call.init?.credentials).toBe('omit');
      expect(call.init?.redirect).toBe('manual');
    }

    const miss = results[0];
    const hit = results.find((r) => r.originReflectedWithAcac);
    expect(miss?.originReflectedWithAcac).toBe(false);
    expect(miss?.lead).toBeUndefined();

    expect(hit).toBeDefined();
    expect(hit?.testedOrigin).toBe('https://evil.tld');
    expect(hit?.details).toContain('authenticated impact not verified');
    expect(hit?.details).not.toMatch(/^CRITICAL:/);
    expect(hit?.lead?.potential).not.toBe('critical');
    expect(hit?.lead?.confidence).toBeLessThan(1);
    expect(hit?.lead?.title).toContain('Impact Unverified');
    expect(hit?.lead?.doesNotProve?.some((d) => d.includes('credentials omitted'))).toBe(true);

    const activeRes = interpretCorsProbes(results);
    expect(activeRes.status).toBe('likely');
    expect(activeRes.summary).toContain('authenticated impact not verified');
  });

  it('executeHunterCorsProbe reports non-reproduced when ACAC is absent or ACAO does not reflect', async () => {
    globalThis.fetch = vi.fn(() => Promise.resolve(new Response('public', {
      status: 200,
      headers: { 'access-control-allow-origin': '*' },
    })));

    const results = await executeHunterCorsProbe('https://api.target.example/public', 'in-scope', sampleConfig, true);
    expect(results.length).toBeGreaterThan(0);
    expect(results.every((r) => !r.originReflectedWithAcac && r.lead === undefined)).toBe(true);
    expect(interpretCorsProbes(results).status).toBe('uncertain');
  });

  it('enforces per-request deadline on hanging fetch and stalled body streams without retrying or following redirects', async () => {
    let seenSignal: AbortSignal | undefined;
    globalThis.fetch = vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
      seenSignal = init?.signal ?? undefined;
      return new Promise<Response>(() => {
        // Intentionally never settles to verify AbortController + deadline guard
      });
    });

    const headerTimeout = await executeHunterProbeWithBody(
      { targetUrl: 'https://slow.target.example/api', method: 'GET', reason: 'Timeout test' },
      'in-scope',
      sampleConfig,
      true,
      4096,
      25,
    );
    expect(seenSignal?.aborted).toBe(true);
    expect(headerTimeout.body).toBeUndefined();
    expect(headerTimeout.entry.response).toBeUndefined();
    expect(headerTimeout.entry.resultNotes).toMatch(/timeout|inconclusive/i);

    // Also test stalled response body stream aborting cleanly under the same deadline
    let cancelled = false;
    globalThis.fetch = vi.fn(() => {
      const stalledStream = new ReadableStream<Uint8Array>({
        cancel() {
          cancelled = true;
        },
      });
      return Promise.resolve(new Response(stalledStream, { status: 200 }));
    });

    const bodyTimeout = await executeHunterProbeWithBody(
      { targetUrl: 'https://stalled-body.target.example/api', method: 'GET', reason: 'Body timeout test' },
      'in-scope',
      sampleConfig,
      true,
      4096,
      25,
    );
    expect(bodyTimeout.body).toBeUndefined();
    expect(bodyTimeout.entry.resultNotes).toMatch(/timeout|inconclusive/i);
    expect(cancelled).toBe(true);
    expect(getHunterLedger()).toHaveLength(2);
  });
});
