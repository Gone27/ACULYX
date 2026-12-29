import { describe, expect, it, vi } from 'vitest';
import { executeAuthComparison } from '../../src/leads/verify/auth-comparison';

const input = {
  targetUrl: 'https://target.example/api/item/17',
  authorizationA: 'Bearer account-A-secret',
  authorizationB: 'Bearer account-B-secret',
  confirmedByUser: true,
};
const response = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
const deps = { resolveScope: () => 'in-scope' as const, hunterEnabled: true, allowComparison: () => true };

describe('volatile Account A/B comparison', () => {
  it('blocks without confirmation, Hunter enablement, exact scope, or distinct header values before any request', async () => {
    const fetchImpl = vi.fn<typeof fetch>();
    expect((await executeAuthComparison({ ...input, confirmedByUser: false }, { ...deps, fetchImpl })).status).toBe('blocked');
    expect((await executeAuthComparison(input, { ...deps, hunterEnabled: false, fetchImpl })).status).toBe('blocked');
    expect((await executeAuthComparison(input, { ...deps, resolveScope: () => 'unknown', fetchImpl })).status).toBe('blocked');
    expect((await executeAuthComparison({ ...input, authorizationB: input.authorizationA }, { ...deps, fetchImpl })).status).toBe('blocked');
    expect((await executeAuthComparison({ ...input, authorizationA: 'Bearer bad\r\nX-Injected: yes' }, { ...deps, fetchImpl })).status).toBe('blocked');
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('makes two sequential GETs with only explicit Authorization headers and no ambient cookies or redirects', async () => {
    const calls: Array<{ input: RequestInfo | URL; init: RequestInit | undefined }> = [];
    let active = 0;
    let maximumActive = 0;
    const fetchImpl: typeof fetch = async (url, init) => {
      active++;
      maximumActive = Math.max(maximumActive, active);
      calls.push({ input: url, init });
      await new Promise(resolve => setTimeout(resolve, 5));
      active--;
      return response({ id: calls.length === 1 ? 'private-A' : 'private-B', owner: calls.length === 1 ? 'Alice' : 'Bob', shape: { ok: true } });
    };
    const result = await executeAuthComparison(input, { ...deps, fetchImpl });
    expect(result.status).toBe('compared');
    expect(maximumActive).toBe(1);
    expect(calls).toHaveLength(2);
    for (const call of calls) {
      expect(call.input).toBe(input.targetUrl);
      expect(call.init?.method).toBe('GET');
      expect(call.init?.credentials).toBe('omit');
      expect(call.init?.redirect).toBe('manual');
      expect(call.init?.headers).toHaveProperty('Authorization');
      expect(call.init?.headers).not.toHaveProperty('Cookie');
    }
    expect(calls[0]?.init?.headers).toMatchObject({ Authorization: input.authorizationA });
    expect(calls[1]?.init?.headers).toMatchObject({ Authorization: input.authorizationB });
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain('private-A');
    expect(serialized).not.toContain('private-B');
    expect(serialized).not.toContain('Alice');
    expect(serialized).not.toContain('Bob');
    expect(serialized).not.toContain('account-A-secret');
    expect(serialized).not.toContain('account-B-secret');
    expect(result.structuralDiff?.changedPaths).toContain('$.owner');
  });

  it('rechecks scope before Account B and never issues its request after revocation', async () => {
    let checks = 0;
    const fetchImpl = vi.fn<typeof fetch>().mockResolvedValue(response({ ok: true }));
    const result = await executeAuthComparison(input, {
      hunterEnabled: true,
      resolveScope: () => ++checks === 1 ? 'in-scope' : 'out-of-scope',
      fetchImpl,
    });
    expect(result.status).toBe('blocked');
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it('returns inconclusive for non-JSON, malformed, or truncated responses without retaining bodies', async () => {
    const body = 'Z'.repeat(20_000);
    const fetchImpl: typeof fetch = () => Promise.resolve(new Response(body, { status: 200, headers: { 'content-type': 'text/plain' } }));
    const result = await executeAuthComparison(input, { ...deps, fetchImpl });
    expect(result.status).toBe('inconclusive');
    expect(result).not.toHaveProperty('body');
    expect(JSON.stringify(result)).not.toContain(body);
    expect(result.accountA?.sampledBytes).toBeLessThanOrEqual(16 * 1024);
  });

  it('rejects non-HTTP, embedded-credential, and fragment targets', async () => {
    const fetchImpl = vi.fn<typeof fetch>();
    for (const targetUrl of ['file:///etc/passwd', 'https://user:pass@target.example/api', 'https://target.example/api#fragment']) {
      expect((await executeAuthComparison({ ...input, targetUrl }, { ...deps, fetchImpl })).status).toBe('blocked');
    }
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('blocks requests during the per-origin cooldown', async () => {
    const fetchImpl = vi.fn<typeof fetch>();
    const result = await executeAuthComparison(input, { ...deps, allowComparison: () => false, fetchImpl });
    expect(result.status).toBe('blocked');
    expect(result.note).toContain('30-second');
    expect(fetchImpl).not.toHaveBeenCalled();
  });
});
