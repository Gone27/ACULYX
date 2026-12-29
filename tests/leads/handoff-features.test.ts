import { describe, it, expect } from 'vitest';
import { generateCorsProofHarness, generateGraphqlIntrospectionCurl, generateObservedPostmanCollection } from '../../src/leads/export/handoff';
import { compareResponseStructure } from '../../src/leads/verify/structural-diff';
import type { Lead } from '../../src/leads/types';

const lead = (url: string, extractedNames: string[], scopeStatus: Lead['scopeStatus'] = 'in-scope'): Lead => ({
  id: 'test', ruleId: 'END-001', family: 'F2', tier: 'observed', potential: 'info', confidence: 0.5,
  title: 'endpoint', needs: [], doesNotProve: [], evidence: { preview: '' as Lead['evidence']['preview'], location: '' as Lead['evidence']['location'], extractedNames },
  tags: ['endpoint'], scopeStatus, timestamp: 1, origin: new URL(url).origin, url, sourceSensor: 'S2',
});

describe('local-only research handoff builders', () => {
  it('builds a click-gated CORS proof page without response-body reads or data exfiltration', () => {
    const html = generateCorsProofHarness('https://example.test/api/me?token=SECRET#frag');
    expect(html).toContain('credentials: \'include\'');
    expect(html).toContain('addEventListener(\'click\'');
    expect(html).toContain('Response body intentionally not read');
    expect(html).not.toContain('SECRET');
    expect(html).not.toContain('response.text');
    expect(generateCorsProofHarness('javascript:alert(1)')).toBeUndefined();
  });
  it('generates a fixed credential-free GraphQL introspection command only', () => {
    const cmd = generateGraphqlIntrospectionCurl('https://example.test/graphql?token=SECRET');
    expect(cmd).toContain('--request POST');
    expect(cmd).toContain('__schema');
    expect(cmd).not.toContain('SECRET');
    expect(cmd).not.toContain('Cookie');
    expect(generateGraphqlIntrospectionCurl('file:///tmp/graphql')).toBeUndefined();
  });
  it('exports only in-scope observed paths without query values or auth material', () => {
    const output = generateObservedPostmanCollection([
      lead('https://example.test/app.js?secret=SECRET', ['/api/me?token=SECRET', '/graphql']),
      lead('https://outside.test/a.js', ['/private'], 'out-of-scope'),
      lead('https://example.test/a.js', ['//evil.test/x', '/{id}']),
    ]);
    expect(output).toContain('https://example.test/api/me');
    expect(output).toContain('/graphql');
    expect(output).not.toContain('SECRET');
    expect(output).not.toContain('outside.test');
    expect(output).not.toContain('evil.test');
  });
});

describe('privacy-minimized structural response comparison', () => {
  it('compares structure and types without comparing or returning private values', () => {
    const diff = compareResponseStructure({ id: 1, profile: { name: 'Alice', email: 'a@x.test' } }, { id: 2, profile: { name: 'Bob', email: 'b@y.test', role: 'user' } });
    expect(diff.addedPaths).toContain('$.profile.role');
    expect(diff.changedPaths).toContain('$.profile.name');
    expect(diff.changedPaths).not.toContain('$.profile.email');
    expect(JSON.stringify(diff)).not.toMatch(/Alice|Bob|@x\.test|@y\.test/);
  });
  it('bounds traversal and marks capped comparisons incomplete', () => {
    const huge = Object.fromEntries(Array.from({ length: 2500 }, (_, i) => [`k${i}`, i]));
    expect(compareResponseStructure(huge, {}).truncated).toBe(true);
  });
});
