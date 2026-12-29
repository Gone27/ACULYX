import { describe, it, expect, beforeEach, vi } from 'vitest';
import {
  recordParam,
  recordEndpoint,
  recordBucket,
  getReconMemory,
  clearReconMemory,
} from '../../src/leads/store/recon-store';
import { handleDomLeadsCollected, handleDevToolsLeads } from '../../src/background/leads-handler';
import { collectDomLeads, sanitizeResourceTimingHost } from '../../src/content/dom-collector';
import { globalLeadStore } from '../../src/leads';
import { maskSecret, maskLocation } from '../../src/leads/sieve/mask';
import type { SettingsV2 } from '../../src/shared/types';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';
import type { DomLeadsCollectedMessage } from '../../src/shared/messaging';

describe('Leads Boundary, Scope Isolation & Recon Store Gates', () => {
  beforeEach(async () => {
    await clearReconMemory();
    globalLeadStore.clearAll();
  });

  describe('ReconStore Scope Gates', () => {
    it('rejects out-of-scope parameters from persistent recon memory', async () => {
      await recordParam({
        name: 'token',
        origin: 'https://out-of-scope.com',
        contexts: ['query'],
        scopeStatus: 'out-of-scope',
      });

      const mem = await getReconMemory();
      expect(mem.params.find((p) => p.name === 'token')).toBeUndefined();
    });

    it('accepts in-scope parameters into recon memory', async () => {
      await recordParam({
        name: 'user_id',
        origin: 'https://in-scope.com',
        contexts: ['query'],
        scopeStatus: 'in-scope',
      });

      const mem = await getReconMemory();
      expect(mem.params.find((p) => p.name === 'user_id')).toBeDefined();
    });

    it('rejects out-of-scope endpoints from persistent recon memory', async () => {
      await recordEndpoint({
        path: '/admin/keys',
        origin: 'https://out-of-scope.com',
        tags: ['script-harvested'],
        scopeStatus: 'out-of-scope',
      });

      const mem = await getReconMemory();
      expect(mem.endpoints.find((e) => e.path === '/admin/keys')).toBeUndefined();
    });

    it('accepts in-scope endpoints into recon memory', async () => {
      await recordEndpoint({
        path: '/api/v1/auth',
        origin: 'https://in-scope.com',
        tags: ['script-harvested'],
        scopeStatus: 'in-scope',
      });

      const mem = await getReconMemory();
      expect(mem.endpoints.find((e) => e.path === '/api/v1/auth')).toBeDefined();
    });

    it('rejects out-of-scope cloud buckets from persistent recon memory', async () => {
      await recordBucket({
        bucket: 'secret-backup-bucket',
        provider: 'aws',
        origin: 'https://out-of-scope.com',
        scopeStatus: 'out-of-scope',
      });

      const mem = await getReconMemory();
      expect(mem.buckets.find((b) => b.bucket === 'secret-backup-bucket')).toBeUndefined();
    });

    it('accepts in-scope cloud buckets into recon memory', async () => {
      await recordBucket({
        bucket: 'public-assets-bucket',
        provider: 'aws',
        origin: 'https://in-scope.com',
        scopeStatus: 'in-scope',
      });

      const mem = await getReconMemory();
      expect(mem.buckets.find((b) => b.bucket === 'public-assets-bucket')).toBeDefined();
    });
  });

  describe('External Resource Scope Independence in DOM Leads Collector', () => {
    const mockSettings: SettingsV2 = {
      ...DEFAULT_SETTINGS,
      monitoringMode: 'per-site',
      leadsEnabled: true,
      scopeProfiles: [
        {
          id: 'prof-1',
          name: 'Target Program',
          rules: [
            { pattern: 'target.com', type: 'include' },
            { pattern: 'untrusted-cdn.com', type: 'exclude' },
          ],
        },
      ],
      activeScopeProfileId: 'prof-1',
    };

    it('evaluates external script with its own scope status, rejecting out-of-scope secrets and endpoints', async () => {
      const msg: DomLeadsCollectedMessage = {
        type: 'DOM_LEADS_COLLECTED',
        tabId: 101,
        url: 'https://target.com/app',
        origin: 'https://target.com',
        data: {
          forms: [],
          iframes: [],
          scripts: [
            {
              src: 'https://untrusted-cdn.com/vendor.js',
              inlineContent: 'const aws_secret = "AKIAIOSFODNN7EXAMPLE"; fetch("/cdn-admin/secret");',
            },
          ],
          links: [],
          metaTags: [],
          comments: [],
          hydrationGlobals: {},
          resourceTiming: [],
          storageKeyNames: { localStorage: [], sessionStorage: [] },
        },
      };

      const result = await handleDomLeadsCollected(msg, mockSettings);

      // The external script is out-of-scope, so its leads should not be added to active leads
      const vendorLeads = result.leads.filter((l) => l.url.includes('untrusted-cdn.com'));
      expect(vendorLeads).toHaveLength(0);

      // Endpoints from out-of-scope script must not be stored in recon memory
      const mem = await getReconMemory();
      expect(mem.endpoints.find((e) => e.path.includes('cdn-admin'))).toBeUndefined();
    });

    it('propagates form input types and detects cleartext password form submission in DOM leads', async () => {
      const msg: DomLeadsCollectedMessage = {
        type: 'DOM_LEADS_COLLECTED',
        tabId: 102,
        url: 'https://target.com/login',
        origin: 'https://target.com',
        data: {
          forms: [
            {
              action: 'http://auth.target.com/do-login',
              method: 'POST',
              inputNames: ['username', 'passwd'],
              inputs: [
                { name: 'username', type: 'text' },
                { name: 'passwd', type: 'password' },
              ],
            },
          ],
          iframes: [],
          scripts: [],
          links: [],
          metaTags: [],
          comments: [],
          hydrationGlobals: {},
          resourceTiming: [],
          storageKeyNames: { localStorage: [], sessionStorage: [] },
        },
      };

      const result = await handleDomLeadsCollected(msg, mockSettings);
      const authLead = result.leads.find((l) => l.ruleId === 'AUTH-003' && l.tags.includes('cleartext-credentials'));
      expect(authLead).toBeDefined();
      expect(authLead?.potential).toBe('high');
    });

    it('attributes Cloudflare R2 bucket provider accurately without defaulting to digitalocean', async () => {
      const msg: DomLeadsCollectedMessage = {
        type: 'DOM_LEADS_COLLECTED',
        tabId: 103,
        url: 'https://target.com/index',
        origin: 'https://target.com',
        data: {
          forms: [],
          iframes: [],
          scripts: [],
          links: [
            { href: 'https://r2-archive.r2.cloudflarestorage.com/data.zip' },
          ],
          metaTags: [],
          comments: [],
          hydrationGlobals: {},
          resourceTiming: [],
          storageKeyNames: { localStorage: [], sessionStorage: [] },
        },
      };

      await handleDomLeadsCollected(msg, mockSettings);
      const mem = await getReconMemory();
      const r2Bucket = mem.buckets.find((b) => b.bucket === 'r2-archive');
      expect(r2Bucket).toBeDefined();
      expect(r2Bucket?.provider).toBe('cloudflare-r2');
      expect(r2Bucket?.provider).not.toBe('digitalocean');
    });
  });

  describe('DevTools S4 Leads Validation', () => {
    it('accepts properly formatted DevTools leads and correlates chains', () => {
      const validLeads = [
        {
          id: 'LD-TEST-01',
          ruleId: 'SEC-001',
          family: 'F1' as const,
          tier: 'observed' as const,
          potential: 'critical' as const,
          confidence: 1.0,
          title: 'Exposed API Token in response body',
          needs: [],
          doesNotProve: [],
          evidence: {
            preview: maskSecret('token=secret_val_1234567890abcdef'),
            location: maskLocation('https://target.com/api/user'),
          },
          tags: ['secret', 'api'],
          scopeStatus: 'in-scope' as const,
          timestamp: Date.now(),
          origin: 'https://target.com',
          url: 'https://target.com/api/user',
          sourceSensor: 'S4' as const,
        },
      ];

      const res = handleDevToolsLeads(validLeads, 10);
      expect(res.leads).toHaveLength(1);
      expect(res.stats?.critical).toBe(1);
    });
  });

  describe('Generic Resource Timing IPC Privacy Minimization', () => {
    it('strips username, password, path, query, and fragment canaries to host-only values before DOM_LEADS_COLLECTED and preserves passive third-party host discovery', async () => {
      expect(sanitizeResourceTimingHost('data:text/plain;base64,AAAA')).toBeNull();
      expect(sanitizeResourceTimingHost('blob:https://target.com/1234')).toBeNull();
      expect(sanitizeResourceTimingHost('chrome-extension://abcdef/script.js?k=SECRET')).toBeNull();
      expect(
        sanitizeResourceTimingHost('https://userCanary:passCanary@CDN.ThirdParty.Example:8443/pathCanary/app.js?token=queryCanary#fragCanary'),
      ).toBe('cdn.thirdparty.example');

      const prevDoc = globalThis.document;
      const prevPerf = globalThis.performance;
      const prevFetch = globalThis.fetch;
      const fetchSpy = vi.fn<typeof fetch>();
      globalThis.fetch = fetchSpy;

      globalThis.document = {
        documentElement: { getAttribute: () => null },
        body: { getAttribute: () => null },
        getElementById: () => null,
        createNodeIterator: () => ({ nextNode: () => null }),
        querySelectorAll: () => [],
      } as unknown as Document;

      globalThis.performance = {
        getEntriesByType: (kind: string) =>
          kind === 'resource'
            ? [
                { name: 'https://userCanary:passCanary@cdn.target.com:9000/secretPath/bundle.js?bearer=queryCanary#hash=fragCanary' },
                { name: 'https://cdn.target.com/duplicate-host-other-path.js?x=canary2' },
                { name: 'https://alice:bob@target.com/same-origin/api?secret=sameOriginCanary' },
                { name: 'data:application/javascript,console.log("canaryData")' },
                { name: 'http://[::1]:8080/internal?tok=ipv6Canary#frag' },
              ]
            : [],
      } as unknown as Performance;

      let collected;
      try {
        collected = collectDomLeads({ collectLeads: true, collectMedia: false });
      } finally {
        globalThis.document = prevDoc;
        globalThis.performance = prevPerf;
        globalThis.fetch = prevFetch;
      }

      // Passive invariant: resource timing collection must never issue active fetches
      expect(fetchSpy).not.toHaveBeenCalled();

      // Strictly hostnames only — zero credentials, paths, query strings, or fragments cross IPC
      expect(collected.resourceTiming).toEqual(['cdn.target.com', 'target.com', '[::1]']);
      const serialized = JSON.stringify(collected.resourceTiming);
      for (const canary of ['userCanary', 'passCanary', 'secretPath', 'queryCanary', 'fragCanary', 'sameOriginCanary', 'canaryData', 'ipv6Canary']) {
        expect(serialized).not.toContain(canary);
      }

      const scopedSettings: SettingsV2 = {
        ...DEFAULT_SETTINGS,
        monitoringMode: 'per-site',
        leadsEnabled: true,
        scopeProfiles: [
          {
            id: 'prof-rt',
            name: 'Target Scope',
            rules: [{ pattern: 'target.com', type: 'include' }],
          },
        ],
        activeScopeProfileId: 'prof-rt',
      };

      const msg: DomLeadsCollectedMessage = {
        type: 'DOM_LEADS_COLLECTED',
        tabId: 104,
        url: 'https://target.com/app',
        origin: 'https://target.com',
        data: collected,
      };
      await handleDomLeadsCollected(msg, scopedSettings);

      const mem = await getReconMemory();
      const thirdPartyHost = mem.hosts.find((h) => h.hostname === 'cdn.target.com');
      expect(thirdPartyHost).toBeDefined();
      expect(thirdPartyHost?.discoveredVia).toBe('resource-timing');
      expect(mem.hosts.some((h) => h.hostname === 'target.com' && h.discoveredVia === 'resource-timing')).toBe(false);
    });

    it('CAP-03: rejects DOM lead collection for unmatched origins when an active scope profile is selected', async () => {
      const strictSettings: SettingsV2 = {
        ...DEFAULT_SETTINGS,
        monitoringMode: 'all-sites',
        leadsEnabled: true,
        activeScopeProfileId: 'prof-strict',
        scopeProfiles: [
          {
            id: 'prof-strict',
            name: 'Strict Target Only',
            rules: [{ pattern: 'target.com', type: 'include' }],
          },
        ],
      };

      const msg: DomLeadsCollectedMessage = {
        type: 'DOM_LEADS_COLLECTED',
        tabId: 105,
        url: 'https://unlisted.other.com/dashboard',
        origin: 'https://unlisted.other.com',
        data: {
          forms: [],
          iframes: [],
          scripts: [{ src: '', inlineContent: 'const cfg = { endpoint: "/api/admin/users" };' }],
          links: [],
          metaTags: [],
          comments: [],
          hydrationGlobals: {},
          resourceTiming: [],
          storageKeyNames: { localStorage: [], sessionStorage: [] },
        },
      };

      const res = await handleDomLeadsCollected(msg, strictSettings);
      expect(res.leads).toHaveLength(0);
    });

    it('CAP-05: collector omits arbitrary meta content, gates hydrationGlobals on Deep Mode, and redacts emails', () => {
      const prevDoc = globalThis.document;
      const prevPerf = globalThis.performance;
      const prevNodeFilter = (globalThis as unknown as { NodeFilter?: unknown }).NodeFilter;

      let commentDelivered = false;
      (globalThis as unknown as { NodeFilter?: { SHOW_COMMENT: number } }).NodeFilter = { SHOW_COMMENT: 128 };
      globalThis.performance = { getEntriesByType: () => [] } as unknown as Performance;
      globalThis.document = {
        documentElement: { getAttribute: () => null },
        body: { getAttribute: () => null },
        getElementById: (id: string) =>
          id === '__NEXT_DATA__' ? { textContent: '{"props":{"pageProps":{"user":"alice"}}}' } : null,
        createNodeIterator: () => ({
          nextNode: () => {
            if (commentDelivered) return null;
            commentDelivered = true;
            return { nodeValue: 'Contact admin.canary@corp.example for token' };
          },
        }),
        querySelectorAll: (selector: string) => {
          if (selector === 'meta') {
            return [{ getAttribute: (n: string) => (n === 'name' ? 'secret-meta' : 'SECRET_META_CANARY_XYZ') }];
          }
          if (selector === 'script') {
            return [
              {
                getAttribute: () => null,
                textContent:
                  '//# sourceMappingURL=https://alice:bob@cdn.target.com/app.js.map?token=SM_CANARY#frag\nwindow.__NEXT_DATA__ = { ssn: "123-45-6789" };',
              },
              {
                getAttribute: () => null,
                textContent: '//# sourceMappingURL=data:application/json;base64,eyJzZWNyZXQiOjF9',
              },
            ];
          }
          return [];
        },
      } as unknown as Document;

      try {
        const normalCollected = collectDomLeads({ collectLeads: true, collectMedia: false, collectHydration: false });
        expect(normalCollected.metaTags).toHaveLength(0);
        expect(Object.keys(normalCollected.hydrationGlobals)).toHaveLength(0);
        expect(JSON.stringify(normalCollected)).not.toContain('SECRET_META_CANARY_XYZ');
        expect(JSON.stringify(normalCollected)).not.toContain('SM_CANARY');
        expect(JSON.stringify(normalCollected)).not.toContain('alice:bob');
        expect(JSON.stringify(normalCollected)).not.toContain('#frag');
        expect(JSON.stringify(normalCollected)).not.toContain('123-45-6789');
        expect(normalCollected.scripts[0]?.sourceMappingURL).toBe('https://cdn.target.com/app.js.map?token=***');
        expect(normalCollected.scripts[1]?.sourceMappingURL).toBeUndefined();
        expect(JSON.stringify(normalCollected.comments)).not.toContain('admin.canary@corp.example');
        expect(normalCollected.comments.some((c) => c.includes('[email]'))).toBe(true);

        commentDelivered = false;
        const deepCollected = collectDomLeads({ collectLeads: true, collectMedia: false, collectHydration: true });
        expect(deepCollected.hydrationGlobals.nextData).toContain('"user":"alice"');
      } finally {
        globalThis.document = prevDoc;
        globalThis.performance = prevPerf;
        (globalThis as unknown as { NodeFilter?: unknown }).NodeFilter = prevNodeFilter;
      }
    });
  });
});
