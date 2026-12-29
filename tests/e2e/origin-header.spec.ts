/**
 * @file origin-header.spec.ts
 * Real-browser proof that the Hunter CORS probe can set the Origin header.
 * Browsers treat Origin as a forbidden header name for page scripts, but an extension service worker with
 * host permission does send it. If this test ever fails, executeHunterCorsProbe can no longer reproduce
 * origin reflection and every CORS verdict would silently become "uncertain".
 */
import { test, expect, chromium } from '@playwright/test';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const hunterDist = path.resolve(__dirname, '../../dist');

test.describe('Hunter CORS probe Origin header (real Chromium)', () => {
  test('extension service worker fetch sends the script-set Origin header', async () => {
    test.skip(!fs.existsSync(hunterDist), 'dist not built (run npm run build:all)');

    const seen: Array<{ url: string; origin: string }> = [];
    const server = http.createServer((req, res) => {
      seen.push({ url: req.url ?? '', origin: String(req.headers['origin'] ?? '(none)') });
      res.setHeader('Access-Control-Allow-Origin', String(req.headers['origin'] ?? '*'));
      res.end('ok');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as { port: number }).port;

    const extDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-e2e-origin-'));
    fs.cpSync(hunterDist, extDir, { recursive: true });
    const manifestPath = path.join(extDir, 'manifest.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as { host_permissions?: string[] };
    manifest.host_permissions = ['http://127.0.0.1/*'];
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

    let context;
    try {
      context = await chromium.launchPersistentContext('', {
        headless: false,
        args: ['--headless=new', `--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`],
      });
      let [sw] = context.serviceWorkers();
      if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 15_000 });

      const status = await sw.evaluate(async (url: string) => {
        const r = await fetch(url, { method: 'GET', headers: { Origin: 'https://evil.example' }, credentials: 'omit', redirect: 'manual', cache: 'no-store', mode: 'cors' });
        return r.status;
      }, `http://127.0.0.1:${port}/origin-probe`);

      expect(status).toBe(200);
      expect(seen.find((s) => s.url === '/origin-probe')?.origin).toBe('https://evil.example');
    } finally {
      if (context) await context.close();
      server.close();
      try {
        if (fs.existsSync(extDir)) {
          fs.rmSync(extDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
        }
      } catch {
        // Safe cleanup
      }
    }
  });

  test('executes production Hunter CORS probe under real Chromium for reflected+ACAC, mismatched ACAO, and absent ACAO cases', async () => {
    test.skip(!fs.existsSync(hunterDist), 'dist not built (run npm run build:all)');

    const seenRequests: Array<{ path: string; origin: string; cookie: string | undefined; method: string }> = [];
    const server = http.createServer((req, res) => {
      const reqPath = req.url ?? '/';
      const reqOrigin = String(req.headers['origin'] ?? '(none)');
      seenRequests.push({
        path: reqPath,
        origin: reqOrigin,
        cookie: req.headers['cookie'],
        method: req.method ?? 'GET',
      });

      if (reqPath === '/cors-reflect') {
        res.setHeader('Access-Control-Allow-Origin', reqOrigin);
        res.setHeader('Access-Control-Allow-Credentials', 'true');
      } else if (reqPath === '/cors-mismatch') {
        res.setHeader('Access-Control-Allow-Origin', 'https://trusted.partner.example');
        res.setHeader('Access-Control-Allow-Credentials', 'true');
      }
      // /cors-absent intentionally sets no ACAO header
      res.statusCode = 200;
      res.end('ok');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as { port: number }).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    const extDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-e2e-hunter-cors-'));
    fs.cpSync(hunterDist, extDir, { recursive: true });
    const manifestPath = path.join(extDir, 'manifest.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as { host_permissions?: string[] };
    manifest.host_permissions = ['http://127.0.0.1/*'];
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

    let context;
    try {
      context = await chromium.launchPersistentContext('', {
        headless: false,
        args: ['--headless=new', `--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`],
      });
      let [sw] = context.serviceWorkers();
      if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 15_000 });
      const extensionId = sw.url().split('/')[2];
      expect(extensionId).toBeDefined();

      // Open Options page to dispatch real SETTINGS_CHANGED IPC so service worker updates currentSettings
      const optionsPage = await context.newPage();
      await optionsPage.goto(`chrome-extension://${extensionId}/src/options/options.html`);

      await sw.evaluate(() => {
        const w = self as unknown as {
          __clearHunterLedger?: () => void;
          __globalLeadStore?: { clearAll: () => void };
        };
        w.__clearHunterLedger?.();
        w.__globalLeadStore?.clearAll();
      });

      const currentSettings = await sw.evaluate(async () => {
        const w = self as unknown as {
          __SettingsService?: {
            getSettings: () => Promise<Record<string, unknown>>;
          };
        };
        if (!w.__SettingsService) {
          throw new Error('__SettingsService is unavailable on service worker');
        }
        return w.__SettingsService.getSettings();
      });

      // First verify Normal mode fails closed even if hunterConfig.enabled is true and host permission is granted
      const normalSettings = {
        ...currentSettings,
        monitoringMode: 'per-site',
        activeScopeProfileId: 'e2e-cors-scope',
        scopeProfiles: [
          {
            id: 'e2e-cors-scope',
            name: 'Localhost E2E Scope',
            rules: [{ pattern: '127.0.0.1', type: 'include' }],
          },
        ],
        hunterConfig: {
          enabled: true,
          maxRequestsPerSecond: 100,
        },
        operatingMode: 'normal',
      };
      const normalResp = await optionsPage.evaluate(async (nextSettings: Record<string, unknown>) => {
        return new Promise<{ success?: boolean }>((resolve) => {
          chrome.runtime.sendMessage({ type: 'SETTINGS_CHANGED', settings: nextSettings }, (res) => {
            resolve((res as { success?: boolean }) ?? {});
          });
        });
      }, normalSettings);
      expect(normalResp.success).toBe(true);

      // Seed passive COR-001 lead and verify Normal mode sends ZERO probes
      await sw.evaluate((targetBaseUrl: string) => {
        const w = self as unknown as {
          __globalLeadStore?: {
            addLead: (lead: Record<string, unknown>) => string;
          };
        };
        const leadStore = w.__globalLeadStore;
        if (!leadStore) {
          throw new Error('__globalLeadStore is unavailable on service worker');
        }
        leadStore.addLead({
          id: 'LD-CORS-NORMAL-BLOCK',
          ruleId: 'COR-001',
          family: 'F6',
          tier: 'observed',
          potential: 'medium',
          confidence: 0.85,
          title: 'CORS Reflection Normal Mode Gate Check',
          needs: ['probe origin reflection with Hunter'],
          doesNotProve: ['authenticated user-data exposure'],
          evidence: {
            preview: 'Access-Control-Allow-Origin: https://example.com; ACAC: true',
            location: `${targetBaseUrl}/cors-normal-block`,
          },
          tags: ['cors', 'cors-reflection'],
          scopeStatus: 'in-scope',
          timestamp: Date.now(),
          origin: targetBaseUrl,
          url: `${targetBaseUrl}/cors-normal-block`,
          sourceSensor: 'S1',
        });
      }, baseUrl);

      const blockedVerdict = await sw.evaluate(async () => {
        const w = self as unknown as {
          __verifyLeadWithCurrentSettings?: (leadId: string, confirmedByUser?: boolean) => Promise<Record<string, unknown> | undefined>;
        };
        return w.__verifyLeadWithCurrentSettings?.('LD-CORS-NORMAL-BLOCK', true);
      });
      expect(blockedVerdict?.method).not.toBe('active');
      expect(seenRequests).toHaveLength(0);

      const updatedSettings = {
        ...normalSettings,
        operatingMode: 'hunter',
      };

      const settingsResp = await optionsPage.evaluate(async (nextSettings: Record<string, unknown>) => {
        return new Promise<{ success?: boolean }>((resolve) => {
          chrome.runtime.sendMessage({ type: 'SETTINGS_CHANGED', settings: nextSettings }, (res) => {
            resolve((res as { success?: boolean }) ?? {});
          });
        });
      }, updatedSettings);
      expect(settingsResp.success).toBe(true);

      // Seed three passive COR-001 reflection leads targeting /cors-reflect, /cors-mismatch, and /cors-absent
      await sw.evaluate((targetBaseUrl: string) => {
        const w = self as unknown as {
          __globalLeadStore?: {
            addLead: (lead: Record<string, unknown>) => string;
          };
        };
        const leadStore = w.__globalLeadStore;
        if (!leadStore) {
          throw new Error('__globalLeadStore is unavailable on service worker');
        }
        const mkLead = (id: string, endpoint: string) => ({
          id,
          ruleId: 'COR-001',
          family: 'F6',
          tier: 'observed',
          potential: 'medium',
          confidence: 0.85,
          title: `CORS Reflection Candidate (${endpoint})`,
          needs: ['probe origin reflection with Hunter'],
          doesNotProve: ['authenticated user-data exposure'],
          evidence: {
            preview: 'Access-Control-Allow-Origin: https://example.com; ACAC: true',
            location: `${targetBaseUrl}${endpoint}`,
          },
          tags: ['cors', 'cors-reflection'],
          scopeStatus: 'in-scope',
          timestamp: Date.now(),
          origin: targetBaseUrl,
          url: `${targetBaseUrl}${endpoint}`,
          sourceSensor: 'S1',
        });
        leadStore.addLead(mkLead('LD-CORS-REFLECT', '/cors-reflect'));
        leadStore.addLead(mkLead('LD-CORS-MISMATCH', '/cors-mismatch'));
        leadStore.addLead(mkLead('LD-CORS-ABSENT', '/cors-absent'));
      }, baseUrl);

      // Execute production handleVerifyLead -> executeHunterCorsProbe -> interpretCorsProbes in the Hunter SW
      const verdicts = await sw.evaluate(async () => {
        const w = self as unknown as {
          __verifyLeadWithCurrentSettings?: (leadId: string, confirmedByUser?: boolean) => Promise<Record<string, unknown> | undefined>;
        };
        if (!w.__verifyLeadWithCurrentSettings) {
          throw new Error('__verifyLeadWithCurrentSettings is unavailable on service worker');
        }
        return {
          reflect: await w.__verifyLeadWithCurrentSettings('LD-CORS-REFLECT', true),
          mismatch: await w.__verifyLeadWithCurrentSettings('LD-CORS-MISMATCH', true),
          absent: await w.__verifyLeadWithCurrentSettings('LD-CORS-ABSENT', true),
        };
      });

      const ledger = await sw.evaluate(() => {
        const w = self as unknown as {
          __getHunterLedger?: () => Array<{
            request: { targetUrl: string; method: string };
            confirmedByUser: boolean;
            scopeStatus: string;
            response?: { status: number; headers: Record<string, string> };
            resultNotes: string;
          }>;
        };
        return w.__getHunterLedger?.() ?? [];
      });

      // 1. Reflected ACAO + ACAC=true -> likely (never "confirmed"), impact unverified caveat preserved
      expect(verdicts.reflect?.status).toBe('likely');
      expect(verdicts.reflect?.method).toBe('active');
      expect(verdicts.reflect?.securityAssessment).toBe('likely');
      expect(String(verdicts.reflect?.summary)).toContain('authenticated impact not verified');

      // 2. Mismatched ACAO -> uncertain / unreviewed
      expect(verdicts.mismatch?.status).toBe('uncertain');
      expect(verdicts.mismatch?.method).toBe('active');
      expect(verdicts.mismatch?.securityAssessment).toBe('unreviewed');
      expect(String(verdicts.mismatch?.summary)).toContain('Could not reproduce arbitrary-origin reflection');

      // 3. Absent ACAO -> uncertain / unreviewed
      expect(verdicts.absent?.status).toBe('uncertain');
      expect(verdicts.absent?.method).toBe('active');
      expect(verdicts.absent?.securityAssessment).toBe('unreviewed');
      expect(String(verdicts.absent?.summary)).toContain('Could not reproduce arbitrary-origin reflection');

      // Verify ledger recorded 1 early-stop probe on first reflected hit (/cors-reflect) and all 4 candidate probes on negative cases
      const byPath = (suffix: string) => ledger.filter((e) => e.request.targetUrl.endsWith(suffix));
      const expectedCounts: Array<[string, number]> = [
        ['/cors-reflect', 1],
        ['/cors-mismatch', 4],
        ['/cors-absent', 4],
      ];
      for (const [endpoint, expectedCount] of expectedCounts) {
        const entries = byPath(endpoint);
        expect(entries).toHaveLength(expectedCount);
        expect(entries.every((e) => e.request.method === 'GET' && e.confirmedByUser && e.scopeStatus === 'in-scope')).toBe(true);
        expect(entries.every((e) => e.response?.status === 200 && e.resultNotes.includes('Completed probe (200'))).toBe(true);
      }

      // Verify server received zero Cookie headers and all expected candidateOrigins across negative cases
      expect(seenRequests).toHaveLength(9);
      expect(seenRequests.every((r) => r.cookie === undefined && r.method === 'GET')).toBe(true);
      expect(seenRequests.some((r) => r.path === '/cors-mismatch' && r.origin === 'https://evil.tld')).toBe(true);
      expect(seenRequests.some((r) => r.path === '/cors-absent' && r.origin === 'null')).toBe(true);
    } finally {
      if (context) await context.close();
      server.close();
      try {
        if (fs.existsSync(extDir)) {
          fs.rmSync(extDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
        }
      } catch {
        // Safe cleanup
      }
    }
  });
});
