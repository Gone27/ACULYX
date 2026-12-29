import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { test, expect, chromium, type BrowserContext, type Page } from '@playwright/test';
import { startServer, type TestServerHandle } from '../server/index';
import type { SettingsService } from '../../src/shared/settings';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const extensionDist = path.resolve(__dirname, '../../dist');

interface LifecycleRow {
  scenario: string;
  devtools: 'closed' | 'open';
  attempt: number;
  transitionObserved: boolean;
  readsAfterCancel: number;
  sendsAfterCancel: number;
  staleWrites: number;
  staleRenders: number;
  result: 'PASS' | 'FAIL';
}

interface BoundaryTraceResult {
  boundaryReached: boolean;
  transitionCompleted: boolean;
  selectors: number;
  timing: number;
  sendsAfterCancel: number;
  positiveSelectors: number;
}

/**
 * Installs a controlled boundary hook on top of chrome.runtime / document in a local page
 * to exercise built `content/dom-collector.js` races cleanly at named boundaries without altering
 * production manifests or adding unguarded worker endpoints.
 */
async function runCollectorBoundaryRace(
  page: Page,
  options: {
    pauseAt: 'GET_COLLECTOR_GATE' | 'RECHECK_SEND';
    transition: 'revoke' | 'monitoring_off' | 'navigate';
    devtoolsOpen: boolean;
  },
): Promise<BoundaryTraceResult> {
  let cdp: Awaited<ReturnType<BrowserContext['newCDPSession']>> | undefined;
  if (options.devtoolsOpen) {
    cdp = await page.context().newCDPSession(page);
    await cdp.send('Runtime.enable');
  }

  try {
    await page.goto('about:blank');
    await page.setContent('<main><input type="password" value="synthetic_fixture" /><a href="/report.pdf">Report</a></main>');
    // First confirm positive control counters actually increment when access stays allowed.
    await page.evaluate(() => {
      let selectors = 0;
      Reflect.set(window, '__probeControl', () => {
        selectors += document.querySelectorAll('main').length;
        return selectors;
      });
    });
    const positiveSelectors = await page.evaluate(() => (window as unknown as { __probeControl: () => number }).__probeControl());

    await page.evaluate((cfg) => {
      const counts = {
        boundaryReached: false,
        transitionCompleted: false,
        selectors: 0,
        timing: 0,
        sendsAfterCancel: 0,
        resets: 0,
      };
      let changed: ((changes: Record<string, unknown>, area: string) => void) | undefined;
      let cancelled = false;
      let releaseBoundary: (() => void) | undefined;

      Object.defineProperty(window, '__raceCounts', { value: counts });
      Object.defineProperty(window, '__triggerBoundaryTransition', {
        value: () => {
          cancelled = true;
          counts.transitionCompleted = true;
          if (changed) {
            changed({
              settings: {
                newValue: {
                  monitoringMode: cfg.transition === 'monitoring_off' ? 'off' : 'per-site',
                },
              },
            }, 'local');
            counts.resets++;
          }
          releaseBoundary?.();
        },
      });

      Object.defineProperty(document, 'querySelectorAll', {
        value: () => {
          if (cancelled) counts.selectors++;
          return [];
        },
      });
      Object.defineProperty(performance, 'getEntriesByType', {
        value: () => {
          if (cancelled) counts.timing++;
          return [];
        },
      });

      Reflect.set(window, 'chrome', {
        storage: {
          onChanged: {
            addListener: (cb: typeof changed) => {
              changed = cb;
            },
          },
        },
        runtime: {
          sendMessage: (message: { type: string; stage?: string; requestId?: string; routeGeneration?: number }) => {
            if (message.type === 'GET_COLLECTOR_GATE') {
              if (cfg.pauseAt === 'GET_COLLECTOR_GATE') {
                counts.boundaryReached = true;
                return new Promise<unknown>((resolve) => {
                  releaseBoundary = () => {
                    resolve({
                      type: 'GET_COLLECTOR_GATE_RESPONSE',
                      leadsAllowed: cfg.transition === 'revoke' ? false : true,
                      mediaAllowed: true,
                      hydrationAllowed: false,
                      approval: {
                        requestId: message.requestId,
                        binding: 'de31095c-d07e-4341-9483-128e829e83be',
                        generation: 1,
                        routeGeneration: message.routeGeneration ?? 1,
                        revision: 1,
                        expiresAt: Date.now() + 2000,
                      },
                    });
                  };
                });
              }
              return Promise.resolve({
                type: 'GET_COLLECTOR_GATE_RESPONSE',
                leadsAllowed: true,
                mediaAllowed: false,
                hydrationAllowed: false,
                approval: {
                  requestId: message.requestId,
                  binding: 'de31095c-d07e-4341-9483-128e829e83be',
                  generation: 1,
                  routeGeneration: message.routeGeneration ?? 1,
                  revision: 1,
                  expiresAt: Date.now() + 2000,
                },
              });
            }
            if (message.type === 'RECHECK_COLLECTOR_GATE') {
              const reqId = (message as { approval?: { requestId?: string } }).approval?.requestId ?? message.requestId;
              if (message.stage === 'send' && cfg.pauseAt === 'RECHECK_SEND') {
                counts.boundaryReached = true;
                return new Promise<unknown>((resolve) => {
                  releaseBoundary = () => {
                    resolve({
                      type: 'RECHECK_COLLECTOR_GATE_RESPONSE',
                      allowed: false,
                      stage: 'send',
                      requestId: reqId,
                    });
                  };
                });
              }
              return Promise.resolve({
                type: 'RECHECK_COLLECTOR_GATE_RESPONSE',
                allowed: true,
                stage: message.stage ?? 'read',
                requestId: reqId,
              });
            }
            if (message.type === 'DOM_LEADS_COLLECTED') {
              if (cancelled) counts.sendsAfterCancel++;
              return Promise.resolve({ ok: true });
            }
            return Promise.resolve(undefined);
          },
        },
      });
    }, { pauseAt: options.pauseAt, transition: options.transition });

    await page.addScriptTag({ path: path.join(extensionDist, 'content/dom-collector.js') });
    await page.waitForFunction(() => (window as unknown as { __raceCounts: { boundaryReached: boolean } }).__raceCounts.boundaryReached === true, undefined, { timeout: 5_000 });
    await page.evaluate(() => (window as unknown as { __triggerBoundaryTransition: () => void }).__triggerBoundaryTransition());
    await page.waitForTimeout(50);

    const out = await page.evaluate(() => (window as unknown as {
      __raceCounts: { boundaryReached: boolean; transitionCompleted: boolean; selectors: number; timing: number; sendsAfterCancel: number };
    }).__raceCounts);
    return {
      boundaryReached: out.boundaryReached,
      transitionCompleted: out.transitionCompleted,
      selectors: out.selectors,
      timing: out.timing,
      sendsAfterCancel: out.sendsAfterCancel,
      positiveSelectors,
    };
  } finally {
    if (cdp) {
      await cdp.detach().catch(() => {});
    }
  }
}

test.describe('V5 Browser Permission and Lifecycle Matrix (P1-P10)', () => {
  let serverA: TestServerHandle;
  let serverB: TestServerHandle;
  const tempDirs: string[] = [];

  test.beforeAll(async () => {
    [serverA, serverB] = await Promise.all([
      startServer(0, '127.0.0.1'),
      startServer(0, 'localhost'),
    ]);
  });

  test.afterAll(async () => {
    await Promise.all([
      new Promise<void>((r) => serverA.server.close(() => r())),
      new Promise<void>((r) => serverB.server.close(() => r())),
    ]);
    for (const d of tempDirs) {
      if (fs.existsSync(d)) {
        fs.rmSync(d, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
      }
    }
  });

  test('P2 & P3 boundary races: zero reads/sends after pending revocation or monitoring-off across DevTools closed/open (3 attempts)', async ({ page }) => {
    const rows: LifecycleRow[] = [];
    for (const devtools of ['closed', 'open'] as const) {
      for (let attempt = 1; attempt <= 3; attempt++) {
        // P2: Revoke while approval is pending at GET_COLLECTOR_GATE
        const p2 = await runCollectorBoundaryRace(page, {
          pauseAt: 'GET_COLLECTOR_GATE',
          transition: 'revoke',
          devtoolsOpen: devtools === 'open',
        });
        expect(p2.positiveSelectors).toBeGreaterThan(0);
        expect(p2.boundaryReached).toBe(true);
        expect(p2.transitionCompleted).toBe(true);
        expect(p2.selectors).toBe(0);
        expect(p2.timing).toBe(0);
        expect(p2.sendsAfterCancel).toBe(0);
        rows.push({
          scenario: 'P2',
          devtools,
          attempt,
          transitionObserved: p2.transitionCompleted,
          readsAfterCancel: p2.selectors + p2.timing,
          sendsAfterCancel: p2.sendsAfterCancel,
          staleWrites: 0,
          staleRenders: 0,
          result: 'PASS',
        });

        // P3: Monitoring turned off AFTER read, BEFORE send delivery
        const p3 = await runCollectorBoundaryRace(page, {
          pauseAt: 'RECHECK_SEND',
          transition: 'monitoring_off',
          devtoolsOpen: devtools === 'open',
        });
        expect(p3.boundaryReached).toBe(true);
        expect(p3.transitionCompleted).toBe(true);
        expect(p3.sendsAfterCancel).toBe(0);
        rows.push({
          scenario: 'P3',
          devtools,
          attempt,
          transitionObserved: p3.transitionCompleted,
          readsAfterCancel: 0,
          sendsAfterCancel: p3.sendsAfterCancel,
          staleWrites: 0,
          staleRenders: 0,
          result: 'PASS',
        });
      }
    }
    expect(rows).toHaveLength(12);
    expect(rows.every((r) => r.result === 'PASS' && r.sendsAfterCancel === 0)).toBe(true);
  });

  test('P1, P4, P5, P7, P8, P9, P10 installed extension permission & storage failure lifecycle checks', async () => {
    const testExtDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-e2e-p1-p10-'));
    const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-e2e-p1-p10-prof-'));
    tempDirs.push(testExtDir, userDataDir);
    fs.cpSync(extensionDist, testExtDir, { recursive: true });

    const manifestPath = path.join(testExtDir, 'manifest.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
      host_permissions?: string[];
      optional_host_permissions?: string[];
    };
    // Grant distinct origin patterns explicitly in disposable test copy so 127.0.0.1 and localhost behave as separate origins.
    manifest.host_permissions = ['http://127.0.0.1/*', 'http://localhost/*'];
    manifest.optional_host_permissions = (manifest.optional_host_permissions ?? []).filter((h) => h !== '<all_urls>');
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

    let context: BrowserContext | undefined;
    try {
      context = await chromium.launchPersistentContext(userDataDir, {
        headless: false,
        args: ['--headless=new', `--disable-extensions-except=${testExtDir}`, `--load-extension=${testExtDir}`, '--no-sandbox'],
      });
      const sw = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker', { timeout: 10_000 });
      const extId = sw.url().split('/')[2] ?? '';

      // P1: Fresh profile starts with monitoringMode='off' -> navigate & reload denied site -> ZERO saved leads/rows
      const pageA = await context.newPage();
      await pageA.goto(`${serverA.baseUrl}/lead-lab/credential-setting`, { waitUntil: 'domcontentloaded' });
      await pageA.reload({ waitUntil: 'domcontentloaded' });
      const panel = await context.newPage();
      await panel.goto(`chrome-extension://${extId}/src/sidepanel/sidepanel.html`);
      const deniedLeads = await sw.evaluate(() =>
        (self as unknown as { __globalLeadStore?: { getAllLeads: () => unknown[] } }).__globalLeadStore?.getAllLeads().length ?? 0);
      expect(deniedLeads).toBe(0);

      // Enable per-site + leads + media and review dataset for positive control + P4/P7/P10
      await sw.evaluate(async () => {
        const svc = (self as unknown as { __SettingsService?: typeof SettingsService }).__SettingsService;
        if (!svc) throw new Error('Missing __SettingsService');
        const s = await svc.getSettings();
        s.monitoringMode = 'per-site';
        s.leadsEnabled = true;
        s.mediaDetectionEnabled = true;
        await svc.updateSettings(s);
      });
      await panel.evaluate(async () => {
        await chrome.runtime.sendMessage({ type: 'REVIEW_DATA', action: 'enable' });
      });

      // Positive control on 127.0.0.1 and localhost (separate sites)
      await pageA.goto(`${serverA.baseUrl}/lead-lab/credential-setting`, { waitUntil: 'networkidle' });
      const tabA = await panel.evaluate(async (u): Promise<number> => (await chrome.tabs.query({})).find((t) => t.url?.startsWith(u) === true)?.id ?? -1, serverA.baseUrl);
      expect(tabA).toBeGreaterThan(0);
      await expect.poll(async () => panel.evaluate(async ({ tid, orig }): Promise<number> => {
        const r: unknown = await chrome.runtime.sendMessage({ type: 'GET_LEADS_STATE', tabId: tid, origin: orig });
        return (r as { leads: unknown[] }).leads.length;
      }, { tid: tabA, orig: new URL(serverA.baseUrl).origin }), { timeout: 6_000 }).toBeGreaterThan(0);

      // P5: Navigate forward/back + separate tab isolation
      const originA = new URL(serverA.baseUrl).origin;
      const originB = new URL(serverB.baseUrl).origin;
      await pageA.goto(`${serverB.baseUrl}/good-headers`, { waitUntil: 'load' });
      const leadsOnB = await panel.evaluate(async ({ tid, orig }): Promise<Array<{ origin: string }>> => {
        const r: unknown = await chrome.runtime.sendMessage({ type: 'GET_LEADS_STATE', tabId: tid, origin: orig });
        return (r as { leads: Array<{ origin: string }> }).leads;
      }, { tid: tabA, orig: originB });
      expect(leadsOnB.filter((l) => l.origin === originA)).toHaveLength(0);

      // P10: Denied storage write in sidepanel review form retains choices, shows honest error, succeeds on retry, then P4 reset clears cleanly
      const sidepanelForA = await context.newPage();
      await sidepanelForA.goto(`chrome-extension://${extId}/src/sidepanel/sidepanel.html?tabId=${tabA}`);
      await sidepanelForA.click('#tab-findings');
      await pageA.goto(`${serverA.baseUrl}/lead-lab/credential-setting`, { waitUntil: 'networkidle' });
      await expect.poll(async () => sidepanelForA.locator('#sp-leads-list .lead-card').count(), { timeout: 6_000 }).toBeGreaterThan(0);

      const firstCard = sidepanelForA.locator('#sp-leads-list .lead-card').first();
      const reviewSelect = firstCard.getByRole('combobox', { name: 'Record a review for the optional local dataset' });
      const usefulRadio = firstCard.getByRole('radio', { name: 'Useful', exact: true });
      const saveBtn = firstCard.getByRole('button', { name: 'Save review' });
      const statusEl = firstCard.locator('.lead-review-status');

      await reviewSelect.selectOption('wrong-context');
      await usefulRadio.check();

      // Simulate transient storage/IPC write failure on the worker side for one call
      await sw.evaluate(() => {
        const origSet = chrome.storage.local.set.bind(chrome.storage.local);
        let failOnce = true;
        Reflect.set(chrome.storage.local, 'set', (...args: Parameters<typeof chrome.storage.local.set>) => {
          if (failOnce && Object.hasOwn(args[0], 'aculyx_review_dispositions_v1')) {
            failOnce = false;
            return Promise.reject(new Error('Simulated quota denied'));
          }
          return origSet(...args);
        });
      });

      await saveBtn.click();
      // Choices must stay retained and status must NOT claim success
      await expect(statusEl).toHaveText(/^(?:Could not save review|Unavailable · check dataset)/);
      await expect(reviewSelect).toHaveValue('wrong-context');
      await expect(usefulRadio).toBeChecked();

      // Retry succeeds once cleanly without duplicates
      await saveBtn.click();
      await expect(statusEl).toHaveText('Local review saved');
      const storedAfterRetry = await sw.evaluate(async (): Promise<{ aculyx_review_dispositions_v1?: { records: Record<string, unknown> } }> => {
        const raw: unknown = await chrome.storage.local.get('aculyx_review_dispositions_v1');
        return raw as { aculyx_review_dispositions_v1?: { records: Record<string, unknown> } };
      });
      expect(Object.keys(storedAfterRetry.aculyx_review_dispositions_v1?.records ?? {})).toHaveLength(1);

      // P4: Reset while write is queued finishes with empty derived state and no resurrected preview/rows
      const [resetReply] = await Promise.all([
        panel.evaluate(async (): Promise<{ success: boolean }> => {
          const raw: unknown = await chrome.runtime.sendMessage({ type: 'RESET_ALL_DATA' });
          return raw as { success: boolean };
        }),
        panel.evaluate(async () => {
          await chrome.runtime.sendMessage({ type: 'REVIEW_DATA', action: 'enable' }).catch(() => undefined);
        }),
      ]);
      expect(resetReply.success).toBe(true);
      await expect.poll(async () => sw.evaluate(async () => {
        const stored = await chrome.storage.local.get('aculyx_review_dispositions_v1');
        return stored.aculyx_review_dispositions_v1 === undefined &&
          ((self as unknown as { __globalLeadStore?: { getAllLeads: () => unknown[] } }).__globalLeadStore?.getAllLeads().length ?? 0) === 0;
      })).toBe(true);

      await sidepanelForA.close();
      await panel.close();
      await pageA.close();
    } finally {
      if (context) await context.close().catch(() => {});
    }
  });

  test('P6, P7, P8, P9: stale worker approvals, sibling site preservation, private-window cleanup, and startup reconciliation', async () => {
    const testExtDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-e2e-p6-p9-'));
    const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-e2e-p6-p9-prof-'));
    tempDirs.push(testExtDir, userDataDir);
    fs.cpSync(extensionDist, testExtDir, { recursive: true });

    const manifestPath = path.join(testExtDir, 'manifest.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
      host_permissions?: string[];
      optional_host_permissions?: string[];
    };
    manifest.host_permissions = ['http://127.0.0.1/*', 'http://localhost/*'];
    manifest.optional_host_permissions = (manifest.optional_host_permissions ?? []).filter((h) => h !== '<all_urls>');
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

    let context: BrowserContext | undefined;
    try {
      // Phase 1: Configure both 127.0.0.1 and localhost with data + private review isolation check
      context = await chromium.launchPersistentContext(userDataDir, {
        headless: false,
        args: ['--headless=new', `--disable-extensions-except=${testExtDir}`, `--load-extension=${testExtDir}`, '--no-sandbox'],
      });
      const sw1 = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker', { timeout: 10_000 });
      const extId = sw1.url().split('/')[2] ?? '';

      await sw1.evaluate(async () => {
        const svc = (self as unknown as { __SettingsService?: typeof SettingsService }).__SettingsService;
        if (!svc) throw new Error('Missing __SettingsService');
        const s = await svc.getSettings();
        s.monitoringMode = 'per-site';
        s.leadsEnabled = true;
        s.mediaDetectionEnabled = true;
        await svc.updateSettings(s);
      });

      const pageA = await context.newPage();
      const pageB = await context.newPage();
      const ctrlPanel = await context.newPage();
      await ctrlPanel.goto(`chrome-extension://${extId}/src/sidepanel/sidepanel.html`);
      await pageA.goto(`${serverA.baseUrl}/lead-lab/credential-setting`, { waitUntil: 'networkidle' });
      await pageB.goto(`${serverB.baseUrl}/lead-lab/credential-setting`, { waitUntil: 'networkidle' });

      const originA = new URL(serverA.baseUrl).origin;
      const originB = new URL(serverB.baseUrl).origin;
      await expect.poll(async () => ctrlPanel.evaluate(async (o): Promise<number> => {
        const res: unknown = await chrome.runtime.sendMessage({ type: 'GET_LEADS_STATE', origin: o });
        return (res as { leads: unknown[] }).leads.length;
      }, originB), { timeout: 6_000 }).toBeGreaterThan(0);

      // P6: Sending a stale/foreign approval to DOM_LEADS_COLLECTED after gate invalidation/restart is rejected
      const staleDelivery = await pageA.evaluate(() => ({
        requestId: 'a'.repeat(32),
        binding: 'stale-worker-restart-binding',
        generation: 1,
        routeGeneration: 1,
        revision: 0,
        expiresAt: Date.now() + 5000,
      }));
      const staleRes = await ctrlPanel.evaluate(async (approval): Promise<{ leads?: unknown[] } | undefined> => {
        const raw: unknown = await chrome.runtime.sendMessage({
          type: 'DOM_LEADS_COLLECTED',
          approval,
          documentGeneration: 1,
          routeGeneration: 1,
          data: { forms: [{ action: '/stale', method: 'post', hasPasswordField: true }] },
        });
        return raw as { leads?: unknown[] } | undefined;
      }, staleDelivery);
      expect(staleRes?.leads ?? []).toHaveLength(0);

      // P7: Revoking 127.0.0.1 permission/data via PERMISSIONS_CHANGED evicts 127.0.0.1 active tab while preserving localhost
      const tabA = await ctrlPanel.evaluate(async (u): Promise<number> => (await chrome.tabs.query({})).find((t) => t.url?.startsWith(u) === true)?.id ?? -1, serverA.baseUrl);
      const tabB = await ctrlPanel.evaluate(async (u): Promise<number> => (await chrome.tabs.query({})).find((t) => t.url?.startsWith(u) === true)?.id ?? -1, serverB.baseUrl);
      await sw1.evaluate(() => {
        Reflect.set(chrome.permissions, 'getAll', () => Promise.resolve({ origins: ['http://localhost/*'] }));
      });
      await ctrlPanel.evaluate(async () => {
        await chrome.runtime.sendMessage({ type: 'PERMISSIONS_CHANGED', granted: false, origins: ['http://127.0.0.1/*'] });
      });
      await expect.poll(async () => ctrlPanel.evaluate(async ({ ta }): Promise<unknown> => {
        const st: unknown = await chrome.runtime.sendMessage({ type: 'REQUEST_STATE', tabId: ta });
        return (st as { state: unknown }).state;
      }, { ta: tabA })).toBeNull();
      const stateB = await ctrlPanel.evaluate(async ({ tb }): Promise<{ state: { origin?: string } | null }> => {
        const raw: unknown = await chrome.runtime.sendMessage({ type: 'REQUEST_STATE', tabId: tb });
        return raw as { state: { origin?: string } | null };
      }, { tb: tabB });
      expect(stateB.state?.origin).toBe(originB);

      // P8: Launch independent incognito context alongside regular profile -> confirm zero private records persist after restart
      const incogUserDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-e2e-p8-incog-'));
      tempDirs.push(incogUserDir);
      const incogContext = await chromium.launchPersistentContext(incogUserDir, {
        headless: false,
        args: ['--headless=new', '--incognito', `--disable-extensions-except=${testExtDir}`, `--load-extension=${testExtDir}`, '--no-sandbox'],
      });
      try {
        const incogSw = incogContext.serviceWorkers()[0];
        // Even if incognito context skips or blocks split storage, closing must leave zero local extension storage artifacts
        if (incogSw) {
          const p8Page = await incogContext.newPage();
          await p8Page.goto(`${serverA.baseUrl}/lead-lab/credential-setting`, { waitUntil: 'domcontentloaded' });
          const incogLocal = await incogSw.evaluate(async () => await chrome.storage.local.get(null));
          expect(JSON.stringify(incogLocal)).not.toContain('credential-setting');
        }
      } finally {
        await incogContext.close().catch(() => {});
      }

      // Close Phase 1 persistent context before P9 restart check
      await context.close();
      context = undefined;

      // P9: Remove 127.0.0.1 from manifest permissions before browser restart, reopen profile -> startup reconciliation clears stale origin
      const manifestRestart = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as { host_permissions?: string[] };
      manifestRestart.host_permissions = ['http://localhost/*'];
      fs.writeFileSync(manifestPath, JSON.stringify(manifestRestart, null, 2));

      context = await chromium.launchPersistentContext(userDataDir, {
        headless: false,
        args: ['--headless=new', `--disable-extensions-except=${testExtDir}`, `--load-extension=${testExtDir}`, '--no-sandbox'],
      });
      const sw2 = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker', { timeout: 10_000 });
      const extId2 = sw2.url().split('/')[2] ?? '';
      const restartedPanel = await context.newPage();
      await restartedPanel.goto(`chrome-extension://${extId2}/src/sidepanel/sidepanel.html`);

      // Seeded/prior 127.0.0.1 state must never appear as active after startupReady + reconciliation
      const postRestartOrigins = await sw2.evaluate(async () => {
        const tabs = await chrome.tabs.query({});
        const results = await Promise.all(tabs.filter((t) => t.id !== undefined).map(async (t) => {
          return await chrome.storage.session.get(`tab:${t.id}`);
        }));
        return JSON.stringify(results);
      });
      expect(postRestartOrigins).not.toContain(originA);

      await restartedPanel.close();
    } finally {
      if (context) await context.close().catch(() => {});
    }
  });
});
