import { chromium, expect, test, type Page } from '@playwright/test';
import path from 'node:path';
import type { SessionHistorySummary } from '../../src/shared/messaging';
import { startServer } from '../server';

type Mode = 'normal' | 'hunter';

// Only the aggregate history reply is simulated. The watched loopback tab,
// navigation, closure, extension options and all dialog controls are real.
async function withHistory(mode: Mode, run: (panel: Page, watched: Page, origin: string) => Promise<void>) {
  // Include cold profile launch and disposal while retaining the usual assertion deadlines.
  test.setTimeout(60_000);
  const dist = path.resolve('dist');
  const context = await chromium.launchPersistentContext('', {
    headless: false, reducedMotion: 'reduce', viewport: { width: 360, height: 780 },
    args: ['--headless=new', '--disable-extensions-except=' + dist, '--load-extension=' + dist],
  });
  try {
    const server = await startServer(0, '127.0.0.1');
    try {
      const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
      const base = 'chrome-extension://' + new URL(worker.url()).host + '/src/';
      const panel = await context.newPage();
      await panel.goto(base + 'options/options.html');
      await panel.evaluate(async operatingMode => {
        await chrome.runtime.sendMessage({ type: 'REQUEST_STATE', tabId: -1 });
        await chrome.storage.local.set({ settings: {
          schemaVersion: 2, operatingMode, monitoringMode: 'off',
          hunterConfig: { enabled: operatingMode === 'hunter', maxRequestsPerSecond: 1 },
        } });
      }, mode);
      const watched = await context.newPage();
      const fixture = server.baseUrl + '/good-headers?private=HISTORY_CANARY';
      await watched.goto(fixture);
      const id = await panel.evaluate(async url => (await chrome.tabs.query({})).find(t => t.url === url)?.id, fixture);
      if (id === undefined) throw new Error('Missing session history fixture tab');
      await panel.bringToFront();
      await panel.addInitScript(() => {
        const send = chrome.runtime.sendMessage.bind(chrome.runtime);
        const summary: SessionHistorySummary = {
          count: 7, pinned: 2, firstSeen: null, lastSeen: null, observations: { S1: 17 },
          capped: false, evicted: 1, evictedPinned: 0, notice: 'Synthetic summary', revision: 'demo-revision',
        };
        Object.assign(chrome.runtime, {
          sendMessage: (msg: { type: string; action?: string; revision?: string }, cb: (value: unknown) => void) => {
            if (msg.type !== 'SESSION_HISTORY') return send(msg, cb);
            if (msg.action === 'clear') {
              sessionStorage.setItem('clear-attempt', msg.revision ?? 'missing');
              cb({ type: 'SESSION_HISTORY_RESULT', ok: false });
              return;
            }
            const deliver = () => cb({ type: 'SESSION_HISTORY_RESULT', ok: true, summary });
            if (sessionStorage.getItem('delay-summary') === '1') {
              window.addEventListener('release-summary', deliver, { once: true });
            } else deliver();
          },
        });
      });
      await panel.goto(base + 'sidepanel/sidepanel.html?tabId=' + id);
      const label = mode === 'hunter' ? 'Hunter' : 'Normal';
      await expect(panel.locator('#sp-overview-mode-val')).toHaveText(label);
      await panel.locator('#options-link').click();
      await expect(panel.locator('#sp-settings-mode-pill')).toHaveText(label + ' Mode');
      await panel.locator('[data-sp-cat="history"]').click();
      await run(panel, watched, server.baseUrl);
    } finally {
      server.server.closeAllConnections();
      await new Promise<void>(resolve => server.server.close(() => resolve()));
    }
  } finally {
    await context.close();
  }
}

for (const mode of ['normal', 'hunter'] as const) {
  test(mode + ' history rejects a failed clear and ignores a delayed reply after tab closure', async () => {
    await withHistory(mode, async (panel, watched, origin) => {
      const history = panel.locator('#session-history');
      const load = panel.locator('#session-history-load');
      const clear = panel.locator('#session-history-clear');
      const status = panel.locator('#session-history-status');
      await load.click();
      await expect(history).toContainText(origin);
      await expect(history).toContainText('7 records');
      await expect(history).not.toContainText(/HISTORY_CANARY|demo-revision/);
      await clear.click();
      await panel.locator('#confirm-modal-confirm-btn').click();
      await expect(status).toContainText('Could not confirm');
      await expect(clear).toBeHidden();
      await expect(panel.locator('#session-history-metrics')).toBeEmpty();
      expect(await panel.evaluate(() => sessionStorage.getItem('clear-attempt'))).toBe('demo-revision');

      await panel.evaluate(() => sessionStorage.setItem('delay-summary', '1'));
      await load.click();
      await expect(load).toBeDisabled();
      await watched.close();
      await expect(load).toBeEnabled();
      await panel.evaluate(() => window.dispatchEvent(new Event('release-summary')));
      await expect(history).not.toContainText(origin);
      await expect(status).toBeEmpty();
      await expect(clear).toBeHidden();
      await load.click();
      await expect(status).toContainText('Open a regular website');
    });
  });

  test(mode + ' history withdraws a pending deletion confirmation when the source page navigates', async () => {
    await withHistory(mode, async (panel, watched, origin) => {
      await panel.locator('#session-history-load').click();
      await panel.locator('#session-history-clear').click();
      const dialog = panel.locator('#confirm-modal-dialog');
      await expect(dialog).toContainText(origin);
      await expect(dialog).not.toContainText(/HISTORY_CANARY|demo-revision/);
      await watched.goto(origin + '/no-headers');
      await expect(panel.locator('#session-history-site')).toBeEmpty();
      await expect(dialog).toBeHidden();
      await expect(dialog).not.toContainText(origin);
      expect(await panel.evaluate(() => sessionStorage.getItem('clear-attempt'))).toBeNull();
    });
  });
}
