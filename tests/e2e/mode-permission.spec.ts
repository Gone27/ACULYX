import { chromium, expect, test } from '@playwright/test';
import path from 'node:path';
import { startServer } from '../server';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';

// Use the unmodified build. The permission store, tabs and settings callbacks are real.
for (const operatingMode of ['normal', 'hunter'] as const) {
  test(operatingMode + ' popup rechecks browser access after changing monitoring policy', async () => {
    const dist = path.resolve('dist');
    const browser = await chromium.launchPersistentContext('', {
      headless: false, reducedMotion: 'reduce',
      args: ['--headless=new', '--disable-extensions-except=' + dist, '--load-extension=' + dist],
    });
    try {
      const server = await startServer(0, '127.0.0.1');
      try {
        const worker = browser.serviceWorkers()[0] ?? await browser.waitForEvent('serviceworker');
        const root = 'chrome-extension://' + new URL(worker.url()).host + '/src/';
        const controller = await browser.newPage();
        await controller.goto(root + 'options/options.html');
        await expect(controller.locator('#retain-history-days')).toHaveValue('7');
        const setPolicy = (monitoringMode: 'off' | 'per-site' | 'all-sites') => controller.evaluate(
          async settings => { await chrome.storage.local.set({ settings }); },
          { ...DEFAULT_SETTINGS, operatingMode, monitoringMode,
            hunterConfig: { enabled: operatingMode === 'hunter', maxRequestsPerSecond: 1 } });
        await setPolicy('per-site');
        const watched = await browser.newPage();
        const url = server.baseUrl + '/no-headers?private=POPUP_SENTINEL';
        await watched.goto(url);
        const id = await controller.evaluate(async target =>
          (await chrome.tabs.query({})).find(tab => tab.url === target)?.id, url);
        expect(id).toBeDefined();
        const popup = await browser.newPage();
        await popup.goto(root + 'popup/popup.html?tabId=' + String(id));
        const locked = async (state: string) => {
          await expect(popup.locator('body')).toHaveAttribute('data-state', state);
          await expect(popup.locator('#grade-badge')).toHaveAttribute('data-state', 'locked');
          await expect(popup.locator('#stop-monitoring-btn')).toBeHidden();
          await expect(popup.locator('#coverage-bar')).toBeHidden();
          await expect(popup.locator('body')).not.toContainText('POPUP_SENTINEL');
          expect(await controller.evaluate(async () => (await chrome.permissions.getAll()).origins)).toEqual([]);
          expect(await controller.evaluate(async () =>
            ((await chrome.storage.local.get('settings')).settings as { operatingMode: string }).operatingMode))
            .toBe(operatingMode);
        };
        await locked('permission-needed');
        await expect(popup.getByRole('button', { name: 'Monitor this site' })).toBeVisible();
        await setPolicy('off');
        await locked('not-monitored');
        await expect(popup.locator('#monitor-btn')).toBeHidden();
        await setPolicy('per-site');
        await locked('permission-needed');
        await setPolicy('all-sites');
        await locked('all-sites-missing');
        await expect(popup.locator('#monitor-btn')).toBeHidden();
        await setPolicy('per-site');
        await locked('permission-needed');
        await expect(popup.locator('#monitor-btn')).toBeVisible();
      } finally {
        server.server.closeAllConnections();
        await new Promise<void>(resolve => server.server.close(() => resolve()));
      }
    } finally {
      await browser.close();
    }
  });
}
