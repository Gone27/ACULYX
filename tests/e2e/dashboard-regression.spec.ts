import path from 'node:path';
import { chromium, expect, test } from '@playwright/test';

const extension = path.resolve('dist');
const origin = 'https://dashboard.example.test';
const privateUrl = origin + '/PRIVATE-PATH?value=PRIVATE-QUERY#PRIVATE-HASH';

const cases = [
  { mode: 'off', state: 'not-monitored', url: privateUrl },
  { mode: 'per-site', state: 'restricted', url: 'file:///PRIVATE-PATH/notes.txt' },
  { mode: 'all-sites', state: 'all-sites-missing', url: privateUrl },
  { mode: 'per-site', state: 'permission-needed', url: privateUrl },
] as const;

for (const scenario of cases) {
  test('Compact popup protects the active tab when ' + scenario.state, async () => {
    const context = await chromium.launchPersistentContext('', {
      headless: false, reducedMotion: 'reduce', viewport: { width: 360, height: 690 },
      args: ['--headless=new', '--disable-extensions-except=' + extension, '--load-extension=' + extension],
    });
    try {
      const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
      const root = new URL(worker.url()).host;
      const page = await context.newPage();
      await page.goto('chrome-extension://' + root + '/src/options/options.html');
      await page.evaluate(async monitoringMode => {
        await chrome.runtime.sendMessage({ type: 'REQUEST_STATE', tabId: -1 });
        await chrome.storage.local.set({ settings: { schemaVersion: 2, monitoringMode, leadsEnabled: true } });
      }, scenario.mode);

      // Simulate tab metadata and trap blocked requests. No fixture URL is visited.
      await page.addInitScript(url => {
        Object.assign(chrome.tabs, { query: () => Promise.resolve([{ id: 19, windowId: 1, url }]) });
        const send = chrome.runtime.sendMessage.bind(chrome.runtime);
        Object.assign(chrome.runtime, {
          sendMessage: (msg: { type: string }, cb: (response: unknown) => void) => {
            if (msg.type === 'GET_LEADS_STATE' || msg.type === 'TRIGGER_LEADS_SCAN') {
              sessionStorage.setItem('blockedTabRequest', msg.type);
              return cb({ type: 'LEAD_STATE_UPDATE', leads: [] });
            }
            return send(msg, cb);
          },
        });
      }, scenario.url);
      await page.goto('chrome-extension://' + root + '/src/popup/popup.html');
      const body = page.locator('body');
      await expect(body).toHaveAttribute('data-state', scenario.state);
      await expect.soft(body).not.toContainText(/PRIVATE-(PATH|QUERY|HASH)/, { timeout: 700 });
      if (scenario.state !== 'restricted') await expect.soft(page.locator('#origin-text')).toHaveText(origin, { timeout: 700 });
      await expect.soft(page.locator('#grade-badge')).toHaveAttribute('data-state', 'locked', { timeout: 700 });
      await expect.soft(page.locator('#popup-scan-shuriken')).toBeHidden({ timeout: 700 });
      const tabs = page.getByRole('tablist');
      await tabs.getByRole('tab', { name: 'Leads' }).press('Enter');
      await expect(page.getByRole('tabpanel', { name: 'Leads' })).toBeVisible();
      expect.soft(await page.evaluate(() => sessionStorage.getItem('blockedTabRequest'))).toBeNull();

      const monitor = page.getByRole('button', { name: 'Monitor this site' });
      if (scenario.state === 'permission-needed') await expect(monitor).toBeVisible();
      else await expect(monitor).toBeHidden();

      if (scenario.state === 'all-sites-missing') {
        await page.getByRole('button', { name: 'Switch to per-site' }).press('Enter');
        await expect(body).toHaveAttribute('data-state', 'permission-needed');
        await expect(monitor).toBeVisible();
        await expect(page.locator('#special-notice')).toBeHidden({ timeout: 700 });
      }
    } finally {
      await context.close();
    }
  });
}
