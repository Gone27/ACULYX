// Run interactively after building. All permission decisions belong to the tester.
// The browser and the local server are disposable. No grant is added to a manifest.
import { chromium, expect } from '@playwright/test';
import { createServer } from 'node:http';
import path from 'node:path';
import assert from 'node:assert/strict';

const observe = process.argv.includes('--observe');
const dist = path.resolve('dist');
const site = createServer((_request, response) => {
  response.writeHead(200, { 'Content-Type': 'text/html', 'Cache-Control': 'no-store' });
  response.end('<title>ACULYX local permission test</title><main>Local test page</main>');
});
await new Promise((resolve, reject) => {
  site.once('error', reject);
  site.listen(0, '127.0.0.1', resolve);
});
const origin = 'http://127.0.0.1:' + site.address().port;
const pattern = 'http://127.0.0.1/*';
try {
  for (const mode of ['normal', 'hunter']) {
    const browser = await chromium.launchPersistentContext('', {
      headless: false,
      args: ['--disable-extensions-except=' + dist, '--load-extension=' + dist],
    });
    try {
      const sw = browser.serviceWorkers()[0] ?? await browser.waitForEvent('serviceworker');
      const root = 'chrome-extension://' + new URL(sw.url()).host + '/src/';
      const watched = await browser.newPage();
      const panel = await browser.newPage();
      await panel.goto(root + 'options/options.html');
      await panel.evaluate(async operatingMode => {
        await chrome.runtime.sendMessage({ type: 'REQUEST_STATE', tabId: -1 });
        const { settings } = await chrome.storage.local.get('settings');
        await chrome.storage.local.set({ settings: {
          ...settings, schemaVersion: 2, monitoringMode: 'per-site', operatingMode,
          hunterConfig: { enabled: operatingMode === 'hunter', maxRequestsPerSecond: 1 },
        } });
      }, mode);
      await watched.goto(origin);
      const id = await panel.evaluate(async siteUrl =>
        (await chrome.tabs.query({})).find(tab => tab.url === siteUrl)?.id, watched.url());
      assert(Number.isInteger(id));
      const grants = () => panel.evaluate(async () => (await chrome.permissions.getAll()).origins ?? []);
      await panel.goto(root + 'popup/popup.html?tabId=' + id);
      await panel.bringToFront();
      const state = panel.locator('body');
      await expect(state).toHaveAttribute('data-state', 'permission-needed');
      assert.deepEqual(await grants(), []);
      const monitor = panel.getByRole('button', { name: 'Monitor this site' });
      await panel.evaluate(label => { document.title = label; }, 'ACULYX host check ' + mode);
      console.log(mode, observe ? 'Observe only. Leave the prompt untouched.' : 'Deny the first request for 127.0.0.1.');
      await monitor.click();
      if (observe) {
        await panel.waitForTimeout(12000);
        assert.deepEqual(await grants(), []);
        await expect(panel.locator('#grade-badge')).toHaveAttribute('data-state', 'locked');
        console.log(mode, 'No host granted. Popup state', await state.getAttribute('data-state'));
        continue;
      }
      const timeout = 120000;
      await expect(state).toHaveAttribute('data-state', 'permission-denied', { timeout });
      assert.deepEqual(await grants(), []);
      console.log(mode, 'Allow only the second request for 127.0.0.1.');
      await monitor.click();
      await expect.poll(grants, { timeout }).toEqual([pattern]);
      await expect(panel.locator('#stop-monitoring-btn')).toBeVisible({ timeout: 15000 });
      assert.equal(await panel.evaluate(() => chrome.permissions.contains({ origins: ['http://localhost/*'] })), false);
      console.log(mode, 'Remove site access in the browser extension settings while leaving this test tab open.');
      await expect.poll(grants, { timeout }).toEqual([]);
      await expect(monitor).toBeVisible();
      await expect(panel.locator('#coverage-bar')).toBeHidden();
      await expect(panel.locator('#grade-badge')).toHaveAttribute('data-state', 'locked');
      console.log(mode, 'denial, grant, isolation and revocation passed');
    } finally {
      await browser.close();
    }
  }
} finally {
  site.closeAllConnections();
  site.close();
}
