import path from 'node:path';
import { chromium, expect, test } from '@playwright/test';

test('DevTools panel stays paused without a host and handles denied events without a body read', async () => {
  const dist = path.resolve('dist');
  const context = await chromium.launchPersistentContext('', {
    headless: false, args: ['--headless=new', '--disable-extensions-except=' + dist, '--load-extension=' + dist],
  });
  try {
    const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
    const page = await context.newPage();
    const errors: string[] = [];
    page.on('pageerror', e => errors.push(e.message));
    const url = 'chrome-extension://' + new URL(worker.url()).host + '/src/devtools/panel.html';
    const status = page.locator('#capture-status');
    await page.goto(url);
    expect(errors).toEqual([]);
    await expect(status).toHaveAttribute('data-state', 'blocked');
    await expect(page.locator('#empty-row')).toContainText('paused');

    // Simulate only the DevTools host event bridge. The extension worker is real,
    // and the inspected tab does not exist. No page or request is made.
    await page.addInitScript(() => {
      Object.defineProperty(chrome, 'devtools', { configurable: true, value: {
        inspectedWindow: { tabId: 2147483647 },
        network: {
          onNavigated: { addListener: (cb: () => void) => window.addEventListener('mock-navigation', cb) },
          onRequestFinished: { addListener: (cb: (req: unknown) => void) => {
            window.addEventListener('mock-response', () => cb({
              request: { url: 'https://example.invalid/private-marker' },
              response: { content: { mimeType: 'text/plain' } },
              getContent: () => { document.body.dataset.read = 'unexpected'; },
            }));
          } },
        },
      } });
    });
    await page.reload();
    await expect(status).toHaveAttribute('data-state', 'blocked');
    const attempt = () => page.evaluate(() => window.dispatchEvent(new Event('mock-response')));
    await attempt();
    await expect(status).toContainText('Skipped before read: 1');
    await page.locator('#btn-clear').press('Enter');
    await expect(status).toContainText('Skipped before read: 0');
    await expect(page.locator('#empty-row')).toContainText('paused');
    await attempt();
    await expect(status).toContainText('Skipped before read: 1');
    await page.evaluate(() => window.dispatchEvent(new Event('mock-navigation')));
    await expect(status).toContainText('Skipped before read: 0');
    await expect(page.locator('#stat-total-count')).toHaveText('0');
    await expect(page.locator('body')).not.toHaveAttribute('data-read', 'unexpected');
    await expect(page.locator('body')).not.toContainText('private-marker');
    expect(errors).toEqual([]);
  } finally {
    await context.close();
  }
});
