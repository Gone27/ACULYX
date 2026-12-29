import path from 'node:path';
import { chromium, expect, test as base, type Page } from '@playwright/test';

const test = base.extend<{ settingsPage: Page }>({
  settingsPage: async ({}, use) => {
    const dist = path.resolve('dist');
    const context = await chromium.launchPersistentContext('', {
      headless: false,
      args: ['--headless=new', '--disable-extensions-except=' + dist, '--load-extension=' + dist],
    });
    try {
      const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
      const page = await context.newPage();
      await page.goto('chrome-extension://' + new URL(worker.url()).host + '/src/options/options.html');
      await expect(page.locator('#retain-history-days')).toHaveValue('7');
      await use(page);
    } finally {
      await context.close();
    }
  },
});

async function section(page: Page, panel: boolean, category: string) {
  if (panel) {
    await page.setViewportSize({ width: 360, height: 780 });
    await page.goto(new URL('../sidepanel/sidepanel.html', page.url()).href);
    await page.locator('#options-link').click();
    await page.locator('[data-sp-cat="' + category + '"]').click();
  } else {
    await page.locator('button[data-section="' + category + '"]').click();
  }
}

for (const panel of [false, true]) {
  const surface = panel ? 'Side panel' : 'Options';
  const prefix = panel ? '#sp-' : '#';

  test(surface + ' removes only the canonical site and rejects private or non-web input', async ({ settingsPage: page }) => {
    await section(page, panel, 'history');
    const target = 'https://one.example.test';
    const removed = ['hist:', 'history:', 'authdiff:', 'authbase:'].map(name => name + target);
    const retained = ['hist:https://one.example.test:8443', 'hist:http://one.example.test', 'hist:https://two.example.test'];
    await page.evaluate(async keys => {
      await chrome.storage.local.set(Object.fromEntries(keys.map(k => [k, []])));
    }, [...removed, ...retained]);
    const keys = () => page.evaluate(async () => Object.keys(await chrome.storage.local.get(null)));
    const field = page.locator(prefix + 'delete-origin-input');
    const button = page.locator(prefix + 'btn-delete-origin');
    const status = page.locator(prefix + 'data-mgmt-status');
    await field.fill(' HTTPS://ONE.EXAMPLE.TEST:443/ ');
    await button.click();
    await expect(status).toContainText(/deleted/i);
    const remaining = await keys();
    expect(remaining).toEqual(expect.arrayContaining(retained));
    expect(remaining.filter(k => removed.includes(k))).toEqual([]);
    for (const value of ['file:///local', 'https://user:DEMO_ONLY@two.example.test',
      'https://two.example.test/path?private=DEMO_ONLY', 'https://two.example.test/#DEMO_ONLY']) {
      await field.fill(value);
      await button.click();
      await expect(status).toHaveClass(/status-error/);
      await expect(status).not.toContainText('DEMO_ONLY');
      expect(await keys()).toEqual(expect.arrayContaining(retained));
    }
  });

  test(surface + ' reports an unsuccessful background reset without claiming success', async ({ settingsPage: page }) => {
    await section(page, panel, 'history');
    await page.evaluate(() => {
      const send = chrome.runtime.sendMessage.bind(chrome.runtime);
      Object.assign(chrome.runtime, {
        sendMessage: (request: { type: string }, callback: (reply: unknown) => void) => {
          if (request.type === 'RESET_ALL_DATA') {
            callback({ type: 'RESET_ALL_DATA_RESPONSE', success: false, error: 'PRIVATE_DIAGNOSTICS' });
            return;
          }
          return send(request, callback);
        },
      });
    });
    if (!panel) page.once('dialog', dialog => dialog.accept());
    await page.locator(prefix + 'btn-clear-all').click();
    if (panel) await page.locator('#confirm-modal-confirm-btn').click();
    const status = page.locator(prefix + 'data-mgmt-status');
    await expect(status).toHaveClass(/status-error/);
    await expect(status).toContainText('Reset could not be confirmed');
    await expect(status).not.toContainText('PRIVATE_DIAGNOSTICS');
  });

  test(surface + ' refuses cookie values and saves only normalized cookie names', async ({ settingsPage: page }) => {
    await section(page, panel, 'cookies');
    const sensitive = page.locator(prefix + 'always-sensitive');
    const ignored = page.locator(prefix + 'always-ignore');
    const save = page.locator(panel ? '#sp-settings-save-btn' : '#save-btn');
    const status = page.locator(panel ? '#sp-settings-status' : '#save-status');
    for (const field of [sensitive, ignored]) {
      await field.fill('sample=DEMO_COOKIE_VALUE');
      await save.click();
      await expect(status).toContainText(/cookie names only/i);
      await expect(field).toBeFocused();
      await expect(status).not.toContainText(/DEMO_COOKIE_VALUE/i);
      const saved = await page.evaluate(async () => JSON.stringify(await chrome.storage.local.get(null)));
      expect(saved).not.toMatch(/demo_cookie_value/i);
      await field.fill('');
    }
    await sensitive.fill(' First, FIRST, __Host-Name, Shared ');
    await ignored.fill(' Shared, preference, PREFERENCE ');
    await save.click();
    if (panel) await expect(page.locator('#view-settings')).toBeHidden();
    else await expect(status).toContainText('Settings saved');
    await page.reload();
    await section(page, panel, 'cookies');
    await expect(sensitive).toHaveValue('first, __host-name');
    await expect(ignored).toHaveValue('shared, preference');
  });
}

test('Appearance previews revert on discard and committed motion and density survive reload', async ({ settingsPage: page }) => {
  await section(page, false, 'appearance');
  const html = page.locator('html');
  const body = page.locator('body');
  async function preview() {
    await page.locator('#theme-light').check();
    await page.locator('#density-compact').check();
    await page.locator('#motion-always').check();
    await expect(html).toHaveAttribute('data-theme', 'light');
    await expect(html).toHaveAttribute('data-motion', 'reduce');
    await expect(body).toHaveClass(/density-compact/);
  }
  await preview();
  await page.locator('#btn-discard').click();
  await expect(html).not.toHaveAttribute('data-theme', 'light');
  await expect(html).not.toHaveAttribute('data-motion', 'reduce');
  await expect(body).not.toHaveClass(/density-compact/);
  await preview();
  await page.locator('#save-btn').click();
  await expect(page.locator('#save-status')).toContainText('Settings saved');
  await page.reload();
  await expect(html).toHaveAttribute('data-theme', 'light');
  await expect(html).toHaveAttribute('data-motion', 'reduce');
  await expect(body).toHaveClass(/density-compact/);
});

test('Clear history respects cancellation, then clears both formats without erasing preferences', async ({ settingsPage: page }) => {
  await section(page, false, 'history');
  const keys = ['hist:https://one.test', 'history:https://two.test', 'authdiff:https://two.test'];
  await page.evaluate(async names => {
    await chrome.storage.local.set({ ...Object.fromEntries(names.map(k => [k, []])), onboarding_dismissed: true });
  }, keys);
  const clear = page.locator('#btn-clear-history');
  page.once('dialog', dialog => dialog.dismiss());
  await clear.click();
  const before = await page.evaluate(async () => chrome.storage.local.get(null));
  expect(Object.keys(before)).toEqual(expect.arrayContaining(keys));
  page.once('dialog', dialog => dialog.accept());
  await clear.click();
  await expect(page.locator('#data-mgmt-status')).toContainText('All history cleared');
  const after = await page.evaluate(async () => chrome.storage.local.get(null));
  expect(Object.keys(after).filter(k => keys.includes(k))).toEqual([]);
  expect(after.onboarding_dismissed).toBe(true);
});
