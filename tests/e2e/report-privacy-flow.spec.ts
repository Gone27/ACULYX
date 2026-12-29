import { test, expect, chromium, type BrowserContext } from '@playwright/test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startServer } from '../server';
import { importNavigationHar } from '../../src/leads/export/har';

test('navigation HAR requires a current snapshot, saves only reviewed bytes, and clears on navigation', async () => {
  const server = await startServer(0, '127.0.0.1');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-har-preview-'));
  let browser: BrowserContext | undefined;
  try {
    fs.cpSync(path.resolve('dist'), dir, { recursive: true });
    const file = path.join(dir, 'manifest.json');
    const manifest = JSON.parse(fs.readFileSync(file, 'utf8')) as {
      host_permissions?: string[]; optional_host_permissions?: string[];
    };
    manifest.host_permissions = ['http://127.0.0.1/*'];
    delete manifest.optional_host_permissions;
    fs.writeFileSync(file, JSON.stringify(manifest));
    browser = await chromium.launchPersistentContext('', {
      args: ['--headless=new', '--disable-extensions-except=' + dir, '--load-extension=' + dir],
      headless: false, reducedMotion: 'reduce', viewport: { width: 360, height: 720 },
    });
    const worker = browser.serviceWorkers()[0] ?? await browser.waitForEvent('serviceworker');
    const root = 'chrome-extension://' + worker.url().split('/')[2];
    const panel = await browser.newPage();
    const errors: string[] = [];
    const downloads: string[] = [];
    panel.on('pageerror', error => errors.push(error.message));
    panel.on('download', download => downloads.push(download.suggestedFilename()));
    const panelUrl = root + '/src/sidepanel/sidepanel.html';
    await panel.goto(panelUrl);
    const open = panel.locator('#preview-har');
    const dialog = panel.getByRole('dialog', { name: 'Navigation HAR preview' });
    const text = panel.locator('#har-preview-text');
    const save = panel.locator('#save-har');

    await test.step('empty captures cannot be saved, including from keyboard navigation', async () => {
      await panel.locator('#tab-findings').click();
      await open.focus();
      await panel.keyboard.press('Enter');
      await expect(dialog).toBeVisible();
      await expect(text).toHaveText('No eligible navigation hops for this tab.');
      await expect(save).toBeDisabled();
      await panel.keyboard.press('Escape');
      await expect(dialog).toBeHidden();
      await expect(text).toHaveText('');
      await expect(open).toBeFocused();
      expect(downloads).toEqual([]);
    });

    // Exercise real browser capture and the panel's normal tabId deep link.
    const page = await browser.newPage();
    const url = server.baseUrl + '/cookie-test?private=HAR_EXAMPLE_8124';
    await page.goto(url, { waitUntil: 'networkidle' });
    const id = await panel.evaluate(async target => {
      const tabs = await chrome.tabs.query({});
      return tabs.find(tab => tab.url === target)?.id;
    }, url);
    if (id === undefined) throw new Error('Missing loopback tab.');
    await expect.poll(async () => panel.evaluate(async tabId => {
      const result = await chrome.runtime.sendMessage<unknown, {
        state?: { hops?: { requestMethod?: string }[]; isIncognito?: boolean };
      }>({ type: 'REQUEST_STATE', tabId });
      return result.state?.isIncognito === false && result.state.hops?.some(hop => hop.requestMethod === 'GET');
    }, id)).toBe(true);
    await panel.bringToFront();
    await panel.goto(panelUrl + '?tabId=' + id);
    await expect(panel.locator('#overview-updated')).toHaveAttribute('datetime', /.+/);
    await panel.locator('#tab-findings').click();

    await test.step('show sanitized HAR and verify the actual download by re-importing it', async () => {
      await open.click();
      await expect(save).toBeEnabled();
      const preview = await text.innerText();
      expect(preview).not.toMatch(/127\.0\.0\.1|cookie-test|HAR_EXAMPLE|test_session|REDACTED_IN_TEST|set-cookie/i);
      expect(preview).toContain('https://capture.invalid/hop/1');
      expect(downloads).toEqual([]);
      const downloadEvent = panel.waitForEvent('download');
      await save.click();
      const download = await downloadEvent;
      expect(download.suggestedFilename()).toBe('aculyx-navigation.har');
      const saved = fs.readFileSync(await download.path(), 'utf8');
      expect(saved).toBe(preview);
      expect(importNavigationHar(saved)).toMatchObject({
        valid: true, partialCoverage: true, scoreAvailable: false, errors: [], omittedHops: 0,
        entries: [{ method: 'GET', status: 200, mimeType: 'text/html' }],
      });
      await expect(text).toHaveText('');
      await expect(dialog).toBeHidden();
    });

    await test.step('invalidate an open HAR on navigation without saving a second file', async () => {
      await open.click();
      await expect(save).toBeEnabled();
      await page.goto(server.baseUrl + '/good-headers', { waitUntil: 'networkidle' });
      await expect(dialog).toBeHidden();
      await expect(text).toHaveText('');
      await expect(save).toBeDisabled();
      await open.click();
      await expect(text).toContainText('nosniff');
      await dialog.getByRole('button', { name: 'Close' }).click();
      await expect(text).toHaveText('');
      expect(downloads).toEqual(['aculyx-navigation.har']);
    });

    await test.step('retire an open export when the original background tab closes', async () => {
      await open.click();
      await expect(save).toBeEnabled();
      await page.close();
      await expect(dialog).toBeHidden();
      await expect(text).toHaveText('');
      await expect(save).toBeDisabled();
      expect(downloads).toEqual(['aculyx-navigation.har']);
      expect(errors).toEqual([]);
    });
  } finally {
    await browser?.close();
    await new Promise<void>(resolve => server.server.close(() => resolve()));
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});
