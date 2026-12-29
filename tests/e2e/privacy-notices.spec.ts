import { chromium, expect, test } from '@playwright/test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { SettingsService } from '../../src/shared/settings';

test('privacy notice reflects browser policy and per-site session approvals', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-privacy-'));
  fs.cpSync(path.resolve('dist'), dir, { recursive: true });
  const manifestFile = path.join(dir, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8')) as { host_permissions?: string[] };
  const site = 'https://page.example.test';
  const other = 'https://other.example.test';
  const third = 'https://assets.vendor.test';
  manifest.host_permissions = [site + '/*', other + '/*'];
  fs.writeFileSync(manifestFile, JSON.stringify(manifest));
  const context = await chromium.launchPersistentContext('', {
    headless: false, args: ['--headless=new', '--disable-extensions-except=' + dir, '--load-extension=' + dir],
    viewport: { width: 320, height: 760 },
  });
  try {
    const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
    const root = 'chrome-extension://' + worker.url().split('/')[2];
    const setMode = (mode: 'per-site' | 'off') => worker.evaluate(async value => {
      const service = (self as unknown as { __SettingsService: typeof SettingsService }).__SettingsService;
      await service.updateSettings({ ...await service.getSettings(), monitoringMode: value });
    }, mode);
    await setMode('per-site');
    const page = await context.newPage();
    await page.route('**/*', route => {
      if (route.request().resourceType() !== 'document') {
        return route.fulfill({ contentType: 'text/css', body: 'body { color: black }' });
      }
      return route.fulfill({
        contentType: 'text/html',
        headers: { 'Permissions-Policy': 'geolocation=()' },
        body: Array.from({ length: 36 }, (_, i) =>
          '<link rel="stylesheet" href="https://cdn' + i + '.example.test/style.css">').join('') +
          '<link rel="stylesheet" href="' + third + '/private.css?hidden=abc">' +
          '<link rel="stylesheet" href="' + third + '/another.css"><h1>Local fixture</h1>',
      });
    });
    // More same-site hosts than the observation cap must leave room for a later third party.
    await page.goto(site);
    const id = await worker.evaluate(async url => (await chrome.tabs.query({})).find(tab => tab.url === url)?.id, site + '/');
    if (id === undefined) throw new Error('Missing fixture tab');
    const badge = () => worker.evaluate(tabId => chrome.action.getBadgeText({ tabId }), id);
    const snapshot = () => worker.evaluate(async tabId => {
      const key = 'privacy.notice.' + tabId;
      return (await chrome.storage.session.get(key))[key] as unknown;
    }, id);
    await expect.poll(snapshot).toEqual({ site, blocked: [], sources: [third], limited: false });
    await expect.poll(badge).toContain('!');
    const panel = await context.newPage();
    await panel.goto(root + '/src/sidepanel/sidepanel.html?tabId=' + id);
    const card = panel.locator('#privacy-notice');
    await expect(card).toContainText('1 unapproved third party');
    await card.locator('summary').click();
    await card.getByRole('button', { name: /Approve https/ }).click();
    await expect(card.locator('summary')).toContainText('approved for this session');
    await expect.poll(badge).not.toContain('!');
    await page.reload();
    await expect.poll(snapshot).toMatchObject({ site, sources: [third] });
    await page.evaluate(() => {
      const doc = document as Document & { featurePolicy: { allowsFeature(name: string): boolean } };
      if (doc.featurePolicy.allowsFeature('geolocation')) throw new Error('Fixture must deny geolocation');
      navigator.geolocation.getCurrentPosition(() => undefined, () => undefined);
    });
    await expect.poll(snapshot).toEqual({ site, blocked: ['geolocation'], sources: [third], limited: false });
    await expect.poll(badge).toContain('!');
    const popup = await context.newPage();
    await popup.goto(root + '/src/popup/popup.html?tabId=' + id);
    const summary = popup.locator('#privacy-notice summary');
    await expect(summary).toHaveText('Blocked by browser policy — Location');
    await summary.click();
    await popup.getByRole('button', { name: /Revoke https/ }).click();
    await expect(summary).toContainText('1 unapproved third party');
    await popup.getByRole('button', { name: /Approve https/ }).click();
    await expect(summary).toHaveText('Blocked by browser policy — Location');
    // The fixture opens the popup as an extension tab, which the panel correctly ignores.
    // Return focus to the monitored tab before asserting live panel updates.
    await page.bringToFront();
    await page.goto(other);
    await expect.poll(snapshot).toEqual({ site: other, blocked: [], sources: [third], limited: false });
    await expect.poll(badge).toContain('!');
    await expect(card.locator('summary')).toHaveText('1 unapproved third party');
    // A capped list with all visible sources approved is a coverage note only.
    await page.evaluate(async () => {
      await Promise.all(Array.from({ length: 36 }, (_, i) => new Promise<void>(resolve => {
        const css = document.createElement('link');
        css.rel = 'stylesheet';
        css.href = 'https://assets' + i + '.third.test/site.css';
        css.onload = css.onerror = () => resolve();
        document.head.appendChild(css);
      })));
    });
    await expect.poll(snapshot).toMatchObject({ site: other, limited: true });
    const capped = await snapshot() as { sources: string[] };
    expect(capped.sources).toHaveLength(32);
    await worker.evaluate(({ origin, approved }) =>
      chrome.storage.session.set({ ['privacy.allowed.' + origin]: approved }), { origin: other, approved: capped.sources });
    await expect.poll(badge).not.toContain('!');
    await expect(card.locator('summary')).toHaveText('Partial coverage');
    await setMode('off');
    await expect.poll(snapshot).toBeUndefined();
    await expect.poll(badge).not.toContain('!');
    await expect(card).toBeHidden();
  } finally {
    await context.close();
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  }
});
