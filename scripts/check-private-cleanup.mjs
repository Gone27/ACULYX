// Disposable Chromium profile. Only blank tabs and local extension pages are used.
import { chromium, expect } from '@playwright/test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const root = fs.realpathSync(os.tmpdir());
const profile = fs.mkdtempSync(path.join(root, 'aculyx-offrecord-'));
const extension = path.resolve('dist');
const launch = () => chromium.launchPersistentContext(profile, {
  ...(process.argv[2] ? { executablePath: process.argv[2] } : {}),
  headless: false,
  ignoreDefaultArgs: ['--disable-extensions'],
  args: ['--headless=new', '--disable-background-networking', '--no-first-run',
    '--disable-extensions-except=' + extension, '--load-extension=' + extension],
});
let context;
const worker = () => context.serviceWorkers()[0] ?? context.waitForEvent('serviceworker', { timeout: 15000 });
try {
  context = await launch();
  const first = await worker();
  const id = new URL(first.url()).host;
  const details = await context.newPage();
  await details.goto('chrome://extensions/?id=' + id);
  const toggle = details.locator('#allow-incognito cr-toggle');
  await expect(toggle).toHaveJSProperty('checked', false);
  await toggle.click({ timeout: 8000 });
  await expect(toggle).toHaveJSProperty('checked', true);
  // Toggling access reloads the unpacked extension. Restart to verify the persisted grant.
  await context.close();
  context = await launch();
  const background = await worker();
  assert.equal(new URL(background.url()).host, id);
  const page = await context.newPage();
  await page.goto('chrome-extension://' + id + '/src/options/options.html');
  assert.equal(await page.evaluate(() => chrome.extension.isAllowedIncognitoAccess()), true);
  await page.locator('button[data-section="monitoring"]').click();
  await page.locator('#mode-off').check();
  await page.locator('#save-btn').click();
  await expect(page.locator('#save-status')).toContainText(/saved/i);
  await page.locator('button[data-section="leads"]').click();
  await page.locator('#review-data-enable').check();
  await page.locator('#review-group-create').click();
  await expect(page.locator('#review-group-select')).toContainText('Group 01');
  const snapshot = () => page.evaluate(() => chrome.storage.local.get(null));
  const saved = await snapshot();
  assert(JSON.stringify(saved).includes('Group 01'));
  const open = () => page.evaluate(async () => {
    const win = await chrome.windows.create({ incognito: true, focused: false, url: 'about:blank' });
    const tabs = await chrome.tabs.query({ windowId: win.id });
    if (!win.incognito || tabs.length !== 1 || !tabs[0].incognito) throw Error('Expected one private tab');
    return { window: win.id, key: 'tab:' + tabs[0].id };
  });
  const close = win => page.evaluate(id => chrome.windows.remove(id), win.window);
  const result = { browser: context.browser().version() };
  for (const scenario of ['normal', 'failedRemoval', 'repeatedFailures']) {
    const a = await open();
    const b = await open();
    // Wait for the blank navigations to finish before seeding session records.
    await expect.poll(() => page.evaluate(async () =>
      (await chrome.tabs.query({ status: 'complete' })).filter(t => t.incognito).length)).toBe(2);
    const orphan = 'tab:900000001';
    const control = 'tab:900000002';
    const marker = 'PRIVATE-TEST-' + scenario;
    const ordinary = { isIncognito: false, marker: 'ordinary' };
    const record = { isIncognito: true, marker };
    const state = () => page.evaluate(() => chrome.storage.session.get(null));
    const rows = { [a.key]: record, [b.key]: record, [orphan]: record, [control]: ordinary };
    await page.evaluate(data => chrome.storage.session.set(data), rows);
    const before = await state();
    for (const [key, row] of Object.entries(rows)) assert.deepEqual(before[key], row);
    await close(a);
    await expect.poll(async () => (await state())[a.key]).toBeUndefined();
    const partial = await state();
    assert.deepEqual(partial[b.key], record);
    assert.deepEqual(partial[orphan], record);
    assert.deepEqual(partial[control], ordinary);
    if (scenario === 'failedRemoval') {
      // Fail only this worker's last single-tab delete. Leave the final sweep untouched.
      await background.evaluate(key => {
        const area = chrome.storage.session;
        const remove = area.remove.bind(area);
        area.remove = keys => {
          if (keys !== key) return remove(keys);
          area.remove = remove;
          globalThis.privateTestFailure = true;
          return Promise.reject(new Error('Synthetic private cleanup failure'));
        };
      }, b.key);
    }
    if (scenario === 'repeatedFailures') {
      await background.evaluate(() => {
        const area = chrome.storage.session;
        const remove = area.remove.bind(area);
        globalThis.privateDeleteFailures = 0;
        area.remove = keys => {
          if (![keys].flat().some(key => key.startsWith('tab:'))) return remove(keys);
          globalThis.privateDeleteFailures++;
          return Promise.reject(new Error('Synthetic repeated delete outage'));
        };
        globalThis.restorePrivateDeletes = () => { area.remove = remove; };
      });
    }
    await close(b);
    if (scenario === 'repeatedFailures') {
      const retry = () => page.evaluate(() => chrome.alarms.create('maintenance', { when: Date.now() + 100 }));
      await expect.poll(async () => (await state()).privateCleanupPending).toBe(true);
      const panel = await context.newPage();
      await panel.goto('chrome-extension://' + id + '/src/sidepanel/sidepanel.html');
      const warning = panel.locator('#private-cleanup-status');
      await expect(warning).toContainText('Temporary records may remain');
      for (let i = 0; i < 3; i++) {
        const before = await background.evaluate(() => globalThis.privateDeleteFailures);
        await retry();
        await expect.poll(() => background.evaluate(() => globalThis.privateDeleteFailures)).toBeGreaterThan(before);
        assert.deepEqual((await state())[control], ordinary);
        assert.deepEqual((await state())[orphan], record);
        await expect(warning).toBeVisible();
      }
      await background.evaluate(() => globalThis.restorePrivateDeletes());
      await retry();
      await expect.poll(async () => (await state()).privateCleanupPending).toBeUndefined();
      await expect(warning).toBeHidden();
      await panel.close();
    }
    await expect.poll(async () => JSON.stringify(await state()).includes(marker)).toBe(false);
    if (scenario === 'failedRemoval') assert.equal(await background.evaluate(() => globalThis.privateTestFailure), true);
    assert.deepEqual((await state())[control], ordinary);
    assert.deepEqual(await snapshot(), saved);
    assert.equal(await page.evaluate(async () => (await chrome.tabs.query({})).some(t => t.incognito)), false);
    assert.equal(await page.evaluate(async () => (await chrome.permissions.getAll()).origins?.length ?? 0), 0);
    result[scenario] = true;
  }
  // Stop just this disposable extension's worker. Keep session storage alive.
  const cdp = await context.newCDPSession(page);
  let running;
  cdp.on('ServiceWorker.workerVersionUpdated', ({ versions }) => {
    running = versions.find(v => v.scriptURL === background.url() && v.runningStatus === 'running') ?? running;
  });
  await cdp.send('ServiceWorker.enable');
  await expect.poll(() => running?.versionId).toBeDefined();
  const control = { isIncognito: false, marker: 'ordinary' };
  await page.evaluate(row => chrome.storage.session.set({
    'tab:900000002': row, 'tab:900000003': { isIncognito: true, marker: 'orphan' },
    privateCleanupPending: true,
  }), control);
  const stopped = new Promise(resolve => {
    cdp.on('ServiceWorker.workerVersionUpdated', ({ versions }) => {
      if (versions.some(v => v.versionId === running.versionId && v.runningStatus === 'stopped')) resolve();
    });
  });
  await cdp.send('ServiceWorker.stopWorker', { versionId: running.versionId });
  await Promise.race([stopped, new Promise((_, reject) => {
    const timer = setTimeout(() => reject(Error('Worker did not stop')), 8000);
    timer.unref();
  })]);
  assert.equal(await page.evaluate(async () => (await chrome.storage.session.get('privateCleanupPending')).privateCleanupPending), true);
  await page.evaluate(() => chrome.runtime.sendMessage({ type: 'REQUEST_STATE' }).catch(() => undefined));
  await expect.poll(() => page.evaluate(() => chrome.storage.session.get([
    'tab:900000002', 'tab:900000003', 'privateCleanupPending',
  ]))).toEqual({ 'tab:900000002': control });
  assert.deepEqual(await snapshot(), saved);
  result.workerRestart = true;
  console.log(JSON.stringify(result));
} finally {
  await context?.close();
  if (path.dirname(profile) === root && path.basename(profile).startsWith('aculyx-offrecord-')) {
    fs.rmSync(profile, { recursive: true, force: true, maxRetries: 4 });
  }
}
