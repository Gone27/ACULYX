import { chromium, expect, test } from '@playwright/test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

test('Overview explains review status, refresh failures and mode safety at narrow widths', async ({}, testInfo) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-dashboard-'));
  const host = 'long-hostname-for-the-overview-panel-and-zoom.example.test';
  fs.cpSync(path.resolve('dist'), dir, { recursive: true });
  const manifestFile = path.join(dir, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8')) as { host_permissions?: string[] };
  manifest.host_permissions = ['https://' + host + '/*'];
  fs.writeFileSync(manifestFile, JSON.stringify(manifest));
  const context = await chromium.launchPersistentContext('', {
    headless: false, args: ['--headless=new', '--disable-extensions-except=' + dir, '--load-extension=' + dir],
    reducedMotion: 'reduce', hasTouch: true, viewport: { width: 320, height: 760 },
  });
  try {
    const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
    const root = 'chrome-extension://' + worker.url().split('/')[2];
    const panel = await context.newPage();
    const errors: string[] = [];
    panel.on('pageerror', err => errors.push(err.message));
    await panel.addInitScript((hostname) => {
      const origin = 'https://' + hostname;
      const tabId = 17;
      Object.assign(chrome.tabs, { query: () => Promise.resolve([{ id: tabId, url: origin + '/' }]) });
      const send = chrome.runtime.sendMessage.bind(chrome.runtime);
      Object.assign(chrome.runtime, {
        sendMessage: (msg: { type: string }, cb: (reply: unknown) => void) => {
          if (msg.type === 'GET_LEADS_STATE') return cb({ type: 'LEAD_STATE_UPDATE', leads: [], origin, tabId });
          if (msg.type !== 'REQUEST_STATE') return send(msg, cb);
          const state = {
            tabId, origin, url: origin + '/', grade: 'A', score: 95, updatedAt: Date.now() - 60000,
            findings: [], cookies: [], hops: [{ status: 200, url: origin + '/' }], scoreBreakdown: [],
            coverage: { hopsExpected: 1, hopsCaptured: 1, hasCache: false, hasServiceWorker: false, blindSpots: [] },
          };
          const mode = sessionStorage.getItem('fixture');
          if (mode === 'other-page') state.url = origin + '/previous';
          if (mode === 'failed') return cb(undefined);
          if (mode === 'partial') state.coverage.hopsExpected = 2;
          return cb({ type: 'STATE_RESPONSE', state });
        },
      });
    }, host);
    await panel.goto(root + '/src/sidepanel/sidepanel.html');
    const overview = panel.locator('#view-overview');
    const action = overview.locator('#overview-action-text');
    await expect(action).toContainText('No matching issues');
    await expect(overview.getByRole('heading', { name: host })).toBeVisible();
    await expect(overview.getByText('Monitoring this site')).toBeVisible();
    await expect(overview.getByText('Passive analysis')).toBeVisible();
    const guide = overview.locator('#start-here');
    const beforeAccess = await panel.evaluate(() => chrome.permissions.getAll());
    await guide.locator('summary').focus();
    await panel.keyboard.press('Enter');
    await expect(guide).toContainText('180 days');
    for (const [id, section] of [['start-monitoring-settings', 'monitoring'], ['start-history-settings', 'history']] as const) {
      const opener = guide.locator('#' + id);
      await opener.focus();
      await panel.keyboard.press('Enter');
      const category = panel.locator('[data-sp-cat="' + section + '"]');
      await expect(category).toHaveAttribute('aria-selected', 'true');
      await panel.keyboard.press('Tab');
      await expect(category).toBeFocused();
      await panel.keyboard.press('Tab');
      await expect(panel.locator('#sp-sec-' + section + ' > summary')).toBeFocused();
      await panel.keyboard.press('Shift+Tab');
      await expect(category).toBeFocused();
      await panel.keyboard.press('Escape');
      await expect(opener).toBeFocused();
    }
    await guide.locator('summary').click();
    expect(await panel.evaluate(() => chrome.permissions.getAll())).toEqual(beforeAccess);
    await expect(overview.locator('.dashboard-actions button:visible')).toHaveCount(1);
    await expect(overview.locator('#overview-grade-badge')).toHaveCSS('animation-name', 'none');
    const updated = overview.locator('time');
    const before = await updated.getAttribute('datetime');
    await panel.evaluate(() => document.documentElement.dataset.theme = 'dark');
    await panel.screenshot({ path: testInfo.outputPath('overview.png') });

    const gradeHelp = overview.getByRole('button', { name: 'Explain site grade' });
    await gradeHelp.focus();
    await panel.keyboard.press('Enter');
    await expect(overview.getByText(/Even a high grade/)).toBeVisible();
    await panel.keyboard.press('Escape');
    await expect(gradeHelp).toBeFocused();
    await overview.getByRole('button', { name: 'View coverage' }).click();
    await overview.getByRole('button', { name: 'Explain service worker' }).tap();
    await expect(overview.getByText(/A service worker is/)).toBeVisible();
    await panel.keyboard.press('Escape');
    await panel.getByRole('button', { name: 'Refresh site data' }).focus();
    await panel.evaluate(() => sessionStorage.setItem('fixture', 'failed'));
    await panel.keyboard.press('Enter');
    await expect(action).toContainText('could not refresh');
    await expect(overview).not.toContainText('No matching issues');
    const details = overview.locator('#support-details');
    await details.locator('summary').click();
    const codes = overview.locator('#local-diagnostics');
    await expect(codes).toContainText('missing_response');
    const reason = overview.locator('#overview-action-why');
    await expect(reason).toHaveRole('status');
    await expect(reason).toContainText('did not return a reply');
    await expect(overview.locator('#overview-action-card [role="status"]:visible')).toHaveCount(1);
    const download = panel.waitForEvent('download');
    await details.getByRole('button', { name: 'Save codes as JSON' }).click();
    const file = await download;
    expect(file.suggestedFilename()).toBe('aculyx-status.json');
    const output = fs.readFileSync(await file.path(), 'utf8');
    expect(JSON.parse(output)).toEqual({ version: 1, refresh: 'missing_response', session: null });
    expect(output).not.toContain(host);
    await expect(updated).toHaveAttribute('datetime', before ?? '');
    await panel.evaluate(() => sessionStorage.setItem('fixture', 'other-page'));
    await overview.getByRole('button', { name: 'Retry' }).click();
    await expect(action).toContainText('could not refresh');
    await expect(overview.locator('#overview-score-val')).toHaveText('Unavailable');
    await expect(codes).toContainText('stale_state');
    await panel.evaluate(() => sessionStorage.setItem('fixture', 'partial'));
    await overview.getByRole('button', { name: 'Retry' }).click();
    await expect(action).toContainText('Only part');
    await expect(details).toBeHidden();
    await expect(panel.locator('#refresh-btn')).toBeFocused();
    await expect(overview).toContainText('1 of 2 navigation steps');
    await expect(updated).not.toHaveAttribute('datetime', before ?? '');
    await panel.getByRole('button', { name: 'Zoom in' }).click();
    await panel.evaluate(() => document.documentElement.dataset.theme = 'light');
    await panel.screenshot({ path: testInfo.outputPath('zoom-light.png') });
    expect(await overview.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
    await overview.getByRole('button', { name: 'Mode settings' }).click();
    await panel.locator('#sp-settings-switch-mode-btn').click();
    await expect(panel.locator('#hunter-activate-confirm-btn')).toBeEnabled();
    await expect(panel.locator('#hunter-activate-patterns')).toContainText(host);
    await expect(panel.locator('#hunter-activate-broad-box')).toBeHidden();
    await expect(panel.locator('#hunter-activate-scope-desc')).toContainText('scope profile');
    await panel.locator('#hunter-activate-cancel-btn').click();
    await panel.locator('#settings-close-btn').click();
    await expect(overview).toBeVisible();

    // An existing panel consumes the popup's intent in the same window.
    const popup = await context.newPage();
    await popup.addInitScript(() => {
      Object.assign(chrome.sidePanel, { open: () => Promise.resolve() });
    });
    await popup.goto(root + '/src/popup/popup.html');
    const pages = context.pages().length;
    await popup.getByRole('link', { name: 'Open panel settings' }).click();
    await expect(panel.locator('#view-settings')).toBeVisible();
    expect(context.pages().length).toBeLessThanOrEqual(pages);
    // A browser without a usable side panel displays the same settings inside the popup.
    const fallback = await context.newPage();
    await fallback.addInitScript(() => {
      Object.assign(chrome.sidePanel, { open: () => Promise.reject(new Error('Unavailable')) });
    });
    await fallback.goto(root + '/src/popup/popup.html');
    await fallback.getByRole('link', { name: 'Open panel settings' }).click();
    await expect(fallback.locator('#view-settings')).toBeVisible();
    await expect(fallback).toHaveURL(/sidepanel\.html\?settings=1/);
    expect(errors).toEqual([]);
  } finally {
    await context.close();
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 4 });
  }
});

test('Private tabs suppress site and support state, and shortcut failures stay separate', async () => {
  const dir = path.resolve('dist');
  const context = await chromium.launchPersistentContext('', {
    headless: false, args: ['--headless=new', '--disable-extensions-except=' + dir, '--load-extension=' + dir],
    viewport: { width: 300, height: 620 }, reducedMotion: 'reduce',
  });
  try {
    const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
    const root = 'chrome-extension://' + new URL(worker.url()).host;
    const panel = await context.newPage();
    const errors: string[] = [];
    panel.on('pageerror', error => errors.push(error.name));
    await panel.addInitScript(() => {
      const privateTab = { id: 11, incognito: true, url: 'https://private-canary.invalid/' };
      const regular = { id: 12, incognito: false, url: 'https://local.invalid/' };
      const tab = () => sessionStorage.getItem('private') === 'yes' ? privateTab : regular;
      const fail = () => Promise.reject(new Error('PRIVATE-CANARY'));
      Object.assign(chrome.tabs, {
        query: () => Promise.resolve([tab()]),
        get: (_id: number, cb: (item: typeof regular) => void) => cb(tab()),
        onActivated: { addListener: (listener: (info: { tabId: number }) => void) => {
          window.addEventListener('private-switch', () => listener({ tabId: privateTab.id }));
        } },
      });
      Object.assign(chrome.permissions, { getAll: fail });
      const read = chrome.storage.session.get.bind(chrome.storage.session);
      Object.assign(chrome.storage.session, {
        get: (key: string) => typeof key === 'string' && key.startsWith('aculyx.openSettings.')
          ? (sessionStorage.getItem('remove-case') === 'true' ? Promise.resolve({ [key]: 1 }) : fail())
          : read(key),
        remove: fail,
      });
      const send = chrome.runtime.sendMessage.bind(chrome.runtime);
      Object.assign(chrome.runtime, {
        sendMessage: (msg: { type: string }, cb: (reply: unknown) => void) => {
          if (sessionStorage.getItem('private') === 'yes' &&
              ['REQUEST_STATE', 'GET_LEADS_STATE', 'REQUEST_GRAPH', 'RECON_GET'].includes(msg.type)) {
            sessionStorage.setItem('private-request', 'yes');
          }
          return send(msg, cb);
        },
      });
    });
    await panel.goto(root + '/src/sidepanel/sidepanel.html');
    const codes = panel.locator('#local-diagnostics');
    for (const action of ['read', 'remove']) {
      if (action === 'remove') {
        await panel.evaluate(() => sessionStorage.setItem('remove-case', 'true'));
        await panel.reload();
      }
      await expect(panel.locator('#settings-shortcut-notice')).toBeVisible();
      await expect(codes).toContainText('permission_error');
      await expect(codes).toContainText('"session": null');
      await expect(panel.locator('body')).not.toContainText('PRIVATE-CANARY');
    }
    await panel.locator('#support-details summary').click();
    await panel.locator('#save-diagnostics').focus();
    await panel.evaluate(() => {
      sessionStorage.setItem('private', 'yes');
      window.dispatchEvent(new Event('private-switch'));
    });
    await expect(panel.locator('#view-overview')).toHaveAttribute('data-state', 'unsupported');
    await expect(panel.locator('#support-details')).toBeHidden();
    await expect(codes).toHaveText('');
    await expect(panel.locator('#refresh-btn')).toBeFocused();
    await expect(panel.locator('body')).not.toContainText('private-canary.invalid');
    await panel.locator('#refresh-btn').click();
    await panel.locator('#tab-overview').focus();
    for (const [key, target] of [['ArrowLeft', 'activity'], ['ArrowRight', 'overview'], ['End', 'activity'], ['Home', 'overview']] as const) {
      await panel.keyboard.press(key);
      await expect(panel.locator('#tab-' + target)).toBeFocused();
      await expect(panel.locator('#tab-' + target)).toHaveAttribute('aria-selected', 'true');
    }
    // A second key can arrive before deferred focus. Do not lose the key or
    // move focus back after the user has left the tab bar.
    await panel.evaluate(() => {
      const tab = document.querySelector<HTMLButtonElement>('#tab-overview');
      for (let n = 0; n < 2; n++) tab?.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight' }));
    });
    await expect(panel.locator('#tab-surface')).toBeFocused();
    await panel.evaluate(() => {
      document.activeElement?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Home' }));
      document.querySelector<HTMLButtonElement>('#refresh-btn')?.focus();
    });
    await panel.waitForTimeout(100);
    await expect(panel.locator('#refresh-btn')).toBeFocused();
    const writes = await panel.evaluate(() => {
      let count = 0;
      const create = URL.createObjectURL.bind(URL);
      try {
        URL.createObjectURL = () => { count++; return 'blob:blocked'; };
        for (const id of ['export-leads-json-btn', 'download-path-wordlist-btn', 'download-param-wordlist-btn']) {
          const button = document.getElementById(id);
          if (!button) throw Error('Missing export control');
          button.click();
        }
      } finally { URL.createObjectURL = create; }
      return count;
    });
    expect(writes).toBe(0);
    expect(await panel.evaluate(() => sessionStorage.getItem('private-request'))).toBeNull();
    expect(errors).toEqual([]);
  } finally {
    await context.close();
  }
});
