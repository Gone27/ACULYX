import path from 'node:path';
import { chromium, expect, test as base, type Page } from '@playwright/test';

for (const mode of ['normal', 'hunter'] as const) {
  const test = base.extend<{ panel: Page }>({
    panel: async ({}, use) => {
      const dist = path.resolve('dist');
      const browser = await chromium.launchPersistentContext('', {
        headless: false, reducedMotion: 'reduce', viewport: { width: 350, height: 710 },
        args: ['--headless=new', '--disable-extensions-except=' + dist, '--load-extension=' + dist],
      });
      try {
        const worker = browser.serviceWorkers()[0] ?? await browser.waitForEvent('serviceworker');
        const root = 'chrome-extension://' + new URL(worker.url()).host;
        const page = await browser.newPage();
        const errors: string[] = [];
        page.on('pageerror', e => errors.push(e.message));
        await page.goto(root + '/src/options/options.html');
        await page.evaluate(async selected => {
          await chrome.runtime.sendMessage({ type: 'REQUEST_STATE', tabId: -1 });
          const stored = (await chrome.storage.local.get('settings')).settings as Record<string, unknown>;
          await chrome.storage.local.set({ settings: {
            ...stored, schemaVersion: 2, operatingMode: selected, monitoringMode: 'per-site',
            hunterConfig: { enabled: selected === 'hunter', maxRequestsPerSecond: 1 },
          } });
        }, mode);
        await page.goto(root + '/src/sidepanel/sidepanel.html');
        await expect(page.locator('#tier-badge')).toHaveText(mode === 'hunter' ? 'Hunter' : 'Normal');
        await use(page);
        expect(errors).toEqual([]);
      } finally {
        await browser.close();
      }
    },
  });

  test(mode + ' palette filters, announces selection, wraps arrows and opens the chosen page', async ({ panel }) => {
    const input = panel.locator('#cmd-palette-input');
    const palette = panel.locator('#command-palette-dialog');
    const active = palette.locator('[role="option"][aria-selected="true"]');
    const launcher = panel.locator('#palette-open-btn');
    await launcher.press('Enter');
    await expect(input).toBeFocused();
    await input.fill('no such command');
    await input.press('Enter');
    await expect(palette).toBeVisible();
    await expect(palette.getByRole('status')).toContainText(/no matching/i);
    await expect(input).not.toHaveAttribute('aria-activedescendant', /.+/);
    await input.fill('  switch TO  ');
    await expect(active).toContainText('Overview');
    await input.press('ArrowDown');
    await expect(active).toContainText('Findings');
    await expect(input).toBeFocused();
    await expect(input).toHaveAttribute('aria-activedescendant', await active.getAttribute('id') ?? 'missing-id');
    await input.press('ArrowUp');
    await input.press('ArrowUp');
    await expect(active).toContainText('Coverage Ledger');
    await input.press('Enter');
    await expect(palette).toBeHidden();
    await expect(panel.locator('#tab-activity')).toHaveAttribute('aria-selected', 'true');
    await expect(panel.locator('#view-ledger')).toBeVisible();
    await launcher.press('Control+k');
    await input.fill('command that should disappear');
    await input.press('Escape');
    await expect(launcher).toBeFocused();
    await expect(input).toHaveValue('');
  });

  test(mode + ' palette navigation respects stay, discard and save on a pending settings edit', async ({ panel }) => {
    const field = panel.locator('#sp-retain-history-days');
    const open = async () => {
      await panel.locator('#options-link').click();
      await panel.locator('[data-sp-cat="history"]').click();
    };
    const leave = async () => {
      await field.press('Control+k');
      const search = panel.locator('#cmd-palette-input');
      await search.fill('Discovery Timeline');
      await search.press('Enter');
      await expect(panel.locator('#confirm-modal-dialog')).toBeVisible();
    };
    await open();
    await field.fill('41');
    await leave();
    await panel.locator('#confirm-modal-cancel-btn').click();
    await expect(field).toHaveValue('41');
    await expect(field).toBeFocused();
    await leave();
    await panel.locator('#confirm-modal-confirm-btn').click();
    await expect(panel.locator('#view-timeline')).toBeVisible();
    await open();
    await expect(field).toHaveValue('7');
    await field.fill('12');
    await leave();
    await panel.locator('#confirm-modal-save-btn').click();
    await expect(panel.locator('#view-timeline')).toBeVisible();
    await panel.reload();
    await open();
    await expect(field).toHaveValue('12');
  });

  const openPopup = async (panel: Page) => {
    // Synthetic browser events only. No permission is granted and no site is visited.
    await panel.addInitScript(() => {
      const tab = { id: 15, url: 'https://demo.invalid/', windowId: 1 };
      const state = { tabId: tab.id, url: tab.url, origin: 'https://demo.invalid', grade: '?',
        hops: [], cookies: [], findings: [], coverage: { hopsCaptured: 0, hopsExpected: 1, blindSpots: ['DEMO_QA'] } };
      const leads = [{ title: 'DEMO_QA retained row', evidence: { location: '' } }];
      Object.assign(chrome.tabs, { query: () => Promise.resolve([tab]) });
      let pending = false;
      window.addEventListener('defer-read', () => { pending = true; });
      Object.assign(chrome.permissions.onRemoved, {
        addListener: (fn: (removed: chrome.permissions.Permissions) => void) =>
          window.addEventListener('revoke', () => fn({ origins: ['https://demo.invalid/*'] })),
      });
      Object.assign(chrome.permissions, {
        contains: (_p: unknown, done: (ok: boolean) => void) => done(true),
        remove: (_p: unknown, done: (ok: boolean) => void) => done(true),
      });
      Object.assign(chrome.runtime, {
        connect: () => ({
          onMessage: { addListener: (fn: (msg: unknown) => void) => window.addEventListener('late-reply', () => {
            fn({ type: 'STATE_RESPONSE', state });
            fn({ type: 'LEAD_STATE_UPDATE', tabId: tab.id, leads });
          }) },
          onDisconnect: { addListener: () => undefined }, postMessage: () => undefined, disconnect: () => undefined,
        }),
        sendMessage: (request: { type: string }, respond?: (data: unknown) => void) => {
          if (request.type === 'REQUEST_STATE') respond?.({ type: 'STATE_RESPONSE', state });
          else if (request.type === 'GET_LEADS_STATE') {
            const send = () => respond?.({ type: 'LEAD_STATE_UPDATE', leads });
            if (pending) {
              document.body.dataset.pending = 'true';
              window.addEventListener('late-reply', send, { once: true });
            } else send();
          }
          else respond?.({ success: true });
        },
      });
    });
    await panel.goto(new URL('../popup/popup.html', panel.url()).href);
    await expect(panel.locator('#leads-card-list')).toContainText('DEMO_QA');
    await expect(panel.locator('#coverage-bar')).toContainText('DEMO_QA');
  };

  const checkLocked = async (panel: Page) => {
    await panel.evaluate(() => window.dispatchEvent(new Event('late-reply')));
    await expect(panel.locator('body')).toHaveAttribute('data-state', 'not-monitored');
    await expect(panel.locator('#grade-badge')).toHaveAttribute('data-state', 'locked');
    await expect(panel.locator('body')).not.toContainText('DEMO_QA');
    await expect(panel.locator('#leads-count-badge')).toHaveText('0 leads');
  };

  test(mode + ' popup retires cached content and ignores late replies after monitoring stops', async ({ panel }) => {
    await openPopup(panel);
    await panel.locator('#stop-monitoring-btn').click();
    await expect(panel.locator('#monitor-btn')).toBeVisible();
    await checkLocked(panel);
  });

  test(mode + ' popup forgets the snapshot when browser site permission is revoked', async ({ panel }) => {
    await openPopup(panel);
    await panel.evaluate(() => window.dispatchEvent(new Event('revoke')));
    await expect(panel.locator('#monitor-btn')).toBeVisible();
    await checkLocked(panel);
  });

  test(mode + ' popup drops an outstanding read when monitoring is switched off in settings', async ({ panel }) => {
    await openPopup(panel);
    await panel.evaluate(() => window.dispatchEvent(new Event('defer-read')));
    await panel.locator('#tab-btn-leads').click();
    await expect(panel.locator('body')).toHaveAttribute('data-pending', 'true');
    await panel.evaluate(async () => {
      const settings = (await chrome.storage.local.get('settings')).settings as Record<string, unknown>;
      await chrome.storage.local.set({ settings: { ...settings, monitoringMode: 'off' } });
    });
    await expect(panel.locator('body')).toHaveAttribute('data-state', 'not-monitored');
    await checkLocked(panel);
    await panel.locator('#tab-btn-hygiene').click();
    await expect(panel.locator('#monitor-btn')).toBeHidden();
    await expect(panel.locator('#state-message-text')).toContainText('turned off');
  });
}
