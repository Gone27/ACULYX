import path from 'node:path';
import { chromium, expect, test, type Page } from '@playwright/test';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';

const dist = path.resolve('dist');
const journeys = [
  { primary: 'activity', children: ['timeline', 'ledger'] },
  { primary: 'surface', children: ['graph', 'chains', 'recon', 'subdomains'] },
] as const;

async function expectSelection(page: Page, tabId: string, viewId: string) {
  const tab = page.locator('#' + tabId);
  await expect(tab).toBeFocused();
  await expect(tab).toHaveAttribute('aria-selected', 'true');
  await expect(tab).toHaveAttribute('aria-controls', viewId);
  await expect(page.locator('#' + viewId)).toHaveAttribute('aria-labelledby', tabId);
  await expect(page.locator('#' + viewId)).toBeVisible();
  const list = tab.locator('..');
  await expect(list).toHaveAttribute('role', 'tablist');
  await expect(list.locator('[role="tab"][aria-selected="true"]')).toHaveCount(1);
  expect(await list.getByRole('tab').evaluateAll(buttons =>
    buttons.filter(button => button instanceof HTMLElement && button.tabIndex === 0).map(button => button.id),
  )).toEqual([tabId]);
}

for (const mode of ['normal', 'hunter'] as const) {
  for (const { primary, children } of journeys) {
    test(mode + ' mode keeps keyboard focus and selection across ' + primary + ' subtabs', async () => {
      // Only the UI mode changes. No site is loaded and monitoring stays off.
      const context = await chromium.launchPersistentContext('', {
        headless: false, reducedMotion: 'reduce', viewport: { width: 360, height: 720 },
        args: ['--headless=new', '--disable-extensions-except=' + dist, '--load-extension=' + dist],
      });
      try {
        const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
        const root = 'chrome-extension://' + new URL(worker.url()).host + '/src/';
        const page = await context.newPage();
        const errors: string[] = [];
        page.on('pageerror', error => errors.push(error.message));
        await page.goto(root + 'options/options.html');
        await page.evaluate(async settings => {
          await chrome.runtime.sendMessage({ type: 'REQUEST_STATE', tabId: -1 });
          await chrome.storage.local.set({ settings });
        }, {
          ...DEFAULT_SETTINGS, monitoringMode: 'off', operatingMode: mode,
          hunterConfig: { enabled: mode === 'hunter', maxRequestsPerSecond: 1 },
        });
        await page.goto(root + 'sidepanel/sidepanel.html');
        await expect(page.locator('#tier-badge')).toHaveText(mode === 'hunter' ? 'Hunter' : 'Normal');
        await page.locator('#tab-overview').focus();
        async function enterPrimary() {
          await page.keyboard.press('End');
          await expectSelection(page, 'tab-activity', 'view-activity');
          if (primary === 'surface') {
            await page.keyboard.press('ArrowLeft');
            await expectSelection(page, 'tab-surface', 'view-surface');
          }
          await page.keyboard.press('Tab');
        }
        async function selected(child: string) {
          await expectSelection(page, primary + '-subtab-' + child, 'view-' + child);
          await expect(page.locator('#view-' + primary + ' > [role="tabpanel"]:visible')).toHaveCount(1);
        }
        await enterPrimary();
        const first = children[0];
        const last = primary === 'activity' ? 'ledger' : 'subdomains';
        await selected(first);
        await page.keyboard.press('ArrowLeft');
        await selected(last);
        await page.keyboard.press('ArrowRight');
        await selected(first);
        for (const child of children.slice(1)) {
          await page.keyboard.press('ArrowRight');
          await selected(child);
        }
        await page.keyboard.press('Home');
        await selected(first);
        await page.keyboard.press('End');
        await selected(last);
        await page.keyboard.press('Shift+Tab');
        await expectSelection(page, 'tab-' + primary, 'view-' + primary);
        await page.keyboard.press('Home');
        await expectSelection(page, 'tab-overview', 'view-overview');
        await enterPrimary();
        await selected(last);
        expect(errors).toEqual([]);
      } finally {
        await context.close();
      }
    });
  }
}
