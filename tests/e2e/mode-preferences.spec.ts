import path from 'node:path';
import { chromium, expect, test, type Page } from '@playwright/test';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';

type Mode = 'normal' | 'hunter';

async function openFindings(panel: Page, mode: Mode) {
  await panel.locator('#options-link').click();
  await expect(panel.locator('#sp-settings-mode-pill')).toHaveText(mode === 'hunter' ? 'Hunter Mode' : 'Normal Mode');
  await panel.locator('[data-sp-cat="findings"]').click();
}

async function withEditors(mode: Mode, run: (options: Page, panel: Page) => Promise<void>) {
  const dist = path.resolve('dist');
  const context = await chromium.launchPersistentContext('', {
    headless: false, reducedMotion: 'reduce',
    args: ['--headless=new', '--disable-extensions-except=' + dist, '--load-extension=' + dist],
  });
  try {
    const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
    const root = 'chrome-extension://' + new URL(worker.url()).host + '/src/';
    const options = await context.newPage();
    await options.goto(root + 'options/options.html');
    await expect(options.locator('#retain-history-days')).toHaveValue('7');
    // Keep monitoring off and the profile permission-free in either presentation mode.
    await options.evaluate(async settings => {
      await chrome.storage.local.set({ settings });
    }, {
      ...DEFAULT_SETTINGS, monitoringMode: 'off', operatingMode: mode,
      hunterConfig: { enabled: mode === 'hunter', maxRequestsPerSecond: 1 },
      severityFilter: ['high', 'pass'],
    });
    await options.reload();
    await expect(options.locator('#sev-pass')).toBeChecked();
    await expect(options.locator('#hunter-enabled-toggle')).toBeChecked({ checked: mode === 'hunter' });
    await options.locator('button[data-section="findings"]').click();
    const panel = await context.newPage();
    await panel.setViewportSize({ width: 360, height: 760 });
    await panel.goto(root + 'sidepanel/sidepanel.html');
    await openFindings(panel, mode);
    await expect(panel.locator('#sp-sev-pass')).toBeChecked();
    await run(options, panel);
    const saved: unknown = await options.evaluate(async () => (await chrome.storage.local.get('settings')).settings as unknown);
    expect(saved).toMatchObject({ monitoringMode: 'off', operatingMode: mode, hunterConfig: { enabled: mode === 'hunter' } });
  } finally {
    await context.close();
  }
}

async function levels(page: Page, side: boolean, expected: string[]) {
  const selector = side ? 'input[name="sp-severity"]:checked' : 'input[name="severity"]:checked';
  await expect.poll(() => page.locator(selector).evaluateAll(inputs => inputs.map(el => el.getAttribute('value'))))
    .toEqual(expected);
}

for (const mode of ['normal', 'hunter'] as const) {
  test(mode + ' severity settings synchronize in both directions and discard restores the last save', async () => {
    await withEditors(mode, async (options, panel) => {
      await options.locator('#sev-high').uncheck();
      await options.locator('#sev-low').check();
      await options.locator('#save-btn').click();
      await expect(options.locator('#save-status')).toContainText('Settings saved');
      await levels(panel, true, ['low', 'pass']);

      await panel.locator('#sp-sev-critical').check();
      await panel.locator('#sp-settings-discard-btn').click();
      await expect(panel.locator('#view-settings')).toBeHidden();
      await openFindings(panel, mode);
      await levels(panel, true, ['low', 'pass']);
      await panel.locator('#sp-sev-pass').uncheck();
      await panel.locator('#sp-sev-info').check();
      await panel.locator('#sp-settings-save-btn').click();
      await expect(panel.locator('#view-settings')).toBeHidden();
      await levels(options, false, ['low', 'info']);
      await options.locator('#sev-low').uncheck();
      await options.locator('#btn-discard').click();
      await levels(options, false, ['low', 'info']);
      await options.reload();
      await levels(options, false, ['low', 'info']);
    });
  });

  for (const side of [false, true]) {
    test(mode + (side ? ' side panel' : ' options') + ' rejects an empty severity selection without changing stored preferences', async () => {
      await withEditors(mode, async (options, panel) => {
        const editor = side ? panel : options;
        const prefix = side ? '#sp-' : '#';
        await editor.locator(prefix + 'sev-high').uncheck();
        await editor.locator(prefix + 'sev-pass').uncheck();
        await editor.locator(side ? '#sp-settings-save-btn' : '#save-btn').click();
        await expect(editor.locator(side ? '#sp-settings-status' : '#save-status')).toContainText(/at least one severity/i);
        await expect(editor.locator(side ? 'input[name="sp-severity"]:focus' : 'input[name="severity"]:focus')).toHaveCount(1);
        const saved: unknown = await options.evaluate(async () => (await chrome.storage.local.get('settings')).settings as unknown);
        expect(saved).toMatchObject({ severityFilter: ['high', 'pass'] });
        await levels(side ? options : panel, !side, ['high', 'pass']);
      });
    });
  }
}
