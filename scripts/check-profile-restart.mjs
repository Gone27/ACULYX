// Exercise settings, session lifetime and voluntary review deletion across real browser restarts.
import { chromium, expect } from '@playwright/test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const root = fs.realpathSync(os.tmpdir());
const profile = fs.mkdtempSync(path.join(root, 'aculyx-restart-'));
const extension = path.resolve('dist');
const marker = 'aculyxTestTemporaryOnly';
let url;
try {
  for (const phase of ['save', 'reopen', 'verify-deletion']) {
    const context = await chromium.launchPersistentContext(profile, {
      ...(process.argv[2] ? { executablePath: process.argv[2] } : {}),
      headless: false,
      args: ['--headless=new', '--disable-background-networking', '--no-first-run',
        '--disable-extensions-except=' + extension, '--load-extension=' + extension],
    });
    try {
      if (!url) {
        const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker', { timeout: 15000 });
        url = 'chrome-extension://' + new URL(worker.url()).host + '/src/options/options.html';
      }
      const page = await context.newPage();
      page.setDefaultTimeout(10000);
      let errors = 0;
      page.on('pageerror', () => { errors++; });
      await page.goto(url);
      const control = id => page.locator('#' + id);
      const open = name => page.locator('button[data-section="' + name + '"]').click();
      const save = async () => {
        await control('save-btn').click();
        await expect(control('save-status')).toContainText(/saved/i);
      };
      await open('monitoring');
      if (phase === 'save') {
        await control('mode-off').check();
        await save();
      }
      await expect(control('mode-off')).toBeChecked();
      await open('history');
      if (phase === 'save') {
        await control('retain-history-days').fill('13');
        await save();
      }
      await expect(control('retain-history-days')).toHaveValue('13');
      await open('leads');
      const enable = control('review-data-enable');
      const groups = control('review-group-select');
      if (phase === 'save') {
        await enable.check();
        await control('review-group-create').click();
        await expect(groups).toContainText('Group 01');
        await control('review-study-start').click();
        await control('review-study-begin').click();
        const cards = control('review-study-tasks').locator('fieldset');
        await expect(cards).toHaveCount(4);
        for (let i = 0; i < 4; i++) {
          const card = cards.nth(i);
          await card.getByRole('radio').first().check();
          await card.getByRole('button', { name: 'Save task' }).click();
          await expect(control('review-study-counters')).toContainText((i + 1) + '/4 answered');
        }
        await control('review-study-finish').click();
        await expect(control('review-study-state')).toContainText('finished');
        await page.evaluate(key => chrome.storage.session.set({ [key]: true }), marker);
      }
      await expect(enable).toBeChecked();
      await expect(control('review-feature-enable')).not.toBeChecked();
      if (phase !== 'save') await expect(control('review-study-state')).toContainText('idle');
      const deleted = phase === 'verify-deletion';
      await expect(groups.locator('option')).toHaveCount(deleted ? 1 : 2);
      const temporary = await page.evaluate(async key => (await chrome.storage.session.get(key))[key], marker);
      assert.equal(temporary, phase === 'save' ? true : undefined);
      await control('review-data-export').click();
      await expect(control('review-data-preview')).toBeVisible();
      const sessions = await control('review-export-text').evaluate(el => JSON.parse(el.textContent).studySessions.length);
      assert.equal(sessions, deleted ? 0 : 1);
      await page.keyboard.press('Escape');
      if (phase === 'reopen') {
        page.once('dialog', dialog => void dialog.accept());
        await control('review-group-delete').click();
        await expect(groups).not.toContainText('Group 01');
      }
      assert.equal(await page.evaluate(async () => (await chrome.permissions.getAll()).origins?.length ?? 0), 0);
      assert.equal(errors, 0);
      console.log(phase, 'passed');
    } finally {
      await context.close();
    }
  }
} finally {
  if (path.dirname(profile) === root && path.basename(profile).startsWith('aculyx-restart-')) {
    fs.rmSync(profile, { recursive: true, force: true });
  }
}
