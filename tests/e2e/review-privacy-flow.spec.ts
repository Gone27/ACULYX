import { chromium, expect, test, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { ML_FEATURE_NAMES, ML_FEATURE_SCHEMA_VERSION } from '../../src/leads/ml/features';
import { REVIEW_DATA_KEY } from '../../src/shared/constants';

const dist = fileURLToPath(new URL('../../dist', import.meta.url));
const day = 86_400_000;

async function withReviewFixture(run: (page: Page) => Promise<void>) {
  const context = await chromium.launchPersistentContext('', {
    acceptDownloads: true,
    headless: false,
    args: ['--headless=new', `--disable-extensions-except=${dist}`, `--load-extension=${dist}`],
  });
  try {
    const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
    const page = await context.newPage();
    await page.goto(new URL('/src/options/options.html', worker.url()).href);
    await page.locator('button[data-section="leads"]').click();
    await page.locator('#review-data-enable').check();
    await page.locator('#review-feature-enable').check();
    await page.locator('#review-group-create').click();
    await expect(page.locator('#review-group-select')).toHaveValue(/^grp-/);

    // Seed a disposable, non-training example after opting in through the real controls.
    const row = {
      reason: 'insufficient-evidence', family: 'F2', rule: 'DEMO-001', version: '1.0', ruleset: '1.0',
      reviewedAt: Date.now() - day, projectGroupAlias: 'proj-111111111111',
      featureSnapshot: {
        schemaVersion: 3, featureSchemaVersion: ML_FEATURE_SCHEMA_VERSION, missingFeatures: [],
        features: Object.fromEntries(ML_FEATURE_NAMES.map(name => [name, name === 'confidenceScore' ? 0.4 : 0])),
      },
      snapshotContext: {
        projectGroupAlias: 'proj-111111111111', ephemeralCaseAlias: 'case-222222222222',
        ephemeralSessionAlias: 'sess-333333333333', candidateCount: 1, rankPosition: 0,
        rankerVersion: '1.0', samplingStratum: 'top-band', policyCohort: 'default-balanced',
        coarseDayBucket: new Date(Date.now() - day).toISOString().slice(0, 10),
      },
    };
    await page.evaluate(async ({ key, sample }) => {
      const state = (await chrome.storage.local.get(key))[key] as { activeGroupId: string; revision: number };
      const records = { ['a'.repeat(64)]: { ...sample, projectGroupId: state.activeGroupId } };
      await chrome.storage.local.set({ [key]: { ...state, records, revision: state.revision + 1 } });
    }, { key: REVIEW_DATA_KEY, sample: row });
    await expect(page.locator('#review-data-progress')).toContainText('1 snapshots');
    await run(page);
  } finally {
    await context.close();
  }
}

test('download matches the preview and each new preview rotates local review identifiers', async () => {
  await withReviewFixture(async page => {
    const open = page.locator('#review-data-export');
    const output = page.locator('#review-export-text');
    const preview = page.getByRole('dialog', { name: 'Local review dataset' });
    await open.click();
    await expect(preview).toBeVisible();
    const text = await output.innerText();
    expect(text).not.toMatch(/grp-|Group 01|proj-111111111111|case-222222222222|sess-333333333333|a{64}/);
    const exported = JSON.parse(text) as { rows: Array<{
      reviewedAt: number; projectGroupAlias: string; snapshotContext: {
        projectGroupAlias: string; ephemeralCaseAlias: string; ephemeralSessionAlias: string;
      };
    }> };
    expect(exported).toMatchObject({ schemaVersion: 3, rows: [{ label: 'uncertain', featureSnapshot: { schemaVersion: 3 } }] });
    const row = exported.rows[0];
    if (!row) throw new Error('Missing review');
    expect(row.reviewedAt % day).toBe(0);
    expect(row.snapshotContext.projectGroupAlias).toBe(row.projectGroupAlias);
    const downloadEvent = page.waitForEvent('download');
    await preview.getByRole('button', { name: 'Save JSON' }).click();
    const download = await downloadEvent;
    expect(download.suggestedFilename()).toBe('aculyx-local-reviews.json');
    expect(await readFile(await download.path(), 'utf8')).toBe(text);
    await expect(output).toHaveText('');
    await expect(open).toBeFocused();
    await open.press('Enter');
    await expect(preview).toBeVisible();
    for (const alias of [row.projectGroupAlias, row.snapshotContext.ephemeralSessionAlias, row.snapshotContext.ephemeralCaseAlias]) {
      await expect(output).not.toContainText(alias);
    }
    await page.keyboard.press('Escape');
    await expect(output).toHaveText('');
    await expect(open).toBeFocused();
  });
});

test('snapshot consent cancellation, revocation and re-enabling preserve labels without resurrecting vectors', async () => {
  await withReviewFixture(async page => {
    const features = page.locator('#review-feature-enable');
    const progress = page.locator('#review-data-progress');
    const storage = () => page.evaluate(async key => JSON.stringify(await chrome.storage.local.get(key)), REVIEW_DATA_KEY);
    page.once('dialog', dialog => { void dialog.dismiss(); });
    await features.click();
    await expect(features).toBeChecked();
    expect(await storage()).toContain('featureSnapshot');

    page.once('dialog', dialog => { void dialog.accept(); });
    await features.uncheck();
    await expect(progress).toContainText('1 label-only reviews');
    expect(await storage()).not.toMatch(/featureSnapshot|snapshotContext|projectGroupAlias/);
    await page.locator('#review-data-export').click();
    const output = page.locator('#review-export-text');
    await expect(output).toContainText('"schemaVersion": 2');
    await expect(output).toContainText('insufficient-evidence');
    await page.keyboard.press('Escape');
    await features.check();
    await expect(features).toBeEnabled();
    await page.reload();
    await page.locator('button[data-section="leads"]').click();
    await expect(features).toBeChecked();
    await expect(progress).toContainText('1 label-only reviews');
    await expect(progress).toContainText('0 snapshots');
    expect(await storage()).not.toMatch(/featureSnapshot|snapshotContext/);

    page.once('dialog', dialog => { void dialog.accept(); });
    await page.locator('#review-data-clear').click();
    await expect(page.locator('#review-data-status')).toHaveText('0 saved reviews');
    await expect(features).toBeChecked();
    expect(await storage()).not.toContain('insufficient-evidence');
    page.once('dialog', dialog => { void dialog.accept(); });
    await page.locator('#review-data-enable').uncheck();
    await expect(features).toBeDisabled();
    await expect.poll(storage).toBe('{}');
  });
});
