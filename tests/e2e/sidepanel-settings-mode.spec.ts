import { test, expect, chromium } from '@playwright/test';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, '../../dist');

test.describe('Unified Sidepanel Settings, Beginner Glossary & Normal/Hunter Mode', () => {
  test('keeps review opt-ins synchronized and invalidates a stale preview across settings pages', async () => {
    const context = await chromium.launchPersistentContext('', {
      headless: false,
      args: ['--headless=new', `--disable-extensions-except=${distDir}`, `--load-extension=${distDir}`],
    });
    try {
      const sw = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
      const base = 'chrome-extension://' + sw.url().split('/')[2] + '/src/';
      const panel = await context.newPage();
      await panel.goto(base + 'sidepanel/sidepanel.html');
      await panel.locator('#options-link').click();
      await panel.locator('[data-sp-cat="leads"]').click();
      const features = panel.locator('#sp-review-feature-enable');
      await expect(features).toBeDisabled();
      await panel.locator('#sp-review-data-enable').check();
      await expect(features).toBeEnabled();
      await features.check();
      await expect(features).toBeChecked();
      const options = await context.newPage();
      await options.goto(base + 'options/options.html');
      await options.locator('button[data-section="leads"]').click();
      await expect(options.locator('#review-feature-enable')).toBeChecked();
      await panel.locator('#sp-review-data-export').click();
      await expect(panel.locator('#sp-review-export-text')).toContainText('"schemaVersion": 3');
      options.once('dialog', dialog => { void dialog.accept(); });
      await options.locator('#review-feature-enable').uncheck();
      await expect(panel.locator('#sp-review-data-preview')).toBeHidden();
      await expect(panel.locator('#sp-review-export-text')).toHaveText('');
      await expect(features).not.toBeChecked();
      await expect(panel.locator('#sp-review-data-enable')).toBeChecked();

      // Creating or changing a Project Group in Options synchronizes to sidepanel and closes any open preview
      await panel.locator('#sp-review-data-export').click();
      await expect(panel.locator('#sp-review-data-preview')).toBeVisible();
      await options.locator('#review-group-create').click();
      await expect(panel.locator('#sp-review-data-preview')).toBeHidden();
      await expect(panel.locator('#sp-review-group-select')).toContainText('Group 01');
      await expect(options.locator('#review-group-select')).toContainText('Group 01');

      // Blinded study session lifecycle via shared Options study UI (prewritten neutral tasks, hidden condition until finish+reveal)
      await options.locator('#review-study-start').click();
      await expect(options.locator('#review-study-state')).toContainText('prepared');
      await options.locator('#review-study-begin').click();
      await expect(options.locator('#review-study-state')).toContainText('running');
      const taskCards = options.locator('#review-study-tasks .review-study-task-card');
      await expect(taskCards).toHaveCount(4);
      for (let i = 0; i < 4; i++) {
        const card = taskCards.nth(i);
        await card.locator('input[type="radio"]').first().check();
        await card.getByRole('button', { name: 'Save task' }).click();
      }
      await expect(options.locator('#review-study-counters')).toContainText('4/4 answered');
      await options.locator('#review-study-finish').click();
      await expect(options.locator('#review-study-state')).toContainText('finished');
      await expect(options.locator('#review-study-tasks')).toContainText('Condition remains hidden');
      await options.locator('#review-study-reveal').click();
      await expect(options.locator('#review-study-tasks')).toContainText(/Assigned condition: (A|B)/);

      options.once('dialog', dialog => { void dialog.accept(); });
      await options.locator('#review-group-delete').click();
      await expect(options.locator('#review-group-select')).not.toContainText('Group 01');

      options.once('dialog', dialog => { void dialog.accept(); });
      await options.locator('#review-data-enable').uncheck();
      await expect(features).toBeDisabled();
      await expect(panel.locator('#sp-review-data-enable')).not.toBeChecked();
    } finally {
      await context.close();
    }
  });

  test('opens full settings in-panel without a browser tab, displays glossary popovers on click/keyboard, and gates Hunter transition', async () => {
    const extDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-e2e-settings-mode-'));
    fs.cpSync(distDir, extDir, { recursive: true });

    let context;
    try {
      context = await chromium.launchPersistentContext('', {
        headless: false,
        args: ['--headless=new', `--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`],
      });

      let [sw] = context.serviceWorkers();
      if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 15_000 });
      const extensionId = sw.url().split('/')[2];
      expect(extensionId).toBeDefined();

      const sidepanelPage = await context.newPage();
      await sidepanelPage.setViewportSize({ width: 340, height: 700 });
      await sidepanelPage.goto(`chrome-extension://${extensionId}/src/sidepanel/sidepanel.html`);

      // 1. Fresh install starts in Normal mode
      const tierBadge = sidepanelPage.locator('#tier-badge');
      await expect(tierBadge).toHaveText('Normal');
      await expect(sidepanelPage.locator('#sp-overview-mode-val')).toHaveText('Normal');

      // 2. Opening full settings stays strictly inside the sidepanel (no extra tab opened)
      const pagesBefore = context.pages().length;
      await sidepanelPage.locator('#options-link').click();
      await expect(sidepanelPage.locator('#view-settings')).toBeVisible();
      expect(context.pages().length).toBe(pagesBefore);

      // Verify all 10 category tabs exist and clicking Jump to Scope stays in-panel
      await expect(sidepanelPage.locator('.sp-cat-btn')).toHaveCount(10);
      await sidepanelPage.locator('#sp-open-full-options-btn').click();
      expect(context.pages().length).toBe(pagesBefore);
      await expect(sidepanelPage.locator('#sp-sec-scope')).toBeVisible();

      // Verify all options sections are rendered inside #view-settings
      for (const secId of [
        '#sp-sec-mode',
        '#sp-sec-monitoring',
        '#sp-sec-findings',
        '#sp-sec-cookies',
        '#sp-sec-history',
        '#sp-sec-scope',
        '#sp-sec-leads',
        '#sp-sec-appearance',
        '#sp-sec-advanced',
        '#sp-sec-about',
      ]) {
        await expect(sidepanelPage.locator(secId)).toBeAttached();
      }

      // 3. Beginner Glossary (i) button: click + keyboard Escape + narrow viewport bounds
      const scopeInfoBtn = sidepanelPage.locator('#sp-sec-scope .glossary-info-btn').first();
      await expect(scopeInfoBtn).toBeVisible();
      await expect(scopeInfoBtn).toHaveAttribute('aria-expanded', 'false');
      await scopeInfoBtn.click();
      await expect(scopeInfoBtn).toHaveAttribute('aria-expanded', 'true');

      const popover = sidepanelPage.locator('.glossary-popover');
      await expect(popover).toBeVisible();
      await expect(popover).toContainText(/scope profile/i);

      const bounds = await popover.evaluate((el) => {
        const rect = el.getBoundingClientRect();
        return { left: rect.left, right: rect.right, width: rect.width, vw: window.innerWidth };
      });
      expect(bounds.left).toBeGreaterThanOrEqual(0);
      expect(bounds.right).toBeLessThanOrEqual(bounds.vw + 1);

      // Pressing Escape closes ONLY the popover and restores focus, keeping #view-settings open
      await sidepanelPage.keyboard.press('Escape');
      await expect(popover).toBeHidden();
      await expect(sidepanelPage.locator('#view-settings')).toBeVisible();
      const focusedAfterEsc = await sidepanelPage.evaluate(
        () => document.activeElement?.getAttribute('data-glossary-term') ?? '',
      );
      expect(focusedAfterEsc).toBe('scope-profile');

      // Keyboard Enter opens popover again
      await sidepanelPage.keyboard.press('Enter');
      await expect(popover).toBeVisible();
      await sidepanelPage.keyboard.press('Escape');
      await expect(popover).toBeHidden();

      // 4. Add Scope Profile & Cookie Rules + 3-way Save/Discard/Stay prompt
      await sidepanelPage.locator('#sp-btn-add-scope-profile').click();
      await sidepanelPage.locator('#sp-always-sensitive').fill('custom_session_token');
      await sidepanelPage.locator('#settings-close-btn').click();

      const confirmDialog = sidepanelPage.locator('#confirm-modal-dialog');
      await expect(confirmDialog).toBeVisible();
      await expect(sidepanelPage.locator('#confirm-modal-save-btn')).toBeVisible();
      await sidepanelPage.locator('#confirm-modal-save-btn').click();
      await expect(confirmDialog).toBeHidden();
      await expect(sidepanelPage.locator('#view-settings')).toBeHidden();

      // Reopen and verify saved values persisted
      await sidepanelPage.locator('#options-link').click();
      await expect(sidepanelPage.locator('#view-settings')).toBeVisible();
      await expect(sidepanelPage.locator('#sp-always-sensitive')).toHaveValue('custom_session_token');

      // 4b. Verify popup one-shot settings intent consumes once and does not recur on later sidepanel opens
      await sidepanelPage.locator('#settings-close-btn').click();
      await expect(sidepanelPage.locator('#view-settings')).toBeHidden();

      const intentKey = await sidepanelPage.evaluate(async () => {
        const win = await chrome.windows.getCurrent();
        const key = 'aculyx.openSettings.' + win.id;
        await chrome.storage.session.set({ [key]: Date.now() });
        return key;
      });

      // Existing sidepanel consumes the one-shot intent, opens Settings, and clears session key
      await expect(sidepanelPage.locator('#view-settings')).toBeVisible();
      await expect
        .poll(async () => sidepanelPage.evaluate((k) => chrome.storage.session.get(k).then((r) => r[k] === undefined), intentKey))
        .toBe(true);

      // Opening a fresh sidepanel page later in the same window must NOT reopen Settings
      const secondPanel = await context.newPage();
      await secondPanel.goto(`chrome-extension://${extensionId}/src/sidepanel/sidepanel.html`);
      await expect(secondPanel.locator('#tier-badge')).toHaveText('Normal');
      await expect(secondPanel.locator('#view-settings')).toBeHidden();
      await secondPanel.close();

      // 5. Hunter Activation Flow:
      // 5a. With NO active scope profile, Hunter activation stays disabled unless user explicitly checks broad opt-in
      await expect(sidepanelPage.locator('#view-settings')).toBeVisible();
      await sidepanelPage.locator('#sp-active-scope-profile-select').selectOption('');
      await sidepanelPage.locator('#sp-settings-switch-mode-btn').click();
      const hunterDialog = sidepanelPage.locator('#hunter-activate-dialog');
      await expect(hunterDialog).toBeVisible();
      await expect(sidepanelPage.locator('#hunter-activate-confirm-btn')).toBeDisabled();
      await expect(sidepanelPage.locator('#hunter-activate-patterns')).toHaveText('No site access requested');
      await expect(sidepanelPage.locator('#hunter-activate-broad-box')).toBeVisible();

      // Explicit broad consent enables confirm button for <all_urls>; cancel resets broad consent
      await sidepanelPage.locator('#hunter-activate-broad-consent').check();
      await expect(sidepanelPage.locator('#hunter-activate-confirm-btn')).toBeEnabled();
      await expect(sidepanelPage.locator('#hunter-activate-patterns')).toContainText('<all_urls>');
      await sidepanelPage.locator('#hunter-activate-cancel-btn').click();
      await expect(hunterDialog).toBeHidden();

      // 5b. With active scope profile selected: broad box hidden, scoped patterns requested
      const firstProfileVal = await sidepanelPage.locator('#sp-active-scope-profile-select option').nth(1).getAttribute('value');
      await sidepanelPage.locator('#sp-active-scope-profile-select').selectOption(firstProfileVal ?? '');
      await sidepanelPage.locator('#sp-settings-switch-mode-btn').click();
      await expect(hunterDialog).toBeVisible();
      await expect(sidepanelPage.locator('#hunter-activate-broad-box')).toBeHidden();
      await expect(sidepanelPage.locator('#hunter-activate-confirm-btn')).toBeEnabled();
      await expect(sidepanelPage.locator('#hunter-activate-patterns')).toContainText('example.com');

      // Cancel keeps Normal
      await sidepanelPage.locator('#hunter-activate-cancel-btn').click();
      await expect(hunterDialog).toBeHidden();
      await expect(tierBadge).toHaveText('Normal');

      // 5c. With NO active scope profile, when a live HTTP(S) site origin is active, offer narrower current-site permission (not <all_urls>)
      const tabPanel = await context.newPage();
      await tabPanel.addInitScript(() => {
        Object.assign(chrome.tabs, {
          query: () => Promise.resolve([{ id: 88, url: 'https://current.site.test/app' }]),
        });
      });
      await tabPanel.goto(`chrome-extension://${extensionId}/src/sidepanel/sidepanel.html`);
      await tabPanel.locator('#options-link').click();
      await expect(tabPanel.locator('#view-settings')).toBeVisible();
      await tabPanel.locator('#sp-active-scope-profile-select').selectOption('');
      await tabPanel.locator('#sp-settings-switch-mode-btn').click();
      await expect(tabPanel.locator('#hunter-activate-dialog')).toBeVisible();
      await expect(tabPanel.locator('#hunter-activate-confirm-btn')).toBeEnabled();
      await expect(tabPanel.locator('#hunter-activate-patterns')).toHaveText('https://current.site.test/*');
      await expect(tabPanel.locator('#hunter-activate-broad-box')).toBeHidden();
      await tabPanel.locator('#hunter-activate-cancel-btn').click();
      await tabPanel.close();

      // Mock permission denial first -> stays Normal & surfaces retry message
      await sidepanelPage.evaluate(() => {
        const perm = chrome.permissions as unknown as {
          request: (details: unknown, cb: (granted: boolean) => void) => void;
        };
        perm.request = (_details, cb) => cb(false);
      });
      await sidepanelPage.locator('#sp-settings-switch-mode-btn').click();
      await expect(hunterDialog).toBeVisible();
      await sidepanelPage.locator('#hunter-activate-confirm-btn').click();
      await expect(sidepanelPage.locator('#hunter-activate-error')).toBeVisible();
      await expect(tierBadge).toHaveText('Normal');

      // Mock permission grant -> switches to Hunter, sets body.hunter-mode, plays Ninja transition
      await sidepanelPage.evaluate(() => {
        const perm = chrome.permissions as unknown as {
          request: (details: unknown, cb: (granted: boolean) => void) => void;
        };
        perm.request = (_details, cb) => cb(true);
      });
      await sidepanelPage.locator('#hunter-activate-confirm-btn').click();
      await expect(hunterDialog).toBeHidden();
      await expect(tierBadge).toHaveText('Hunter');
      await expect(sidepanelPage.locator('body')).toHaveClass(/hunter-mode/);
      await expect(sidepanelPage.locator('#sp-ninja-transition')).toHaveClass(/is-active/);

      // Wait for Ninja transition to auto-clear (~780ms)
      await expect(sidepanelPage.locator('#sp-ninja-transition')).not.toHaveClass(/is-active/, { timeout: 3000 });

      // Switch back to Normal -> disables Hunter immediately
      await sidepanelPage.locator('#sp-settings-switch-mode-btn').click();
      await expect(tierBadge).toHaveText('Normal');
      await expect(sidepanelPage.locator('body')).not.toHaveClass(/hunter-mode/);

      // Reduced motion check: switching to Hunter with data-motion="reduce" must NOT animate Ninja overlay
      await sidepanelPage.evaluate(() => {
        document.documentElement.setAttribute('data-motion', 'reduce');
      });
      await sidepanelPage.locator('#sp-settings-switch-mode-btn').click();
      await sidepanelPage.locator('#hunter-activate-confirm-btn').click();
      await expect(tierBadge).toHaveText('Hunter');
      await expect(sidepanelPage.locator('#sp-ninja-transition')).not.toHaveClass(/is-active/);
      await expect(sidepanelPage.locator('#sp-ninja-transition')).toBeHidden();

      await sidepanelPage.close();
      await context.close();
    } finally {
      if (context) {
        await context.close().catch(() => {});
      }
      try {
        if (fs.existsSync(extDir)) {
          fs.rmSync(extDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
        }
      } catch {
        // Safe cleanup
      }
    }
  });

  test('QA-01: reconciles partial saves across Panel and Options and prevents stale pre-reset saves', async () => {
    test.setTimeout(60_000);
    const context = await chromium.launchPersistentContext('', {
      headless: false,
      args: ['--headless=new', `--disable-extensions-except=${distDir}`, `--load-extension=${distDir}`],
    });
    try {
      const sw = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
      const base = 'chrome-extension://' + sw.url().split('/')[2] + '/src/';
      const panel = await context.newPage();
      await panel.setViewportSize({ width: 340, height: 720 });
      await panel.goto(base + 'sidepanel/sidepanel.html');
      await panel.locator('#options-link').click();

      const options = await context.newPage();
      await options.setViewportSize({ width: 1200, height: 830 });
      await options.goto(base + 'options/options.html');

      // 1. Options saves Off + 9 days; stale open Panel saves Light -> keeps Off + 9 days
      await options.locator('button[data-section="monitoring"]').click();
      await options.locator('#mode-off').check();
      await options.locator('#save-btn').click();
      await expect(options.locator('#save-status')).toContainText(/saved/i);
      await options.locator('button[data-section="history"]').click();
      await options.locator('#retain-history-days').fill('9');
      await options.locator('#save-btn').click();
      await expect(options.locator('#save-status')).toContainText(/saved/i);

      await panel.locator('[data-sp-cat="monitoring"]').click();
      await expect(panel.locator('#sp-mode-off')).toBeChecked();
      await panel.locator('[data-sp-cat="appearance"]').click();
      await panel.locator('#sp-setting-theme').selectOption('light');
      await panel.locator('#sp-settings-save-btn').click();
      await expect(panel.locator('#view-settings')).toBeHidden();

      await panel.reload();
      await panel.locator('#options-link').click();
      await options.reload();
      await panel.locator('[data-sp-cat="monitoring"]').click();
      await expect(panel.locator('#sp-mode-off')).toBeChecked();
      await panel.locator('[data-sp-cat="history"]').click();
      await expect(panel.locator('#sp-retain-history-days')).toHaveValue('9');
      await options.locator('button[data-section="monitoring"]').click();
      await expect(options.locator('#mode-off')).toBeChecked();

      // 2. Options has unsaved 10 days while Panel saves Off concurrently -> keeps Off + 10 days
      await panel.locator('[data-sp-cat="monitoring"]').click();
      await panel.locator('#sp-mode-per-site').check();
      await panel.locator('[data-sp-cat="history"]').click();
      await panel.locator('#sp-retain-history-days').fill('5');
      await panel.locator('#sp-settings-save-btn').click();
      await expect(panel.locator('#view-settings')).toBeHidden();
      await panel.locator('#options-link').click();

      await options.reload();
      await options.locator('button[data-section="history"]').click();
      await expect(options.locator('#retain-history-days')).toHaveValue('5');
      await options.locator('#retain-history-days').fill('10');

      await panel.locator('[data-sp-cat="monitoring"]').click();
      await panel.locator('#sp-mode-off').check();
      await panel.locator('#sp-settings-save-btn').click();
      await expect(panel.locator('#view-settings')).toBeHidden();

      await options.locator('#save-btn').click();
      await expect(options.locator('#save-status')).toContainText(/saved/i);
      await options.reload();
      await options.locator('button[data-section="monitoring"]').click();
      await expect(options.locator('#mode-off')).toBeChecked();
      await options.locator('button[data-section="history"]').click();
      await expect(options.locator('#retain-history-days')).toHaveValue('10');

      // 3. Full Reset invalidates open stale panel & keeps post-reset Off even after Dark save
      await panel.locator('#options-link').click();
      await panel.locator('[data-sp-cat="monitoring"]').click();
      await panel.locator('#sp-mode-per-site').check();
      await panel.locator('#sp-settings-save-btn').click();
      await expect(panel.locator('#view-settings')).toBeHidden();
      await panel.locator('#options-link').click();

      await panel.locator('[data-sp-cat="appearance"]').click();
      await panel.locator('#sp-setting-theme').selectOption('dark');
      await options.locator('button[data-section="history"]').click();
      options.once('dialog', (dialog) => { void dialog.accept(); });
      await options.locator('#btn-clear-all').click();

      await expect(panel.locator('#sp-settings-status')).toContainText(/reset/i, { timeout: 5000 });
      await panel.locator('[data-sp-cat="monitoring"]').click();
      await expect(panel.locator('#sp-mode-off')).toBeChecked({ timeout: 5000 });
      await panel.locator('[data-sp-cat="appearance"]').click();
      await panel.locator('#sp-setting-theme').selectOption('dark');
      await panel.locator('#sp-settings-save-btn').click();
      await expect(panel.locator('#view-settings')).toBeHidden();
      await panel.reload();
      await panel.locator('#options-link').click();
      await panel.locator('[data-sp-cat="monitoring"]').click();
      await expect(panel.locator('#sp-mode-off')).toBeChecked();
    } finally {
      await context.close();
    }
  });

  test('QA-01: both editors require fresh acknowledgement for competing retention edits', async () => {
    const context = await chromium.launchPersistentContext('', {
      headless: false,
      args: ['--headless=new', `--disable-extensions-except=${distDir}`, `--load-extension=${distDir}`],
    });
    try {
      const sw = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
      const base = 'chrome-extension://' + sw.url().split('/')[2] + '/src/';
      const panel = await context.newPage();
      await panel.setViewportSize({ width: 340, height: 720 });
      await panel.goto(base + 'sidepanel/sidepanel.html');
      await panel.locator('#options-link').click();

      const options = await context.newPage();
      await options.setViewportSize({ width: 1200, height: 830 });
      await options.goto(base + 'options/options.html');
      await panel.locator('[data-sp-cat="history"]').click();
      await options.locator('button[data-section="history"]').click();
      const side = panel.locator('#sp-retain-history-days');
      const days = options.locator('#retain-history-days');
      const storedDays = () => options.evaluate(async () => {
        const data = await chrome.storage.local.get('settings');
        return (data.settings as { retainHistoryDays?: number } | undefined)?.retainHistoryDays;
      });
      const saveSide = panel.locator('#sp-settings-save-btn');
      const saveOptions = options.locator('#save-btn');
      await side.fill('10');
      for (const remote of [21, 22]) {
        await days.fill(String(remote));
        await saveOptions.click();
        await expect.poll(storedDays).toBe(remote);
        await expect(side).toHaveValue('10');
        await saveSide.click();
        await expect(panel.locator('#sp-settings-status')).toContainText('saved ' + remote);
        expect(await storedDays()).toBe(remote);
      }
      await saveSide.click();
      await expect(panel.locator('#view-settings')).toBeHidden();
      await expect(days).toHaveValue('10');
      await panel.locator('#options-link').click();
      await panel.locator('[data-sp-cat="history"]').click();
      await days.fill('12');
      await side.fill('17');
      await saveSide.click();
      await expect(panel.locator('#view-settings')).toBeHidden();
      await saveOptions.click();
      await expect(options.locator('#save-status')).toContainText(/conflict/i);
      expect(await storedDays()).toBe(17);
      await saveOptions.click();
      await expect.poll(storedDays).toBe(12);
    } finally {
      await context.close();
    }
  });

  test('QA-02: validates retention days strictly without coercing blanks, negatives, decimals, or out-of-range values', async () => {
    const context = await chromium.launchPersistentContext('', {
      headless: false,
      args: ['--headless=new', `--disable-extensions-except=${distDir}`, `--load-extension=${distDir}`],
    });
    try {
      const sw = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
      const base = 'chrome-extension://' + sw.url().split('/')[2] + '/src/';
      const panel = await context.newPage();
      await panel.setViewportSize({ width: 340, height: 720 });
      await panel.goto(base + 'sidepanel/sidepanel.html');
      await panel.locator('#options-link').click();

      await panel.locator('[data-sp-cat="history"]').click();
      await panel.locator('#sp-retain-history-days').fill('14');
      await panel.locator('#sp-settings-save-btn').click();
      await expect(panel.locator('#view-settings')).toBeHidden();
      await panel.locator('#options-link').click();
      await panel.locator('[data-sp-cat="history"]').click();

      for (const badVal of ['', '-1', '1.5', '366']) {
        await panel.locator('#sp-retain-history-days').fill(badVal);
        await panel.locator('#sp-settings-save-btn').click();
        await expect(panel.locator('#sp-settings-status')).toHaveClass(/is-error/);
      }
      await panel.reload();
      await panel.locator('#options-link').click();
      await panel.locator('[data-sp-cat="history"]').click();
      await expect(panel.locator('#sp-retain-history-days')).toHaveValue('14');

      await panel.locator('#sp-retain-no-limit').check();
      await expect(panel.locator('#sp-retain-history-days')).toBeDisabled();
      await panel.locator('#sp-settings-save-btn').click();
      await expect(panel.locator('#view-settings')).toBeHidden();
      await panel.reload();
      await panel.locator('#options-link').click();
      await panel.locator('[data-sp-cat="history"]').click();
      await expect(panel.locator('#sp-retain-no-limit')).toBeChecked();

      const options = await context.newPage();
      await options.goto(base + 'options/options.html');
      await options.locator('button[data-section="history"]').click();
      await expect(options.locator('#retain-no-limit')).toBeChecked();
      await options.locator('#retain-no-limit').uncheck();
      await options.locator('#retain-history-days').fill('');
      await options.locator('#save-btn').click();
      await expect(options.locator('#save-status')).toHaveClass(/\berror\b/);
    } finally {
      await context.close();
    }
  });

  test('QA-03..QA-10: enforces study integrity, drafts/focus, 4 offered, arrow-key tabs, sticky clearance, and topmost Escape modals', async () => {
    const context = await chromium.launchPersistentContext('', {
      headless: false,
      args: ['--headless=new', `--disable-extensions-except=${distDir}`, `--load-extension=${distDir}`],
    });
    try {
      const sw = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
      const base = 'chrome-extension://' + sw.url().split('/')[2] + '/src/';
      const panel = await context.newPage();
      await panel.setViewportSize({ width: 340, height: 720 });
      await panel.goto(base + 'sidepanel/sidepanel.html');
      await panel.locator('#options-link').click();

      // QA-08: WAI-ARIA tablist keyboard navigation (ArrowRight, ArrowLeft, Home, End)
      const tabs = panel.locator('[role="tab"].sp-cat-btn');
      const tabCount = await tabs.count();
      expect(tabCount).toBeGreaterThanOrEqual(5);
      await tabs.first().focus();
      await expect(tabs.first()).toHaveAttribute('aria-selected', 'true');
      await panel.keyboard.press('ArrowRight');
      await expect(tabs.nth(1)).toHaveAttribute('aria-selected', 'true');
      await expect(tabs.nth(1)).toBeFocused();
      await panel.keyboard.press('End');
      await expect(tabs.nth(tabCount - 1)).toHaveAttribute('aria-selected', 'true');
      await panel.keyboard.press('Home');
      await expect(tabs.first()).toHaveAttribute('aria-selected', 'true');
      await panel.keyboard.press('ArrowLeft');
      await expect(tabs.nth(tabCount - 1)).toHaveAttribute('aria-selected', 'true');

      // Open leads section across both panel and options
      await panel.locator('[data-sp-cat="leads"]').click();
      await panel.locator('#sp-review-data-enable').check();
      const options = await context.newPage();
      await options.setViewportSize({ width: 1200, height: 830 });
      await options.goto(base + 'options/options.html');
      await options.locator('button[data-section="leads"]').click();
      await options.locator('#review-group-create').click();
      await expect(panel.locator('#sp-review-group-select')).toContainText('Group 01');

      // QA-03 & QA-06: start in Options hides concurrent Start in Panel, rejects 2nd start, and marks 4 offered immediately
      await options.locator('#review-study-start').click();
      await expect(options.locator('#review-study-state')).toContainText('prepared');
      await expect(panel.locator('#sp-review-study-start')).toBeHidden();
      const secondStartOk = await panel.evaluate(async (): Promise<boolean | undefined> => {
        const res: unknown = await chrome.runtime.sendMessage({ type: 'REVIEW_DATA', action: 'study_start' });
        return typeof res === 'object' && res !== null ? (res as { ok?: boolean }).ok : undefined;
      });
      expect(secondStartOk).toBe(false);
      await options.locator('#review-study-begin').click();
      await expect(options.locator('#review-study-counters')).toContainText('4 offered');

      // QA-05: Unsaved radio draft in Task 2 survives saving Task 1
      const cards = options.locator('#review-study-tasks .review-study-task-card');
      const card1Radio = cards.nth(0).locator('input[type="radio"]').first();
      const card2Radio = cards.nth(1).locator('input[type="radio"]').nth(1);
      await card2Radio.check();
      await card1Radio.check();
      await cards.nth(0).getByRole('button', { name: 'Save task' }).click();
      await expect(options.locator('#review-study-counters')).toContainText('1/4 answered');
      await expect(cards.nth(1).locator('input[type="radio"]').nth(1)).toBeChecked();

      await expect(card2Radio).toBeFocused();

      // QA-07: Incomplete Finish keeps persistent alert naming remaining count
      await options.locator('#review-study-finish').click();
      await expect(options.locator('#review-study-feedback')).toContainText('3 task(s) remain unanswered');

      await expect(card2Radio).toBeFocused();
      await panel.locator('#sp-review-study-pause').click();
      await expect(options.locator('#review-study-state')).toContainText('paused');
      await expect(options.locator('#review-study-feedback')).toBeHidden();
      await panel.locator('#sp-review-study-resume').click();
      await expect(card2Radio).toBeChecked();

      // QA-09: Scrolled #review-group-delete is NOT covered by sticky .settings-topbar at 1200x830
      await options.locator('#review-group-delete').scrollIntoViewIfNeeded();
      const hitIsButton = await options.evaluate(() => {
        const btn = document.getElementById('review-group-delete');
        if (!btn) return false;
        const rect = btn.getBoundingClientRect();
        const hit = document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2);
        return Boolean(hit && (hit === btn || btn.contains(hit)));
      });
      expect(hitIsButton).toBe(true);
      options.once('dialog', (dialog) => { void dialog.accept(); });
      await options.locator('#review-group-delete').click();
      await expect(options.locator('#review-study-state')).toContainText('idle');

      // QA-10: Escape closes only topmost modal dialog without closing #view-settings or opening unsaved prompt
      const switchBtn = panel.locator('#sp-settings-switch-mode-btn');
      await switchBtn.focus();
      await switchBtn.click();
      await expect(panel.locator('#hunter-activate-dialog')).toBeVisible();
      await panel.keyboard.press('Escape');
      await expect(panel.locator('#hunter-activate-dialog')).toBeHidden();
      await expect(panel.locator('#view-settings')).toBeVisible();
      await expect(switchBtn).toBeFocused();

      const exportBtn = panel.locator('#sp-review-data-export');
      await exportBtn.click();
      await expect(panel.locator('#sp-review-data-preview')).toBeVisible();
      await expect(panel.locator('#sp-review-export-text')).not.toHaveText('');
      await panel.keyboard.press('Escape');
      await expect(panel.locator('#sp-review-data-preview')).toBeHidden();
      await expect(panel.locator('#sp-review-export-text')).toHaveText('');
      await expect(panel.locator('#view-settings')).toBeVisible();
      await expect(exportBtn).toBeFocused();

      const clearBtn = panel.locator('#sp-review-data-clear');
      await clearBtn.click();
      await expect(panel.locator('#confirm-modal-dialog')).toBeVisible();
      await panel.keyboard.press('Escape');
      await expect(panel.locator('#confirm-modal-dialog')).toBeHidden();
      await expect(panel.locator('#view-settings')).toBeVisible();
      await expect(clearBtn).toBeFocused();

      // Dirty state: first Escape closes open Hunter dialog; second Escape triggers Unsaved Settings confirm
      await panel.locator('[data-sp-cat="appearance"]').click();
      await panel.locator('#sp-setting-theme').selectOption('dark');
      await panel.locator('#sp-settings-switch-mode-btn').click();
      await expect(panel.locator('#hunter-activate-dialog')).toBeVisible();
      await panel.keyboard.press('Escape');
      await expect(panel.locator('#hunter-activate-dialog')).toBeHidden();
      await expect(panel.locator('#confirm-modal-dialog')).toBeHidden();
      await panel.keyboard.press('Escape');
      await expect(panel.locator('#confirm-modal-dialog')).toBeVisible();
      await expect(panel.locator('#confirm-modal-title')).toContainText('Discard Unsaved Settings');
    } finally {
      await context.close();
    }
  });
});
