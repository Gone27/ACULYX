// Run against an isolated copy. No website is loaded and the original worker is untouched.
import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tempRoot = path.resolve(os.tmpdir());
const dir = fs.mkdtempSync(path.join(tempRoot, 'aculyx-local-recovery-'));
let browser;
try {
  fs.cpSync(path.resolve('dist'), dir, { recursive: true });
  const loader = path.join(dir, 'service-worker-loader.js');
  fs.writeFileSync(path.join(dir, 'local-fixture.js'), `
    const read = chrome.storage.session.get.bind(chrome.storage.session);
    chrome.storage.session.get = async keys => {
      const data = await read(keys);
      if (Array.isArray(keys) && keys.includes('aculyx_session_leads_v3')) {
        data.aculyx_session_leads_v3 = { version: 3, rows: [null] };
      }
      return data;
    };
  `);
  fs.writeFileSync(loader, "import './local-fixture.js';\n" + fs.readFileSync(loader, 'utf8'));
  browser = await chromium.launchPersistentContext('', {
    ...(process.argv[2] ? { executablePath: process.argv[2] } : {}),
    headless: false,
    args: ['--headless=new', '--disable-extensions-except=' + dir, '--load-extension=' + dir,
      '--disable-background-networking', '--no-first-run'],
  });
  const worker = browser.serviceWorkers()[0] ?? await browser.waitForEvent('serviceworker', { timeout: 15000 });
  const base = 'chrome-extension://' + new URL(worker.url()).host + '/src/';
  const panel = await browser.newPage();
  let errors = 0;
  panel.on('pageerror', () => { errors++; });
  await panel.setViewportSize({ width: 320, height: 750 });
  await panel.goto(base + 'options/options.html');
  const retention = await panel.evaluate(async () => {
    const response = await chrome.runtime.sendMessage({ type: 'GET_LEADS_STATE', origin: 'https://local.invalid' });
    return response?.retention;
  });
  assert.equal(retention?.issue, 'session_invalid_rows');
  await panel.addInitScript(saved => {
    const origin = 'https://local.invalid';
    const tabId = 17;
    chrome.tabs.reload = () => { sessionStorage.setItem('reloaded', 'yes'); return Promise.resolve(); };
    const send = chrome.runtime.sendMessage.bind(chrome.runtime);
    chrome.tabs.query = () => Promise.resolve([{ id: tabId, url: origin + '/' }]);
    chrome.permissions.getAll = () => sessionStorage.getItem('fixture') === 'permission_error'
      ? Promise.reject(new Error('PRIVATE-CANARY')) : Promise.resolve({ origins: [origin + '/*'] });
    chrome.permissions.contains = ({ origins }, cb) => {
      const match = origins?.[0] === origin + '/*';
      return cb ? cb(match) : Promise.resolve(match);
    };
    chrome.runtime.sendMessage = (msg, cb) => {
      if (msg.type === 'GET_LEADS_STATE' && cb) {
        return cb({ type: 'LEAD_STATE_UPDATE', origin, tabId, leads: [], retention: saved });
      }
      if (msg.type !== 'REQUEST_STATE') return cb ? send(msg, cb) : send(msg);
      switch (sessionStorage.getItem('fixture')) {
        case 'current': return cb({ type: 'STATE_RESPONSE', state: {
          tabId, origin, url: origin + '/', grade: 'A', score: 95, updatedAt: Date.now(), isIncognito: false,
          findings: [], cookies: [], hops: [{ status: 200, url: origin + '/' }], scoreBreakdown: [],
          coverage: { hopsExpected: 1, hopsCaptured: 1, hasCache: false, hasServiceWorker: false, blindSpots: [] },
        } });
        case 'invalid_response': return cb({ type: 'STATE_RESPONSE', protocol: 4, state: null });
        case 'background_unavailable': return cb({ type: 'STATE_RESPONSE', protocol: 1, unavailable: true, state: null });
        case 'missing_response': return cb(undefined);
        case 'stale_state': return cb({ type: 'STATE_RESPONSE', state: { tabId, origin, url: origin + '/old' } });
        case 'timeout': return;
        default: return cb({ type: 'STATE_RESPONSE', state: null });
      }
    };
  }, retention);
  await panel.goto(base + 'sidepanel/sidepanel.html');
  const savedState = () => panel.evaluate(() => chrome.storage.local.get(null));
  const before = await savedState();
  await panel.evaluate(() => sessionStorage.setItem('fixture', 'current'));
  await panel.getByRole('button', { name: 'Refresh site data' }).click();
  await panel.waitForFunction(() => document.getElementById('overview-grade-badge')?.textContent === 'A');
  for (const code of ['missing_response', 'invalid_response', 'stale_state',
    'background_unavailable', 'permission_error', 'timeout', null]) {
    await panel.evaluate(value => sessionStorage.setItem('fixture', value ?? 'ready'), code);
    await panel.getByRole('button', { name: 'Refresh site data' }).click();
    await panel.waitForFunction(expected => {
      const text = document.getElementById('local-diagnostics')?.textContent;
      const state = document.getElementById('view-overview')?.dataset.state;
      return text && JSON.parse(text).refresh === expected && state === (expected ? 'stale' : 'collecting');
    }, code, { timeout: 12500 });
    const preview = await panel.locator('#local-diagnostics').textContent();
    assert.deepEqual(JSON.parse(preview), { version: 1, refresh: code, session: 'session_invalid_rows' });
    assert.equal(await panel.locator('#overview-grade-badge').textContent(), '?');
    assert.equal(await panel.evaluate(() => sessionStorage.getItem('reloaded')), null);
    assert.deepEqual(await savedState(), before);
    console.log(code ?? 'ready');
  }
  assert.equal(errors, 0);
} finally {
  await browser?.close();
  if (path.dirname(dir) === tempRoot && path.basename(dir).startsWith('aculyx-local-recovery-')) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
