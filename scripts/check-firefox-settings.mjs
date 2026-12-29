// Run against a stock Firefox binary with Mozilla geckodriver. Temporary add-on and profile only.
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import path from 'node:path';
import fs from 'node:fs';
import assert from 'node:assert/strict';
import { expect } from '@playwright/test';

const [, , binary, driver] = process.argv;
const privateAccess = process.argv.includes('--private');
assert(binary && driver, 'Pass paths to firefox and geckodriver');
const manifest = JSON.parse(fs.readFileSync('dist-firefox/manifest.json', 'utf8'));
const addon = manifest.browser_specific_settings.gecko;
const uuid = randomUUID();
const server = createServer().listen(0, '127.0.0.1');
await once(server, 'listening');
const port = server.address().port;
await new Promise(resolve => server.close(resolve));
const driverArgs = ['--host', '127.0.0.1', '--port', String(port)];
// Newer Firefox versions require explicit driver permission for extension pages.
// This is opt-in for the temporary profile. Never attach to a running browser.
if (process.argv.includes('--allow-system-access')) driverArgs.push('--allow-system-access');
const processHandle = spawn(driver, driverArgs, {
  windowsHide: true, stdio: 'ignore',
});
let session = '';
async function request(route, data, method = 'POST') {
  const res = await fetch('http://127.0.0.1:' + port + session + route, {
    method, headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data), signal: AbortSignal.timeout(45000),
  });
  const { value } = await res.json();
  if (!res.ok) throw Error(route + ' ' + value.message);
  return value;
}
try {
  await once(processHandle, 'spawn');
  for (let i = 0; i < 60; i++) {
    try { if ((await request('/status', undefined, 'GET')).ready) break; } catch { /* starting */ }
    await delay(100);
  }
  const created = await request('/session', { capabilities: { alwaysMatch: {
    browserName: 'firefox', 'moz:firefoxOptions': {
      binary: path.resolve(binary), args: ['-headless'], prefs: {
        'extensions.webextensions.uuids': JSON.stringify({ [addon.id]: uuid }),
        'network.captive-portal-service.enabled': false,
        'network.connectivity-service.enabled': false,
        'datareporting.policy.dataSubmissionEnabled': false,
      },
    },
  } } });
  session = '/session/' + created.sessionId;
  const version = created.capabilities.browserVersion;
  console.log('Firefox', version, 'declared minimum', addon.strict_min_version);
  assert.equal(await request('/moz/addon/install', {
    path: path.resolve('dist-firefox'), temporary: true, allowPrivateBrowsing: privateAccess,
  }), addon.id);
  const go = name => request('/url', { url: 'moz-extension://' + uuid + '/src/' + name + '/' + name + '.html' });
  const read = script => request('/execute/sync', { script, args: [] });
  await go('options');
  await read('document.querySelector("button[data-section=monitoring]").click()');
  const off = 'document.getElementById("mode-off")';
  await expect.poll(() => read('return !' + off + '.disabled && !document.querySelector("#save-btn").disabled')).toBe(true);
  await read(off + '.click(); document.querySelector("#save-btn").click()');
  await expect.poll(() => read('return document.querySelector("#save-status").textContent')).toMatch(/saved/i);
  await request('/refresh', {});
  await expect.poll(() => read('return ' + off + '.checked')).toBe(true);
  await read('document.querySelector("button[data-section=history]").click()');
  assert.equal(await read('return document.querySelector("#retain-history-days").getClientRects().length > 0'), true);
  for (const simulateFailure of privateAccess ? [false, true] : []) {
    const result = await read(`return (async () => {
      if (!await browser.extension.isAllowedIncognitoAccess()) throw Error('Private access was not enabled');
      const saved = await browser.storage.local.get(null);
      const open = async () => {
        const win = await browser.windows.create({ incognito: true, focused: false, url: 'about:blank' });
        const tabs = await browser.tabs.query({ windowId: win.id });
        if (!win.incognito || tabs.length !== 1 || !tabs[0].incognito) throw Error('Expected one private tab');
        return { id: win.id, key: 'tab:' + tabs[0].id };
      };
      const wait = async predicate => {
        for (let i = 0; i < 80; i++) {
          if (await predicate()) return;
          await new Promise(resolve => setTimeout(resolve, 75));
        }
        throw Error('Private window transition timed out');
      };
      const a = await open();
      const b = await open();
      await wait(async () => (await browser.tabs.query({ status: 'complete' })).filter(t => t.incognito).length === 2);
      // Firefox may still deliver the initial about:blank navigation after reporting complete.
      await new Promise(resolve => setTimeout(resolve, 450));
      const state = () => browser.storage.session.get(null);
      const privateRow = { isIncognito: true, marker: 'PRIVATE-TEST' };
      const ordinary = { isIncognito: false, marker: 'ordinary' };
      const orphan = 'tab:900000001';
      const control = 'tab:900000002';
      await browser.storage.session.set({ [a.key]: privateRow, [b.key]: privateRow, [orphan]: privateRow, [control]: ordinary });
      const before = await state();
      if (![a.key, b.key, orphan].every(key => before[key]?.marker === privateRow.marker)) throw Error('Seed failed');
      await browser.windows.remove(a.id);
      await wait(async () => !(await state())[a.key]);
      const partial = await state();
      if (![b.key, orphan].every(key => partial[key]?.marker === privateRow.marker)) throw Error('Cleared too early');
      // Exercise the last-window sweep independently of the single-tab delete.
      // The replacement lives only in this disposable extension background page.
      let failed = false;
      if (${simulateFailure}) {
        const background = browser.extension.getBackgroundPage();
        if (!background) throw Error('Background unavailable');
        const area = background.chrome.storage.session;
        const remove = area.remove.bind(area);
        area.remove = keys => {
          if (keys !== b.key) return remove(keys);
          area.remove = remove;
          failed = true;
          return Promise.reject(new Error('Synthetic private cleanup failure'));
        };
      }
      await browser.windows.remove(b.id);
      await wait(async () => !JSON.stringify(await state()).includes(privateRow.marker));
      return {
        failed,
        ordinary: (await state())[control]?.marker === ordinary.marker,
        noPrivateTabs: !(await browser.tabs.query({})).some(t => t.incognito),
        retained: JSON.stringify(saved) === JSON.stringify(await browser.storage.local.get(null)),
        noHosts: (await browser.permissions.getAll()).origins.length === 0,
      };
    })()`);
    assert.deepEqual(result, { failed: simulateFailure, ordinary: true, noPrivateTabs: true, retained: true, noHosts: true });
    console.log('Private cleanup passed', simulateFailure ? 'with one failed removal' : 'normally');
  }
  // Use a WebDriver click on the temporary Options page for Firefox's user gesture.
  await read(`
    const button = document.createElement('button');
    button.id = 'test-popup-open';
    button.innerText = 'Open popup';
    button.style.cssText = 'position:fixed;top:0;left:0;z-index:999999';
    button.onclick = () => browser.action.openPopup();
    document.body.appendChild(button);
  `);
  const button = await request('/element', { using: 'css selector', value: '#test-popup-open' });
  await request('/element/' + Object.values(button)[0] + '/click', {});
  await expect.poll(() => read(`
    const popup = browser.extension.getViews({ type: 'popup' })[0];
    if (popup?.document.readyState !== 'complete') return '';
    const selected = popup.document.querySelector('[role=tab][aria-selected=true]');
    return popup.document.activeElement === selected ? selected.textContent.trim() : '';
  `)).toBe('Hygiene');
  const labels = await read(`
    const popup = browser.extension.getViews({ type: 'popup' })[0];
    const doc = popup.document;
    const selected = doc.querySelector('[role=tab][aria-selected=true]');
    return ['ArrowRight', 'Home', 'End', 'ArrowLeft'].map(key => {
      doc.activeElement.dispatchEvent(new popup.KeyboardEvent('keydown', { key, bubbles: true }));
      return [doc.activeElement.textContent.trim(), selected.getAttribute('aria-selected')];
    });
  `);
  assert.deepEqual(labels, [['Leads', 'true'], ['Hygiene', 'true'], ['Leads', 'true'], ['Hygiene', 'true']]);
  await read("browser.extension.getViews({ type: 'popup' })[0].close()");
  await go('popup');
  await expect.poll(() => read('return document.body.innerText.trim().length')).toBeGreaterThan(10);
  console.log('Temporary install, Off after reload, History, native popup and popup document passed');
} finally {
  try { if (session) await request('', undefined, 'DELETE'); } finally { processHandle.kill(); }
}
