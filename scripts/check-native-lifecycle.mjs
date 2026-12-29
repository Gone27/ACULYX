// Disposable browser only. Exercises the native extension panel on an unsupported
// tab, worker restarts, and private isolation with default access. No host grants.
import { chromium, expect } from '@playwright/test';
import assert from 'node:assert/strict';
import path from 'node:path';

const extension = path.resolve('dist');
const context = await chromium.launchPersistentContext('', {
  ...(process.argv[2] ? { executablePath: process.argv[2] } : {}),
  headless: false,
  args: ['--headless=new', '--disable-background-networking', '--no-first-run',
    '--disable-extensions-except=' + extension, '--load-extension=' + extension],
});
try {
  const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker', { timeout: 15000 });
  const origin = 'chrome-extension://' + new URL(worker.url()).host;
  const page = await context.newPage();
  await page.goto(origin + '/src/options/options.html');
  const dev = await context.newCDPSession(page);
  const result = { browser: context.browser().version() };

  // Stop only this extension's worker. Require an actual stop and a fresh reply.
  let version;
  dev.on('ServiceWorker.workerVersionUpdated', ({ versions }) => {
    for (const entry of versions) if (entry.scriptURL === worker.url()) version = entry;
  });
  await dev.send('ServiceWorker.enable');
  await expect.poll(() => version?.runningStatus).toBe('running');
  await page.evaluate(() => chrome.storage.session.set({ aculyxLocalTestMarker: true }));
  await dev.send('ServiceWorker.stopWorker', { versionId: version.versionId });
  await expect.poll(() => version?.runningStatus).toBe('stopped');
  const response = await page.evaluate(async () => {
    const reply = await chrome.runtime.sendMessage({ type: 'REQUEST_STATE', protocol: 1 });
    const data = await chrome.storage.session.get('aculyxLocalTestMarker');
    return [reply.type, reply.protocol, reply.unavailable === true, data.aculyxLocalTestMarker];
  });
  assert.deepEqual(response, ['STATE_RESPONSE', 1, false, true]);
  await expect.poll(() => version?.runningStatus).toBe('running');
  await dev.send('ServiceWorker.disable');
  result.workerRestart = true;

  // A browser context with private access disabled must stay invisible to this extension.
  const isolated = await context.browser().newContext({ offline: true });
  const marker = 'PRIVATE-LOCAL-SENTINEL';
  try {
    const blank = await isolated.newPage();
    await blank.goto('about:blank#' + marker);
    assert.equal(blank.url(), 'about:blank#' + marker);
    assert.equal(await page.evaluate(() => chrome.extension.isAllowedIncognitoAccess()), false);
    assert.equal(await page.evaluate(async key => (await chrome.tabs.query({})).some(
      tab => tab.incognito || tab.url?.includes(key)), marker), false);
  } finally {
    await isolated.close();
  }
  assert(!context.browser().contexts().includes(isolated));
  assert.equal(await page.evaluate(async key => {
    for (const area of [chrome.storage.local, chrome.storage.session]) {
      if (JSON.stringify(await area.get(null)).includes(key)) return false;
    }
    return true;
  }, marker), true);
  result.privateAccessDisabled = true;

  // Ordinary Playwright tabs do not include the native sidebar. Only attach to
  // the exact extension document after the browser confirms a SIDE_PANEL context.
  await page.evaluate(async () => {
    const windowId = (await chrome.windows.getCurrent()).id;
    const button = document.createElement('button');
    button.id = 'open-local-panel';
    button.style.cssText = 'position:fixed;top:0;left:0;z-index:9999';
    button.textContent = 'Open local panel';
    button.onclick = () => chrome.sidePanel.open({ windowId });
    document.body.appendChild(button);
  });
  await page.locator('#open-local-panel').click();
  await expect.poll(() => page.evaluate(async () =>
    (await chrome.runtime.getContexts({ contextTypes: ['SIDE_PANEL'] })).length)).toBe(1);
  const panelUrl = origin + '/src/sidepanel/sidepanel.html';
  const { targetInfos } = await dev.send('Target.getTargets');
  const panel = targetInfos.find(t => t.type === 'page' && t.url === panelUrl);
  assert(panel, 'Expected the native side panel target');
  const { sessionId } = await dev.send('Target.attachToTarget', { targetId: panel.targetId, flatten: false });
  let sequence = 0;
  async function invoke(method, params = {}) {
    const id = ++sequence;
    let timer;
    let onMessage;
    const received = new Promise((resolve, reject) => {
      onMessage = payload => {
        if (payload.sessionId !== sessionId) return;
        const reply = JSON.parse(payload.message);
        if (reply.id !== id) return;
        if (reply.error || reply.result?.exceptionDetails) reject(new Error(method + ' failed'));
        else resolve(reply.result);
      };
      timer = setTimeout(() => reject(new Error(method + ' timed out')), 5000);
      dev.on('Target.receivedMessageFromTarget', onMessage);
    });
    try {
      const message = JSON.stringify({ id, method, params });
      const [, response] = await Promise.all([dev.send('Target.sendMessageToTarget', { sessionId, message }), received]);
      return response;
    } finally {
      clearTimeout(timer);
      dev.off('Target.receivedMessageFromTarget', onMessage);
    }
  }
  const read = async expression => (await invoke('Runtime.evaluate', { expression, returnByValue: true })).result.value;
  const press = async (key, windowsVirtualKeyCode) => {
    for (const type of ['keyDown', 'keyUp']) {
      const text = key === 'Enter' && type === 'keyDown' ? '\r' : '';
      await invoke('Input.dispatchKeyEvent', { type, key, code: key, windowsVirtualKeyCode, text });
    }
  };
  const focus = id => expect.poll(() => read('document.activeElement.id')).toBe(id);
  await expect.poll(() => read("document.querySelector('#view-overview')?.dataset.state")).toBe('unsupported');
  // Chromium creates the target before its opening animation has assigned a size.
  await expect.poll(() => read('innerWidth > 0 && innerHeight > 0')).toBe(true);
  const { nodes } = await invoke('Accessibility.getFullAXTree');
  assert.deepEqual(nodes.filter(n => n.role.value === 'tab').map(n => n.name.value),
    ['Overview', 'Findings', 'Surface', 'Activity']);
  await read("document.querySelector('#tab-overview').focus()");
  await press('ArrowLeft', 37);
  await focus('tab-activity');
  await press('Home', 36);
  await focus('tab-overview');
  await read("document.querySelector('#start-here summary').focus()");
  await press('Enter', 13);
  await expect.poll(() => read("document.querySelector('#start-here').open")).toBe(true);
  await press('Tab', 9);
  await press('Tab', 9);
  await focus('start-history-settings');
  await press('Enter', 13);
  await focus('settings-close-btn');
  await press('Tab', 9);
  await press('Tab', 9);
  await expect.poll(() => read('document.activeElement.parentElement.id')).toBe('sp-sec-history');
  await press('Escape', 27);
  await focus('start-history-settings');
  result.viewport = await read('[innerWidth,innerHeight]');
  assert(result.viewport.every(value => Number.isInteger(value) && value > 0));
  assert(await read("document.querySelector('#view-overview').scrollWidth <= document.querySelector('#view-overview').clientWidth"));
  await dev.send('Target.detachFromTarget', { sessionId });
  result.nativeKeyboard = true;
  assert.equal(await page.evaluate(async () => (await chrome.permissions.getAll()).origins?.length ?? 0), 0);
  console.log(JSON.stringify(result));
} finally {
  await context.close();
}
