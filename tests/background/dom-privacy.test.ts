import { afterEach, describe, expect, it, vi } from 'vitest';
import { DomPrivacyGate } from '../../src/background/dom-privacy';
import { CapturePolicy } from '../../src/background/capture-policy';
import { setTabGeneration, clearTabGenerations } from '../../src/background/generations';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';
import type { DomLeadsCollectedMessage, GetCollectorGateMessage } from '../../src/shared/messaging';
import { initDomCollector, resetDomCollectorForTesting } from '../../src/content/dom-collector';

interface Request {
  type: string;
  routeGeneration?: number;
  requestId?: string;
  approval?: { requestId: string };
  stage?: 'read' | 'send';
}

function reply(request: Request, leads = true, media = false) {
  if (request.type === 'RECHECK_COLLECTOR_GATE') return {
    type: 'RECHECK_COLLECTOR_GATE_RESPONSE', allowed: true,
    requestId: request.approval?.requestId, stage: request.stage,
  };
  if (request.type === 'DOM_LEADS_COLLECTED') return { type: 'COLLECTION_RECEIVED' };
  return approval(request, leads, media);
}

function approval(request: Request, leadsAllowed = true, mediaAllowed = false) {
  return {
    type: 'GET_COLLECTOR_GATE_RESPONSE', leadsAllowed, mediaAllowed, hydrationAllowed: false,
    approval: { requestId: request.requestId, binding: crypto.randomUUID(), generation: 2,
      routeGeneration: request.routeGeneration, revision: 1, expiresAt: Date.now() + 2500 },
  };
}

function page(sendMessage?: (request: Request) => Promise<unknown>) {
  const selectors = vi.fn(() => []);
  const timing = vi.fn(() => []);
  const events = new EventTarget();
  const location = new URL('https://one.test/page');
  vi.stubGlobal('location', location);
  vi.stubGlobal('window', events);
  vi.stubGlobal('document', { readyState: 'complete', querySelectorAll: selectors, baseURI: location.href,
    getElementById: () => null, documentElement: { getAttribute: () => null } });
  vi.stubGlobal('performance', { getEntriesByType: timing });
  const onChanged = vi.fn();
  vi.stubGlobal('chrome', { runtime: { sendMessage }, storage: { onChanged: { addListener: onChanged } } });
  initDomCollector();
  return { selectors, timing, events, location, onChanged };
}

afterEach(() => {
  resetDomCollectorForTesting();
  CapturePolicy.resetSnapshotForTesting();
  clearTabGenerations();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('DOM collection requires explicit approval', () => {
  it.each(['unavailable', 'rejected', 'empty', 'untyped', 'denied', 'partial', 'expired'])('blocks %s before any data reads', async mode => {
    const send = vi.fn((msg: Request) => {
      if (msg.type !== 'GET_COLLECTOR_GATE') return Promise.resolve({});
      if (mode === 'rejected') return Promise.reject(new Error('offline'));
      if (mode === 'empty') return Promise.resolve(undefined);
      if (mode === 'untyped') return Promise.resolve({ leadsAllowed: true, mediaAllowed: true });
      if (mode === 'expired') {
        const gate = approval(msg);
        gate.approval.expiresAt = Date.now() - 10;
        return Promise.resolve(gate);
      }
      return Promise.resolve({ type: 'GET_COLLECTOR_GATE_RESPONSE', leadsAllowed: mode !== 'denied',
        mediaAllowed: mode === 'partial' ? undefined : false, expiresAt: 0 });
    });
    const { selectors, timing } = page(mode === 'unavailable' ? undefined : send);
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(selectors).not.toHaveBeenCalled();
    expect(timing).not.toHaveBeenCalled();
    expect(send.mock.calls.flat().map(m => m.type)).not.toContain('DOM_LEADS_COLLECTED');
  });

  it.each([true, false])('keeps feature permissions independent (leads=%s)', async leads => {
    const send = vi.fn((request: Request) => Promise.resolve(reply(request, leads, !leads)));
    const { selectors } = page(send);
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(selectors.mock.calls).toContainEqual([leads ? 'form' : 'img']);
    expect(selectors.mock.calls).not.toContainEqual([leads ? 'img' : 'form']);
    expect(send.mock.calls.flat().map(m => m.type)).toEqual([
      'GET_COLLECTOR_GATE', 'RECHECK_COLLECTOR_GATE', 'RECHECK_COLLECTOR_GATE', 'DOM_LEADS_COLLECTED',
    ]);
    for (const [request] of send.mock.calls.slice(1, 3)) {
      expect(request).not.toHaveProperty('data');
      expect(request).not.toHaveProperty('url');
    }
  });

  it('ignores late approval after a route change and counts two matching navigation events once', async () => {
    vi.useFakeTimers();
    const send = vi.fn((request: Request) => Promise.resolve(reply(request)));
    const { events, location, selectors } = page(send);
    location.hash = 'new';
    events.dispatchEvent(new Event('popstate'));
    events.dispatchEvent(new Event('hashchange'));
    await vi.advanceTimersByTimeAsync(10);
    expect(selectors).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(300);
    expect(send.mock.calls.flat().filter(m => !m.stage).map(m => m.routeGeneration)).toEqual([1, 2, 2]);
  });

  it.each(['read', 'send'])('checks permission again before %s', async stage => {
    const send = vi.fn((msg: Request) => Promise.resolve(msg.stage === stage ? { ...reply(msg), allowed: false } : reply(msg)));
    const { selectors, timing } = page(send);
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(selectors.mock.calls.length > 0).toBe(stage === 'send');
    if (stage === 'read') expect(timing).not.toHaveBeenCalled();
    expect(send.mock.calls.flat().map(m => m.type)).not.toContain('DOM_LEADS_COLLECTED');
  });

  it('ignores a mismatched recheck and waits for a new event before retrying', async () => {
    vi.useFakeTimers();
    const send = vi.fn((msg: Request) => Promise.resolve(msg.stage ? { ...reply(msg), requestId: 'old' } : reply(msg)));
    const { selectors } = page(send);
    await vi.advanceTimersByTimeAsync(0);
    expect(send).toHaveBeenCalledTimes(2);
    initDomCollector();
    await vi.advanceTimersByTimeAsync(249);
    expect(send).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(10000);
    expect(send).toHaveBeenCalledTimes(4);
    expect(selectors).not.toHaveBeenCalled();
  });

  it('drops a collected payload after the page closes while send approval is pending', async () => {
    const close = () => { fixture.events.dispatchEvent(new Event('pagehide')); };
    const send = vi.fn((msg: Request) => {
      if (msg.stage === 'send') close();
      return Promise.resolve(reply(msg));
    });
    const fixture = page(send);
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(fixture.selectors).toHaveBeenCalled();
    expect(send.mock.calls.flat().map(m => m.type)).not.toContain('DOM_LEADS_COLLECTED');
  });

  it('abandons a pending approval when local settings change', async () => {
    const send = vi.fn((request: Request) => Promise.resolve(approval(request)));
    const { selectors, timing, onChanged } = page(send);
    const notify = onChanged.mock.calls[0]?.[0] as ((change: object, area: string) => void) | undefined;
    notify?.({ settings: {} }, 'local');
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(send).toHaveBeenCalledTimes(1);
    expect(selectors).not.toHaveBeenCalled();
    expect(timing).not.toHaveBeenCalled();
  });

  it('ignores a grant received after a timeout', async () => {
    vi.useFakeTimers();
    const send = vi.fn((request: Request) => new Promise(resolve => {
      setTimeout(() => resolve(approval(request)), 3500);
    }));
    const { selectors, timing } = page(send);
    await vi.advanceTimersByTimeAsync(4000);
    expect(send).toHaveBeenCalledTimes(1);
    expect(selectors).not.toHaveBeenCalled();
    expect(timing).not.toHaveBeenCalled();
  });
});

function workerFixture(leads = true, media = false) {
  const origin = 'https://one.test';
  const url = origin + '/page';
  const settings = { ...DEFAULT_SETTINGS, monitoringMode: 'per-site' as const, leadsEnabled: leads, mediaDetectionEnabled: media, deepModeEnabled: false };
  const tab = { id: 19, incognito: false, url } as chrome.tabs.Tab;
  const frame = { url, documentId: 'document-A', documentLifecycle: 'active' };
  const sender: chrome.runtime.MessageSender = { tab, url, frameId: 0, documentId: 'document-A' };
  const contains = vi.fn(() => Promise.resolve(true));
  vi.stubGlobal('chrome', {
    tabs: { get: () => Promise.resolve(tab) },
    webNavigation: { getFrame: () => Promise.resolve(frame) },
    permissions: { getAll: () => Promise.resolve({ origins: [origin + '/*'] }), contains },
  });
  setTabGeneration(19, 4);
  const policy = { ready: true, revision: 8, mode: 'per-site' as const, broadGrantActive: false, grantedOrigins: new Set([origin]) };
  CapturePolicy.setSnapshotForTesting(policy);
  const gate = new DomPrivacyGate(() => settings);
  const request: GetCollectorGateMessage = { type: 'GET_COLLECTOR_GATE', routeGeneration: 3, requestId: 'a'.repeat(32) };
  const issue = async (recheck = true) => {
    const response = await gate.issue(request, sender);
    expect(response.leadsAllowed).toBe(leads);
    expect(response.mediaAllowed).toBe(media);
    if (!response.approval) throw new Error('Expected approval');
    if (recheck) {
      for (const stage of ['read', 'send'] as const) {
        expect(await gate.recheck({ type: 'RECHECK_COLLECTOR_GATE', stage, approval: response.approval,
          leadsAllowed: leads, mediaAllowed: media, hydrationAllowed: false }, sender)).toBe(true);
      }
    }
    const payload = {
      type: 'DOM_LEADS_COLLECTED', origin, url, generation: 4, routeGeneration: 3, documentGeneration: 5,
      approval: response.approval, data: {},
    } as DomLeadsCollectedMessage;
    return payload;
  };
  return { gate, sender, frame, contains, issue, request, policy };
}

describe('worker-side document binding', () => {
  it('rejects missing policy, private contexts and mismatched frame origins', async () => {
    const { gate, sender, request, policy } = workerFixture();
    expect((await gate.issue(request, { ...sender, url: 'https://other.test/' })).leadsAllowed).toBe(false);
    expect((await gate.issue(request, { ...sender, tab: { ...sender.tab, incognito: true } as chrome.tabs.Tab })).leadsAllowed).toBe(false);
    CapturePolicy.setSnapshotForTesting({ ...policy, ready: false });
    expect((await gate.issue(request, sender)).leadsAllowed).toBe(false);
  });

  it.each(['restart', 'navigation', 'document', 'route', 'policy', 'revoke', 'reset', 'timeout'])('rejects a payload after %s', async mode => {
    const { gate, issue, sender, frame, contains, policy } = workerFixture();
    const payload = await issue();
    if (mode === 'navigation') setTabGeneration(19, 5);
    if (mode === 'document') frame.documentId = 'document-B';
    if (mode === 'route') payload.routeGeneration = 5;
    if (mode === 'policy') CapturePolicy.setSnapshotForTesting({ ...policy, revision: 9 });
    if (mode === 'revoke') contains.mockResolvedValue(false);
    if (mode === 'reset') gate.invalidate();
    if (mode === 'timeout') {
      vi.useFakeTimers();
      vi.advanceTimersByTime(3100);
    }
    const receiver = mode === 'restart' ? new DomPrivacyGate(() => DEFAULT_SETTINGS) : gate;
    expect(await receiver.consume(payload, sender)).toBeUndefined();
  });

  it('rejects page state in an ordinary collection even if the payload has an authentic approval', async () => {
    const { gate, issue, sender } = workerFixture();
    const payload = await issue();
    payload.data.hydrationGlobals = { initialState: 'private fixture' };
    expect(await gate.consume(payload, sender)).toBeUndefined();
    delete payload.data.hydrationGlobals.initialState;
    expect(await gate.consume(payload, sender)).toBeUndefined();
  });

  it('rejects unrelated fields and mismatched media generations on media-only deliveries', async () => {
    const { gate, issue, sender } = workerFixture(false, true);
    const payload = await issue();
    payload.data.comments = ['unexpected'];
    expect(await gate.consume(payload, sender)).toBeUndefined();
    const other = await issue();
    other.data.mediaObservations = { documentGeneration: 5, routeGeneration: 2 } as NonNullable<typeof other.data.mediaObservations>;
    expect(await gate.consume(other, sender)).toBeUndefined();
  });

  it('cancels an in-flight delivery if its policy is invalidated during a permission read', async () => {
    const { gate, issue, sender, contains } = workerFixture();
    const payload = await issue();
    contains.mockImplementationOnce(() => {
      gate.invalidate();
      return Promise.resolve(true);
    });
    expect(await gate.consume(payload, sender)).toBeUndefined();
  });

  it.each(['reset', 'revoke'] as const)('burns an in-flight delivery when %s happens during browser validation', async action => {
    const { gate, issue, sender } = workerFixture();
    const payload = await issue();
    let release!: (result: { origins: string[] }) => void;
    const permissionsRead = new Promise<{ origins: string[] }>(resolve => { release = resolve; });
    const permissions = (globalThis.chrome as unknown as { permissions: { getAll: () => Promise<{ origins: string[] }>; contains: (p: unknown) => Promise<boolean> } }).permissions;
    const getAll = vi.fn(() => permissionsRead);
    permissions.getAll = getAll;

    const consuming = gate.consume(payload, sender);
    await Promise.resolve();
    await Promise.resolve();
    expect(getAll).toHaveBeenCalledTimes(1);
    if (action === 'reset') gate.invalidate();
    else permissions.contains = vi.fn(() => Promise.resolve(false));
    release({ origins: ['https://one.test/*'] });

    expect(await consuming).toBeUndefined();
  });

  it('refuses skipped, reordered or reused stages', async () => {
    const { gate, issue, sender } = workerFixture();
    expect(await gate.consume(await issue(false), sender)).toBeUndefined();
    for (const stage of ['read', 'send'] as const) {
      const payload = await issue(false);
      if (!payload.approval) throw new Error('Expected approval');
      const message = { type: 'RECHECK_COLLECTOR_GATE' as const, stage, approval: payload.approval,
        leadsAllowed: true, mediaAllowed: false, hydrationAllowed: false };
      expect(await gate.recheck(message, sender)).toBe(stage === 'read');
      expect(await gate.recheck(message, sender)).toBe(false);
      expect(await gate.consume(payload, sender)).toBeUndefined();
    }
  });

  it.each(['read', 'send'])('rechecks browser permissions at the %s boundary', async stage => {
    const { gate, issue, sender, contains } = workerFixture();
    const payload = await issue(false);
    if (!payload.approval) throw new Error('Expected approval');
    const message = { type: 'RECHECK_COLLECTOR_GATE' as const, approval: payload.approval,
      leadsAllowed: true, mediaAllowed: false, hydrationAllowed: false };
    if (stage === 'send') expect(await gate.recheck({ ...message, stage: 'read' }, sender)).toBe(true);
    contains.mockResolvedValue(false);
    expect(await gate.recheck({ ...message, stage: stage === 'read' ? 'read' : 'send' }, sender)).toBe(false);
    expect(await gate.consume(payload, sender)).toBeUndefined();
  });

  it('allows one delivery and cancels pending continuations on revocation', async () => {
    const { gate, issue, sender } = workerFixture();
    const payload = await issue();
    const permit = await gate.consume(payload, sender);
    expect(permit?.valid()).toBe(true);
    expect(await gate.consume(payload, sender)).toBeUndefined();
    gate.invalidate();
    expect(permit?.valid()).toBe(false);
  });

  it('Plan B: executes zero selectors, timing reads, or IPC writes on denied or stale gates', async () => {
    for (const deniedAt of ['gate', 'read', 'send'] as const) {
      resetDomCollectorForTesting();
      vi.unstubAllGlobals();
      const sentTypes: string[] = [];
      const selectors = vi.fn(() => []);
      const timing = vi.fn(() => []);
      const events = new EventTarget();
      const location = new URL('https://one.test/page');
      vi.stubGlobal('location', location);
      vi.stubGlobal('window', events);
      vi.stubGlobal('document', {
        readyState: 'complete',
        querySelectorAll: selectors,
        baseURI: location.href,
        getElementById: () => null,
        documentElement: { getAttribute: () => null },
      });
      vi.stubGlobal('performance', { getEntriesByType: timing });
      vi.stubGlobal('chrome', {
        runtime: {
          sendMessage: vi.fn((req: Request) => {
            sentTypes.push(req.type);
            if (req.type === 'GET_COLLECTOR_GATE') {
              return Promise.resolve(approval(req, deniedAt !== 'gate', false));
            }
            if (req.type === 'RECHECK_COLLECTOR_GATE') {
              const allowed = !(req.stage === deniedAt);
              return Promise.resolve({ type: 'RECHECK_COLLECTOR_GATE_RESPONSE', allowed, requestId: req.approval?.requestId, stage: req.stage });
            }
            return Promise.resolve({ type: 'COLLECTION_RECEIVED' });
          }),
        },
        storage: { onChanged: { addListener: vi.fn() } },
      });

      initDomCollector();
      await vi.waitFor(() => {
        if (deniedAt === 'gate') expect(sentTypes).toContain('GET_COLLECTOR_GATE');
        if (deniedAt === 'read') expect(sentTypes).toContain('RECHECK_COLLECTOR_GATE');
        if (deniedAt === 'send') expect(sentTypes.filter((t) => t === 'RECHECK_COLLECTOR_GATE')).toHaveLength(2);
      });
      await Promise.resolve();
      expect(sentTypes).not.toContain('DOM_LEADS_COLLECTED');
      if (deniedAt === 'gate' || deniedAt === 'read') {
        expect(selectors).not.toHaveBeenCalled();
        expect(timing).not.toHaveBeenCalled();
      }
    }
  });

  it('Plan B: isolates lead-only and media-only DOM collection without cross-feature reads', async () => {
    // Lead-only must never touch media selectors like video/audio or ld+json
    const sent: DomLeadsCollectedMessage[] = [];
    const mediaSpySelectors = vi.fn((query: string) => {
      if (query.includes('video') || query.includes('ld+json')) throw new Error(`Touched media selector in lead-only mode: ${query}`);
      return [];
    });
    const events1 = new EventTarget();
    const loc1 = new URL('https://one.test/lead-only');
    vi.stubGlobal('location', loc1);
    vi.stubGlobal('window', events1);
    vi.stubGlobal('document', {
      readyState: 'complete',
      querySelectorAll: mediaSpySelectors,
      baseURI: loc1.href,
      getElementById: () => null,
      documentElement: { getAttribute: () => null },
    });
    vi.stubGlobal('performance', { getEntriesByType: () => [] });
    vi.stubGlobal('chrome', {
      runtime: {
        sendMessage: vi.fn((req: Request) => {
          if (req.type === 'DOM_LEADS_COLLECTED') sent.push(req as unknown as DomLeadsCollectedMessage);
          return Promise.resolve(reply(req, true, false));
        }),
      },
      storage: { onChanged: { addListener: vi.fn() } },
    });
    initDomCollector();
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]?.data.mediaObservations).toBeUndefined();

    // Media-only must never touch lead-only form/hydration selectors
    resetDomCollectorForTesting();
    vi.unstubAllGlobals();
    const sentMedia: DomLeadsCollectedMessage[] = [];
    const leadSpySelectors = vi.fn((query: string) => {
      if (query.includes('form') || query.includes('__NEXT_DATA__')) throw new Error(`Touched lead selector in media-only mode: ${query}`);
      return [];
    });
    const events2 = new EventTarget();
    const loc2 = new URL('https://one.test/media-only');
    vi.stubGlobal('location', loc2);
    vi.stubGlobal('window', events2);
    vi.stubGlobal('document', {
      readyState: 'complete',
      querySelectorAll: leadSpySelectors,
      baseURI: loc2.href,
      getElementById: () => null,
      documentElement: { getAttribute: () => null },
    });
    vi.stubGlobal('performance', { getEntriesByType: () => [] });
    vi.stubGlobal('chrome', {
      runtime: {
        sendMessage: vi.fn((req: Request) => {
          if (req.type === 'DOM_LEADS_COLLECTED') sentMedia.push(req as unknown as DomLeadsCollectedMessage);
          return Promise.resolve(reply(req, false, true));
        }),
      },
      storage: { onChanged: { addListener: vi.fn() } },
    });
    initDomCollector();
    await vi.waitFor(() => expect(sentMedia).toHaveLength(1));
    expect(sentMedia[0]?.data.mediaObservations).toBeDefined();
    expect(sentMedia[0]?.data.forms).toEqual([]);
  });
});
