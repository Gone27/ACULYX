import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import type { Mock } from 'vitest';

const { mockLocalStorageData, mockSessionStorageData, runtimeMessageListeners, runtimeConnectListeners } = vi.hoisted(() => {
  const mockLocalStorageData: Record<string, unknown> = {};
  const mockSessionStorageData: Record<string, unknown> = {};
  const runtimeMessageListeners: Array<
    (msg: unknown, sender: chrome.runtime.MessageSender, sendResponse: (res: unknown) => void) => boolean
  > = [];
  const runtimeConnectListeners: Array<(port: chrome.runtime.Port) => void> = [];

  const dummyEvent = () => ({
    addListener: vi.fn(),
    removeListener: vi.fn(),
    hasListener: vi.fn(),
  });

  (globalThis as unknown as { chrome: unknown }).chrome = {
    webNavigation: {
      onBeforeNavigate: dummyEvent(),
      onCommitted: dummyEvent(),
      onHistoryStateUpdated: dummyEvent(),
    },
    webRequest: {
      onBeforeSendHeaders: dummyEvent(),
      onHeadersReceived: dummyEvent(),
      onResponseStarted: dummyEvent(),
      onBeforeRedirect: dummyEvent(),
      onErrorOccurred: dummyEvent(),
      onCompleted: dummyEvent(),
    },
    cookies: {
      onChanged: dummyEvent(),
      getAll: vi.fn().mockResolvedValue([]),
    },
    tabs: {
      onRemoved: dummyEvent(),
      query: vi.fn((_q: unknown, cb?: (tabs: unknown[]) => void) => {
        if (typeof cb === 'function') cb([]);
        return Promise.resolve([]);
      }),
      get: vi.fn(),
      create: vi.fn().mockResolvedValue({}),
    },
    runtime: {
      id: 'mock-ext-id',
      onConnect: {
        addListener: vi.fn((cb: (port: chrome.runtime.Port) => void) => {
          runtimeConnectListeners.push(cb);
        }),
        removeListener: vi.fn(),
        hasListener: vi.fn(),
      },
      onMessage: {
        addListener: vi.fn((cb: (msg: unknown, sender: chrome.runtime.MessageSender, sendResponse: (res: unknown) => void) => boolean) => {
          runtimeMessageListeners.push(cb);
        }),
        removeListener: vi.fn(),
        hasListener: vi.fn(),
      },
      getURL: vi.fn((path: string) => `chrome-extension://mock/${path}`),
    },
    action: {
      setBadgeText: vi.fn().mockResolvedValue(undefined),
      setBadgeBackgroundColor: vi.fn().mockResolvedValue(undefined),
    },
    alarms: {
      get: vi.fn((_name: string, cb?: (a: unknown) => void) => {
        if (cb) cb(null);
      }),
      create: vi.fn(),
      onAlarm: dummyEvent(),
    },
    sidePanel: {
      setPanelBehavior: vi.fn().mockResolvedValue(undefined),
    },
    permissions: {
      onRemoved: dummyEvent(),
      getAll: vi.fn().mockResolvedValue({ origins: [] }),
      contains: vi.fn((_p: unknown, cb?: (res: boolean) => void) => {
        if (typeof cb === 'function') cb(true);
        return Promise.resolve(true);
      }),
    },
    storage: {
      local: {
        get: vi.fn((keys?: unknown) => {
          if (keys === null || keys === undefined) return Promise.resolve({ ...mockLocalStorageData });
          if (typeof keys === 'string') return Promise.resolve({ [keys]: mockLocalStorageData[keys] });
          if (Array.isArray(keys)) {
            const res: Record<string, unknown> = {};
            for (const k of keys as string[]) {
              if (mockLocalStorageData[k] !== undefined) res[k] = mockLocalStorageData[k];
            }
            return Promise.resolve(res);
          }
          return Promise.resolve({ ...mockLocalStorageData });
        }),
        set: vi.fn((items: Record<string, unknown>) => {
          Object.assign(mockLocalStorageData, items);
          return Promise.resolve();
        }),
        remove: vi.fn((keys: string | string[]) => {
          const arr = Array.isArray(keys) ? keys : [keys];
          for (const k of arr) delete mockLocalStorageData[k];
          return Promise.resolve();
        }),
        clear: vi.fn(() => {
          for (const key of Object.keys(mockLocalStorageData)) delete mockLocalStorageData[key];
          return Promise.resolve();
        }),
      },
      session: {
        get: vi.fn((keys?: unknown) => {
          if (keys === null || keys === undefined) return Promise.resolve({ ...mockSessionStorageData });
          if (typeof keys === 'string') return Promise.resolve({ [keys]: mockSessionStorageData[keys] });
          if (Array.isArray(keys)) {
            const res: Record<string, unknown> = {};
            for (const k of keys as string[]) {
              if (mockSessionStorageData[k] !== undefined) res[k] = mockSessionStorageData[k];
            }
            return Promise.resolve(res);
          }
          return Promise.resolve({ ...mockSessionStorageData });
        }),
        set: vi.fn((items: Record<string, unknown>) => {
          Object.assign(mockSessionStorageData, items);
          return Promise.resolve();
        }),
        remove: vi.fn((keys: string | string[]) => {
          const arr = Array.isArray(keys) ? keys : [keys];
          for (const k of arr) delete mockSessionStorageData[k];
          return Promise.resolve();
        }),
        clear: vi.fn(() => {
          for (const key of Object.keys(mockSessionStorageData)) delete mockSessionStorageData[key];
          return Promise.resolve();
        }),
      },
    },
  };

  return { mockLocalStorageData, mockSessionStorageData, runtimeMessageListeners, runtimeConnectListeners };
});

import {
  resolveTabPrivacy,
  onHopComplete,
  pendingPrivacyLookups,
  tabGenerations,
} from '../../src/background/index';
import { tabStates } from '../../src/background/lifecycle';
import { incognitoTabIds } from '../../src/background/capture';
import { CapturePolicy } from '../../src/background/capture-policy';
import { LocalStorage, SessionStorage } from '../../src/shared/storage';
import { globalMediaStore } from '../../src/leads';
import type { Hop, TabState } from '../../src/shared/types';

describe('Privacy Lifecycle Production Integration', () => {
  beforeEach(() => {
    for (const key of Object.keys(mockLocalStorageData)) delete mockLocalStorageData[key];
    for (const key of Object.keys(mockSessionStorageData)) delete mockSessionStorageData[key];
    tabStates.clear();
    incognitoTabIds.clear();
    pendingPrivacyLookups.clear();
    tabGenerations.clear();
    vi.clearAllMocks();

    CapturePolicy.setSnapshotForTesting({
      ready: true,
      revision: 1,
      mode: 'all-sites',
      broadGrantActive: true,
      grantedOrigins: new Set(),
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('Authoritative resolveTabPrivacy', () => {
    it('queries chrome.tabs.get and marks tab incognito when tab.incognito is true', async () => {
      (chrome.tabs.get as Mock).mockResolvedValueOnce({ id: 101, incognito: true });

      const isIncognito = await resolveTabPrivacy(101);

      expect(isIncognito).toBe(true);
      expect(incognitoTabIds.has(101)).toBe(true);
      expect(chrome.tabs.get).toHaveBeenCalledWith(101);
    });

    it('returns false for negative tab IDs without looking up tabs', async () => {
      const isIncognito = await resolveTabPrivacy(-1);

      expect(isIncognito).toBe(false);
      expect(chrome.tabs.get).not.toHaveBeenCalled();
    });

    it('deduplicates concurrent in-flight privacy lookups', async () => {
      let resolveLookup!: (tab: { id: number; incognito: boolean }) => void;
      const delayedPromise = new Promise<{ id: number; incognito: boolean }>((resolve) => {
        resolveLookup = resolve;
      });
      (chrome.tabs.get as Mock).mockReturnValueOnce(delayedPromise);

      const promise1 = resolveTabPrivacy(102);
      const promise2 = resolveTabPrivacy(102);

      expect(pendingPrivacyLookups.has(102)).toBe(true);

      resolveLookup({ id: 102, incognito: true });
      const [res1, res2] = await Promise.all([promise1, promise2]);

      expect(res1).toBe(true);
      expect(res2).toBe(true);
      expect(chrome.tabs.get).toHaveBeenCalledTimes(1);
      expect(pendingPrivacyLookups.has(102)).toBe(false);
    });

    it('never demotes a known incognito tab if tab lookup subsequently throws or returns non-incognito', async () => {
      incognitoTabIds.add(103);

      const cachedResult = await resolveTabPrivacy(103);
      expect(cachedResult).toBe(true);
      expect(chrome.tabs.get).not.toHaveBeenCalled();

      // If simulated lookup fails on another call, remains true
      incognitoTabIds.add(104);
      (chrome.tabs.get as Mock).mockRejectedValueOnce(new Error('Tab closed'));
      pendingPrivacyLookups.delete(104);

      const errorResult = await resolveTabPrivacy(104);
      expect(errorResult).toBe(true);
      expect(incognitoTabIds.has(104)).toBe(true);
    });
  });

  describe('Fast cached response race isolation', () => {
    it('never writes history, auth-diff, or graph to LocalStorage for a new private tab on a fast cached response', async () => {
      const incognitoTabId = 205;

      // Intentional delay in chrome.tabs.get to simulate asynchronous tab resolution race
      (chrome.tabs.get as Mock).mockImplementation(async (id: number) => {
        await new Promise((r) => setTimeout(r, 20));
        return { id, incognito: true };
      });

      const recordHistorySpy = vi.spyOn(LocalStorage, 'recordOriginHistory');
      const recordAuthDiffSpy = vi.spyOn(LocalStorage, 'recordAuthDiff');
      const mutateGraphSpy = vi.spyOn(LocalStorage, 'mutateGraph');

      const fastCachedHop: Hop = {
        requestId: 'fast-cached-req-1',
        url: 'https://bank.example.com/login',
        status: 200,
        headers: {
          'content-type': 'text/html',
          'set-cookie': 'session_token=secret_val; Secure; HttpOnly',
        },
        rawHeaders: [
          { name: 'Content-Type', value: 'text/html' },
          { name: 'Set-Cookie', value: 'session_token=secret_val; Secure; HttpOnly' },
        ],
        fromCache: true,
        isHstsUpgrade: false,
        capturedAt: 'onResponseStarted',
        headersDiffer: false,
        timestamp: Date.now(),
        redirectCount: 0,
      };

      // In a fast cached response where onHeadersReceived was missed, isIncognito is initially undefined
      await onHopComplete(incognitoTabId, fastCachedHop, undefined);

      // Verify privacy was authoritatively resolved and tab state is incognito
      expect(incognitoTabIds.has(incognitoTabId)).toBe(true);
      const state = tabStates.get(incognitoTabId);
      expect(state?.isIncognito).toBe(true);

      // Verify LocalStorage was never touched for origin history, auth diffs, or graph
      expect(recordHistorySpy).not.toHaveBeenCalled();
      expect(recordAuthDiffSpy).not.toHaveBeenCalled();
      expect(mutateGraphSpy).not.toHaveBeenCalled();

      // Verify no persistence leaked into mockLocalStorageData
      const leakedHistoryKeys = Object.keys(mockLocalStorageData).filter(
        (k) => k.startsWith('history:') || k.startsWith('auth_diff:') || k.startsWith('graph:'),
      );
      expect(leakedHistoryKeys).toHaveLength(0);
    });

    it('never writes history, auth-diff, or graph to LocalStorage for an unknown tab whose tabs.get() rejects', async () => {
      const unknownTabId = 999;
      incognitoTabIds.delete(unknownTabId);
      tabStates.delete(unknownTabId);
      pendingPrivacyLookups.delete(unknownTabId);

      (chrome.tabs.get as Mock).mockRejectedValue(new Error('Cannot find tab 999'));

      const recordHistorySpy = vi.spyOn(LocalStorage, 'recordOriginHistory');
      const recordAuthDiffSpy = vi.spyOn(LocalStorage, 'recordAuthDiff');
      const mutateGraphSpy = vi.spyOn(LocalStorage, 'mutateGraph');

      const testHop: Hop = {
        requestId: 'unknown-tab-req-1',
        url: 'https://bank.example.com/login',
        status: 200,
        headers: {
          'content-type': 'text/html',
          'set-cookie': 'session_token=secret_val; Secure; HttpOnly',
        },
        rawHeaders: [
          { name: 'Content-Type', value: 'text/html' },
          { name: 'Set-Cookie', value: 'session_token=secret_val; Secure; HttpOnly' },
        ],
        fromCache: false,
        isHstsUpgrade: false,
        capturedAt: 'onResponseStarted',
        headersDiffer: false,
        timestamp: Date.now(),
        redirectCount: 0,
      };

      await onHopComplete(unknownTabId, testHop, undefined);

      const state = tabStates.get(unknownTabId);
      // Privacy is held as undefined (unresolved)
      expect(state?.isIncognito).toBeUndefined();

      // LocalStorage persistence sinks are NEVER touched
      expect(recordHistorySpy).not.toHaveBeenCalled();
      expect(recordAuthDiffSpy).not.toHaveBeenCalled();
      expect(mutateGraphSpy).not.toHaveBeenCalled();

      const leakedKeys = Object.keys(mockLocalStorageData).filter(
        (k) => k.startsWith('history:') || k.startsWith('auth_diff:') || k.startsWith('graph:'),
      );
      expect(leakedKeys).toHaveLength(0);
    });
  });

  describe('S4 snapshot and commit protocol', () => {
    type Reply = { denied?: boolean; snapshot?: import('../../src/shared/messaging').DevToolsPolicySnapshot; type?: string };
    const dispatch = (message: Record<string, unknown>, page = 'src/devtools/panel.html'): Promise<Reply> => new Promise(resolve => {
      const handler = runtimeMessageListeners[0];
      if (!handler) throw new Error('Missing worker handler');
      handler(message, { id: 'mock-ext-id', url: 'chrome-extension://mock/' + page },
        response => resolve(response as Reply));
    });
    const request = { type: 'GET_DEVTOOLS_POLICY_SNAPSHOT', tabId: 68 };
    beforeEach(() => {
      mockLocalStorageData.settings = { schemaVersion: 2, monitoringMode: 'all-sites', leadsEnabled: true };
      (chrome.permissions.getAll as Mock).mockResolvedValue({ origins: ['<all_urls>'] });
      (chrome.tabs.get as Mock).mockResolvedValue({ id: 68, url: 'https://app.example/', incognito: false });
    });
    it('rejects other extension pages at every S4 stage, even with a current stamp', async () => {
      const stamp = (await dispatch(request)).snapshot?.stamp;
      expect(stamp).toBeTruthy();
      for (const page of ['src/options/options.html', 'src/sidepanel/sidepanel.html', 'src/devtools/panel.html.extra']) {
        expect((await dispatch(request, page)).denied).toBe(true);
        const base = { tabId: 68, stamp, requestOrigin: 'https://app.example', resource: 'https://app.example/' };
        expect((await dispatch({ ...base, type: 'VALIDATE_DEVTOOLS_SUBMISSION' }, page)).type).not.toBe('DEVTOOLS_SUBMISSION_READY');
        expect((await dispatch({ ...base, type: 'DEVTOOLS_LEADS_COLLECTED', leads: [] }, page)).type).not.toBe('DEVTOOLS_ACCEPTED');
      }
    });
    it('denies mismatched tab IDs and malformed profile selectors before issuing a stamp', async () => {
      (chrome.tabs.get as Mock).mockResolvedValueOnce({ id: 69, url: 'https://app.example/', incognito: false });
      expect((await dispatch(request)).denied).toBe(true);
      Object.assign(mockLocalStorageData.settings as object, { activeScopeProfileId: 123 });
      expect((await dispatch(request)).denied).toBe(true);
    });
    it('accepts profile-less broad capture and rejects a commit after same-origin navigation', async () => {
      const snapshot = (await dispatch(request)).snapshot;
      expect(snapshot?.pageCaptureAllowed).toBe(true);
      expect(snapshot?.profileStatus).toBe('profile-not-configured');
      const message = { type: 'DEVTOOLS_LEADS_COLLECTED', tabId: 68, stamp: snapshot?.stamp,
        resource: 'https://app.example/api', requestOrigin: 'https://app.example', leads: [] };
      const preflight = { type: 'VALIDATE_DEVTOOLS_SUBMISSION', tabId: message.tabId, stamp: message.stamp,
        requestOrigin: message.requestOrigin, resource: message.resource };
      expect((await dispatch(preflight)).type).toBe('DEVTOOLS_SUBMISSION_READY');
      expect((await dispatch(message)).type).toBe('DEVTOOLS_ACCEPTED');
      tabGenerations.set(68, 1);
      expect((await dispatch(preflight)).type).not.toBe('DEVTOOLS_SUBMISSION_READY');
      expect((await dispatch(message)).type).not.toBe('DEVTOOLS_ACCEPTED');
    });
    it('denies missing broad grants, unresolved profiles, private tabs, closed tabs and restricted pages', async () => {
      (chrome.permissions.getAll as Mock).mockResolvedValueOnce({ origins: ['https://*/*'] });
      expect((await dispatch(request)).snapshot?.pageCaptureAllowed).toBe(false);
      Object.assign(mockLocalStorageData.settings as object, { activeScopeProfileId: 'missing' });
      expect((await dispatch(request)).snapshot?.profileStatus).toBe('profile-unresolved');
      (chrome.tabs.get as Mock).mockResolvedValueOnce({ url: 'https://app.example', incognito: true })
        .mockRejectedValueOnce(new Error('tab closed')).mockResolvedValueOnce({ url: 'about:blank', incognito: false });
      for (let i = 0; i < 3; i++) expect((await dispatch(request)).denied).toBe(true);
    });
  });

  describe('MEDIA_DISMISS_ACTION tri-valued privacy IPC boundary', () => {
    const dispatchRuntimeMessage = async (msg: Record<string, unknown>): Promise<{ success?: boolean; error?: string }> => {
      const listener = runtimeMessageListeners[0];
      if (!listener) throw new Error('Expected chrome.runtime.onMessage listener to be registered');
      return new Promise((resolve) => {
        const sender: chrome.runtime.MessageSender = {
          id: 'mock-ext-id',
          url: 'chrome-extension://mock/src/sidepanel/sidepanel.html',
        };
        const handledAsync = listener(msg, sender, (resp: unknown) => {
          resolve((resp as { success?: boolean; error?: string }) ?? {});
        });
        if (!handledAsync) {
          resolve({});
        }
      });
    };

    beforeEach(async () => {
      await globalMediaStore.clearAllDismissals();
      globalMediaStore.clearAll();
      (chrome.storage.local.set as Mock).mockClear();
    });

    it('keeps MEDIA_DISMISS_ACTION ephemeral when tab is absent from incognitoTabIds and tabStates, including delayed resolution and restore', async () => {
      const unknownTabId = 777;
      (chrome.tabs.get as Mock).mockRejectedValue(new Error('Tab privacy unavailable yet'));

      const setSpy = vi.spyOn(chrome.storage.local, 'set');
      const resUnknown = await dispatchRuntimeMessage({
        type: 'MEDIA_DISMISS_ACTION',
        action: 'dismiss',
        tabId: unknownTabId,
        topOrigin: 'https://dismiss.example',
        resourceClass: 'pdf',
        identity: 'id-unknown-1',
        sanitizedUrl: 'https://dismiss.example/private.pdf',
      });
      expect(resUnknown.success).toBe(true);
      // Unknown privacy MUST NOT persist to chrome.storage.local or appear in regular inventory
      expect(setSpy).not.toHaveBeenCalled();
      expect(globalMediaStore.getTabInventory(888, 'https://dismiss.example', true, false).mediaDismissals).toHaveLength(0);
      expect(globalMediaStore.getTabInventory(unknownTabId, 'https://dismiss.example', true).mediaDismissals).toHaveLength(1);

      // Missing tabId on IPC must likewise stay ephemeral
      const resNoTab = await dispatchRuntimeMessage({
        type: 'MEDIA_DISMISS_ACTION',
        action: 'dismiss',
        topOrigin: 'https://dismiss.example',
        resourceClass: 'pdf',
        identity: 'id-missing-tab',
        sanitizedUrl: 'https://dismiss.example/no-tab.pdf',
      });
      expect(resNoTab.success).toBe(true);
      expect(setSpy).not.toHaveBeenCalled();
      expect(globalMediaStore.getTabInventory(888, 'https://dismiss.example', true, false).mediaDismissals).toHaveLength(0);

      // Regular tab positively identified via tabStates.isIncognito === false persists cleanly
      const regularTabId = 778;
      tabStates.set(regularTabId, { isIncognito: false } as unknown as TabState);
      const resRegular = await dispatchRuntimeMessage({
        type: 'MEDIA_DISMISS_ACTION',
        action: 'dismiss',
        tabId: regularTabId,
        topOrigin: 'https://dismiss.example',
        resourceClass: 'pdf',
        identity: 'id-regular-1',
        sanitizedUrl: 'https://dismiss.example/public.pdf',
      });
      expect(resRegular.success).toBe(true);
      expect(setSpy).toHaveBeenCalledTimes(1);
      expect(globalMediaStore.getTabInventory(888, 'https://dismiss.example', true, false).mediaDismissals.map((d) => d.identity)).toEqual([
        'id-regular-1',
      ]);

      // Restore from an unresolved tab must NOT delete or persist regular dismissals
      setSpy.mockClear();
      const resRestoreUnknown = await dispatchRuntimeMessage({
        type: 'MEDIA_DISMISS_ACTION',
        action: 'restore',
        tabId: unknownTabId,
        topOrigin: 'https://dismiss.example',
        resourceClass: 'pdf',
        identity: 'id-regular-1',
      });
      expect(resRestoreUnknown.success).toBe(true);
      expect(setSpy).not.toHaveBeenCalled();
      expect(globalMediaStore.getTabInventory(888, 'https://dismiss.example', true, false).mediaDismissals).toHaveLength(1);
    });

    it('handles delayed tab-state resolution and positively isolates incognito vs regular IPC dismissals', async () => {
      const delayedTabId = 779;
      (chrome.tabs.get as Mock).mockRejectedValueOnce(new Error('Not ready'));

      // Phase 1: dismiss before tabStates knows privacy -> stays ephemeral
      const setSpy = vi.spyOn(chrome.storage.local, 'set');
      await dispatchRuntimeMessage({
        type: 'MEDIA_DISMISS_ACTION',
        action: 'dismiss',
        tabId: delayedTabId,
        topOrigin: 'https://delayed.example',
        resourceClass: 'archive',
        identity: 'id-before-resolve',
        sanitizedUrl: 'https://delayed.example/dump.zip',
      });
      expect(setSpy).not.toHaveBeenCalled();
      expect(globalMediaStore.getTabInventory(888, 'https://delayed.example', true, false).mediaDismissals).toHaveLength(0);

      // Phase 2a: Delayed resolution identifies tab 780 as positively incognito -> memory-only forever
      const privTabId = 780;
      incognitoTabIds.add(privTabId);
      await dispatchRuntimeMessage({
        type: 'MEDIA_DISMISS_ACTION',
        action: 'dismiss',
        tabId: privTabId,
        topOrigin: 'https://delayed.example',
        resourceClass: 'archive',
        identity: 'id-priv-only',
        sanitizedUrl: 'https://delayed.example/priv.zip',
      });
      expect(setSpy).not.toHaveBeenCalled();
      expect(globalMediaStore.getTabInventory(privTabId, 'https://delayed.example', true, true).mediaDismissals.map((d) => d.identity)).toEqual([
        'id-priv-only',
      ]);
      expect(globalMediaStore.getTabInventory(888, 'https://delayed.example', true, false).mediaDismissals).toHaveLength(0);

      // Phase 2b: Delayed resolution establishes regular tabStates entry for delayedTabId -> subsequent regular dismiss persists without leaking prior unknown dismissal
      tabStates.set(delayedTabId, { isIncognito: false } as unknown as TabState);
      await dispatchRuntimeMessage({
        type: 'MEDIA_DISMISS_ACTION',
        action: 'dismiss',
        tabId: delayedTabId,
        topOrigin: 'https://delayed.example',
        resourceClass: 'archive',
        identity: 'id-after-resolve',
        sanitizedUrl: 'https://delayed.example/regular.zip',
      });
      expect(setSpy).toHaveBeenCalledTimes(1);
      expect(globalMediaStore.getTabInventory(888, 'https://delayed.example', true, false).mediaDismissals.map((d) => d.identity)).toEqual([
        'id-after-resolve',
      ]);
      expect(globalMediaStore.getTabInventory(privTabId, 'https://delayed.example', true, true).mediaDismissals.map((d) => d.identity)).toEqual([
        'id-priv-only',
      ]);
    });

    it('CAP-04: never writes incognito or unresolved-privacy tab states to chrome.storage.session on hop completion', async () => {
      const privTabId = 901;
      const unknownTabId = 902;
      incognitoTabIds.add(privTabId);
      tabStates.set(privTabId, {
        tabId: privTabId,
        url: 'https://priv.example/a',
        origin: 'https://priv.example',
        hops: [],
        findings: [],
        cookies: [],
        grade: 'A',
        score: 100,
        scoreVersion: '1.0.0',
        scoreBreakdown: [],
        coverage: {
          hopsExpected: 0,
          hopsCaptured: 0,
          hasCache: false,
          hasServiceWorker: false,
          serviceWorkerStatus: 'not-controlled',
          serviceWorkerUrl: null,
          isRestricted: false,
          metaCspFound: false,
          metaCspPolicies: [],
        },
        subdomainTrust: { hasEscalationPath: false, vectors: [] },
        monitoredByUser: true,
        updatedAt: Date.now(),
        scopeStatus: 'unknown',
        isIncognito: true,
      });

      (chrome.tabs.get as Mock).mockRejectedValue(new Error('Tab privacy unresolved'));
      const setSessionSpy = vi.spyOn(SessionStorage, 'setTabState');
      const removeSessionSpy = vi.spyOn(SessionStorage, 'removeTabState');

      const baseHop = (id: string, url: string): Hop => ({
        requestId: id,
        url,
        status: 200,
        headers: { 'content-type': 'text/html' },
        rawHeaders: [{ name: 'Content-Type', value: 'text/html' }],
        fromCache: false,
        isHstsUpgrade: false,
        capturedAt: 'onResponseStarted',
        headersDiffer: false,
        timestamp: Date.now(),
        redirectCount: 0,
      });

      await onHopComplete(privTabId, baseHop('h-priv', 'https://priv.example/a'), undefined);
      await onHopComplete(unknownTabId, baseHop('h-unk', 'https://unk.example/b'), undefined);
      await new Promise((r) => setTimeout(r, 600));

      expect(setSessionSpy).not.toHaveBeenCalled();
      expect(removeSessionSpy).toHaveBeenCalled();
      expect(mockSessionStorageData[`tab:${privTabId}`]).toBeUndefined();
      expect(mockSessionStorageData[`tab:${unknownTabId}`]).toBeUndefined();
    });

    it('CAP-04: suppresses extension UI port broadcasts for first-navigation incognito and unresolved tabs', async () => {
      const privRaceTabId = 905;
      const unresolvedRaceTabId = 906;
      const portMessages: unknown[] = [];
      let portMsgCb: ((msg: unknown) => void) | undefined;
      const mockPort = {
        name: 'aculyx-sidepanel',
        postMessage: vi.fn((msg: unknown) => portMessages.push(msg)),
        onMessage: { addListener: vi.fn((cb: (msg: unknown) => void) => { portMsgCb = cb; }) },
        onDisconnect: { addListener: vi.fn() },
      } as unknown as chrome.runtime.Port;

      for (const listener of runtimeConnectListeners) {
        listener(mockPort);
      }
      portMsgCb?.({ type: 'SUBSCRIBE_TAB', tabId: privRaceTabId });
      portMsgCb?.({ type: 'SUBSCRIBE_TAB', tabId: unresolvedRaceTabId });
      portMessages.length = 0;

      (chrome.tabs.get as Mock).mockImplementation(async (id: number) => {
        await new Promise((r) => setTimeout(r, 15));
        if (id === privRaceTabId) return { id, incognito: true };
        throw new Error('Unresolved tab');
      });

      const firstNavHop = (id: string, url: string): Hop => ({
        requestId: id,
        url,
        status: 200,
        headers: { 'content-type': 'text/html', 'cache-control': 'public' },
        rawHeaders: [{ name: 'Content-Type', value: 'text/html' }],
        fromCache: false,
        isHstsUpgrade: false,
        capturedAt: 'onResponseStarted',
        headersDiffer: false,
        timestamp: Date.now(),
        redirectCount: 0,
      });

      // Simulate first navigation where isIncognito is initially unknown (undefined)
      await onHopComplete(privRaceTabId, firstNavHop('race-p1', 'https://incog-race.example/'), undefined);
      await onHopComplete(unresolvedRaceTabId, firstNavHop('race-u1', 'https://unk-race.example/'), undefined);
      await new Promise((r) => setTimeout(r, 200));

      const leakedBroadcasts = portMessages.filter(
        (m) =>
          typeof m === 'object' &&
          m !== null &&
          ((m as { type?: string }).type === 'TAB_STATE_UPDATE' ||
            (m as { type?: string }).type === 'LEAD_STATE_UPDATE'),
      );
      expect(leakedBroadcasts).toHaveLength(0);
      expect(mockSessionStorageData[`tab:${privRaceTabId}`]).toBeUndefined();
      expect(mockSessionStorageData[`tab:${unresolvedRaceTabId}`]).toBeUndefined();
    });
  });
});
