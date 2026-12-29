import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  registerCaptureListeners,
  clearInFlightCaptures,
  captureMap,
  inFlightRequests,
  registerParamHarvester,
  incognitoTabIds,
} from '../../src/background/capture';
import { CapturePolicy } from '../../src/background/capture-policy';
import type { Hop, ApiHop, SettingsV2, TabState } from '../../src/shared/types';
import { SettingsService } from '../../src/shared/settings';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';
import { assertNoSensitiveSecrets } from '../../src/shared/storage';

type Listener = (...args: unknown[]) => void;

describe('redirect response capture', () => {
  const listeners: Record<string, Listener> = {};
  const event = (name: string) => ({
    addListener: (listener: Listener) => {
      listeners[name] = listener;
    },
  });

  beforeEach(() => {
    for (const key of Object.keys(listeners)) delete listeners[key];
    CapturePolicy.setSnapshotForTesting({
      ready: true,
      revision: 1,
      mode: 'all-sites',
      broadGrantActive: true,
      grantedOrigins: new Set(),
    });
    const chromeMock = {
      webRequest: {
        onBeforeSendHeaders: event('onBeforeSendHeaders'),
        onHeadersReceived: event('onHeadersReceived'),
        onResponseStarted: event('onResponseStarted'),
        onBeforeRedirect: event('onBeforeRedirect'),
        onErrorOccurred: event('onErrorOccurred'),
        onCompleted: event('onCompleted'),
      },
    } as unknown as typeof chrome;
    vi.stubGlobal('chrome', chromeMock);
  });

  it('emits an intermediate redirect response with its headers before the final hop', () => {
    const hops: Hop[] = [];
    registerCaptureListeners((_tabId, hop) => hops.push(hop));

    listeners['onHeadersReceived']?.({
      type: 'main_frame',
      tabId: 4,
      requestId: 'redirect-chain',
      url: 'https://first.example/start',
      statusCode: 302,
      responseHeaders: [{ name: 'Content-Security-Policy', value: "default-src 'self'" }],
      timeStamp: 100,
    });
    listeners['onBeforeRedirect']?.({
      type: 'main_frame',
      tabId: 4,
      requestId: 'redirect-chain',
      url: 'https://first.example/start',
      redirectUrl: 'https://second.example/final',
      statusCode: 302,
      timeStamp: 101,
    });

    expect(hops).toHaveLength(1);
    expect(hops[0]?.url).toBe('https://first.example/start');
    expect(hops[0]?.status).toBe(302);
    expect(hops[0]?.headers['content-security-policy']).toBe("default-src 'self'");

    listeners['onHeadersReceived']?.({
      type: 'main_frame',
      tabId: 4,
      requestId: 'redirect-chain',
      url: 'https://second.example/final',
      statusCode: 200,
      responseHeaders: [],
      timeStamp: 102,
    });
    listeners['onResponseStarted']?.({
      type: 'main_frame',
      tabId: 4,
      requestId: 'redirect-chain',
      url: 'https://second.example/final',
      statusCode: 200,
      responseHeaders: [],
      fromCache: false,
      timeStamp: 103,
    });

    expect(hops.map((hop) => hop.url)).toEqual([
      'https://first.example/start',
      'https://second.example/final',
    ]);
  });

  it('captures XHR/fetch requests and invokes onApiHopComplete with sanitized URL and Origin', () => {
    const hops: Hop[] = [];
    const apiHops: ApiHop[] = [];
    registerCaptureListeners(
      (_tabId, hop) => hops.push(hop),
      (apiHop) => apiHops.push(apiHop),
    );

    // 1. Simulate onBeforeSendHeaders with an Origin header and sensitive token in query param
    listeners['onBeforeSendHeaders']?.({
      type: 'xmlhttprequest',
      tabId: 5,
      requestId: 'api-req-1',
      method: 'POST',
      url: 'https://api.example.com/v1/users?token=secret123&page=1',
      requestHeaders: [
        { name: 'Origin', value: 'https://app.example.com' },
        { name: 'User-Agent', value: 'TestAgent' },
      ],
      timeStamp: 200,
    });

    // 2. Simulate onResponseStarted
    listeners['onResponseStarted']?.({
      type: 'xmlhttprequest',
      tabId: 5,
      requestId: 'api-req-1',
      url: 'https://api.example.com/v1/users?token=secret123&page=1',
      statusCode: 200,
      responseHeaders: [
        { name: 'Access-Control-Allow-Origin', value: 'https://app.example.com' },
        { name: 'Access-Control-Allow-Credentials', value: 'true' },
        { name: 'Content-Type', value: 'application/json' },
      ],
      fromCache: false,
      timeStamp: 250,
    });

    // Verify main hops is empty (API calls don't pollute document hops)
    expect(hops).toHaveLength(0);

    // Verify apiHops received the correctly processed ApiHop
    expect(apiHops).toHaveLength(1);
    const api = apiHops[0];
    expect(api?.tabId).toBe(5);
    expect(api?.requestId).toBe('api-req-1');
    expect(api?.method).toBe('POST');
    expect(api?.requestOrigin).toBe('https://app.example.com');
    expect(api?.normalizedPath).toBe('https://api.example.com/v1/users');
    // Verify query parameters were completely stripped for privacy!
    expect(api?.url).toBe('https://api.example.com/v1/users');
    expect(api?.headers['access-control-allow-origin']).toBe('https://app.example.com');
  });

  it('cleans up in-flight requests on error or completion', () => {
    let capturedApi: ApiHop | null = null;
    registerCaptureListeners(
      () => {},
      (api) => { capturedApi = api; },
    );

    listeners['onBeforeSendHeaders']?.({
      type: 'xmlhttprequest',
      tabId: 5,
      requestId: 'api-error-1',
      method: 'GET',
      url: 'https://api.example.com/v1/fail',
      requestHeaders: [{ name: 'Origin', value: 'https://app.example.com' }],
      timeStamp: 300,
    });

    // Simulate network error before response
    listeners['onErrorOccurred']?.({
      type: 'xmlhttprequest',
      tabId: 5,
      requestId: 'api-error-1',
    });

    // Now if onResponseStarted fires later without metadata, method falls back to 'GET' and origin is undefined
    listeners['onResponseStarted']?.({
      type: 'xmlhttprequest',
      tabId: 5,
      requestId: 'api-error-1',
      url: 'https://api.example.com/v1/fail',
      statusCode: 500,
      responseHeaders: [],
      fromCache: false,
      timeStamp: 350,
    });

    expect(capturedApi).not.toBeNull();
    expect((capturedApi as unknown as ApiHop)?.requestOrigin).toBeUndefined();
  });

  it('redacts sensitive path segments in normalizedPath and hop URLs', () => {
    const hops: Hop[] = [];
    const apiHops: ApiHop[] = [];
    registerCaptureListeners(
      (_tabId, hop) => hops.push(hop),
      (apiHop) => apiHops.push(apiHop),
    );

    // Main frame navigation with sensitive path segment and query parameter
    listeners['onHeadersReceived']?.({
      type: 'main_frame',
      tabId: 6,
      requestId: 'doc-reset-1',
      url: 'https://example.com/reset/4f53cda18c2baa0c0354bb5f9a?token=supersecret',
      statusCode: 200,
      responseHeaders: [],
      timeStamp: 400,
    });
    listeners['onResponseStarted']?.({
      type: 'main_frame',
      tabId: 6,
      requestId: 'doc-reset-1',
      url: 'https://example.com/reset/4f53cda18c2baa0c0354bb5f9a?token=supersecret',
      statusCode: 200,
      responseHeaders: [],
      fromCache: false,
      timeStamp: 401,
    });

    expect(hops).toHaveLength(1);
    expect(hops[0]?.url).toBe('https://example.com/reset/[token]');

    // API request with UUID and secret path keyword
    listeners['onResponseStarted']?.({
      type: 'xmlhttprequest',
      tabId: 6,
      requestId: 'api-reset-1',
      url: 'https://api.example.com/v1/auth/a1b2c3d4e5f6a7b8c9d0e1f2/verify',
      statusCode: 200,
      responseHeaders: [],
      fromCache: false,
      timeStamp: 402,
    });

    expect(apiHops).toHaveLength(1);
    expect(apiHops[0]?.normalizedPath).toBe('https://api.example.com/v1/auth/[token]/verify');
    expect(apiHops[0]?.url).toBe('https://api.example.com/v1/auth/[token]/verify');
  });

  it('redacts Set-Cookie, Cookie, and Authorization header values in captured main_frame and API responses (synthetic canary test)', () => {
    const hops: Hop[] = [];
    const apiHops: ApiHop[] = [];
    registerCaptureListeners(
      (_tabId, hop) => hops.push(hop),
      (apiHop) => apiHops.push(apiHop),
    );

    const canaryCookie = 'session=V2_SYNTHETIC_CANARY; Path=/; Secure; HttpOnly; SameSite=Lax';
    const canaryAuth = 'Bearer V2_SYNTHETIC_CANARY_AUTH';

    // 1. Navigation request setting the canary cookie
    listeners['onHeadersReceived']?.({
      type: 'main_frame',
      tabId: 7,
      requestId: 'doc-canary-1',
      url: 'https://example.com/login',
      statusCode: 200,
      responseHeaders: [
        { name: 'Set-Cookie', value: canaryCookie },
        { name: 'Authorization', value: canaryAuth },
      ],
      timeStamp: 500,
    });
    listeners['onResponseStarted']?.({
      type: 'main_frame',
      tabId: 7,
      requestId: 'doc-canary-1',
      url: 'https://example.com/login',
      statusCode: 200,
      responseHeaders: [
        { name: 'Set-Cookie', value: canaryCookie },
        { name: 'Authorization', value: canaryAuth },
      ],
      fromCache: false,
      timeStamp: 501,
    });

    expect(hops).toHaveLength(1);
    const hop = hops[0];
    expect(hop).toBeDefined();
    if (hop === undefined) throw new Error('Expected hop to be defined');
    expect(hop.headers['set-cookie']).toBe('session=[REDACTED]; Path=/; Secure; HttpOnly; SameSite=Lax');
    expect(hop.headers['set-cookie']).not.toContain('V2_SYNTHETIC_CANARY');
    expect(hop.headers['authorization']).toBe('[REDACTED]');
    expect(hop.rawHeaders.find((h) => h.name.toLowerCase() === 'set-cookie')?.value).toBe('session=[REDACTED]; Path=/; Secure; HttpOnly; SameSite=Lax');
    expect(JSON.stringify(hop)).not.toContain('V2_SYNTHETIC_CANARY');

    // 2. API response setting canary cookie
    listeners['onResponseStarted']?.({
      type: 'xmlhttprequest',
      tabId: 7,
      requestId: 'api-canary-1',
      url: 'https://example.com/api/user',
      statusCode: 200,
      responseHeaders: [
        { name: 'Set-Cookie', value: canaryCookie },
      ],
      fromCache: false,
      timeStamp: 502,
    });

    expect(apiHops).toHaveLength(1);
    const apiHop = apiHops[0];
    expect(apiHop).toBeDefined();
    if (apiHop === undefined) throw new Error('Expected apiHop to be defined');
    expect(apiHop.headers['set-cookie']).toBe('session=[REDACTED]; Path=/; Secure; HttpOnly; SameSite=Lax');
    expect(apiHop.rawHeaders.find((h) => h.name.toLowerCase() === 'set-cookie')?.value).toBe('session=[REDACTED]; Path=/; Secure; HttpOnly; SameSite=Lax');
    expect(JSON.stringify(apiHop)).not.toContain('V2_SYNTHETIC_CANARY');
  });

  describe('Off mode capture gating and in-flight cleanup', () => {
    it('stops capturing navigation and API hops when mode is off', () => {
      CapturePolicy.setSnapshotForTesting({
        ready: true,
        revision: 2,
        mode: 'off',
        broadGrantActive: false,
        grantedOrigins: new Set(),
      });
      const getCachedSpy = vi.spyOn(SettingsService, 'getCachedSettings').mockReturnValue({
        ...DEFAULT_SETTINGS,
        monitoringMode: 'off',
      });

      const hops: Hop[] = [];
      const apiHops: ApiHop[] = [];
      registerCaptureListeners(
        (_tabId, hop) => hops.push(hop),
        (apiHop) => apiHops.push(apiHop),
      );

      try {
        // Attempt navigation capture in Off mode
        listeners['onHeadersReceived']?.({
          type: 'main_frame',
          tabId: 10,
          requestId: 'req-off-1',
          url: 'https://example.com/',
          statusCode: 200,
          responseHeaders: [{ name: 'Content-Security-Policy', value: "default-src 'self'" }],
          timeStamp: 1000,
        });

        expect(captureMap.has('req-off-1')).toBe(false);

        listeners['onResponseStarted']?.({
          type: 'main_frame',
          tabId: 10,
          requestId: 'req-off-1',
          url: 'https://example.com/',
          statusCode: 200,
          responseHeaders: [{ name: 'Content-Security-Policy', value: "default-src 'self'" }],
          fromCache: false,
          timeStamp: 1001,
        });

        expect(hops).toHaveLength(0);

        // Attempt API capture in Off mode
        listeners['onBeforeSendHeaders']?.({
          type: 'xmlhttprequest',
          tabId: 10,
          requestId: 'api-off-1',
          method: 'GET',
          url: 'https://api.example.com/data',
          requestHeaders: [],
          timeStamp: 1002,
        });

        expect(inFlightRequests.has('api-off-1')).toBe(false);

        listeners['onResponseStarted']?.({
          type: 'xmlhttprequest',
          tabId: 10,
          requestId: 'api-off-1',
          url: 'https://api.example.com/data',
          statusCode: 200,
          responseHeaders: [],
          fromCache: false,
          timeStamp: 1003,
        });

        expect(apiHops).toHaveLength(0);
      } finally {
        getCachedSpy.mockRestore();
      }
    });

    it('clearInFlightCaptures empties captureMap and inFlightRequests', () => {
      captureMap.set('c1', {
        tabId: 1,
        url: 'https://test.com',
        status: 200,
        headersReceived: null,
        rawHeadersReceived: [],
        headersStarted: null,
        rawHeadersStarted: [],
        fromCache: false,
        wasRedirected: false,
        timestamp: 1,
        redirectCount: 0,
      });
      inFlightRequests.set('req1', { method: 'GET', timestamp: 1 });

      expect(captureMap.size).toBe(1);
      expect(inFlightRequests.size).toBe(1);

      clearInFlightCaptures();

      expect(captureMap.size).toBe(0);
      expect(inFlightRequests.size).toBe(0);
    });

    it('cleanup listeners still run for requests already started', () => {
      registerCaptureListeners(() => {});

      // Request started
      captureMap.set('in-flight-err', {
        tabId: 1,
        url: 'https://test.com',
        status: 200,
        headersReceived: null,
        rawHeadersReceived: [],
        headersStarted: null,
        rawHeadersStarted: [],
        fromCache: false,
        wasRedirected: false,
        timestamp: 1,
        redirectCount: 0,
      });
      inFlightRequests.set('in-flight-err', { method: 'GET', timestamp: 1 });

      // onErrorOccurred runs
      listeners['onErrorOccurred']?.({
        requestId: 'in-flight-err',
      });

      expect(captureMap.has('in-flight-err')).toBe(false);
      expect(inFlightRequests.has('in-flight-err')).toBe(false);
    });
  });

  describe('WS1 1A: Central synchronous CapturePolicySnapshot boundary pre-filtering', () => {
    it('fails closed before hydration: no captureMap or inFlightRequests entry created', () => {
      CapturePolicy.resetSnapshotForTesting(); // ready: false

      registerCaptureListeners(() => {});

      // Navigation request arrives before hydration
      listeners['onHeadersReceived']?.({
        type: 'main_frame',
        tabId: 10,
        requestId: 'pre-hydrate-nav',
        url: 'https://example.com/',
        statusCode: 200,
        responseHeaders: [{ name: 'Content-Security-Policy', value: "default-src 'self'" }],
        timeStamp: 100,
      });

      expect(captureMap.has('pre-hydrate-nav')).toBe(false);

      // XHR request arrives before hydration
      listeners['onBeforeSendHeaders']?.({
        type: 'xmlhttprequest',
        tabId: 10,
        requestId: 'pre-hydrate-xhr',
        method: 'POST',
        url: 'https://example.com/api',
        requestHeaders: [],
        timeStamp: 101,
      });

      expect(inFlightRequests.has('pre-hydrate-xhr')).toBe(false);
    });

    it('fails closed on storage or settings error during refresh', async () => {
      const getSettingsSpy = vi.spyOn(SettingsService, 'getSettings').mockRejectedValue(new Error('Storage failure'));

      try {
        await CapturePolicy.refreshSnapshot();
        const snapshot = CapturePolicy.getSnapshot();
        expect(snapshot.ready).toBe(false);
        expect(snapshot.mode).toBe('off');

        registerCaptureListeners(() => {});

        listeners['onHeadersReceived']?.({
          type: 'main_frame',
          tabId: 11,
          requestId: 'err-nav',
          url: 'https://example.com/',
          statusCode: 200,
          responseHeaders: [],
          timeStamp: 200,
        });

        expect(captureMap.has('err-nav')).toBe(false);
      } finally {
        getSettingsSpy.mockRestore();
      }
    });

    it('per-site without exact origin grant: drops request at boundary without creating entries', () => {
      CapturePolicy.setSnapshotForTesting({
        ready: true,
        revision: 10,
        mode: 'per-site',
        broadGrantActive: false,
        grantedOrigins: new Set(['https://allowed.com']),
      });

      registerCaptureListeners(() => {});

      // Navigation to unpermitted origin
      listeners['onHeadersReceived']?.({
        type: 'main_frame',
        tabId: 12,
        requestId: 'unpermitted-nav',
        url: 'https://not-allowed.com/',
        statusCode: 200,
        responseHeaders: [],
        timeStamp: 300,
      });

      expect(captureMap.has('unpermitted-nav')).toBe(false);

      // XHR to unpermitted origin
      listeners['onBeforeSendHeaders']?.({
        type: 'xmlhttprequest',
        tabId: 12,
        requestId: 'unpermitted-xhr',
        method: 'GET',
        url: 'https://not-allowed.com/data',
        requestHeaders: [],
        timeStamp: 301,
      });

      expect(inFlightRequests.has('unpermitted-xhr')).toBe(false);
    });

    it('per-site with broad grant conflict: pauses capture and drops entries in both maps', () => {
      CapturePolicy.setSnapshotForTesting({
        ready: true,
        revision: 11,
        mode: 'per-site',
        broadGrantActive: true, // Conflict: broad grant active in per-site mode!
        grantedOrigins: new Set(['https://example.com']),
      });

      registerCaptureListeners(() => {});

      listeners['onHeadersReceived']?.({
        type: 'main_frame',
        tabId: 13,
        requestId: 'conflict-nav',
        url: 'https://example.com/',
        statusCode: 200,
        responseHeaders: [],
        timeStamp: 400,
      });

      expect(captureMap.has('conflict-nav')).toBe(false);

      listeners['onBeforeSendHeaders']?.({
        type: 'xmlhttprequest',
        tabId: 13,
        requestId: 'conflict-xhr',
        method: 'GET',
        url: 'https://example.com/api',
        requestHeaders: [],
        timeStamp: 401,
      });

      expect(inFlightRequests.has('conflict-xhr')).toBe(false);
    });

    it('allowed narrow per-site capture successfully allocates metadata and captures response', () => {
      CapturePolicy.setSnapshotForTesting({
        ready: true,
        revision: 12,
        mode: 'per-site',
        broadGrantActive: false,
        grantedOrigins: new Set(['https://permitted.example.com']),
      });

      const hops: Hop[] = [];
      const apiHops: ApiHop[] = [];
      registerCaptureListeners(
        (_tabId, hop) => hops.push(hop),
        (apiHop) => apiHops.push(apiHop),
      );

      // Permitted navigation
      listeners['onHeadersReceived']?.({
        type: 'main_frame',
        tabId: 14,
        requestId: 'permitted-nav',
        url: 'https://permitted.example.com/dashboard',
        statusCode: 200,
        responseHeaders: [{ name: 'Content-Security-Policy', value: "default-src 'self'" }],
        timeStamp: 500,
      });

      expect(captureMap.has('permitted-nav')).toBe(true);

      listeners['onResponseStarted']?.({
        type: 'main_frame',
        tabId: 14,
        requestId: 'permitted-nav',
        url: 'https://permitted.example.com/dashboard',
        statusCode: 200,
        responseHeaders: [{ name: 'Content-Security-Policy', value: "default-src 'self'" }],
        fromCache: false,
        timeStamp: 501,
      });

      expect(hops).toHaveLength(1);
      expect(hops[0]?.url).toBe('https://permitted.example.com/dashboard');

      // Permitted API call
      listeners['onBeforeSendHeaders']?.({
        type: 'xmlhttprequest',
        tabId: 14,
        requestId: 'permitted-xhr',
        method: 'GET',
        url: 'https://permitted.example.com/api/status',
        requestHeaders: [],
        timeStamp: 502,
      });

      expect(inFlightRequests.has('permitted-xhr')).toBe(true);

      listeners['onResponseStarted']?.({
        type: 'xmlhttprequest',
        tabId: 14,
        requestId: 'permitted-xhr',
        url: 'https://permitted.example.com/api/status',
        statusCode: 200,
        responseHeaders: [],
        fromCache: false,
        timeStamp: 503,
      });

      expect(apiHops).toHaveLength(1);
    });

    it('allowed narrow per-site capture matches URLs with non-standard ports against host permission', () => {
      CapturePolicy.setSnapshotForTesting({
        ready: true,
        revision: 13,
        mode: 'per-site',
        broadGrantActive: false,
        grantedOrigins: new Set(['http://127.0.0.1']),
      });

      const hops: Hop[] = [];
      registerCaptureListeners((_tabId, hop) => hops.push(hop));

      listeners['onHeadersReceived']?.({
        type: 'main_frame',
        tabId: 15,
        requestId: 'port-nav',
        url: 'http://127.0.0.1:3464/cookie-test',
        statusCode: 200,
        responseHeaders: [{ name: 'set-cookie', value: 'session=123' }],
        timeStamp: 600,
      });

      expect(captureMap.has('port-nav')).toBe(true);

      listeners['onResponseStarted']?.({
        type: 'main_frame',
        tabId: 15,
        requestId: 'port-nav',
        url: 'http://127.0.0.1:3464/cookie-test',
        statusCode: 200,
        responseHeaders: [{ name: 'set-cookie', value: 'session=123' }],
        fromCache: false,
        timeStamp: 601,
      });

      expect(hops).toHaveLength(1);
      expect(hops[0]?.url).toBe('http://127.0.0.1:3464/cookie-test');
    });

    it('monotonic revisions prevent stale async refresh from overwriting newer snapshot', async () => {
      CapturePolicy.resetSnapshotForTesting();
      let resolveFirst!: (value: SettingsV2) => void;
      const firstPromise = new Promise<SettingsV2>((resolve) => { resolveFirst = resolve; });

      const getSettingsSpy = vi.spyOn(SettingsService, 'getSettings');

      // First refresh is slow
      getSettingsSpy.mockImplementationOnce(() => firstPromise);

      const p1 = CapturePolicy.refreshSnapshot();

      // Second refresh resolves quickly with newer mode 'off'
      getSettingsSpy.mockResolvedValueOnce({
        ...DEFAULT_SETTINGS,
        monitoringMode: 'off',
      });

      const p2 = await CapturePolicy.refreshSnapshot();
      expect(p2.mode).toBe('off');
      expect(p2.revision).toBe(2);

      // Now first refresh finally completes with old mode 'all-sites'
      resolveFirst({
        ...DEFAULT_SETTINGS,
        monitoringMode: 'all-sites',
      });
      await p1;

      // Stale revision must NOT overwrite newer revision!
      const current = CapturePolicy.getSnapshot();
      expect(current.mode).toBe('off');
      expect(current.revision).toBe(2);

      getSettingsSpy.mockRestore();
    });

    it('S1 parameter harvester is NOT invoked when capture is disabled (mode: off)', () => {
      CapturePolicy.setSnapshotForTesting({
        ready: true,
        revision: 10,
        mode: 'off',
        broadGrantActive: false,
        grantedOrigins: new Set(),
      });

      const harvested: Array<{ url: string; params: string[]; tabId: number }> = [];
      registerParamHarvester((url, params, tabId) => harvested.push({ url, params, tabId }));
      registerCaptureListeners(() => undefined);

      listeners['onBeforeSendHeaders']?.({
        type: 'main_frame',
        tabId: 5,
        requestId: 'req-harvest-off',
        url: 'https://example.com/search?q=test&redirect=https://evil.com',
        timeStamp: 700,
      });

      expect(harvested).toHaveLength(0);
    });

    it('S1 parameter harvester is NOT invoked for incognito tabs', () => {
      CapturePolicy.setSnapshotForTesting({
        ready: true,
        revision: 11,
        mode: 'all-sites',
        broadGrantActive: true,
        grantedOrigins: new Set(),
      });

      incognitoTabIds.add(99);

      const harvested: Array<{ url: string; params: string[]; tabId: number }> = [];
      registerParamHarvester((url, params, tabId) => harvested.push({ url, params, tabId }));
      registerCaptureListeners(() => undefined);

      listeners['onBeforeSendHeaders']?.({
        type: 'main_frame',
        tabId: 99,
        requestId: 'req-harvest-incog',
        url: 'https://example.com/account?secret_token=12345',
        timeStamp: 701,
      });

      expect(harvested).toHaveLength(0);
      incognitoTabIds.delete(99);
    });

    it('S1 parameter harvester extracts parameters after capture policy passes for regular tabs', () => {
      CapturePolicy.setSnapshotForTesting({
        ready: true,
        revision: 12,
        mode: 'all-sites',
        broadGrantActive: true,
        grantedOrigins: new Set(),
      });

      const harvested: Array<{ url: string; params: string[]; tabId: number }> = [];
      registerParamHarvester((url, params, tabId) => harvested.push({ url, params, tabId }));
      registerCaptureListeners(() => undefined);

      listeners['onBeforeSendHeaders']?.({
        type: 'main_frame',
        tabId: 10,
        requestId: 'req-harvest-allowed',
        url: 'https://example.com/api?target=admin&debug=true',
        timeStamp: 702,
      });

      expect(harvested).toHaveLength(1);
      expect(harvested[0]?.tabId).toBe(10);
      expect(harvested[0]?.params).toContain('target');
      expect(harvested[0]?.params).toContain('debug');
    });
  });

  describe('Priority 1 capture redaction & scope/incognito boundary regressions (CAP-01..CAP-04)', () => {
    it('CAP-01: redacts all comma-folded and newline-folded Set-Cookie entries while preserving Expires dates', () => {
      CapturePolicy.setSnapshotForTesting({
        ready: true,
        revision: 20,
        mode: 'all-sites',
        broadGrantActive: true,
        grantedOrigins: new Set(),
      });

      const hops: Hop[] = [];
      registerCaptureListeners((_tabId, hop) => hops.push(hop));

      const foldedCookie =
        'first=FIRST_SECRET_CANARY_111; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, second=SECOND_SECRET_CANARY_222; Path=/; HttpOnly';

      listeners['onResponseStarted']?.({
        type: 'main_frame',
        tabId: 12,
        requestId: 'req-folded-cookie',
        url: 'https://example.com/folded',
        statusCode: 200,
        responseHeaders: [
          { name: 'Set-Cookie', value: foldedCookie },
          { name: 'Set-Cookie', value: 'third=THIRD_CANARY_333; Secure\nfourth=FOURTH_CANARY_444; Path=/' },
        ],
        fromCache: false,
        timeStamp: 800,
      });

      expect(hops).toHaveLength(1);
      const serialized = JSON.stringify(hops[0]);
      expect(serialized).not.toContain('FIRST_SECRET_CANARY_111');
      expect(serialized).not.toContain('SECOND_SECRET_CANARY_222');
      expect(serialized).not.toContain('THIRD_CANARY_333');
      expect(serialized).not.toContain('FOURTH_CANARY_444');
      const setCookieRaw = hops[0]?.rawHeaders.filter((h) => h.name.toLowerCase() === 'set-cookie') ?? [];
      expect(setCookieRaw.length).toBeGreaterThanOrEqual(2);

      const unsafeTabState: TabState = {
        tabId: 12,
        url: 'https://example.com/folded',
        origin: 'https://example.com',
        hops: [
          {
            requestId: 'bad-hop',
            url: 'https://example.com/folded',
            status: 200,
            headers: {
              'set-cookie': 'a=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 GMT, b=UNREDACTED_SECOND_CANARY',
            },
            rawHeaders: [],
            fromCache: false,
            isHstsUpgrade: false,
            capturedAt: 'onResponseStarted',
            headersDiffer: false,
            timestamp: 801,
          },
        ],
        findings: [],
        cookies: [],
        grade: 'A',
        score: 100,
        scoreVersion: '1.0.0',
        scoreBreakdown: [],
        coverage: {
          hopsExpected: 1,
          hopsCaptured: 1,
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
        updatedAt: 801,
        scopeStatus: 'unknown',
        isIncognito: false,
      };
      expect(() => assertNoSensitiveSecrets(unsafeTabState)).toThrow(/set-cookie/i);

      // CAP-NEW-01: Attribute-named later cookies (Path, Expires, Domain, SameSite, Secure) must split & redact cleanly
      const attrHops: Hop[] = [];
      registerCaptureListeners((_tabId, hop) => attrHops.push(hop));
      listeners['onResponseStarted']?.({
        type: 'main_frame',
        tabId: 12,
        requestId: 'req-attr-collision',
        url: 'https://example.com/attr-collision',
        statusCode: 200,
        responseHeaders: [
          { name: 'Set-Cookie', value: 'a=FIRST_SEC; Path=/, Path=PATH_CANARY_901; Secure' },
          {
            name: 'Set-Cookie',
            value: 'b=FIRST_EXP; Expires=Wed, 21 Oct 2026 07:28:00 GMT, Expires=EXP_CANARY_902; Domain=.example.com, Domain=DOM_CANARY_903; Path=/',
          },
          { name: 'Set-Cookie', value: 'c=FIRST_SS; Secure, SameSite=SS_CANARY_904; HttpOnly' },
        ],
        fromCache: false,
        timeStamp: 805,
      });
      expect(attrHops).toHaveLength(1);
      const attrSerialized = JSON.stringify(attrHops[0]);
      for (const secret of ['FIRST_SEC', 'PATH_CANARY_901', 'FIRST_EXP', 'EXP_CANARY_902', 'DOM_CANARY_903', 'FIRST_SS', 'SS_CANARY_904']) {
        expect(attrSerialized).not.toContain(secret);
      }

      const baseUnsafeHop = unsafeTabState.hops[0];
      if (!baseUnsafeHop) throw new Error('Expected unsafe hop');
      const unredactedAttrState: TabState = {
        ...unsafeTabState,
        hops: [
          {
            ...baseUnsafeHop,
            headers: {
              'set-cookie': 'a=[REDACTED]; Path=/, Path=LEAKED_ATTR_COOKIE_VAL; Secure',
            },
          },
        ],
      };
      expect(() => assertNoSensitiveSecrets(unredactedAttrState)).toThrow(/set-cookie/i);
    });

    it('CAP-02: redacts unrecognized credential header names and PEM/credential-shaped header values', () => {
      CapturePolicy.setSnapshotForTesting({
        ready: true,
        revision: 21,
        mode: 'all-sites',
        broadGrantActive: true,
        grantedOrigins: new Set(),
      });

      const apiHops: ApiHop[] = [];
      registerCaptureListeners(() => undefined, (apiHop) => apiHops.push(apiHop));

      listeners['onResponseStarted']?.({
        type: 'xmlhttprequest',
        tabId: 13,
        requestId: 'req-cred-hdr',
        url: 'https://example.com/api/session',
        statusCode: 200,
        responseHeaders: [
          { name: 'X-Session-Token', value: 'SESS_TOK_CANARY_001' },
          { name: 'X-Refresh-Token', value: 'REF_TOK_CANARY_002' },
          { name: 'X-Custom-Diagnostic', value: 'Bearer BEARER_VAL_CANARY_003' },
          { name: 'X-Private-Key', value: '-----BEGIN RSA PRIVATE KEY-----\nPEM_CANARY_004\n-----END RSA PRIVATE KEY-----' },
          { name: 'X-Custom-Vault', value: '-----BEGIN EC PRIVATE KEY-----\nEC_PEM_CANARY_005\n-----END EC PRIVATE KEY-----' },
          { name: 'X-Client-Secret', value: 'CLIENT_SEC_CANARY_006' },
          { name: 'X-Service-Key', value: 'SVC_KEY_CANARY_007' },
        ],
        fromCache: false,
        timeStamp: 810,
      });

      expect(apiHops).toHaveLength(1);
      const serialized = JSON.stringify(apiHops[0]);
      for (const canary of [
        'SESS_TOK_CANARY_001',
        'REF_TOK_CANARY_002',
        'BEARER_VAL_CANARY_003',
        'PEM_CANARY_004',
        'EC_PEM_CANARY_005',
        'CLIENT_SEC_CANARY_006',
        'SVC_KEY_CANARY_007',
      ]) {
        expect(serialized).not.toContain(canary);
      }

      const unsafeState: TabState = {
        tabId: 13,
        url: 'https://example.com/api/session',
        origin: 'https://example.com',
        hops: [
          {
            requestId: 'bad-cred-hdr',
            url: 'https://example.com/api/session',
            status: 200,
            headers: { 'x-private-key': '-----BEGIN RSA PRIVATE KEY----- SECRET_KEY_CANARY' },
            rawHeaders: [{ name: 'X-Private-Key', value: '-----BEGIN RSA PRIVATE KEY----- SECRET_KEY_CANARY' }],
            fromCache: false,
            isHstsUpgrade: false,
            capturedAt: 'onResponseStarted',
            headersDiffer: false,
            timestamp: 811,
          },
        ],
        findings: [],
        cookies: [],
        grade: 'A',
        score: 100,
        scoreVersion: '1.0.0',
        scoreBreakdown: [],
        coverage: {
          hopsExpected: 1,
          hopsCaptured: 1,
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
        updatedAt: 811,
        scopeStatus: 'unknown',
        isIncognito: false,
      };
      expect(() => assertNoSensitiveSecrets(unsafeState)).toThrow(/X-Private-Key|x-private-key/i);
    });

    it('CAP-03 & CAP-04: rejects unknown targets in sync/async CapturePolicy.evaluate and skips known incognito tabs early', async () => {
      CapturePolicy.setSnapshotForTesting({
        ready: true,
        revision: 22,
        mode: 'all-sites',
        broadGrantActive: true,
        grantedOrigins: new Set(),
        activeScopeProfile: {
          id: 'p1',
          name: 'Strict Target',
          rules: [{ type: 'include', pattern: 'target.example' }],
        },
        activeScopeUnresolved: false,
      });

      expect(CapturePolicy.isCaptureAllowedAtBoundary('https://unlisted.other.com/page')).toBe(false);
      expect(CapturePolicy.isCaptureAllowedAtBoundary('https://target.example/page')).toBe(true);

      const getSettingsSpy = vi.spyOn(SettingsService, 'getSettings').mockResolvedValue({
        ...DEFAULT_SETTINGS,
        monitoringMode: 'all-sites',
        activeScopeProfileId: 'p1',
        scopeProfiles: [{ id: 'p1', name: 'Strict Target', rules: [{ type: 'include', pattern: 'target.example' }] }],
      });
      (globalThis as unknown as { chrome: { permissions: { getAll: () => Promise<{ origins: string[] }>; contains: () => Promise<boolean> } } }).chrome.permissions = {
        getAll: () => Promise.resolve({ origins: ['<all_urls>'] }),
        contains: () => Promise.resolve(true),
      };
      try {
        const asyncDenied = await CapturePolicy.evaluate('https://unlisted.other.com/async');
        expect(asyncDenied.allowed).toBe(false);
        expect(asyncDenied.reason).toBe('out-of-scope');
        const asyncAllowed = await CapturePolicy.evaluate('https://target.example/async');
        expect(asyncAllowed.allowed).toBe(true);
      } finally {
        getSettingsSpy.mockRestore();
      }

      const hops: Hop[] = [];
      registerCaptureListeners((_tabId, hop) => hops.push(hop));
      incognitoTabIds.add(88);
      try {
        listeners['onHeadersReceived']?.({
          type: 'main_frame',
          tabId: 88,
          requestId: 'incog-early-1',
          url: 'https://target.example/private',
          statusCode: 200,
          responseHeaders: [],
          timeStamp: 820,
        });
        expect(captureMap.has('incog-early-1')).toBe(false);

        listeners['onResponseStarted']?.({
          type: 'main_frame',
          tabId: 88,
          requestId: 'incog-early-1',
          url: 'https://target.example/private',
          statusCode: 200,
          responseHeaders: [],
          fromCache: false,
          timeStamp: 821,
        });
        expect(hops).toHaveLength(0);
      } finally {
        incognitoTabIds.delete(88);
      }
    });
  });
});
