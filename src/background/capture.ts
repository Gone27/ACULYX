/**
 * capture.ts
 *
 * Registers chrome.webRequest listeners that intercept HTTP response headers
 * at two distinct pipeline stages:
 *
 *   1. onHeadersReceived  — headers as the browser first sees them (may differ
 *                           from final values if extensions modify them).
 *   2. onResponseStarted  — final headers after all modifications.
 *
 * Comparing the two snapshots lets us detect header mutations by other
 * extensions or intermediaries (headersDiffer flag on the Hop).
 *
 * Captures top-level (`main_frame`) navigations and in-page `xmlhttprequest` (XHR/fetch)
 * API responses. Passive sub-resources (images, stylesheets, fonts, iframes) are excluded
 * to avoid noise. All captures are strictly origin-gated and require user permission.
 */

import { normalizeHeaders, headersDiffer, sanitizeUrlForStorage, redactUrlPath, redactHeaderValue } from '../rules/utils';
import type { Hop, ApiHop } from '../shared/types';
import type { MediaResponseMetadataHint } from '../leads/media-contracts';
import { extractMediaResponseHint } from '../leads/detectors/media-correlation';
import { getTabGeneration } from './generations';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/**
 * Intermediate capture state accumulated across the two WebRequest events
 * for a single requestId.
 */
export interface PartialCapture {
  /** The tab that owns this request. */
  tabId: number;
  /** Final URL after any server-side rewrites. */
  url: string;
  /** HTTP status code (populated on onResponseStarted). */
  status: number;
  /** Normalised headers from onHeadersReceived. */
  headersReceived: Record<string, string> | null;
  /** Raw header array from onHeadersReceived. */
  rawHeadersReceived: Array<{ name: string; value: string }>;
  /** Normalised headers from onResponseStarted. */
  headersStarted: Record<string, string> | null;
  /** Raw header array from onResponseStarted. */
  rawHeadersStarted: Array<{ name: string; value: string }>;
  /** Whether the response was served from cache. */
  fromCache: boolean;
  /** Whether a redirect was detected before the final response. */
  wasRedirected: boolean;
  /** Timestamp of the first event. */
  timestamp: number;
  /** Number of redirects observed for this request. */
  redirectCount: number;
  /** True if the tab is incognito. Undefined when privacy status is unknown. */
  isIncognito?: boolean | undefined;
  /** Navigation generation */
  generation?: number;
}

// ---------------------------------------------------------------------------
// In-flight capture store
// ---------------------------------------------------------------------------

export const incognitoTabIds = new Set<number>();

/**
 * Keyed by Chrome's `requestId`.  Entries are created on onHeadersReceived
 * and deleted after onResponseStarted finishes processing.
 */
export const captureMap: Map<string, PartialCapture> = new Map();


/**
 * Keyed by Chrome's `requestId`. In-flight request metadata for XHR/Fetch.
 */
export const inFlightRequests: Map<
  string,
  { method: string; origin?: string | undefined; timestamp: number; generation?: number }
> = new Map();

/**
 * Immediately clears all in-flight capture maps (used on transition to Off mode).
 */
export function clearInFlightCaptures(): void {
  captureMap.clear();
  inFlightRequests.clear();
  redirectCounts.clear();
}

// ---------------------------------------------------------------------------
// Hop builder helpers
// ---------------------------------------------------------------------------

/**
 * Detect the Non-Authoritative-Reason: HSTS header (case-insensitive name)
 * which indicates the browser silently upgraded the request from HTTP→HTTPS.
 */
function detectHstsUpgrade(raw: Array<{ name: string; value: string }>): boolean {
  return raw.some(
    (h) =>
      h.name.toLowerCase() === 'non-authoritative-reason' &&
      h.value.toUpperCase() === 'HSTS',
  );
}

/**
 * Convert a chrome.webRequest.HttpHeader array to the project's raw-header
 * format, ensuring the value is always a string.
 */
function toRawHeaders(
  headers: chrome.webRequest.HttpHeader[],
): Array<{ name: string; value: string }> {
  return headers.map((h) => ({
    name: h.name,
    value: redactHeaderValue(h.name, h.value ?? ''),
  }));
}

import { CapturePolicy, isCaptureAllowedAtBoundary } from './capture-policy';

/**
 * Checks whether capture is currently active and permitted for this URL.
 * Evaluates the synchronous fail-closed CapturePolicySnapshot at the listener boundary.
 */
export function isCaptureActiveForUrl(url: string): boolean {
  return isCaptureAllowedAtBoundary(url, CapturePolicy.getSnapshot());
}

export type ParamHarvesterCallback = (url: string, paramNames: string[], tabId: number, isIncognito?: boolean) => void;
let paramHarvesterCallback: ParamHarvesterCallback | null = null;

export function registerParamHarvester(cb: ParamHarvesterCallback): void {
  paramHarvesterCallback = cb;
}

export function extractRawQueryParams(rawUrl: string): string[] {
  try {
    const qIndex = rawUrl.indexOf('?');
    if (qIndex === -1) return [];
    const hashIndex = rawUrl.indexOf('#', qIndex);
    const search = hashIndex !== -1 ? rawUrl.slice(qIndex, hashIndex) : rawUrl.slice(qIndex);
    const params = new URLSearchParams(search);
    const names = new Set<string>();
    params.forEach((_, key) => {
      if (key && key.trim().length > 0) {
        names.add(key.trim());
      }
    });
    return Array.from(names);
  } catch {
    return [];
  }
}

/**
 * Registers all WebRequest listeners needed to capture response hops.
 *
 * @param onHopComplete - Callback invoked for every captured response, including
 *   intermediate redirect responses.
 * @param onApiHopComplete - Optional callback invoked for each captured XHR/Fetch response.
 */
export const redirectCounts = new Map<string, number>();

interface WebRequestListenerEvent<TDetails> {
  addListener: (
    callback: (details: TDetails) => void,
    filter: chrome.webRequest.RequestFilter,
    opt?: string[],
  ) => void;
}

function addListenerSafe<TDetails>(
  event: WebRequestListenerEvent<TDetails>,
  callback: (details: TDetails) => void,
  filter: chrome.webRequest.RequestFilter,
  optExtra: string[],
): void {
  try {
    event.addListener(callback, filter, optExtra);
  } catch {
    const fallbackOpt = optExtra.filter((opt) => opt !== 'extraHeaders');
    try {
      if (fallbackOpt.length > 0) {
        event.addListener(callback, filter, fallbackOpt);
      } else {
        event.addListener(callback, filter);
      }
    } catch (err) {
      // eslint-disable-next-line no-console
      console.warn('[Capture] Failed to register listener:', err);
    }
  }
}

/**
 * Registers all WebRequest listeners needed to capture response hops.
 *
 * @param onHopComplete - Callback invoked for every captured response, including
 *   intermediate redirect responses.
 * @param onApiHopComplete - Optional callback invoked for each captured XHR/Fetch response.
 */
export function registerCaptureListeners(
  onHopComplete: (tabId: number, hop: Hop, isIncognito: boolean | undefined) => void,
  onApiHopComplete?: (apiHop: ApiHop, isIncognito: boolean | undefined) => void,
  onThirdPartyBlocked?: (tabId: number, url: string) => void,
  onMediaResponseMetadata?: (tabId: number, hint: MediaResponseMetadataHint) => void,
): void {
  const filter: chrome.webRequest.RequestFilter = { urls: ['<all_urls>'] };
  const extraInfoSpec: string[] = ['responseHeaders', 'extraHeaders'];

  addListenerSafe(
    chrome.webRequest.onBeforeSendHeaders,
    (details: chrome.webRequest.WebRequestHeadersDetails): void => {
      if (details.tabId < 0) return;

      const isIncog = incognitoTabIds.has(details.tabId);
      if (isIncog) return;
      const snapshot = CapturePolicy.getSnapshot();
      const isAllowed = isCaptureActiveForUrl(details.url);

      if (!isAllowed) {
        if (snapshot.ready && snapshot.mode === 'per-site' && details.type !== 'main_frame') {
          if (onThirdPartyBlocked) {
            onThirdPartyBlocked(details.tabId, details.url);
          }
        }
        return;
      }

      // S1: Extract query parameter names AFTER capture policy check and ONLY for non-incognito tabs
      if (!isIncog) {
        const rawParamNames = extractRawQueryParams(details.url);
        if (rawParamNames.length > 0 && paramHarvesterCallback) {
          try {
            paramHarvesterCallback(details.url, rawParamNames, details.tabId, isIncog);
          } catch {
            // Fail-safe
          }
        }
      }

      // ONLY track XHR/fetch requests
      if (details.type !== 'xmlhttprequest') return;

      const originHeader = details.requestHeaders?.find(
        (h) => h.name.toLowerCase() === 'origin',
      )?.value;
      // Bound the map size to prevent memory leaks if responses never finish
      if (inFlightRequests.size > 100) {
        const oldestKey = inFlightRequests.keys().next().value;
        if (oldestKey !== undefined) inFlightRequests.delete(oldestKey);
      }
      inFlightRequests.set(details.requestId, {
        method: details.method,
        origin: originHeader,
        timestamp: details.timeStamp,
        generation: getTabGeneration(details.tabId),
      });
    },
    filter,
    ['requestHeaders', 'extraHeaders'],
  );

  // Clean up in-flight request tracking on error or completion
  chrome.webRequest.onErrorOccurred.addListener((details) => {
    inFlightRequests.delete(details.requestId);
    captureMap.delete(details.requestId);
    redirectCounts.delete(details.requestId);
  }, filter);
  chrome.webRequest.onCompleted.addListener((details) => {
    inFlightRequests.delete(details.requestId);
    captureMap.delete(details.requestId);
    redirectCounts.delete(details.requestId);
  }, filter);

  // -------------------------------------------------------------------------
  // Stage 1 — onHeadersReceived
  // -------------------------------------------------------------------------
  addListenerSafe(
    chrome.webRequest.onHeadersReceived,
    (details: chrome.webRequest.WebResponseHeadersDetails): void => {
      // Only track top-level navigation and subframe frames.
      if ((details.type !== 'main_frame' && details.type !== 'sub_frame') || details.tabId < 0) return;
      if (incognitoTabIds.has(details.tabId)) return;
      if (!isCaptureActiveForUrl(details.url)) return;

      const raw = details.responseHeaders ?? [];
      const isIncog = incognitoTabIds.has(details.tabId) ? true : undefined;
      const partial: PartialCapture = {
        tabId: details.tabId,
        url: details.url,
        status: details.statusCode,
        headersReceived: normalizeHeaders(raw),
        rawHeadersReceived: toRawHeaders(raw),
        headersStarted: null,
        rawHeadersStarted: [],
        fromCache: false, // not available at this stage
        wasRedirected: false,
        timestamp: details.timeStamp,
        redirectCount: redirectCounts.get(details.requestId) ?? 0,
        isIncognito: isIncog,
        generation: getTabGeneration(details.tabId),
      };

      captureMap.set(details.requestId, partial);
    },
    filter,
    extraInfoSpec,
  );

  // -------------------------------------------------------------------------
  // Stage 2 — onResponseStarted
  // -------------------------------------------------------------------------
  addListenerSafe(
    chrome.webRequest.onResponseStarted,
    (details: chrome.webRequest.WebResponseCacheDetails): void => {
      if (details.tabId >= 0 && incognitoTabIds.has(details.tabId)) return;
      if (
        onMediaResponseMetadata !== undefined &&
        details.tabId >= 0 &&
        !incognitoTabIds.has(details.tabId) &&
        isCaptureActiveForUrl(details.url) &&
        (
          details.type === 'main_frame' ||
          details.type === 'sub_frame' ||
          details.type === 'image' ||
          details.type === 'media' ||
          details.type === 'object' ||
          details.type === 'other' ||
          details.type === 'xmlhttprequest'
        )
      ) {
        try {
          const mediaHeaders = normalizeHeaders(details.responseHeaders ?? []);
          const cleanMediaUrl = sanitizeUrlForStorage(details.url);
          const hint = extractMediaResponseHint(cleanMediaUrl, details.statusCode, mediaHeaders);
          onMediaResponseMetadata(details.tabId, hint);
        } catch {
          // Ignore malformed metadata extraction safely
        }
      }

      // Route XHR/Fetch responses to the API callback, if registered.
      if (details.type === 'xmlhttprequest' && details.tabId >= 0) {
        const reqMeta = inFlightRequests.get(details.requestId);
        inFlightRequests.delete(details.requestId);

        if (incognitoTabIds.has(details.tabId)) return;
        if (!isCaptureActiveForUrl(details.url)) return;
        if (onApiHopComplete === undefined) return;

        const raw = details.responseHeaders ?? [];
        const apiHeaders = normalizeHeaders(raw);
        const apiRawHeaders = toRawHeaders(raw);
        let normalizedPath: string;
        try {
          const u = new URL(details.url);
          normalizedPath = u.origin + redactUrlPath(u.pathname);
        } catch {
          normalizedPath = sanitizeUrlForStorage(details.url);
        }
        const sanitizedUrl = sanitizeUrlForStorage(details.url);
        const apiHop: ApiHop = {
          requestId: details.requestId,
          tabId: details.tabId,
          url: sanitizedUrl,
          normalizedPath,
          method: reqMeta?.method ?? 'GET',
          requestOrigin: reqMeta?.origin,
          status: details.statusCode,
          headers: apiHeaders,
          rawHeaders: apiRawHeaders,
          timestamp: reqMeta?.timestamp ?? details.timeStamp,
          fromCache: details.fromCache ?? false,
          generation: reqMeta?.generation ?? getTabGeneration(details.tabId),
        };
        const isIncog = incognitoTabIds.has(details.tabId) ? true : undefined;
        try {
          const res = onApiHopComplete(apiHop, isIncog) as unknown;
          if (res instanceof Promise) {
            res.catch(() => {});
          }
        } catch {
          // Safe fail-closed: avoid crashing service worker
        }
        return;
      }

      if ((details.type !== 'main_frame' && details.type !== 'sub_frame') || details.tabId < 0) return;

      if (!isCaptureActiveForUrl(details.url)) {
        captureMap.delete(details.requestId);
        redirectCounts.delete(details.requestId);
        return;
      }

      const raw = details.responseHeaders ?? [];
      const normalised = normalizeHeaders(raw);
      const rawHeaders = toRawHeaders(raw);

      const finalRedirectCount = redirectCounts.get(details.requestId) ?? 0;
      redirectCounts.delete(details.requestId);

      // Retrieve (or lazily create) the partial capture started in stage 1.
      let partial = captureMap.get(details.requestId);
      if (!partial) {
        // onHeadersReceived was missed (e.g. very fast cached response).
        // Build a minimal partial so we can still emit a hop.
        const isIncog = incognitoTabIds.has(details.tabId) ? true : undefined;
        partial = {
          tabId: details.tabId,
          url: sanitizeUrlForStorage(details.url),
          status: details.statusCode,
          headersReceived: null,
          rawHeadersReceived: [],
          headersStarted: null,
          rawHeadersStarted: [],
          fromCache: details.fromCache ?? false,
          wasRedirected: false,
          timestamp: details.timeStamp,
          redirectCount: finalRedirectCount,
          isIncognito: isIncog,
          generation: getTabGeneration(details.tabId),
        };
      } else {
        partial.redirectCount = finalRedirectCount;
      }

      const sanitizedUrl = sanitizeUrlForStorage(details.url);

      // Fill in stage-2 data.
      partial.headersStarted = normalised;
      partial.rawHeadersStarted = rawHeaders;
      partial.fromCache = details.fromCache ?? false;
      partial.status = details.statusCode;
      partial.url = sanitizedUrl;

      // Decide which raw-header snapshot to expose as the canonical one.
      // We prefer the stage-2 (onResponseStarted) snapshot as the final truth.
      const canonicalRaw = rawHeaders;
      const canonicalNormalised = normalised;

      // Compare the two snapshots (if both exist) to detect mutations.
      const differ =
        partial.headersReceived !== null
          ? headersDiffer(partial.headersReceived, canonicalNormalised)
          : false;

      // Construct the completed Hop.
      const hop: Hop = {
        requestMethod: details.method,
        requestId: details.requestId,
        url: sanitizedUrl,
        status: details.statusCode,
        headers: canonicalNormalised,
        rawHeaders: canonicalRaw,
        fromCache: partial.fromCache,
        isHstsUpgrade: detectHstsUpgrade(canonicalRaw),
        capturedAt: 'onResponseStarted',
        headersDiffer: differ,
        timestamp: partial.timestamp,
        redirectCount: partial.redirectCount,
        generation: partial.generation ?? getTabGeneration(details.tabId),
        ...(details.type === 'sub_frame' ? { isSubFrame: true } : {}),
      };

      // Clean up in-flight state.
      captureMap.delete(details.requestId);

      // Notify the orchestrator safely.
      try {
        const res = onHopComplete(details.tabId, hop, partial.isIncognito) as unknown;
        if (res instanceof Promise) {
          res.catch(() => {});
        }
      } catch {
        // Safe fail-closed: avoid crashing service worker
      }
    },
    filter,
    extraInfoSpec,
  );

  // -------------------------------------------------------------------------
  // Redirect tracking — onBeforeRedirect
  // -------------------------------------------------------------------------
  // Redirects produce a response (3xx) before the final response, so we record
  // them in captureMap and mark the capture as having been redirected.
  // The correlate/rule engine can inspect the hop chain if desired.
  addListenerSafe(
    chrome.webRequest.onBeforeRedirect,
    (details: chrome.webRequest.WebRedirectionResponseDetails): void => {
      if ((details.type !== 'main_frame' && details.type !== 'sub_frame') || details.tabId < 0) return;
      if (incognitoTabIds.has(details.tabId)) {
        captureMap.delete(details.requestId);
        redirectCounts.delete(details.requestId);
        return;
      }
      if (!isCaptureActiveForUrl(details.url)) {
        captureMap.delete(details.requestId);
        redirectCounts.delete(details.requestId);
        return;
      }

      const existing = captureMap.get(details.requestId);
      const currentCount = (redirectCounts.get(details.requestId) ?? 0) + 1;
      redirectCounts.set(details.requestId, currentCount);

      const raw = details.responseHeaders ?? existing?.rawHeadersReceived ?? [];
      const headers = normalizeHeaders(raw);
      const rawHeaders = toRawHeaders(raw);
      const beforeHeaders = existing?.headersReceived;
      const hop: Hop = {
        requestMethod: details.method,
        requestId: details.requestId,
        url: sanitizeUrlForStorage(details.url),
        status: details.statusCode,
        headers,
        rawHeaders,
        fromCache: false,
        isHstsUpgrade: detectHstsUpgrade(rawHeaders),
        capturedAt: 'onHeadersReceived',
        headersDiffer: beforeHeaders !== null && beforeHeaders !== undefined
          ? headersDiffer(beforeHeaders, headers)
          : false,
        timestamp: existing?.timestamp ?? details.timeStamp,
        redirectCount: currentCount,
        generation: existing?.generation ?? getTabGeneration(details.tabId),
        ...(details.type === 'sub_frame' ? { isSubFrame: true } : {}),
      };

      const isIncog = existing?.isIncognito ?? (incognitoTabIds.has(details.tabId) ? true : undefined);
      captureMap.delete(details.requestId);
      void onHopComplete(details.tabId, hop, isIncog);
    },
    filter,
    extraInfoSpec,
  );
}
