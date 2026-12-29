/**
 * dom-collector.ts - Sensor 2 (S2)
 *
 * Isolated-world content script running at document_idle.
 * Extracts DOM structures, forms, scripts, iframes, meta tags, comments,
 * hydration data, resource timing, and storage key names (NEVER storage values).
 * Dispatches DOM_LEADS_COLLECTED to the background service worker.
 * Also listens for CustomEvents from S3 (main-world-hooks) and relays them to background.
 */

import type { GetCollectorGateResponse, RecheckCollectorGateMessage, RecheckCollectorGateResponse } from '../shared/messaging';

export interface ExtractedFormInput {
  name?: string | undefined;
  type?: string | undefined;
}

export interface ExtractedFormData {
  action: string;
  method: string;
  inputNames: string[];
  inputs?: ExtractedFormInput[] | undefined;
}

export interface ExtractedIframeData {
  src: string;
  sandbox: string;
  allow: string;
}

export interface ExtractedScriptData {
  src: string;
  inlineContent?: string | undefined;
  sourceMappingURL?: string | undefined;
}

export interface ExtractedLinkData {
  href: string;
  rel?: string | undefined;
}

export interface ExtractedMetaData {
  name: string;
  content: string;
  generator?: string | undefined;
}

export interface ExtractedHydrationGlobals {
  nextData?: string | undefined;
  nuxt?: string | undefined;
  initialState?: string | undefined;
  apolloState?: string | undefined;
  env?: string | undefined;
}

export interface DomCollectionResult {
  forms: ExtractedFormData[];
  iframes: ExtractedIframeData[];
  scripts: ExtractedScriptData[];
  links: ExtractedLinkData[];
  metaTags: ExtractedMetaData[];
  comments: string[];
  hydrationGlobals: ExtractedHydrationGlobals;
  /** Validated lowercase hostnames from PerformanceResourceTiming entries (no URLs, paths, queries, fragments, or credentials). */
  resourceTiming: string[];
  storageKeyNames: {
    localStorage: string[];
    sessionStorage: string[];
  };
  mediaObservations?: DomResourceCollectionPayload | undefined;
}

const INLINE_SCRIPT_BUDGET_BYTES = 256 * 1024; // 256 KiB budget
const MAX_SINGLE_SCRIPT_BYTES = 64 * 1024;
const MAX_COMMENTS = 50;
const MAX_COMMENT_LENGTH = 512;
const MAX_LINKS = 500;
const MAX_RESOURCES = 500;

const EMAIL_PII_REDACT_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const SSN_PII_REDACT_RE = /\b\d{3}-\d{2}-\d{4}\b/g;
const COMMENT_AUTH_TOKEN_REDACT_RE = /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/gi;

function sanitizeDomSnippet(raw: string, maxLen: number): string {
  const sliced = raw.slice(0, maxLen);
  return sliced
    .replace(EMAIL_PII_REDACT_RE, '[email]')
    .replace(SSN_PII_REDACT_RE, '[ssn]');
}

function sanitizeCommentSnippet(raw: string, maxLen: number): string {
  return sanitizeDomSnippet(raw, maxLen).replace(COMMENT_AUTH_TOKEN_REDACT_RE, '[auth-redacted]');
}

export interface CollectDomOptions {
  collectLeads?: boolean;
  collectMedia?: boolean;
  collectHydration?: boolean;
  onlyNewTiming?: boolean;
}

export function collectDomLeads(options?: CollectDomOptions): DomCollectionResult {
  const shouldCollectLeads = options?.collectLeads !== false;
  const shouldCollectMedia = options?.collectMedia !== false;
  const shouldCollectHydration = shouldCollectLeads && options?.collectHydration === true;
  const baseLeads = shouldCollectLeads
    ? collectGenericDomSignals(shouldCollectHydration)
    : {
        forms: [] as ExtractedFormData[],
        iframes: [] as ExtractedIframeData[],
        scripts: [] as ExtractedScriptData[],
        links: [] as ExtractedLinkData[],
        metaTags: [] as ExtractedMetaData[],
        comments: [] as string[],
        hydrationGlobals: {} as ExtractedHydrationGlobals,
        resourceTiming: [] as string[],
        storageKeyNames: { localStorage: [] as string[], sessionStorage: [] as string[] },
      };

  return {
    ...baseLeads,
    ...(shouldCollectMedia ? { mediaObservations: collectMediaObservations(1, 1, options?.onlyNewTiming === true) } : {}),
  };
}

export function sanitizeResourceTimingHost(rawName: string): string | null {
  if (typeof rawName !== 'string' || rawName.length === 0 || rawName.length > 4096) {
    return null;
  }
  try {
    const parsed = new URL(rawName);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    const host = parsed.hostname.toLowerCase();
    if (host.length === 0 || host.length > 253) {
      return null;
    }
    const verified = new URL(`https://${host}`);
    return verified.hostname.toLowerCase();
  } catch {
    return null;
  }
}

function collectGenericDomSignals(collectHydration: boolean): Omit<DomCollectionResult, 'mediaObservations'> {
  // 1. Forms
  const forms: ExtractedFormData[] = [];
  const formElements = Array.from(document.querySelectorAll('form'));
  for (const form of formElements) {
    const rawAction = form.getAttribute('action') ?? '';
    const action = sanitizeClientUrl(rawAction);
    const method = (form.getAttribute('method') ?? 'GET').toUpperCase();
    const inputNames: string[] = [];
    const inputs: ExtractedFormInput[] = [];
    const controls = form.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(
      'input, textarea, select'
    );
    for (const ctrl of Array.from(controls)) {
      const nameAttr = ctrl.getAttribute('name');
      const name = typeof nameAttr === 'string' && nameAttr.trim().length > 0 ? nameAttr.trim() : undefined;
      const rawType = ctrl instanceof HTMLInputElement
        ? (ctrl.getAttribute('type') ?? 'text')
        : ctrl.tagName.toLowerCase();
      const type = rawType.trim().toLowerCase();

      if (name !== undefined) {
        inputNames.push(name);
      }
      inputs.push({
        name,
        type: type.length > 0 ? type : undefined,
      });
    }
    forms.push({ action, method, inputNames, inputs });
  }

  // 2. Iframes
  const iframes: ExtractedIframeData[] = [];
  const iframeElements = Array.from(document.querySelectorAll('iframe'));
  for (const iframe of iframeElements) {
    iframes.push({
      src: sanitizeClientUrl(iframe.getAttribute('src') ?? ''),
      sandbox: iframe.getAttribute('sandbox') ?? '',
      allow: iframe.getAttribute('allow') ?? '',
    });
  }

  // 3. Scripts
  const scripts: ExtractedScriptData[] = [];
  let remainingBudget = INLINE_SCRIPT_BUDGET_BYTES;
  const scriptElements = Array.from(document.querySelectorAll('script'));

  for (const script of scriptElements) {
    const rawSrc = script.getAttribute('src') ?? '';
    const src = sanitizeClientUrl(rawSrc);
    let inlineContent: string | undefined;
    let sourceMappingURL: string | undefined;

    const rawText = script.textContent ?? '';
    // Check for sourceMappingURL in both inline and linked script annotations
    const mapMatch = rawText.match(/\/\/[#@]\s*sourceMappingURL=([^\s]+)/) ??
                     rawText.match(/\/\*[#@]\s*sourceMappingURL=([^\s]+)\s*\*\//);
    if (mapMatch !== null && mapMatch[1] !== undefined && mapMatch[1].length > 0) {
      const rawSmUrl = mapMatch[1].trim();
      if (!rawSmUrl.toLowerCase().startsWith('data:')) {
        const sanitizedSm = sanitizeClientUrl(rawSmUrl.slice(0, 1024));
        if (sanitizedSm.length > 0) {
          sourceMappingURL = sanitizedSm;
        }
      }
    }

    if (src.length === 0 && rawText.length > 0 && remainingBudget > 0) {
      const cleanedText = rawText
        .replace(/(\/\/[#@]\s*sourceMappingURL=)([^\s]+)/g, (_m, prefix: string, urlTok: string) =>
          urlTok.trim().toLowerCase().startsWith('data:')
            ? `${prefix}[data-redacted]`
            : `${prefix}${sanitizeClientUrl(urlTok)}`,
        )
        .replace(/(\/\*[#@]\s*sourceMappingURL=)([^\s]+)(\s*\*\/)/g, (_m, prefix: string, urlTok: string, suffix: string) =>
          urlTok.trim().toLowerCase().startsWith('data:')
            ? `${prefix}[data-redacted]${suffix}`
            : `${prefix}${sanitizeClientUrl(urlTok)}${suffix}`,
        );
      const sliceLen = Math.min(cleanedText.length, MAX_SINGLE_SCRIPT_BYTES, remainingBudget);
      inlineContent = sanitizeDomSnippet(cleanedText, sliceLen);
      remainingBudget -= sliceLen;
    }

    scripts.push({
      src,
      inlineContent,
      sourceMappingURL,
    });
  }

  // 4. Links
  const links: ExtractedLinkData[] = [];
  const linkElements = Array.from(document.querySelectorAll('a[href]')).slice(0, MAX_LINKS);
  for (const a of linkElements) {
    links.push({
      href: sanitizeClientUrl(a.getAttribute('href') ?? ''),
      rel: a.getAttribute('rel') ?? undefined,
    });
  }

  // 5. Meta tags (unused generic meta content is not forwarded across IPC)
  const metaTags: ExtractedMetaData[] = [];

  // 6. HTML Comments
  const comments: string[] = [];
  try {
    const iterator = document.createNodeIterator(document, NodeFilter.SHOW_COMMENT);
    let node: Node | null;
    let count = 0;
    while ((node = iterator.nextNode()) !== null && count < MAX_COMMENTS) {
      const val = node.nodeValue?.trim();
      if (typeof val === 'string' && val.length > 0) {
        comments.push(sanitizeCommentSnippet(val, MAX_COMMENT_LENGTH));
        count++;
      }
    }
  } catch {
    // Ignore iterator errors
  }

  // 7. Framework Hydration Globals (only collected when explicit Deep Mode is enabled)
  const hydrationGlobals: ExtractedHydrationGlobals = {};
  if (collectHydration) {
    const nextDataEl = document.getElementById('__NEXT_DATA__');
    if (nextDataEl !== null && typeof nextDataEl.textContent === 'string' && nextDataEl.textContent.length > 0) {
      hydrationGlobals.nextData = sanitizeDomSnippet(nextDataEl.textContent, 50_000);
    }

    const nuxtDataEl = document.getElementById('__NUXT_DATA__');
    if (nuxtDataEl !== null && typeof nuxtDataEl.textContent === 'string' && nuxtDataEl.textContent.length > 0) {
      hydrationGlobals.nuxt = sanitizeDomSnippet(nuxtDataEl.textContent, 50_000);
    }

    for (const script of scriptElements) {
      const txt = script.textContent ?? '';
      if (hydrationGlobals.nuxt === undefined && txt.includes('window.__NUXT__')) {
        hydrationGlobals.nuxt = sanitizeDomSnippet(txt, 50_000);
      }
      if (hydrationGlobals.initialState === undefined && txt.includes('__INITIAL_STATE__')) {
        hydrationGlobals.initialState = sanitizeDomSnippet(txt, 50_000);
      }
      if (hydrationGlobals.apolloState === undefined && txt.includes('__APOLLO_STATE__')) {
        hydrationGlobals.apolloState = sanitizeDomSnippet(txt, 50_000);
      }
      if (hydrationGlobals.env === undefined && (txt.includes('window.__ENV__') || txt.includes('window.ENV'))) {
        hydrationGlobals.env = sanitizeDomSnippet(txt, 50_000);
      }
    }

    const rootDataEnv = document.documentElement.getAttribute('data-env') ?? document.body?.getAttribute('data-env');
    if (typeof rootDataEnv === 'string' && rootDataEnv.length > 0 && hydrationGlobals.env === undefined) {
      hydrationGlobals.env = sanitizeDomSnippet(rootDataEnv, 4096);
    }
  }

  // 8. Performance resource timing (reduced to deduplicated validated hostnames only)
  const resourceTiming: string[] = [];
  const seenTimingHosts = new Set<string>();
  try {
    if (typeof performance !== 'undefined' && typeof performance.getEntriesByType === 'function') {
      const entries = performance.getEntriesByType('resource');
      for (let i = 0; i < Math.min(entries.length, MAX_RESOURCES); i++) {
        const item = entries[i];
        if (item !== undefined && typeof item.name === 'string' && item.name.length > 0) {
          const safeHost = sanitizeResourceTimingHost(item.name);
          if (safeHost !== null && !seenTimingHosts.has(safeHost)) {
            seenTimingHosts.add(safeHost);
            resourceTiming.push(safeHost);
          }
        }
      }
    }
  } catch {
    // Ignore performance timing errors
  }

  // 9. Storage Key Names (ONLY KEYS, NEVER VALUES)
  const localStorageKeys: string[] = [];
  const sessionStorageKeys: string[] = [];

  try {
    if (typeof window !== 'undefined' && 'localStorage' in window && window.localStorage !== null) {
      for (let i = 0; i < window.localStorage.length; i++) {
        const key = window.localStorage.key(i);
        if (typeof key === 'string' && key.length > 0) {
          localStorageKeys.push(key);
        }
      }
    }
  } catch {
    // Cross-origin or sandbox security error
  }

  try {
    if (typeof window !== 'undefined' && 'sessionStorage' in window && window.sessionStorage !== null) {
      for (let i = 0; i < window.sessionStorage.length; i++) {
        const key = window.sessionStorage.key(i);
        if (typeof key === 'string' && key.length > 0) {
          sessionStorageKeys.push(key);
        }
      }
    }
  } catch {
    // Cross-origin or sandbox security error
  }

  return {
    forms,
    iframes,
    scripts,
    links,
    metaTags,
    comments,
    hydrationGlobals,
    resourceTiming,
    storageKeyNames: {
      localStorage: localStorageKeys,
      sessionStorage: sessionStorageKeys,
    },
  };
}

const COLLECTOR_DOC_PATH_SUFFIX_RE = /\.(?:m3u8|mpd|pdf|docx?|docm|dotx?|dotm|xlsx?|xlsm|xlsb|xltx?|pptx?|pptm|ppsx?|potx?|odt|ott|ods|ots|odp|otp|rtf|csv|vtt|srt|ttml|dfxp|mp4|webm|mov|m4v|mkv|mp3|wav|ogg|m4a|aac|flac|zip|tar|gz|tgz|7z|bak|sql|env|log)$/i;
const COLLECTOR_DOTENV_BASENAME_RE = /^\.env(?:\.[a-z0-9_-]{1,32})?$/i;

/**
 * HTML Living Standard srcset parser: extracts URL + descriptor pairs without naive comma splitting.
 */
export function parseSrcsetAttribute(srcset: string): Array<{ url: string; descriptor?: string }> {
  if (typeof srcset !== 'string' || srcset.length === 0 || srcset.length > 16384) return [];
  const results: Array<{ url: string; descriptor?: string }> = [];
  let pos = 0;
  const len = srcset.length;

  while (pos < len && results.length < 32) {
    while (pos < len && (srcset[pos] === ' ' || srcset[pos] === '\t' || srcset[pos] === '\n' || srcset[pos] === '\r' || srcset[pos] === ',')) {
      pos += 1;
    }
    if (pos >= len) break;

    const urlStart = pos;
    while (pos < len && srcset[pos] !== ' ' && srcset[pos] !== '\t' && srcset[pos] !== '\n' && srcset[pos] !== '\r') {
      pos += 1;
    }
    let url = srcset.slice(urlStart, pos);
    if (url.endsWith(',')) {
      // Wait for descriptor-less entry ending with comma unless embedded commas inside URL
      let trailingCommas = 0;
      while (trailingCommas < url.length && url[url.length - 1 - trailingCommas] === ',') {
        trailingCommas += 1;
      }
      if (trailingCommas > 0) {
        url = url.slice(0, url.length - trailingCommas);
        if (url.length > 0) results.push({ url });
        continue;
      }
    }

    while (pos < len && (srcset[pos] === ' ' || srcset[pos] === '\t' || srcset[pos] === '\n' || srcset[pos] === '\r')) {
      pos += 1;
    }

    let descriptor = '';
    if (pos < len && srcset[pos] !== ',') {
      const descStart = pos;
      let inParens = false;
      while (pos < len) {
        const ch = srcset[pos];
        if (ch === '(') inParens = true;
        else if (ch === ')') inParens = false;
        else if (ch === ',' && !inParens) break;
        pos += 1;
      }
      descriptor = srcset.slice(descStart, pos).trim();
      if (pos < len && srcset[pos] === ',') pos += 1;
    } else if (pos < len && srcset[pos] === ',') {
      pos += 1;
    }

    if (url.length > 0) {
      results.push(descriptor.length > 0 ? { url, descriptor: descriptor.slice(0, 24) } : { url });
    }
  }

  return results;
}

function sanitizeMediaCandidateUrlForIpc(rawRef: string, baseUri: string): {
  sanitizedForIpc: string;
  isOpaqueBlob?: boolean;
  expiryBucketHint?: 'short' | 'medium' | 'long' | 'unknown';
} | { rejectedReason: 'invalid' | 'unsupported' } {
  if (typeof rawRef !== 'string') return { rejectedReason: 'invalid' };
  const trimmed = rawRef.trim();
  if (trimmed.length === 0 || trimmed.length > MEDIA_LIMITS.maxUrlCodeUnits) return { rejectedReason: 'invalid' };
  if (/^(?:javascript|data|file|chrome|chrome-extension|about):/i.test(trimmed)) {
    return { rejectedReason: 'unsupported' };
  }
  if (/^blob:/i.test(trimmed)) {
    return { sanitizedForIpc: 'blob:[opaque]', isOpaqueBlob: true };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed, baseUri);
  } catch {
    return { rejectedReason: 'invalid' };
  }

  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'http:' && proto !== 'https:') return { rejectedReason: 'unsupported' };

  parsed.username = '';
  parsed.password = '';
  parsed.hash = '';

  const safeParams = new URLSearchParams();
  let paramCount = 0;
  let expiryBucketHint: 'short' | 'medium' | 'long' | 'unknown' | undefined;
  for (const [k, v] of parsed.searchParams.entries()) {
    paramCount += 1;
    if (paramCount > 64) break;
    const kl = k.toLowerCase();
    const vl = v.trim().toLowerCase();
    const kv = `${kl}=${vl}`;
    if (EXPIRY_QUERY_KEYS.has(kl)) {
      expiryBucketHint = computeCollectorExpiryBucket(v);
    }
    if (MEDIA_REPRESENTATION_FLAGS.has(kv)) {
      safeParams.append(k, vl);
    } else if (
      kl === 'format' &&
      (vl === 'pdf' || vl === 'docx' || vl === 'zip' || vl === 'mp4' || vl === 'm3u8' || vl === 'mpd' || vl === 'xlsx' || vl === 'csv')
    ) {
      safeParams.append(k, vl);
    } else if ((kl === 'w' || kl === 'h' || kl === 'width' || kl === 'height') && /^\d{1,5}$/.test(v.trim())) {
      safeParams.append(k, v.trim());
    } else if ((kl === 'q' || k.toLowerCase() === 'quality') && /^\d{1,3}$/.test(v.trim())) {
      safeParams.append(k, v.trim());
    } else {
      // Mask ALL other query values cleanly at S2 collector boundary so raw tokens/signatures never cross IPC
      safeParams.append(k, '***');
    }
  }

  const queryStr = safeParams.toString();
  return {
    sanitizedForIpc: `${parsed.origin}${parsed.pathname}${queryStr.length > 0 ? `?${queryStr}` : ''}`,
    ...(expiryBucketHint !== undefined ? { expiryBucketHint } : {}),
  };
}

function isMediaOrDocAnchorUrl(sanitizedUrl: string): boolean {
  try {
    const parsed = new URL(sanitizedUrl);
    if (MEDIA_HOSTED_DOC_HOSTS.has(parsed.hostname.toLowerCase())) return true;
    const seg = parsed.pathname.slice(parsed.pathname.lastIndexOf('/') + 1);
    let decoded = seg;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      decoded = seg;
    }
    return COLLECTOR_DOC_PATH_SUFFIX_RE.test(decoded) || COLLECTOR_DOTENV_BASENAME_RE.test(decoded);
  } catch {
    return false;
  }
}

function resolveElementBaseUri(el: Element): string {
  try {
    if (typeof el.baseURI === 'string' && el.baseURI.length > 0) return el.baseURI;
  } catch {
    // Ignore
  }
  try {
    if (typeof document.baseURI === 'string' && document.baseURI.length > 0) return document.baseURI;
  } catch {
    // Ignore
  }
  return typeof location !== 'undefined' && typeof location.href === 'string' ? location.href : 'https://unknown';
}

let observedTimingBufferFullEvent = false;
let lastTimingDocGen = -1;
let lastTimingSeenCount = 0;

function resetTimingTracking(): void {
  observedTimingBufferFullEvent = false;
  lastTimingDocGen = -1;
  lastTimingSeenCount = 0;
}

const MAX_ELEMENTS_PER_SELECTOR = 10_000;
const MAX_OPEN_SHADOW_ROOTS = 16;

function collectOpenShadowRoots(): ShadowRoot[] {
  const roots: ShadowRoot[] = [];
  try {
    const hosts = document.querySelectorAll?.('*');
    if (hosts === undefined) return roots;
    const limit = Math.min(hosts.length, 600);
    for (let i = 0; i < limit && roots.length < MAX_OPEN_SHADOW_ROOTS; i++) {
      const sr = (hosts[i] as Element & { shadowRoot?: ShadowRoot | null })?.shadowRoot;
      if (sr && typeof sr.querySelectorAll === 'function') {
        roots.push(sr);
      }
    }
  } catch {
    // Ignore restricted shadow roots
  }
  return roots;
}

function queryBoundedElements(selector: string, shadowRoots: readonly ShadowRoot[]): Element[] {
  const out: Element[] = [];
  const primary = document.querySelectorAll?.(selector);
  if (primary !== undefined) {
    for (let i = 0; i < primary.length && out.length < MAX_ELEMENTS_PER_SELECTOR; i++) {
      const el = primary[i];
      if (el) out.push(el);
    }
  }
  for (const sr of shadowRoots) {
    if (out.length >= MAX_ELEMENTS_PER_SELECTOR) break;
    const nested = sr.querySelectorAll?.(selector);
    if (nested === undefined) continue;
    for (let i = 0; i < nested.length && out.length < MAX_ELEMENTS_PER_SELECTOR; i++) {
      const el = nested[i];
      if (el) out.push(el);
    }
  }
  return out;
}

export function collectMediaObservations(
  documentGeneration = 1,
  routeGeneration = 1,
  onlyNewTiming = false,
): DomResourceCollectionPayload {
  const candidates: RawDomResourceCandidate[] = [];
  let rawCandidateCount = 0;
  let droppedAtCollector = 0;
  let exactRepeatCount = 0;
  let invalidCandidateCount = 0;
  let imageCount = 0;
  let imageDrops = 0;
  let timingUnsampledCount = 0;
  const collectorDropsBySource: Partial<Record<MediaObservedVia, number>> = {};
  const sourceLedger: MediaSourceLedger = {};
  const ledgerFor = (via: MediaObservedVia) => {
    let entry = sourceLedger[via];
    if (!entry) {
      entry = { visited: 0, invalid: 0, unsupported: 0, exactRepeat: 0, budgetDrop: 0, admitted: 0 };
      sourceLedger[via] = entry;
    }
    return entry;
  };
  // Exact minimized observations within this document/context are one work item.
  const admittedSignatures = new Set<string>();
  // Keep scarce slots available for late document declarations and timing metadata.
  const documentReservation = 200;
  const timingReservation = 64;
  let documentsAdmitted = 0;
  let timingsAdmitted = 0;

  const hasAdmissionSlot = (isDocument: boolean, isTiming: boolean): boolean => {
    const unspentReservations = Math.max(0, documentReservation - documentsAdmitted) +
      Math.max(0, timingReservation - timingsAdmitted);
    const generalCapacity = MEDIA_LIMITS.maxRawPerDocument - unspentReservations;
    if (candidates.length < generalCapacity) return true;
    if (isDocument && documentsAdmitted < documentReservation) return true;
    if (isTiming && timingsAdmitted < timingReservation) return true;
    return false;
  };

  const pushCandidate = (
    rawRef: string | null | undefined,
    baseUri: string,
    meta: Omit<RawDomResourceCandidate, 'rawUrl' | 'isOpaqueBlob'>,
  ): void => {
    if (typeof rawRef !== 'string' || rawRef.trim().length === 0) return;
    rawCandidateCount += 1;
    const ledger = ledgerFor(meta.observedVia);
    ledger.visited += 1;
    const clean = sanitizeMediaCandidateUrlForIpc(rawRef, baseUri);
    if ('rejectedReason' in clean) {
      if (clean.rejectedReason === 'unsupported') ledger.unsupported += 1;
      else ledger.invalid += 1;
      invalidCandidateCount += 1;
      return;
    }
    const signature = JSON.stringify([clean.sanitizedForIpc, meta.observedVia, meta.observationKind,
      meta.sourceName, meta.groupId, meta.declaredMime?.toLowerCase(), meta.relationHint,
      meta.descriptor, meta.initiatorType]);
    if (admittedSignatures.has(signature)) {
      exactRepeatCount += 1;
      ledger.exactRepeat += 1;
      return;
    }
    const path = rawRef.slice(0, MEDIA_LIMITS.maxUrlCodeUnits).split(/[?#]/, 1)[0] ?? '';
    // Image CDNs commonly use extensionless paths. Mirror the worker's DOM hints.
    const imageElement = meta.sourceName === 'img.src' || meta.sourceName === 'picture.source.srcset' ||
      meta.sourceName === 'srcset' || meta.sourceName === 'svg:image' || meta.sourceName === 'a.img.src';
    const image = (meta.declaredMime === undefined || meta.declaredMime.toLowerCase().startsWith('image/')) &&
      (imageElement || /\.(?:png|jpe?g|gif|webp|svg|avif|bmp|ico)$/i.test(path));
    const isTiming = meta.observedVia === 'resource-timing';
    const isDocument = !image && (isMediaOrDocAnchorUrl(clean.sanitizedForIpc) ||
      /(?:pdf|docx?|xlsx?|pptx?|csv|rtf|odt|ods|odp|vtt|srt|ttml|dfxp|zip|tar|gz|7z|sql|env|log)(?:$|[?#])/i.test(path));
    if (!hasAdmissionSlot(isDocument, isTiming) ||
        (image && imageCount >= MEDIA_LIMITS.rawImageWorkCapPerDocument)) {
      droppedAtCollector += 1;
      ledger.budgetDrop += 1;
      if (image) imageDrops++;
      collectorDropsBySource[meta.observedVia] = (collectorDropsBySource[meta.observedVia] ?? 0) + 1;
      return;
    }
    admittedSignatures.add(signature);
    ledger.admitted += 1;
    if (isDocument && documentsAdmitted < documentReservation) documentsAdmitted++;
    if (isTiming && timingsAdmitted < timingReservation) timingsAdmitted++;
    if (image) imageCount++;
    candidates.push({
      ...meta,
      rawUrl: clean.sanitizedForIpc,
      ...(clean.expiryBucketHint !== undefined ? { expiryBucketHint: clean.expiryBucketHint } : {}),
      ...(clean.isOpaqueBlob === true ? { isOpaqueBlob: true } : {}),
    });
  };

  const inspectCuratedDataAttrs = (el: Element, baseUri: string, groupId?: string): void => {
    const attrs = el.attributes as NamedNodeMap | undefined;
    if (attrs === undefined) return;
    const limit = Math.min(attrs.length, 24);
    for (let i = 0; i < limit; i++) {
      const attr = attrs[i];
      if (!attr || !attr.name.startsWith('data-')) continue;
      const tokens = attr.name.slice(5).toLowerCase().split(/[^a-z0-9]+/);
      const matchedToken = tokens.find((t) => MEDIA_DATA_ATTR_TOKENS.has(t));
      if (matchedToken === undefined) continue;
      const hint =
        matchedToken === 'original' || matchedToken === 'full' || matchedToken === 'master' ? 'original'
        : matchedToken === 'download' ? 'download'
        : matchedToken === 'poster' ? 'poster'
        : matchedToken === 'preview' ? 'preview'
        : matchedToken === 'thumbnail' || matchedToken === 'thumb' ? 'thumbnail'
        : matchedToken === 'caption' || matchedToken === 'subtitle' || matchedToken === 'transcript' ? 'track'
        : 'source';
      pushCandidate(attr.value, baseUri, {
        observedVia: 'dom-attribute',
        observationKind: 'declared-reference',
        sourceName: attr.name.slice(0, MEDIA_LIMITS.maxSourceNameLen),
        groupId,
        relationHint: hint,
      });
    }
  };

  try {
    let groupCounter = 0;
    const nextGroup = (prefix: string): string => {
      groupCounter += 1;
      return `${prefix}-${groupCounter}`;
    };
    const passDeadline = Date.now() + 1000;
    const withinWorkBudget = (): boolean => Date.now() <= passDeadline;
    const shadowRoots = collectOpenShadowRoots();

    // 1. Video / Audio elements with poster, nested <source>, nested <track>, and curated data-* attrs
    const mediaEls = queryBoundedElements('video, audio', shadowRoots);
    for (const mediaEl of mediaEls) {
      if (!withinWorkBudget()) break;
      const baseUri = resolveElementBaseUri(mediaEl);
      const gid = nextGroup('media');
      const tag = mediaEl.tagName.toLowerCase();
      pushCandidate(mediaEl.getAttribute('src'), baseUri, {
        observedVia: 'dom-attribute',
        observationKind: 'declared-reference',
        sourceName: `${tag}.src`,
        groupId: gid,
        relationHint: 'source',
      });
      if (tag === 'video') {
        pushCandidate(mediaEl.getAttribute('poster'), baseUri, {
          observedVia: 'dom-attribute',
          observationKind: 'declared-reference',
          sourceName: 'video.poster',
          groupId: gid,
          relationHint: 'poster',
        });
      }
      for (const srcEl of Array.from(mediaEl.querySelectorAll?.('source') ?? [])) {
        pushCandidate(srcEl.getAttribute('src'), resolveElementBaseUri(srcEl), {
          observedVia: 'dom-attribute',
          observationKind: 'declared-reference',
          sourceName: `${tag}.source`,
          declaredMime: srcEl.getAttribute('type') ?? undefined,
          groupId: gid,
          relationHint: 'source',
        });
      }
      for (const trEl of Array.from(mediaEl.querySelectorAll?.('track') ?? [])) {
        const kindVal = trEl.getAttribute('kind');
        pushCandidate(trEl.getAttribute('src'), resolveElementBaseUri(trEl), {
          observedVia: 'dom-attribute',
          observationKind: 'declared-reference',
          sourceName: `track.${kindVal !== null && kindVal.length > 0 ? kindVal : 'subtitles'}`,
          groupId: gid,
          relationHint: 'track',
        });
      }
      inspectCuratedDataAttrs(mediaEl, baseUri, gid);
    }

    // 2. Picture elements & responsive srcset / img
    const pictures = queryBoundedElements('picture', shadowRoots);
    for (const pic of pictures) {
      if (!withinWorkBudget()) break;
      const gid = nextGroup('pic');
      for (const srcEl of Array.from(pic.querySelectorAll?.('source[srcset]') ?? [])) {
        const b = resolveElementBaseUri(srcEl);
        for (const item of parseSrcsetAttribute(srcEl.getAttribute('srcset') ?? '')) {
          pushCandidate(item.url, b, {
            observedVia: 'srcset',
            observationKind: 'declared-reference',
            sourceName: 'picture.source.srcset',
            descriptor: item.descriptor,
            declaredMime: srcEl.getAttribute('type') ?? undefined,
            groupId: gid,
          });
        }
      }
      const img = pic.querySelector?.('img');
      if (img) {
        const b = resolveElementBaseUri(img);
        pushCandidate(img.getAttribute('src'), b, {
          observedVia: 'dom-attribute',
          observationKind: 'declared-reference',
          sourceName: 'img.src',
          groupId: gid,
        });
        inspectCuratedDataAttrs(img, b, gid);
      }
    }

    const imgs = queryBoundedElements('img', shadowRoots);
    for (const img of imgs) {
      if (!withinWorkBudget()) break;
      if (img.closest?.('picture')) continue;
      const b = resolveElementBaseUri(img);
      const hasSrcset = img.getAttribute('srcset');
      const gid = (hasSrcset !== null && hasSrcset.length > 0) || img.hasAttribute('data-original') || img.hasAttribute('data-full')
        ? nextGroup('img')
        : undefined;
      pushCandidate(img.getAttribute('src'), b, {
        observedVia: 'dom-attribute',
        observationKind: 'declared-reference',
        sourceName: 'img.src',
        groupId: gid,
      });
      for (const item of parseSrcsetAttribute(img.getAttribute('srcset') ?? '')) {
        pushCandidate(item.url, b, {
          observedVia: 'srcset',
          observationKind: 'declared-reference',
          sourceName: 'srcset',
          descriptor: item.descriptor,
          groupId: gid,
        });
      }
      inspectCuratedDataAttrs(img, b, gid);
    }

    // 3. SVG <image>, <object data>, <embed src>, <iframe src>
    for (const svgImg of Array.from(document.querySelectorAll?.('svg image') ?? [])) {
      const b = resolveElementBaseUri(svgImg);
      const href = svgImg.getAttribute('href') ?? svgImg.getAttribute('xlink:href');
      pushCandidate(href, b, {
        observedVia: 'dom-attribute',
        observationKind: 'declared-reference',
        sourceName: 'svg:image',
      });
    }
    for (const obj of Array.from(document.querySelectorAll?.('object[data], embed[src], iframe[src]') ?? [])) {
      const b = resolveElementBaseUri(obj);
      const tag = obj.tagName.toLowerCase();
      const attrVal = tag === 'object' ? obj.getAttribute('data') : obj.getAttribute('src');
      pushCandidate(attrVal, b, {
        observedVia: 'dom-attribute',
        observationKind: 'declared-reference',
        sourceName: `${tag}.${tag === 'object' ? 'data' : 'src'}`,
        declaredMime: obj.getAttribute('type') ?? undefined,
      });
    }

    // 4. Ordinary document/media anchors (<a href>, <a download>, curated data-*)
    for (const a of queryBoundedElements('a[href]', shadowRoots)) {
      if (!withinWorkBudget()) break;
      const b = resolveElementBaseUri(a);
      const rawHref = a.getAttribute('href') ?? '';
      const hasDownload = a.hasAttribute('download');
      const clean = sanitizeMediaCandidateUrlForIpc(rawHref, b);
      const nestedThumb = a.querySelector?.('img[src]');
      const gid = (hasDownload || nestedThumb) ? nextGroup('anchor') : undefined;
      if (hasDownload || ('sanitizedForIpc' in clean && isMediaOrDocAnchorUrl(clean.sanitizedForIpc))) {
        pushCandidate(rawHref, b, {
          observedVia: 'dom-attribute',
          observationKind: 'declared-reference',
          sourceName: hasDownload ? 'a[download]' : 'a.href',
          groupId: gid,
          relationHint: hasDownload ? 'download' : undefined,
        });
        if (nestedThumb !== null && nestedThumb !== undefined && gid !== undefined) {
          pushCandidate(nestedThumb.getAttribute('src'), resolveElementBaseUri(nestedThumb), {
            observedVia: 'dom-attribute',
            observationKind: 'declared-reference',
            sourceName: 'a.img.src',
            groupId: gid,
            relationHint: 'thumbnail',
          });
        }
      }
      inspectCuratedDataAttrs(a, b, gid);
    }

    // 5. <link rel> preload/prefetch/alternate/enclosure & active RSS/Atom <enclosure>
    for (const link of Array.from(document.querySelectorAll?.('link[rel][href]') ?? [])) {
      const relTokens = (link.getAttribute('rel') ?? '').toLowerCase().split(/\s+/).filter(Boolean);
      const matchedRel = relTokens.find((t) => MEDIA_ALLOWED_LINK_RELS.has(t));
      if (matchedRel === undefined) continue;
      if (matchedRel === 'preload' || matchedRel === 'prefetch') {
        const asVal = (link.getAttribute('as') ?? '').toLowerCase().trim();
        if (asVal.length > 0 && !MEDIA_ALLOWED_LINK_AS.has(asVal)) continue;
      }
      pushCandidate(link.getAttribute('href'), resolveElementBaseUri(link), {
        observedVia: 'link-element',
        observationKind: 'declared-reference',
        sourceName: `link.${matchedRel}`,
        declaredMime: link.getAttribute('type') ?? undefined,
      });
    }
    for (const enc of Array.from(document.querySelectorAll?.('enclosure[url]') ?? [])) {
      pushCandidate(enc.getAttribute('url'), resolveElementBaseUri(enc), {
        observedVia: 'rss-atom',
        observationKind: 'declared-reference',
        sourceName: 'rss.enclosure',
        declaredMime: enc.getAttribute('type') ?? undefined,
      });
    }

    // 6. Selected social metadata tags
    for (const meta of Array.from(document.querySelectorAll?.('meta[content]') ?? [])) {
      const key = (meta.getAttribute('property') ?? meta.getAttribute('name') ?? '').toLowerCase().trim();
      if (!MEDIA_ALLOWED_META_NAMES.has(key)) continue;
      pushCandidate(meta.getAttribute('content'), resolveElementBaseUri(meta), {
        observedVia: 'metadata-tag',
        observationKind: 'declared-reference',
        sourceName: key,
      });
    }

    // 7. Bounded JSON-LD allowed fields & Microdata itemprop
    const jsonLdScripts = Array.from(document.querySelectorAll?.('script[type="application/ld+json"]') ?? []).slice(0, 12);
    for (const sc of jsonLdScripts) {
      const rawJson = sc.textContent ?? '';
      if (rawJson.length === 0 || rawJson.length > 32768) continue;
      try {
        const parsedJson: unknown = JSON.parse(rawJson);
        const gid = nextGroup('jsonld');
        let nodesVisited = 0;
        const walkJsonLd = (node: unknown, depth: number): void => {
          if (node === null || typeof node !== 'object' || depth > 5 || nodesVisited >= MEDIA_LIMITS.maxJsonLdNodes) return;
          nodesVisited += 1;
          if (Array.isArray(node)) {
            for (const item of node.slice(0, 16)) walkJsonLd(item, depth + 1);
            return;
          }
          const rec = node as Record<string, unknown>;
          const b = resolveElementBaseUri(sc);
          for (const [rawKey, val] of Object.entries(rec)) {
            const keyLower = rawKey.toLowerCase();
            if (!MEDIA_ALLOWED_JSONLD_KEYS_S2.has(keyLower)) continue;
            if (typeof val === 'string' && (keyLower === 'contenturl' || keyLower === 'embedurl' || keyLower === 'thumbnailurl')) {
              pushCandidate(val, b, {
                observedVia: 'json-ld',
                observationKind: 'declared-reference',
                sourceName: `jsonld.${rawKey}`,
                groupId: gid,
                relationHint: keyLower === 'thumbnailurl' ? 'thumbnail' : 'original',
              });
            } else if ((keyLower === '@graph' || keyLower === 'associatedmedia' || keyLower === 'encoding') && val !== undefined) {
              walkJsonLd(val, depth + 1);
            }
          }
        };
        walkJsonLd(parsedJson, 0);
      } catch {
        // Malformed JSON-LD safely ignored
      }
    }

    for (const md of Array.from(document.querySelectorAll?.('[itemprop="contentUrl"], [itemprop="thumbnailUrl"], [itemprop="embedUrl"]') ?? [])) {
      const prop = md.getAttribute('itemprop') ?? 'contentUrl';
      const urlAttr = md.getAttribute('content') ?? md.getAttribute('href') ?? md.getAttribute('src');
      pushCandidate(urlAttr, resolveElementBaseUri(md), {
        observedVia: 'microdata',
        observationKind: 'declared-reference',
        sourceName: `microdata.${prop}`,
        relationHint: prop === 'thumbnailUrl' ? 'thumbnail' : 'source',
      });
    }
  } catch {
    // Graceful DOM scan fallback
  }

  // 8. Resource Timing entries (recorded separately as browser-resource-entry, never merged blindly with declarations)
  let timingBufferFull = observedTimingBufferFullEvent;
  try {
    if (typeof performance !== 'undefined' && typeof performance.getEntriesByType === 'function') {
      const allEntries = performance.getEntriesByType('resource') as PerformanceResourceTiming[];
      if (allEntries.length >= 250) timingBufferFull = true;
      const entries =
        onlyNewTiming && documentGeneration === lastTimingDocGen && lastTimingSeenCount > 0 && lastTimingSeenCount <= allEntries.length
          ? allEntries.slice(lastTimingSeenCount)
          : allEntries;
      lastTimingDocGen = documentGeneration;
      lastTimingSeenCount = allEntries.length;

      const base = typeof location !== 'undefined' ? location.href : 'https://unknown';
      const sampleLimit = MEDIA_LIMITS.maxRawPerDocument;
      let sampled: PerformanceResourceTiming[];
      if (entries.length <= sampleLimit) {
        sampled = entries;
      } else {
        const headCount = Math.floor(sampleLimit * 0.4);
        const tailCount = Math.floor(sampleLimit * 0.4);
        const midCount = sampleLimit - headCount - tailCount;
        const midStart = headCount;
        const midEnd = entries.length - tailCount;
        const midSpan = Math.max(1, midEnd - midStart);
        const midEntries: PerformanceResourceTiming[] = [];
        for (let i = 0; i < midCount; i++) {
          const idx = midStart + Math.floor((i * midSpan) / midCount);
          const item = entries[idx];
          if (item) midEntries.push(item);
        }
        sampled = [
          ...entries.slice(0, headCount),
          ...midEntries,
          ...entries.slice(entries.length - tailCount),
        ];
      }
      const unsampled = entries.length - sampled.length;
      timingUnsampledCount = unsampled;
      if (unsampled > 0) {
        const timingLedger = ledgerFor('resource-timing');
        timingLedger.visited += unsampled;
        timingLedger.budgetDrop += unsampled;
        rawCandidateCount += unsampled;
        droppedAtCollector += unsampled;
        collectorDropsBySource['resource-timing'] =
          (collectorDropsBySource['resource-timing'] ?? 0) + unsampled;
      }
      for (const item of sampled) {
        if (typeof item.name === 'string' && item.name.length > 0) {
          pushCandidate(item.name, base, {
            observedVia: 'resource-timing',
            observationKind: 'resource-timing-entry',
            sourceName: 'performance.resource',
            initiatorType: typeof item.initiatorType === 'string' ? item.initiatorType.slice(0, 32) : undefined,
          });
        }
      }
    }
  } catch {
    // Ignore performance timing errors
  }

  return {
    mediaSpecVersion: MEDIA_SPEC_VERSION,
    documentGeneration,
    routeGeneration,
    rawCandidateCount,
    droppedAtCollector,
    exactRepeatCount,
    invalidCandidateCount,
    timingUnsampledCount,
    imageDrops,
    collectorDropsBySource,
    sourceLedger,
    ...(timingBufferFull ? { timingBufferFull: true } : {}),
    candidates,
  };
}

function sanitizeClientUrl(rawUrl: string): string {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0) return '';
  try {
    const u = new URL(rawUrl);
    // 1. Strip fragments entirely to prevent OAuth tokens from leaking
    u.hash = '';

    // 2. Strip embedded user:pass credentials
    u.username = '';
    u.password = '';

    // 3. Mask ALL query parameter values to '***' while retaining parameter names for attack-surface intelligence
    for (const k of Array.from(u.searchParams.keys())) {
      u.searchParams.set(k, '***');
    }

    return u.toString();
  } catch {
    // Relative or malformed URL fallback:
    // Drop fragment
    const splitHash = rawUrl.split('#')[0];
    let sanitized = typeof splitHash === 'string' ? splitHash : '';
    // Strip user:pass
    sanitized = sanitized.replace(/\/\/[^/:@\s]+:[^/@\s]+@/g, '//');
    // Mask all query parameter values
    sanitized = sanitized.replace(/([?&][^=&#\s]+)=([^&#\s]*)/g, '$1=***');
    return sanitized;
  }
}

import type { MainWorldLeadsEventMessage } from '../shared/messaging';
import type {
  RawDomResourceCandidate,
  DomResourceCollectionPayload,
  MediaObservedVia,
  MediaSourceLedger,
} from '../leads/media-contracts';

const EXPIRY_QUERY_KEYS = new Set(['x-amz-expires', 'x-goog-expires', 'expires', 'expiry', 'se']);

function computeCollectorExpiryBucket(rawVal: string): 'short' | 'medium' | 'long' | 'unknown' {
  const trimmed = rawVal.trim();
  if (/^\d+$/.test(trimmed)) {
    const n = Number.parseInt(trimmed, 10);
    const ttlSec = n > 1_000_000_000 ? n - Math.floor(Date.now() / 1000) : n;
    if (!Number.isFinite(ttlSec) || ttlSec < 0) return 'unknown';
    if (ttlSec <= 3600) return 'short';
    if (ttlSec <= 7 * 86400) return 'medium';
    return 'long';
  }
  const isoMs = Date.parse(trimmed);
  if (Number.isFinite(isoMs)) {
    const ttlSec = Math.floor((isoMs - Date.now()) / 1000);
    if (ttlSec < 0) return 'unknown';
    if (ttlSec <= 3600) return 'short';
    if (ttlSec <= 7 * 86400) return 'medium';
    return 'long';
  }
  return 'unknown';
}

const MEDIA_SPEC_VERSION = '1.0' as const;
const MEDIA_LIMITS = {
  maxUrlCodeUnits: 4096,
  maxRawPerDocument: 2000,
  rawImageWorkCapPerDocument: 400,
  maxSourceNameLen: 64,
  maxJsonLdNodes: 64,
} as const;

export const MEDIA_DATA_ATTR_TOKENS_S2 = new Set([
  'original',
  'full',
  'master',
  'source',
  'download',
  'poster',
  'preview',
  'thumbnail',
  'thumb',
  'caption',
  'subtitle',
  'transcript',
  'manifest',
  'asset',
  'media',
]);
const MEDIA_DATA_ATTR_TOKENS = MEDIA_DATA_ATTR_TOKENS_S2;

export const MEDIA_ALLOWED_LINK_RELS_S2 = new Set([
  'preload',
  'prefetch',
  'alternate',
  'enclosure',
  'icon',
  'apple-touch-icon',
]);
const MEDIA_ALLOWED_LINK_RELS = MEDIA_ALLOWED_LINK_RELS_S2;

export const MEDIA_ALLOWED_LINK_AS_S2 = new Set([
  'document',
  'video',
  'audio',
  'track',
  'image',
  'fetch',
]);
const MEDIA_ALLOWED_LINK_AS = MEDIA_ALLOWED_LINK_AS_S2;

export const MEDIA_ALLOWED_META_NAMES_S2 = new Set([
  'og:image',
  'og:image:secure_url',
  'og:video',
  'og:video:secure_url',
  'og:audio',
  'og:audio:secure_url',
  'twitter:image',
  'twitter:image:src',
  'twitter:player:stream',
]);
const MEDIA_ALLOWED_META_NAMES = MEDIA_ALLOWED_META_NAMES_S2;

export const MEDIA_ALLOWED_JSONLD_KEYS_S2 = new Set([
  '@graph',
  'contenturl',
  'embedurl',
  'thumbnailurl',
  'associatedmedia',
  'encoding',
]);

export const MEDIA_REPRESENTATION_FLAGS_S2 = new Set([
  'download=1',
  'download=true',
  'raw=1',
  'raw=true',
  'dl=1',
  'dl=true',
  'original=1',
  'original=true',
  'full=1',
  'full=true',
  'size=large',
  'size=original',
  'size=full',
  'size=raw',
]);
const MEDIA_REPRESENTATION_FLAGS = MEDIA_REPRESENTATION_FLAGS_S2;

export const MEDIA_HOSTED_DOC_HOSTS_S2 = new Set([
  'docs.google.com',
  'drive.google.com',
  'sheets.google.com',
  'slides.google.com',
  'onedrive.live.com',
  'view.officeapps.live.com',
  'sharepoint.com',
]);
const MEDIA_HOSTED_DOC_HOSTS = MEDIA_HOSTED_DOC_HOSTS_S2;

export const ALLOWED_SINKS = new Set([
  'Element.innerHTML',
  'Element.outerHTML',
  'Element.insertAdjacentHTML',
  'document.write',
  'document.writeln',
  'window.eval',
  'setTimeout(string)',
  'location.assign',
  'location.replace',
]);

export const ALLOWED_SOURCE_CATEGORIES = new Set([
  'location.hash',
  'location.search',
  'document.referrer',
  'window.name',
  'window.postMessage',
  'controlled input',
]);

export const ALLOWED_EVENT_TYPES = new Set([
  'sink',
  'postmessage_call',
  'postmessage_listener',
  'storage_write',
]);

let domCollectorInstalledInClosure = false;
let triggerCollectionFn: (() => void) | null = null;

export function resetDomCollectorForTesting(): void {
  domCollectorInstalledInClosure = false;
  triggerCollectionFn = null;
  resetTimingTracking();
}

export function initDomCollector(): void {
  if (domCollectorInstalledInClosure) {
    if (triggerCollectionFn !== null) {
      triggerCollectionFn();
    }
    return;
  }
  domCollectorInstalledInClosure = true;

  const eventCountsByType = new Map<string, number>();
  const MAX_EVENTS_PER_TYPE = 25;
  const MAX_TOTAL_MAIN_WORLD_EVENTS = 100;
  let totalMainWorldEventCount = 0;

  interface RawMainWorldDetail {
    eventType?: unknown;
    sinkName?: unknown;
    sourceCategory?: unknown;
    targetOrigin?: unknown;
    hasOriginCheck?: unknown;
    storageKey?: unknown;
    tokenShape?: unknown;
    details?: unknown;
  }

  // Listen for S3 (Main World Hooks) CustomEvents and relay to background as untrusted with strict payload caps
  window.addEventListener('__ACULYX_MAIN_WORLD_EVENT__', (event: Event) => {
    try {
      // 1. Strict event count cap (per-type and overall to prevent one event type blinding others)
      if (totalMainWorldEventCount >= MAX_TOTAL_MAIN_WORLD_EVENTS) return;

      const customEvent = event as CustomEvent<unknown>;
      if (typeof customEvent.detail !== 'object' || customEvent.detail === null) return;
      const detail = customEvent.detail as RawMainWorldDetail;

      // 2. Validate eventType whitelist
      if (typeof detail.eventType !== 'string' || !ALLOWED_EVENT_TYPES.has(detail.eventType)) {
        return;
      }
      const eventType = detail.eventType;

      const typeCount = eventCountsByType.get(eventType) ?? 0;
      if (typeCount >= MAX_EVENTS_PER_TYPE) return;

      // 3. Strict schema extraction and validation per eventType (reject page-controlled arbitrary strings)
      let safeDetail: MainWorldLeadsEventMessage['event'] | null = null;

      if (eventType === 'sink') {
        if (typeof detail.sinkName !== 'string' || !ALLOWED_SINKS.has(detail.sinkName)) {
          return;
        }
        if (typeof detail.sourceCategory === 'string' && !ALLOWED_SOURCE_CATEGORIES.has(detail.sourceCategory)) {
          return;
        }
        const sinkName = detail.sinkName;
        const sourceCategory = typeof detail.sourceCategory === 'string'
          ? detail.sourceCategory
          : 'controlled input';
        safeDetail = {
          eventType: 'sink',
          sinkName,
          sourceCategory,
          details: `Sink ${sinkName} invoked with ${sourceCategory}`,
        };
      } else if (eventType === 'postmessage_call') {
        if (detail.targetOrigin !== '*') {
          return;
        }
        safeDetail = {
          eventType: 'postmessage_call',
          targetOrigin: '*',
          details: 'window.postMessage sent message to wildcard target origin "*"',
        };
      } else if (eventType === 'postmessage_listener') {
        safeDetail = {
          eventType: 'postmessage_listener',
          hasOriginCheck: detail.hasOriginCheck === true,
          details: 'Message listener registered without origin validation check',
        };
      } else if (eventType === 'storage_write') {
        if (typeof detail.storageKey !== 'string' || detail.storageKey.length === 0) {
          return;
        }
        const sanitizedKey = detail.storageKey.slice(0, 64).replace(/[^\w.:-]/g, '');
        if (sanitizedKey.length === 0) return;

        const allowedShapes = new Set(['JWT (JSON Web Token)', 'Bearer Token', 'High-Entropy Hex Token']);
        const tokenShape = typeof detail.tokenShape === 'string' && allowedShapes.has(detail.tokenShape)
          ? detail.tokenShape
          : undefined;

        safeDetail = {
          eventType: 'storage_write',
          storageKey: sanitizedKey,
          tokenShape,
          details: tokenShape !== undefined
            ? `Storage write to key "${sanitizedKey}" contains ${tokenShape} shape in memory`
            : `Storage write to key "${sanitizedKey}" observed`,
        };
      }

      if (safeDetail === null) return;

      eventCountsByType.set(eventType, typeCount + 1);
      totalMainWorldEventCount++;

      void chrome.runtime?.sendMessage?.({
        type: 'MAIN_WORLD_LEADS_EVENT',
        url: sanitizeClientUrl(location.href),
        origin: location.origin,
        event: safeDetail,
      }).catch(() => undefined);
    } catch {
      // Ignore messaging errors
    }
  });

  let debounceTimer: ReturnType<typeof setTimeout> | null = null;
  function scheduleCollection(delayMs = 600): void {
    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
    }
    debounceTimer = setTimeout(() => {
      debounceTimer = null;
      performCollection();
    }, delayMs);
  }

  let routeGeneration = 1;
  let lastObservedHref = typeof location !== 'undefined' ? location.href : '';
  let sequence = 0;
  let hiddenByNavigation = false;
  let observer: MutationObserver | undefined;
  let failures = 0;
  let retryAfter = 0;

  function checkRoute(): void {
    if (location.href === lastObservedHref) return;
    lastObservedHref = location.href;
    routeGeneration++;
    sequence++;
    observer?.disconnect();
  }

  async function requestCollection(): Promise<boolean> {
    checkRoute();
    const attempt = ++sequence;
    const href = location.href;
    const route = routeGeneration;
    const isCurrent = () => !hiddenByNavigation && sequence === attempt && routeGeneration === route && location.href === href;
    if (typeof chrome === 'undefined' || typeof chrome.runtime?.sendMessage !== 'function') return false;
    const requestId = Array.from(crypto.getRandomValues(new Uint8Array(16)), n => n.toString(16).padStart(2, '0')).join('');
    const started = Date.now();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      // All three permission exchanges share one deadline. Late replies cannot extend it.
      const timeout = new Promise<undefined>(resolve => { timer = setTimeout(() => resolve(undefined), 3000); });
      const response: unknown = await Promise.race([
        chrome.runtime.sendMessage({ type: 'GET_COLLECTOR_GATE', requestId, routeGeneration: route }), timeout,
      ]);
      if (response === null || typeof response !== 'object' || !isCurrent()) return false;
      const { type, leadsAllowed, mediaAllowed, hydrationAllowed, approval } = response as Partial<GetCollectorGateResponse>;
      if (type !== 'GET_COLLECTOR_GATE_RESPONSE' || typeof leadsAllowed !== 'boolean' ||
          typeof mediaAllowed !== 'boolean' || typeof hydrationAllowed !== 'boolean' ||
          (hydrationAllowed && !leadsAllowed) || (!leadsAllowed && !mediaAllowed) || !approval ||
          approval.requestId !== requestId || approval.routeGeneration !== route ||
          typeof approval.binding !== 'string' || !/^[a-f0-9-]{36}$/.test(approval.binding) ||
          !Number.isSafeInteger(approval.generation) || approval.generation < 0 ||
          !Number.isSafeInteger(approval.revision) || approval.revision < 0 ||
          !Number.isSafeInteger(approval.expiresAt) || approval.expiresAt <= Date.now() ||
          approval.expiresAt > Date.now() + 3000 || Date.now() - started >= 3000) return false;
      const live = () => isCurrent() && Date.now() < approval.expiresAt && Date.now() - started < 3000;
      const recheck = async (stage: 'read' | 'send'): Promise<boolean> => {
        if (!live()) return false;
        const check: RecheckCollectorGateMessage = {
          type: 'RECHECK_COLLECTOR_GATE', stage, approval, leadsAllowed, mediaAllowed, hydrationAllowed,
        };
        const reply: unknown = await Promise.race([chrome.runtime.sendMessage(check), timeout]);
        if (reply === null || typeof reply !== 'object') return false;
        const validated = reply as Partial<RecheckCollectorGateResponse>;
        return validated.type === 'RECHECK_COLLECTOR_GATE_RESPONSE' && validated.stage === stage &&
          validated.requestId === requestId && validated.allowed === true;
      };
      if (!(await recheck('read')) || !live()) return false;
      const data = collectDomLeads({
        collectLeads: leadsAllowed,
        collectMedia: mediaAllowed,
        collectHydration: hydrationAllowed === true,
      });
      if (!(await recheck('send')) || !live()) return false;
      const documentGeneration = approval.generation + 1;
      if (data.mediaObservations !== undefined) {
        data.mediaObservations.documentGeneration = documentGeneration;
        data.mediaObservations.routeGeneration = route;
      }
      const ack: unknown = await chrome.runtime.sendMessage({
        type: 'DOM_LEADS_COLLECTED', approval, generation: approval.generation,
        url: sanitizeClientUrl(href), origin: location.origin, documentGeneration,
        routeGeneration: route, data,
      });
      if (!live() || (ack as { type?: string } | undefined)?.type !== 'COLLECTION_RECEIVED') return false;
      observeChanges();
      return true;
    } finally {
      clearTimeout(timer);
    }
  }

  function cancelCollection(): void {
    sequence++;
    observer?.disconnect();
    if (debounceTimer !== null) clearTimeout(debounceTimer);
    debounceTimer = null;
  }

  // Do not use a prior approval across a settings change or reset.
  if (typeof chrome !== 'undefined') {
    chrome.storage?.onChanged?.addListener((changes, area) => {
      if (area === 'local' && 'settings' in changes) cancelCollection();
    });
  }

  function performCollection(): void {
    if (hiddenByNavigation) return;
    observer?.disconnect();
    if (Date.now() < retryAfter) {
      // Only a fresh lifecycle event can schedule another attempt. Never replay page data.
      scheduleCollection(retryAfter - Date.now());
      return;
    }
    const task = requestCollection();
    const attempt = sequence;
    void task.catch(() => false).then(accepted => {
      if (attempt !== sequence) return;
      failures = accepted ? 0 : Math.min(5, failures + 1);
      retryAfter = accepted ? 0 : Date.now() + 250 * 2 ** (failures - 1);
    });
  }

  triggerCollectionFn = performCollection;

  // Support on-demand rescanning from extension popup or background
  if (typeof chrome !== 'undefined' && typeof chrome.runtime?.onMessage?.addListener === 'function') {
    chrome.runtime.onMessage.addListener((msg: { type?: string }) => {
      if (msg?.type === 'RESCAN_DOM_LEADS') {
        performCollection();
      }
    });
  }

  if (document.readyState === 'complete' || document.readyState === 'interactive') {
    performCollection();
  } else {
    window.addEventListener('DOMContentLoaded', () => performCollection(), { once: true });
    window.addEventListener('load', () => performCollection(), { once: true });
  }

  // Only observe after approval. Never inspect a mutation's contents to decide whether to request access.
  let perfBufferHooked = false;
  function observeChanges(): void {
    if (!perfBufferHooked && typeof performance !== 'undefined' && typeof performance.addEventListener === 'function') {
      perfBufferHooked = true;
      performance.addEventListener('resourcetimingbufferfull', () => {
        observedTimingBufferFullEvent = true;
      });
    }
    if (typeof MutationObserver === 'undefined') return;
    observer ??= new MutationObserver(mutations => {
      if (mutations.some(mutation => mutation.addedNodes.length > 0 || mutation.type === 'attributes')) {
        scheduleCollection(600);
      }
    });
    const root = document.documentElement ?? document.body;
    if (root !== null && root !== undefined) {
      observer.observe(root, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ['src', 'srcset', 'href', 'poster', 'data', 'data-src', 'data-original', 'data-full', 'data-download-url'],
      });
    }
  }

  function routeChanged(): void {
    checkRoute();
    scheduleCollection(300);
  }
  window.addEventListener('popstate', routeChanged);
  window.addEventListener('hashchange', routeChanged);
  window.addEventListener('pagehide', () => {
    hiddenByNavigation = true;
    cancelCollection();
  });
  window.addEventListener('pageshow', event => {
    hiddenByNavigation = false;
    if (event.persisted) scheduleCollection(300);
  });
}

// Automatically initialize when running as content script
if (typeof window !== 'undefined' && typeof document !== 'undefined') {
  initDomCollector();
}
