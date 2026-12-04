/**
 * dom-collector.ts - Sensor 2 (S2)
 *
 * Isolated-world content script running at document_idle.
 * Extracts DOM structures, forms, scripts, iframes, meta tags, comments,
 * hydration data, resource timing, and storage key names (NEVER storage values).
 * Dispatches DOM_LEADS_COLLECTED to the background service worker.
 * Also listens for CustomEvents from S3 (main-world-hooks) and relays them to background.
 */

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
  resourceTiming: string[];
  storageKeyNames: {
    localStorage: string[];
    sessionStorage: string[];
  };
  mediaObservations?: DomResourceCollectionPayload | undefined;
}

const INLINE_SCRIPT_BUDGET_BYTES = 2 * 1024 * 1024; // 2 MB budget
const MAX_COMMENTS = 200;
const MAX_LINKS = 500;
const MAX_RESOURCES = 500;

export interface CollectDomOptions {
  collectLeads?: boolean;
  collectMedia?: boolean;
}

export function collectDomLeads(options?: CollectDomOptions): DomCollectionResult {
  const shouldCollectLeads = options?.collectLeads !== false;
  const shouldCollectMedia = options?.collectMedia !== false;
  const baseLeads = shouldCollectLeads
    ? collectGenericDomSignals()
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
    ...(shouldCollectMedia ? { mediaObservations: collectMediaObservations() } : {}),
  };
}

function collectGenericDomSignals(): Omit<DomCollectionResult, 'mediaObservations'> {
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
      sourceMappingURL = mapMatch[1];
    }

    if (src.length === 0 && rawText.length > 0 && remainingBudget > 0) {
      const sliceLen = Math.min(rawText.length, remainingBudget);
      inlineContent = rawText.slice(0, sliceLen);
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

  // 5. Meta tags
  const metaTags: ExtractedMetaData[] = [];
  const metaElements = Array.from(document.querySelectorAll('meta'));
  for (const meta of metaElements) {
    const name = meta.getAttribute('name') ?? meta.getAttribute('property') ?? meta.getAttribute('http-equiv') ?? '';
    const content = meta.getAttribute('content') ?? '';
    let generator: string | undefined;
    if (name.toLowerCase() === 'generator') {
      generator = content;
    }
    if (name.length > 0 || content.length > 0) {
      metaTags.push({ name, content, generator });
    }
  }

  // 6. HTML Comments
  const comments: string[] = [];
  try {
    const iterator = document.createNodeIterator(document, NodeFilter.SHOW_COMMENT);
    let node: Node | null;
    let count = 0;
    while ((node = iterator.nextNode()) !== null && count < MAX_COMMENTS) {
      const val = node.nodeValue?.trim();
      if (typeof val === 'string' && val.length > 0) {
        comments.push(val.slice(0, 2048));
        count++;
      }
    }
  } catch {
    // Ignore iterator errors
  }

  // 7. Hydration Globals & framework state tags
  const hydrationGlobals: ExtractedHydrationGlobals = {};

  // Next.js: <script id="__NEXT_DATA__" type="application/json">
  const nextDataEl = document.getElementById('__NEXT_DATA__');
  if (nextDataEl !== null && typeof nextDataEl.textContent === 'string' && nextDataEl.textContent.length > 0) {
    hydrationGlobals.nextData = nextDataEl.textContent.slice(0, 100_000);
  }

  // Nuxt.js: <script id="__NUXT_DATA__"> or window.__NUXT__
  const nuxtDataEl = document.getElementById('__NUXT_DATA__');
  if (nuxtDataEl !== null && typeof nuxtDataEl.textContent === 'string' && nuxtDataEl.textContent.length > 0) {
    hydrationGlobals.nuxt = nuxtDataEl.textContent.slice(0, 100_000);
  }

  // Check script tags for state assignments or data attributes
  for (const script of scriptElements) {
    const txt = script.textContent ?? '';
    if (hydrationGlobals.nuxt === undefined && txt.includes('window.__NUXT__')) {
      hydrationGlobals.nuxt = txt.slice(0, 50_000);
    }
    if (hydrationGlobals.initialState === undefined && txt.includes('__INITIAL_STATE__')) {
      hydrationGlobals.initialState = txt.slice(0, 50_000);
    }
    if (hydrationGlobals.apolloState === undefined && txt.includes('__APOLLO_STATE__')) {
      hydrationGlobals.apolloState = txt.slice(0, 50_000);
    }
    if (hydrationGlobals.env === undefined && (txt.includes('window.__ENV__') || txt.includes('window.ENV'))) {
      hydrationGlobals.env = txt.slice(0, 50_000);
    }
  }

  // Check dataset on root or body
  const rootDataEnv = document.documentElement.getAttribute('data-env') ?? document.body?.getAttribute('data-env');
  if (typeof rootDataEnv === 'string' && rootDataEnv.length > 0 && hydrationGlobals.env === undefined) {
    hydrationGlobals.env = rootDataEnv;
  }

  // 8. Performance resource timing
  const resourceTiming: string[] = [];
  try {
    if (typeof performance !== 'undefined' && typeof performance.getEntriesByType === 'function') {
      const entries = performance.getEntriesByType('resource');
      for (let i = 0; i < Math.min(entries.length, MAX_RESOURCES); i++) {
        const item = entries[i];
        if (item !== undefined && typeof item.name === 'string' && item.name.length > 0) {
          resourceTiming.push(item.name);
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

const COLLECTOR_DOC_PATH_SUFFIX_RE = /\.(?:m3u8|mpd|pdf|docx?|docm|dotx?|dotm|xlsx?|xlsm|xlsb|xltx?|pptx?|pptm|ppsx?|potx?|odt|ott|ods|ots|odp|otp|rtf|vtt|srt|ttml|dfxp|mp4|webm|mov|m4v|mkv|mp3|wav|ogg|m4a|aac|flac|zip|tar|gz|tgz|7z|bak|sql)$/i;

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
} | null {
  if (typeof rawRef !== 'string') return null;
  const trimmed = rawRef.trim();
  if (trimmed.length === 0 || trimmed.length > MEDIA_LIMITS.maxUrlCodeUnits) return null;
  if (/^(?:javascript|data|file|chrome|chrome-extension|about):/i.test(trimmed)) return null;
  if (/^blob:/i.test(trimmed)) {
    return { sanitizedForIpc: 'blob:[opaque]', isOpaqueBlob: true };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed, baseUri);
  } catch {
    return null;
  }

  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'http:' && proto !== 'https:') return null;

  parsed.username = '';
  parsed.password = '';
  parsed.hash = '';

  const safeParams = new URLSearchParams();
  let paramCount = 0;
  for (const [k, v] of parsed.searchParams.entries()) {
    paramCount += 1;
    if (paramCount > 48) break;
    const kl = k.toLowerCase();
    const vl = v.trim().toLowerCase();
    const kv = `${kl}=${vl}`;
    if (MEDIA_REPRESENTATION_FLAGS.has(kv)) {
      safeParams.append(k, vl);
    } else if (
      kl === 'format' &&
      (vl === 'pdf' || vl === 'docx' || vl === 'zip' || vl === 'mp4' || vl === 'm3u8' || vl === 'mpd' || vl === 'xlsx' || vl === 'csv')
    ) {
      safeParams.append(k, vl);
    } else if ((kl === 'w' || kl === 'h' || kl === 'width' || kl === 'height') && /^\d{1,5}$/.test(v.trim())) {
      safeParams.append(k, v.trim());
    } else if ((kl === 'q' || kl === 'quality') && /^\d{1,3}$/.test(v.trim())) {
      safeParams.append(k, v.trim());
    } else {
      // Mask ALL other query values cleanly at S2 collector boundary so raw tokens/signatures never cross IPC
      safeParams.append(k, '***');
    }
  }

  const queryStr = safeParams.toString();
  return {
    sanitizedForIpc: `${parsed.origin}${parsed.pathname}${queryStr.length > 0 ? `?${queryStr}` : ''}`,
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
    return COLLECTOR_DOC_PATH_SUFFIX_RE.test(decoded);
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

export function collectMediaObservations(
  documentGeneration = 1,
  routeGeneration = 1,
): DomResourceCollectionPayload {
  const candidates: RawDomResourceCandidate[] = [];
  let rawCandidateCount = 0;
  let droppedAtCollector = 0;

  const pushCandidate = (
    rawRef: string | null | undefined,
    baseUri: string,
    meta: Omit<RawDomResourceCandidate, 'rawUrl' | 'isOpaqueBlob'>,
  ): void => {
    if (typeof rawRef !== 'string' || rawRef.trim().length === 0) return;
    rawCandidateCount += 1;
    if (candidates.length >= MEDIA_LIMITS.maxRawPerDocument) {
      droppedAtCollector += 1;
      return;
    }
    const clean = sanitizeMediaCandidateUrlForIpc(rawRef, baseUri);
    if (!clean) return;
    candidates.push({
      ...meta,
      rawUrl: clean.sanitizedForIpc,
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

    // 1. Video / Audio elements with poster, nested <source>, nested <track>, and curated data-* attrs
    const mediaEls = Array.from(document.querySelectorAll?.('video, audio') ?? []);
    for (const mediaEl of mediaEls) {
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
    const pictures = Array.from(document.querySelectorAll?.('picture') ?? []);
    for (const pic of pictures) {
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

    const imgs = Array.from(document.querySelectorAll?.('img') ?? []);
    for (const img of imgs) {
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
    for (const a of Array.from(document.querySelectorAll?.('a[href]') ?? [])) {
      const b = resolveElementBaseUri(a);
      const rawHref = a.getAttribute('href') ?? '';
      const hasDownload = a.hasAttribute('download');
      const clean = sanitizeMediaCandidateUrlForIpc(rawHref, b);
      const nestedThumb = a.querySelector?.('img[src]');
      const gid = (hasDownload || nestedThumb) ? nextGroup('anchor') : undefined;
      if (clean !== null && (hasDownload || isMediaOrDocAnchorUrl(clean.sanitizedForIpc))) {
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
            } else if ((keyLower === 'associatedmedia' || keyLower === 'encoding') && val !== undefined) {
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
  let timingBufferFull = false;
  try {
    if (typeof performance !== 'undefined' && typeof performance.getEntriesByType === 'function') {
      const entries = performance.getEntriesByType('resource') as PerformanceResourceTiming[];
      if (entries.length >= 250) timingBufferFull = true;
      const base = typeof location !== 'undefined' ? location.href : 'https://unknown';
      for (const item of entries.slice(0, MEDIA_LIMITS.maxRawPerDocument)) {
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
} from '../leads/media-contracts';

const MEDIA_SPEC_VERSION = '1.0' as const;
const MEDIA_LIMITS = {
  maxUrlCodeUnits: 4096,
  maxRawPerDocument: 2000,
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

  const documentGeneration = 1;
  let routeGeneration = 1;
  let lastObservedHref = typeof location !== 'undefined' ? location.href : '';

  function dispatchDomCollection(collectLeads: boolean, collectMedia: boolean): void {
    if (!collectLeads && !collectMedia) return;
    const data = collectDomLeads({ collectLeads, collectMedia });
    if (data.mediaObservations !== undefined) {
      data.mediaObservations.documentGeneration = documentGeneration;
      data.mediaObservations.routeGeneration = routeGeneration;
    }
    void chrome.runtime?.sendMessage?.({
      type: 'DOM_LEADS_COLLECTED',
      url: sanitizeClientUrl(location.href),
      origin: location.origin,
      documentGeneration,
      routeGeneration,
      data,
    }).catch(() => undefined);
  }

  function performCollection(): void {
    try {
      const currentHref = typeof location !== 'undefined' ? location.href : '';
      if (currentHref !== lastObservedHref) {
        routeGeneration += 1;
        lastObservedHref = currentHref;
      }

      if (typeof chrome !== 'undefined' && typeof chrome.runtime?.sendMessage === 'function') {
        void Promise.resolve(
          chrome.runtime.sendMessage({
            type: 'GET_COLLECTOR_GATE',
            url: sanitizeClientUrl(currentHref),
          }),
        )
          .then((gateRes: unknown) => {
            const gate =
              gateRes !== null && typeof gateRes === 'object'
                ? (gateRes as { leadsAllowed?: unknown; mediaAllowed?: unknown })
                : undefined;
            if (
              gate !== undefined &&
              typeof gate.leadsAllowed === 'boolean' &&
              typeof gate.mediaAllowed === 'boolean'
            ) {
              dispatchDomCollection(gate.leadsAllowed, gate.mediaAllowed);
            } else {
              dispatchDomCollection(true, true);
            }
          })
          .catch(() => {
            dispatchDomCollection(true, true);
          });
      } else {
        dispatchDomCollection(true, true);
      }
    } catch {
      // Ignore collection errors
    }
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

  // MutationObserver for dynamic additions in SPAs (forms, scripts, iframes, meta tags, media/doc elements)
  if (typeof MutationObserver !== 'undefined') {
    try {
      const observer = new MutationObserver((mutations) => {
        let shouldCollect = false;
        for (const mut of mutations) {
          if (mut.addedNodes.length > 0) {
            for (const node of Array.from(mut.addedNodes)) {
              if (node.nodeType === 1) { // Node.ELEMENT_NODE
                const el = node as Element;
                const tag = el.tagName;
                if (
                  tag === 'FORM' ||
                  tag === 'SCRIPT' ||
                  tag === 'IFRAME' ||
                  tag === 'META' ||
                  tag === 'A' ||
                  tag === 'VIDEO' ||
                  tag === 'AUDIO' ||
                  tag === 'SOURCE' ||
                  tag === 'TRACK' ||
                  tag === 'PICTURE' ||
                  tag === 'IMG' ||
                  tag === 'LINK' ||
                  tag === 'OBJECT' ||
                  tag === 'EMBED' ||
                  (el.firstElementChild !== null && el.querySelector?.('form, script, iframe, meta, video, audio, source, track, picture, img, a, object, embed') !== null)
                ) {
                  shouldCollect = true;
                  break;
                }
              }
            }
          }
          if (shouldCollect) break;
        }
        if (shouldCollect) {
          scheduleCollection(600);
        }
      });

      const root = document.documentElement ?? document.body;
      if (root !== null && root !== undefined) {
        observer.observe(root, { childList: true, subtree: true });
      }
    } catch {
      // MutationObserver initialization error swallowed
    }
  }

  // SPA navigation events
  window.addEventListener('popstate', () => {
    routeGeneration += 1;
    scheduleCollection(300);
  });
  window.addEventListener('hashchange', () => {
    routeGeneration += 1;
    scheduleCollection(300);
  });
}

// Automatically initialize when running as content script
if (typeof window !== 'undefined' && typeof document !== 'undefined') {
  initDomCollector();
}
