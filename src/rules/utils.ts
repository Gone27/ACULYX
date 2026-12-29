import { MAX_EVIDENCE_LENGTH } from '../shared/constants';
import type { Finding, Hop } from '../shared/types';

// ─── Evidence sanitisation ────────────────────────────────────────────────────
//
// All header and cookie attribute values are attacker-controlled strings.
// Before they touch any UI or storage, they must be:
//   1. Length-capped (prevents giant values from breaking layout)
//   2. Control-character escaped (prevents terminal injection)
//   3. BiDi-override escaped (prevents visual spoofing of security values)
//
// This function is pure: no browser APIs, fully unit-testable.

const CONTROL_CHAR_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g;
// BiDi override characters that can spoof the visual order of text
const BIDI_OVERRIDE_RE = /[\u200B-\u200D\u202A-\u202E\u2066-\u2069\uFEFF]/g;

/**
 * Sanitise an evidence string for safe storage and display.
 * Uses only textContent-safe characters — no HTML escaping needed,
 * but we still escape the dangerous control/BiDi chars.
 */
export function sanitizeEvidence(raw: string): string {
  let s = raw
    .slice(0, MAX_EVIDENCE_LENGTH)
    .replace(CONTROL_CHAR_RE, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`)
    .replace(BIDI_OVERRIDE_RE, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

  if (raw.length > MAX_EVIDENCE_LENGTH) {
    s += ` … [${raw.length - MAX_EVIDENCE_LENGTH} chars truncated]`;
  }
  return s;
}

/** Find conflicting repeated values among security-sensitive response headers. */
export function checkDuplicateHeaders(hop: Hop): Finding[] {
  const names = ['strict-transport-security', 'x-frame-options', 'referrer-policy', 'x-content-type-options', 'x-xss-protection'];
  const findings: Finding[] = [];
  for (const name of names) {
    const values = hop.rawHeaders
      .filter((header) => header.name.toLowerCase() === name)
      .map((header) => header.value.trim());
    if (values.length < 2 || new Set(values).size < 2) continue;
    findings.push({
      ruleId: 'DUP-001', category: 'header', severity: 'info',
      title: `Conflicting duplicate ${name} headers`,
      impact: 'Browsers and intermediaries may interpret conflicting repeated policy values differently.',
      evidence: sanitizeEvidence(`${name}: ${values.join(' | ')}`),
      recommendation: 'Configure the server or proxy to emit one authoritative value for this header.',
      reference: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers',
    });
  }
  return findings;
}

/**
 * Safely extracts all raw header values for a given header name from Hop.
 * Falls back to hop.headers if rawHeaders is absent or empty.
 */
export function getRawHeaderValues(
  hop: { headers: Record<string, string>; rawHeaders?: Array<{ name: string; value: string }> },
  name: string,
): string[] {
  const target = name.toLowerCase();
  const values: string[] = [];
  if (Array.isArray(hop.rawHeaders)) {
    for (const h of hop.rawHeaders) {
      if (typeof h === 'object' && h !== null && typeof h.name === 'string' && h.name.toLowerCase() === target) {
        if (typeof h.value === 'string' && h.value.trim().length > 0) {
          values.push(h.value.trim());
        }
      }
    }
  }
  if (values.length === 0 && hop.headers[target] !== undefined) {
    const val = hop.headers[target];
    if (typeof val === 'string' && val.trim().length > 0) {
      values.push(val.trim());
    }
  }
  return values;
}

export interface CacheControlDirectives {
  directives: Map<string, string | null>;
  has(name: string): boolean;
  get(name: string): string | null | undefined;
}

/**
 * Parses HTTP Cache-Control header into exact directive names and optional arguments (RFC 9111 §5.2).
 * Handles multiple lines and comma-separated tokens without substring collision.
 */
export function parseCacheControl(headerValue: string | string[] | undefined): CacheControlDirectives {
  const map = new Map<string, string | null>();
  if (headerValue === undefined) {
    return {
      directives: map,
      has: (name: string) => map.has(name.toLowerCase()),
      get: (name: string) => map.get(name.toLowerCase()),
    };
  }

  const rawValues = Array.isArray(headerValue) ? headerValue : [headerValue];
  for (const raw of rawValues) {
    if (typeof raw !== 'string') continue;
    const parts = raw.split(',');
    for (const part of parts) {
      const trimmed = part.trim();
      if (trimmed.length === 0) continue;
      const eqIdx = trimmed.indexOf('=');
      let name: string;
      let val: string | null = null;
      if (eqIdx === -1) {
        name = trimmed.toLowerCase();
      } else {
        name = trimmed.slice(0, eqIdx).trim().toLowerCase();
        let rawVal = trimmed.slice(eqIdx + 1).trim();
        if (rawVal.startsWith('"') && rawVal.endsWith('"') && rawVal.length >= 2) {
          rawVal = rawVal.slice(1, -1);
        }
        val = rawVal;
      }
      if (name.length > 0) {
        map.set(name, val);
      }
    }
  }

  return {
    directives: map,
    has: (name: string) => map.has(name.toLowerCase()),
    get: (name: string) => map.get(name.toLowerCase()),
  };
}

/**
 * Parses HTTP Vary header into exact, lowercase field-name tokens (RFC 9110 §12.5.5).
 */
export function parseVaryTokens(varyHeader: string | undefined): Set<string> {
  const set = new Set<string>();
  if (typeof varyHeader !== 'string') return set;
  for (const part of varyHeader.split(',')) {
    const trimmed = part.trim().toLowerCase();
    if (trimmed.length > 0) {
      set.add(trimmed);
    }
  }
  return set;
}

// ─── Header normalisation & Redaction ─────────────────────────────────────────

const SET_COOKIE_NEXT_PAIR_RE = /^[\t ]*[^=;\s,][^=;,\r\n]*=[^;]*/;
const EXPIRES_WEEKDAY_RE = /^expires\s*=\s*(?:mon|tue|wed|thu|fri|sat|sun)(?:day|nesday|rsday|urday)?$/i;
const EXPIRES_DATE_TAIL_RE = /^[\t ]*\d{1,2}[-\s][A-Za-z]{3}/;

interface ParsedSetCookieList {
  entries: string[];
  ambiguous: boolean;
}

/**
 * Stateful Set-Cookie splitter supporting newline-joined and comma-folded headers.
 * Only treats `,` as a date delimiter when immediately inside `Expires=<Weekday>, <DD Mon...>`.
 * Any valid cookie pair after a non-date comma (even if named `Path`, `Domain`, `Expires`, etc.)
 * starts a new entry; unparseable comma tails mark `ambiguous` so callers fail closed.
 */
function parseSetCookieList(headerValue: string): ParsedSetCookieList {
  if (!headerValue) return { entries: [], ambiguous: false };
  const entries: string[] = [];
  let ambiguous = false;

  for (const rawLine of headerValue.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;

    let entryStart = 0;
    let segStart = 0;

    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === ';') {
        segStart = i + 1;
        continue;
      }
      if (ch !== ',') continue;

      const currentSeg = line.slice(segStart, i).trim();
      const tail = line.slice(i + 1);
      const isDateComma =
        EXPIRES_WEEKDAY_RE.test(currentSeg) && EXPIRES_DATE_TAIL_RE.test(tail);
      if (isDateComma) {
        continue;
      }

      if (SET_COOKIE_NEXT_PAIR_RE.test(tail)) {
        const piece = line.slice(entryStart, i).trim();
        if (piece) entries.push(piece);
        entryStart = i + 1;
        segStart = i + 1;
      } else if (tail.includes('=')) {
        ambiguous = true;
      }
    }

    const lastPiece = line.slice(entryStart).trim();
    if (lastPiece) entries.push(lastPiece);
  }

  return { entries, ambiguous };
}

/**
 * Split a Set-Cookie header value that may hold newline-joined or comma-folded
 * cookie definitions without splitting inside `Expires=Day, DD Mon YYYY ...`.
 */
export function splitSetCookieEntries(headerValue: string): string[] {
  return parseSetCookieList(headerValue).entries;
}

function redactSingleSetCookie(entry: string): string {
  const eqIdx = entry.indexOf('=');
  const semiIdx = entry.indexOf(';');

  if (eqIdx !== -1 && (semiIdx === -1 || eqIdx < semiIdx)) {
    const name = entry.slice(0, eqIdx).trim();
    const attrs = semiIdx !== -1 ? entry.slice(semiIdx) : '';
    return `${name}=[REDACTED]${attrs}`;
  }

  if (semiIdx !== -1) {
    const name = entry.slice(0, semiIdx).trim();
    const attrs = entry.slice(semiIdx);
    return `${name}=[REDACTED]${attrs}`;
  }

  return `${entry.trim()}=[REDACTED]`;
}

/**
 * Check whether a Cookie or Set-Cookie header string retains any unredacted cookie value.
 * Uses the stateful Set-Cookie splitter so attribute-named cookies (`Path`, `Expires`, etc.)
 * and ambiguous comma tails fail closed.
 */
export function hasUnredactedCookieHeaderValue(headerStr: string, isSetCookie: boolean = false): boolean {
  if (!headerStr) return false;
  const trimmedWhole = headerStr.trim();
  if (trimmedWhole === '[REDACTED]' || trimmedWhole === '[redacted]') {
    return false;
  }

  if (isSetCookie) {
    const { entries, ambiguous } = parseSetCookieList(headerStr);
    if (ambiguous || entries.length === 0) return true;
    for (const entry of entries) {
      const semiIdx = entry.indexOf(';');
      const firstPart = semiIdx !== -1 ? entry.slice(0, semiIdx) : entry;
      const eqIdx = firstPart.indexOf('=');
      if (eqIdx === -1) return true;
      const val = firstPart.slice(eqIdx + 1).trim();
      if (val !== '' && val !== '[REDACTED]' && val !== '[redacted]') {
        return true;
      }
    }
    return false;
  }

  const parts = headerStr.split(';');
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx !== -1) {
      const val = trimmed.slice(eqIdx + 1).trim();
      if (val !== '' && val !== '[REDACTED]' && val !== '[redacted]') {
        return true;
      }
    }
  }
  return false;
}

/**
 * Redact all secret cookie values from a Set-Cookie header string,
 * preserving cookie names and attributes (Path, Domain, SameSite, Secure, HttpOnly, etc.).
 * Fails closed (`[REDACTED]`) if comma/attribute structure is ambiguous.
 */
export function redactSetCookieHeader(headerValue: string): string {
  if (!headerValue) return headerValue;
  const { entries, ambiguous } = parseSetCookieList(headerValue);
  if (ambiguous || entries.length === 0) return '[REDACTED]';
  const redacted = entries.map(redactSingleSetCookie).join(', ');
  if (hasUnredactedCookieHeaderValue(redacted, true)) {
    return '[REDACTED]';
  }
  return redacted;
}

/**
 * Redact secret cookie values from a Cookie request header string.
 * e.g. "a=secret1; b=secret2" -> "a=[REDACTED]; b=[REDACTED]"
 */
export function redactCookieHeader(headerValue: string): string {
  if (!headerValue) return headerValue;
  return headerValue
    .split(';')
    .map((part) => {
      const trimmed = part.trim();
      const eqIdx = trimmed.indexOf('=');
      if (eqIdx !== -1) {
        return `${trimmed.slice(0, eqIdx).trim()}=[REDACTED]`;
      }
      return trimmed ? `${trimmed}=[REDACTED]` : '';
    })
    .filter((s) => s.length > 0)
    .join('; ');
}

/**
 * Shared by browser capture, CLI, and storage persistence guard.
 * Layered defense covering known credential header names and credential-shaped values;
 * unrecognized arbitrary opaque custom secret formats cannot be guaranteed safe by enumeration.
 */
export const AUTHENTICATION_HEADER_NAME = /(?:(?:proxy-)?authorization|set-authorization|(?:x-)?(?:api[-_]?key|apikey|api[-_]?token|auth[-_]?token|access[-_]?token|access[-_]?key|refresh[-_]?token|session[-_]?token|id[-_]?token|bearer[-_]?token|oauth[-_]?token|csrf[-_]?token|xsrf[-_]?token|user[-_]?token|secret[-_]?token|secret[-_]?key|credential[-_]?token|private[-_]?token|private[-_]?key|client[-_]?secret|service[-_]?key|signing[-_]?key|encryption[-_]?key|master[-_]?key|webhook[-_]?secret|api[-_]?secret|app[-_]?secret|auth[-_]?secret|session[-_]?id|token|secret)|x-amz-security-token|x-goog-api-key|x-supabase-api-key|sb-(?:access|refresh)-token|x-hasura-admin-secret|x-algolia-api-key|dd-api-key|x-datadog-api-key|x-newrelic-key|x-sentry-auth|x-stripe-secret|(?:stripe|x-hub|x-patreon|x-vercel)-signature(?:-256)?|x-auth|x-jwt|x-bearer|x-csrf|x-xsrf|x-secret(?:[-_a-z0-9]+)?|x-[a-z0-9_-]*(?:session|refresh|access|auth|bearer|credential|private|service|signing|master|client)[-_]?(?:token|key|secret))/i;
const authenticationHeader = new RegExp('^' + AUTHENTICATION_HEADER_NAME.source + '$', 'i');

const NON_CREDENTIAL_STRUCTURAL_HEADERS = new Set([
  'content-security-policy',
  'content-security-policy-report-only',
  'permissions-policy',
  'reporting-endpoints',
  'report-to',
  'nel',
  'link',
  'cache-control',
  'strict-transport-security',
  'access-control-allow-origin',
  'access-control-allow-methods',
  'access-control-allow-headers',
  'access-control-expose-headers',
  'access-control-max-age',
  'access-control-allow-credentials',
  'x-content-type-options',
  'x-frame-options',
  'cross-origin-opener-policy',
  'cross-origin-embedder-policy',
  'cross-origin-resource-policy',
  'referrer-policy',
  'content-type',
  'content-length',
  'content-encoding',
  'content-disposition',
  'etag',
  'last-modified',
  'expires',
  'date',
  'vary',
  'via',
  'server',
  'x-powered-by',
]);

const CREDENTIAL_SHAPE_VALUE_RE =
  /(?:^\s*(?:bearer\s+\S{8,}|basic\s+[a-z0-9+/=]{8,}|digest\s+.+|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|(?:gh[pous]_|github_pat_|glpat-|hf_|npm_|pypi-|sk-(?:proj|ant)-|sk_live_|sk_test_|rk_live_|xox[baprs]-|ya29\.|SG\.[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\S*)|-----BEGIN\s+(?:[A-Z0-9-]+\s+)*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----)/i;

export function isAuthenticationHeader(name: string): boolean {
  return authenticationHeader.test(name.trim());
}

export function hasCredentialValueShape(name: string, value: string): boolean {
  const lower = name.trim().toLowerCase();
  if (lower === 'set-cookie' || lower === 'cookie' || NON_CREDENTIAL_STRUCTURAL_HEADERS.has(lower)) {
    return false;
  }
  return CREDENTIAL_SHAPE_VALUE_RE.test(value);
}

export function hasUnredactedSensitiveHeaderValue(name: string, value: string): boolean {
  const lower = name.trim().toLowerCase();
  if (lower === 'set-cookie' || lower === 'cookie') {
    return hasUnredactedCookieHeaderValue(value, lower === 'set-cookie');
  }
  if (value === '[REDACTED]' || value === '[redacted]') {
    return false;
  }
  if (isAuthenticationHeader(lower)) {
    return value.trim().length > 0;
  }
  return hasCredentialValueShape(lower, value);
}

export function redactHeaderValue(name: string, value: string): string {
  const lower = name.trim().toLowerCase();
  if (lower === 'set-cookie') {
    return redactSetCookieHeader(value);
  }
  if (lower === 'cookie') {
    return redactCookieHeader(value);
  }
  if (isAuthenticationHeader(lower) || hasCredentialValueShape(lower, value)) {
    return '[REDACTED]';
  }
  return value;
}

/**
 * Build a lowercase-keyed header map from the raw WebRequest header array.
 * Sensitive values (Set-Cookie, Cookie, Authorization, credential headers) are automatically redacted.
 * Repeated headers are joined with comma separation per RFC 9110 §5.3, except Set-Cookie.
 */
export function normalizeHeaders(
  raw: chrome.webRequest.HttpHeader[]
): Record<string, string> {
  const map: Record<string, string> = {};
  for (const { name, value } of raw) {
    if (value != null) {
      const lower = name.toLowerCase();
      const redacted = redactHeaderValue(name, value);
      if (lower === 'set-cookie') {
        map[lower] = map[lower] !== undefined ? `${map[lower]}, ${redacted}` : redacted;
      } else if (map[lower] !== undefined) {
        map[lower] = `${map[lower]}, ${redacted}`;
      } else {
        map[lower] = redacted;
      }
    }
  }
  return map;
}

/**
 * Collect every Set-Cookie header value as a raw string array with values redacted.
 * The webRequest API may present them as a single joined header or
 * as multiple entries depending on Chrome version.
 */
export function extractSetCookieHeaders(
  raw: chrome.webRequest.HttpHeader[]
): string[] {
  const result: string[] = [];
  for (const h of raw) {
    if (h.name.toLowerCase() === 'set-cookie' && h.value != null) {
      for (const entry of splitSetCookieEntries(h.value)) {
        result.push(redactSingleSetCookie(entry));
      }
    }
  }
  return result;
}

// ─── Two-capture-point diff ───────────────────────────────────────────────────

/**
 * Compare two header maps and return true if they differ in any key or value.
 * Used to detect modifications made by other extensions between
 * onHeadersReceived and onResponseStarted.
 */
export function headersDiffer(
  a: Record<string, string>,
  b: Record<string, string>
): boolean {
  const keysA = Object.keys(a).sort();
  const keysB = Object.keys(b).sort();
  if (keysA.length !== keysB.length) return true;
  for (let i = 0; i < keysA.length; i++) {
    const k = keysA[i] as string;
    if (k !== (keysB[i] as string)) return true;
    if (a[k] !== b[k]) return true;
  }
  return false;
}

// ─── CSP directive helpers ────────────────────────────────────────────────────

/**
 * Parse a raw CSP string into a directive map.
 * Keys are directive names (lowercase), values are the raw source-list string.
 * This is a best-effort linear-time parser — not a full evaluator.
 * For thorough analysis, use csp-evaluator on top of this.
 */
export function parseCspDirectives(csp: string): Map<string, string> {
  const directives = new Map<string, string>();
  // Per W3C CSP Level 3 §2.2.1: first directive wins; duplicate directive names in the same policy are ignored.
  for (const part of csp.split(';')) {
    const trimmed = part.trim();
    if (trimmed.length === 0) continue;
    const match = /^([^\s]+)(?:\s+([\s\S]*))?$/.exec(trimmed);
    if (!match) continue;
    const name = (match[1] ?? '').toLowerCase();
    const value = (match[2] ?? '').trim();
    if (name.length > 0 && !directives.has(name)) {
      directives.set(name, value);
    }
  }
  return directives;
}

// ─── Origin helpers ───────────────────────────────────────────────────────────

/** Extract the scheme+host+port origin from a URL string, or null on failure. */
export function originFromUrl(url: string): string | null {
  try {
    const u = new URL(url);
    return u.origin === 'null' ? null : u.origin;
  } catch {
    return null;
  }
}

// ─── Sensitive Cookie Heuristics ──────────────────────────────────────────────

const SENSITIVE_COOKIE_RE =
  /(^|[-_.:])(session(?:id)?|sess(?:id)?|auth(?:token)?|token|jwt|sid|uid|login|logged[-_]?in|remember(?:[-_]?me)?|sso|connect\.sid|phpsessid|jsessionid|asp\.net_sessionid|rack\.session|express:sess|wordpress_logged_in.*|credential|secret|password|access[-_]?token|id[-_]?token)([-_.:]|$)/i;

const NON_SENSITIVE_COOKIE_RE =
  /(^|[-_.:])(ga|gid|gat|gcl|fbp|fbc|theme|dark|light|lang|locale|country|currency|timezone|tz|sidebar|banner|notice|consent|cookie_consent|optout|optimizely|amplitude|intercom|csrf|xsrf|csrftoken)([-_.:]|$)/i;

/**
 * Returns true when a cookie's name indicates it is likely an authentication,
 * session, or authorization token that requires strict security flags (HttpOnly, Secure).
 *
 * Harmless client-side cookies (analytics, UI preferences, language, CSRF tokens that
 * need JS reading in double-submit patterns) return false.
 */
export function isSensitiveCookie(
  name: string,
  alwaysSensitive: string[] = [],
  alwaysIgnore: string[] = []
): { isSensitive: boolean; reason: 'override' | 'prefix' | 'regex' } {
  // Case-insensitive prefix checks per RFC 6265bis
  const lowerName = name.toLowerCase();

  if (alwaysIgnore.includes(name) || alwaysIgnore.includes(lowerName)) return { isSensitive: false, reason: 'override' };
  if (alwaysSensitive.includes(name) || alwaysSensitive.includes(lowerName)) return { isSensitive: true, reason: 'override' };

  // RFC 6265bis §5.4 / §5.7: Prefix matching is ASCII case-insensitive.
  if (
    lowerName.startsWith('__host-') ||
    lowerName.startsWith('__secure-') ||
    lowerName.startsWith('__http-') ||
    lowerName.startsWith('__host-http-')
  ) {
    return { isSensitive: true, reason: 'prefix' };
  }
  // A CSRF/XSRF marker does not make a *session* cookie harmless (e.g. "xsrf_session").
  if (
    /(^|[-_.:])(csrf|xsrf)([-_.:]|$)/i.test(name) &&
    /(^|[-_.:])(session|sess|sid|auth|jwt)([-_.:]|$)/i.test(name)
  ) {
    return { isSensitive: true, reason: 'regex' };
  }
  if (NON_SENSITIVE_COOKIE_RE.test(name)) return { isSensitive: false, reason: 'regex' };

  if (SENSITIVE_COOKIE_RE.test(name)) return { isSensitive: true, reason: 'regex' };

  // Split camelCase tokens: e.g. "authToken" -> "auth token", "sessionToken" -> "session token"
  const splitCamel = name.replace(/([a-z0-9])([A-Z])/g, '$1_$2');
  if (splitCamel !== name) {
    if (SENSITIVE_COOKIE_RE.test(splitCamel)) return { isSensitive: true, reason: 'regex' };
  }

  // Common standalone session IDs without delimiters:
  if (/^(?:sessionid|sessid|ssid|userid|authtoken|sessiontoken|refreshtoken|accesstoken|idtoken|bearer|\.aspxauth|\.aspnetcore\.(?:cookies|identity\.application|session)(?:c\d+)?|uid)$/i.test(lowerName)) {
    return { isSensitive: true, reason: 'regex' };
  }

  return { isSensitive: false, reason: 'regex' };
}

// ─── Modern CSP Protection Checks ─────────────────────────────────────────────

const NONCE_RE = /'nonce-[A-Za-z0-9+/=_-]+'/i;
const HASH_RE = /'sha(256|384|512)-[A-Za-z0-9+/=_-]+'/i;

/**
 * Checks whether a script-src source-list employs modern CSP Level 3 safeguards
 * (nonces, hashes, or 'strict-dynamic').
 *
 * In CSP Level 3:
 *  - If 'nonce-...' or 'sha...' is present, browsers ignore 'unsafe-inline'.
 *  - If 'strict-dynamic' is present, browsers ignore 'unsafe-inline' and host sources (e.g. https:).
 */
export function hasCspBypassProtection(sourceList: string): {
  hasNonce: boolean;
  hasHash: boolean;
  hasStrictDynamic: boolean;
  isModernStrict: boolean;
} {
  const hasNonce = NONCE_RE.test(sourceList);
  const hasHash = HASH_RE.test(sourceList);
  const hasStrictDynamic = /(?:^|\s)'strict-dynamic'(?=\s|$)/i.test(sourceList);
  const isModernStrict = hasNonce || hasHash || hasStrictDynamic;
  return { hasNonce, hasHash, hasStrictDynamic, isModernStrict };
}

const SENSITIVE_PARAM_NAMES = new Set([
  'token', 'access_token', 'id_token', 'refresh_token', 'auth', 'authentication',
  'api_key', 'apikey', 'key', 'secret', 'password', 'passwd', 'pwd', 'session',
  'sessionid', 'sessid', 'sig', 'signature', 'code', 'ticket', 'credential',
  'pass', 'passphrase', 'user_pass',
]);

const SENSITIVE_PATH_KEYWORDS = new Set([
  'reset', 'token', 'tokens', 'auth', 'password', 'passwords', 'passwd', 'pwd',
  'invite', 'invites', 'invitation', 'verify', 'verification', 'confirm',
  'confirmation', 'session', 'sessions', 'secret', 'secrets', 'key', 'keys',
  'apikey', 'otp', 'code', 'codes', 'recovery', 'credential', 'credentials',
]);

const COMMON_SAFE_SUBPATHS = new Set([
  'login', 'logout', 'signin', 'signout', 'signup', 'register', 'status',
  'check', 'user', 'users', 'me', 'profile', 'settings', 'account', 'callback',
  'refresh', 'new', 'edit', 'delete', 'update', 'create', 'view', 'list',
]);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const UUID_SUBSTRING_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
const JWT_RE = /^eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+/;
const HEX_TOKEN_RE = /^[0-9a-f]{16,}$/i;
const LONG_OPAQUE_RE = /^[a-zA-Z0-9_.-]{20,}$/;

/**
 * Redacts sensitive path segments (tokens, UUIDs, JWTs, opaque hashes, and parameters following
 * keywords like /reset/ or /token/) from URL paths to prevent credential persistence in storage/UI.
 */
export function redactUrlPath(pathname: string): string {
  const segments = pathname.split('/');
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (seg === undefined || seg.length === 0) continue;
    if (seg === '[id]' || seg === '[token]' || seg === '[redacted]') continue;

    const stem = seg.replace(/\.[a-zA-Z0-9]+$/, '');

    // 1. UUID: [0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12} -> [id]
    if (UUID_RE.test(seg) || UUID_RE.test(stem) || UUID_SUBSTRING_RE.test(seg)) {
      segments[i] = '[id]';
      continue;
    }

    // 2. JWT: eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+ -> [token]
    if (JWT_RE.test(seg) || JWT_RE.test(stem) || /^eyJ/.test(seg)) {
      segments[i] = '[token]';
      continue;
    }

    // 3. Preceding segment keyword indicates a secret, token, or one-time code (including compound segments like tenant-reset) -> [token]
    const prev = i > 0 ? segments[i - 1]?.toLowerCase() : undefined;
    if (
      prev !== undefined &&
      (SENSITIVE_PATH_KEYWORDS.has(prev) ||
        /(?:^|[-_])(reset|token|auth|password|passwd|pwd|secret|invite|verify|confirm|key|code|session|credential)(?:$|[-_])/i.test(prev))
    ) {
      if (!COMMON_SAFE_SUBPATHS.has(seg.toLowerCase()) && !COMMON_SAFE_SUBPATHS.has(stem.toLowerCase())) {
        segments[i] = '[token]';
        continue;
      }
    }

    // 4. Hex/Opaque Tokens or Canaries: 16+ hex characters or 20+ base64/alphanumeric characters, or canary tokens -> [token]
    if (
      /canary/i.test(seg) ||
      HEX_TOKEN_RE.test(seg) ||
      HEX_TOKEN_RE.test(stem) ||
      LONG_OPAQUE_RE.test(seg) ||
      LONG_OPAQUE_RE.test(stem)
    ) {
      segments[i] = '[token]';
      continue;
    }
  }

  return segments.join('/');
}

/**
 * Sanitizes a URL for safe storage: strips query strings, fragments, and credentials,
 * and redacts sensitive tokens/UUIDs in path segments.
 */
export function sanitizeUrlForStorage(rawUrl: string): string {
  if (rawUrl === null || rawUrl === undefined || rawUrl === '') return '';
  const beforeHash = rawUrl.split('#')[0] ?? '';
  const beforeQuery = beforeHash.split('?')[0] ?? '';
  const cleaned = beforeQuery.trim();
  if (cleaned.length === 0) return '';

  try {
    const parsed = new URL(cleaned);
    const proto = parsed.protocol.toLowerCase();
    if (proto === 'http:' || proto === 'https:' || proto === 'ws:' || proto === 'wss:') {
      // Reconstruct origin without credentials (user:pass@)
      const origin = `${parsed.protocol}//${parsed.host}`;
      const redactedPath = redactUrlPath(parsed.pathname);
      return `${origin}${redactedPath}`;
    }
  } catch {
    // Relative path or non-standard protocol
  }

  // Strip credentials from relative path if present
  const withoutCreds = cleaned.replace(/^[a-zA-Z0-9+.-]+:\/\/[^@/]+@/, '').replace(/^[^@/]+@/, '');
  return redactUrlPath(withoutCreds);
}

/**
 * Sanitizes a CSP policy string for storage by parsing directives and sanitizing
 * reporting URLs in report-uri and report-to directives.
 */
export function sanitizeCspPolicyForStorage(policy: string): string {
  if (!policy || typeof policy !== 'string') return '';
  const directives = policy.split(';').map((p) => p.trim()).filter(Boolean);
  const sanitizedDirectives: string[] = [];

  for (const directive of directives) {
    const spaceIdx = directive.indexOf(' ');
    if (spaceIdx === -1) {
      sanitizedDirectives.push(directive);
      continue;
    }
    const name = directive.slice(0, spaceIdx).trim();
    const value = directive.slice(spaceIdx + 1).trim();
    const lowerName = name.toLowerCase();

    if (lowerName === 'report-uri' || lowerName === 'report-to') {
      const tokens = value.split(/\s+/).filter(Boolean);
      const sanitizedTokens = tokens.map((token) => sanitizeUrlForStorage(token));
      sanitizedDirectives.push(`${name} ${sanitizedTokens.join(' ')}`);
    } else {
      sanitizedDirectives.push(`${name} ${value}`);
    }
  }

  return sanitizedDirectives.join('; ');
}

const SENSITIVE_PARAM_WORD_TOKENS = new Set([
  'token', 'tokens', 'secret', 'secrets', 'key', 'keys', 'apikey', 'apikeys',
  'auth', 'oauth', 'passwd', 'password', 'passwords', 'pwd', 'pass', 'passphrase',
  'credential', 'credentials', 'session', 'signature',
]);

const SENSITIVE_PARAM_PATTERN =
  /^(?:api|secret|access|app|client|user|auth|private)?(?:key|token|secret|password|pwd)$/i;
const SENSITIVE_TOKEN_SUFFIX_PATTERN =
  /^(?:access|refresh|id|csrf|xsrf|session)?token$/i;
const SENSITIVE_PASS_PATTERN =
  /^(?:pass(word|wd)?|pwd)$/i;

/**
 * Checks whether a query parameter name represents sensitive credential data
 * (API keys, secrets, tokens, passwords, sessions) while avoiding false positives
 * on harmless names like keyword, author, passenger, compass, or bypass.
 */
export function isSensitiveParamName(name: string): boolean {
  const lower = name.toLowerCase();
  if (SENSITIVE_PARAM_NAMES.has(lower)) return true;

  const tokens = name
    .replace(/([a-z])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/);

  for (const t of tokens) {
    if (SENSITIVE_PARAM_WORD_TOKENS.has(t)) return true;
  }

  if (
    SENSITIVE_PARAM_PATTERN.test(lower) ||
    SENSITIVE_TOKEN_SUFFIX_PATTERN.test(lower) ||
    SENSITIVE_PASS_PATTERN.test(lower)
  ) {
    return true;
  }

  return false;
}

/**
 * Redacts common sensitive query parameters and sensitive URL path tokens
 * to prevent credentials, API keys, and session tokens from being persisted in storage or displayed in the UI.
 */
export function redactUrlQueryParams(rawUrl: string): string {
  try {
    const url = new URL(rawUrl);
    url.pathname = redactUrlPath(url.pathname);
    for (const key of Array.from(url.searchParams.keys())) {
      if (isSensitiveParamName(key)) {
        url.searchParams.set(key, '[redacted]');
      }
    }
    return url.href;
  } catch {
    return rawUrl;
  }
}
