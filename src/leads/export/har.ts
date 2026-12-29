import type { Hop } from '../../shared/types';

export interface SanitizedHarHopSummary {
  index: number;
  method: string;
  status: number;
  mimeType: string;
  headers: Record<string, string[]>;
  startedDateTime: string;
}

export interface ImportedNavigationHarResult {
  valid: boolean;
  partialCoverage: true;
  scoreAvailable: false;
  scoreUnavailableReason: string;
  omittedHops: number;
  entries: SanitizedHarHopSummary[];
  errors: string[];
}

const VALID_HTTP_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'OPTIONS', 'DELETE']);
const MAX_HAR_IMPORT_ENTRIES = 10_000;

/** Forward only normalized, closed-vocabulary values. Other capture fields can contain user data. */
export function exportNavigationHar(hops: readonly Hop[], version: string, ruleset: string) {
  const safeVersion = (v: string): string => typeof v === 'string' && /^\d{1,5}(?:\.\d{1,5}){1,3}$/.test(v) ? v : 'unknown';
  version = safeVersion(version);
  ruleset = safeVersion(ruleset);
  const entries = hops.flatMap((hop, index) => {
    if (typeof hop.requestMethod !== 'string' || !/^(GET|HEAD|POST|PUT|PATCH|OPTIONS|DELETE)$/u.test(hop.requestMethod) ||
        !Number.isFinite(hop.timestamp) || !Number.isInteger(hop.status)) return [];
    const date = new Date(hop.timestamp);
    if (!Number.isFinite(date.getTime())) return [];
    const mime = (hop.headers['content-type'] ?? '').split(';')[0]?.trim().toLowerCase();
    const mimeType = mime !== undefined && ['text/html', 'text/plain', 'application/json', 'application/pdf', 'application/xml'].includes(mime)
      ? mime : 'application/octet-stream';
    const headers = [{ name: 'content-type', value: mimeType }];
    for (const [name, accepted] of [
      ['x-content-type-options', ['nosniff']], ['x-frame-options', ['deny', 'sameorigin']],
      ['cache-control', ['no-store', 'no-cache', 'private', 'public']],
    ] as const) {
      const value = hop.headers[name]?.toLowerCase().trim();
      if (value !== undefined && accepted.some(item => value === item)) headers.push({ name, value });
    }
    return [{
      startedDateTime: date.toISOString(), time: 0, request: {
        method: hop.requestMethod, url: 'https://capture.invalid/hop/' + (index + 1), httpVersion: '',
        headers: [], cookies: [], queryString: [], headersSize: -1, bodySize: -1,
      }, response: { status: hop.status, statusText: '', httpVersion: '', cookies: [], headers,
        content: { size: 0, mimeType }, redirectURL: '', headersSize: -1, bodySize: -1 },
      cache: {}, timings: { send: 0, wait: 0, receive: 0 },
    }];
  });
  return { log: { version: '1.2', creator: { name: 'ACULYX', version }, _aculyx: { version, ruleset,
    kind: 'sanitized-navigation', omittedHops: hops.length - entries.length,
    comment: 'URLs are synthetic. Request headers, cookies, bodies and identifying response fields are omitted. Zero timings and content sizes are placeholders. Header coverage is partial.',
  }, entries } };
}

/**
 * Re-imports a navigation HAR safely, preserving partial-coverage warnings and refusing to compute
 * an overall A-F posture grade from partial/sanitized headers.
 */
export function importNavigationHar(rawJson: string): ImportedNavigationHarResult {
  const baseUnavailable = 'Grade unavailable: partial HAR import lacks full security header, cookie, and policy context.';
  if (typeof rawJson !== 'string' || rawJson.trim().length === 0 || rawJson.length > 5_000_000) {
    return {
      valid: false,
      partialCoverage: true,
      scoreAvailable: false,
      scoreUnavailableReason: baseUnavailable,
      omittedHops: 0,
      entries: [],
      errors: ['HAR input must be a non-empty bounded JSON string.'],
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return {
      valid: false,
      partialCoverage: true,
      scoreAvailable: false,
      scoreUnavailableReason: baseUnavailable,
      omittedHops: 0,
      entries: [],
      errors: ['Malformed JSON in HAR input.'],
    };
  }

  const log = parsed !== null && typeof parsed === 'object' ? (parsed as { log?: unknown }).log : undefined;
  if (log === null || typeof log !== 'object' || !Array.isArray((log as { entries?: unknown }).entries)) {
    return {
      valid: false,
      partialCoverage: true,
      scoreAvailable: false,
      scoreUnavailableReason: baseUnavailable,
      omittedHops: 0,
      entries: [],
      errors: ['Missing HAR log.entries array.'],
    };
  }

  const rawEntries = (log as { entries: unknown[] }).entries.slice(0, MAX_HAR_IMPORT_ENTRIES);
  const errors: string[] = [];
  const entries: SanitizedHarHopSummary[] = [];
  const aculyxMeta = (log as { _aculyx?: unknown })._aculyx;
  const omittedFromMeta =
    aculyxMeta !== null &&
    typeof aculyxMeta === 'object' &&
    typeof (aculyxMeta as { omittedHops?: unknown }).omittedHops === 'number' &&
    Number.isFinite((aculyxMeta as { omittedHops: number }).omittedHops)
      ? Math.max(0, Math.floor((aculyxMeta as { omittedHops: number }).omittedHops))
      : 0;
  let skippedInvalid = 0;

  for (let i = 0; i < rawEntries.length; i++) {
    const rawEntry = rawEntries[i];
    if (rawEntry === null || typeof rawEntry !== 'object') {
      skippedInvalid += 1;
      continue;
    }
    const rec = rawEntry as {
      startedDateTime?: unknown;
      request?: { method?: unknown };
      response?: { status?: unknown; headers?: unknown; content?: { mimeType?: unknown } };
    };
    const method = typeof rec.request?.method === 'string' ? rec.request.method.toUpperCase().trim() : '';
    const status = typeof rec.response?.status === 'number' && Number.isInteger(rec.response.status) ? rec.response.status : -1;
    if (!VALID_HTTP_METHODS.has(method) || status < 100 || status > 599) {
      skippedInvalid += 1;
      continue;
    }

    const headers: Record<string, string[]> = {};
    if (Array.isArray(rec.response?.headers)) {
      for (const h of rec.response.headers.slice(0, 64)) {
        if (h === null || typeof h !== 'object') continue;
        const nameRaw = (h as { name?: unknown }).name;
        const valRaw = (h as { value?: unknown }).value;
        if (typeof nameRaw !== 'string' || typeof valRaw !== 'string') continue;
        const normName = nameRaw.toLowerCase().trim().slice(0, 64);
        if (!normName || normName === '__proto__' || normName === 'constructor' || normName === 'prototype') continue;
        const cleanVal = valRaw.replace(/[\x00-\x1F\x7F]/g, '').trim().slice(0, 512);
        const headerList = headers[normName] ?? [];
        headerList.push(cleanVal);
        headers[normName] = headerList;
      }
    }

    const mimeRaw = typeof rec.response?.content?.mimeType === 'string'
      ? rec.response.content.mimeType.split(';')[0]?.trim().toLowerCase() ?? 'application/octet-stream'
      : 'application/octet-stream';
    const startedDateTime = typeof rec.startedDateTime === 'string' && Number.isFinite(Date.parse(rec.startedDateTime))
      ? new Date(rec.startedDateTime).toISOString()
      : '1970-01-01T00:00:00.000Z';

    entries.push({
      index: i,
      method,
      status,
      mimeType: mimeRaw.slice(0, 128),
      headers,
      startedDateTime,
    });
  }

  if (skippedInvalid > 0) {
    errors.push(`${skippedInvalid} invalid HAR entry(ies) skipped.`);
  }

  return {
    valid: entries.length > 0 || rawEntries.length === 0,
    partialCoverage: true,
    scoreAvailable: false,
    scoreUnavailableReason: baseUnavailable,
    omittedHops: omittedFromMeta + skippedInvalid,
    entries,
    errors,
  };
}
