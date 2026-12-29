// The replay corpus is stricter than ad hoc CLI input. Check every entry, even unused ones.
const policyHeaders = new Set([
  'cache-control', 'content-security-policy', 'content-security-policy-report-only', 'content-type',
  'cross-origin-embedder-policy', 'cross-origin-opener-policy', 'cross-origin-resource-policy',
  'document-policy', 'integrity-policy', 'nel', 'origin-agent-cluster', 'permissions-policy',
  'referrer-policy', 'reporting-endpoints', 'strict-transport-security', 'x-content-type-options',
  'x-frame-options', 'x-xss-protection',
]);

export function validReplayDate(value: unknown): boolean {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(value);
  return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

export function validReplayUrl(value: unknown): boolean {
  if (typeof value !== 'string' || value.length > 2048 || /[\s?#@\\]/.test(value)) return false;
  try {
    const url = new URL(value);
    return ['https:', 'http:'].includes(url.protocol) && url.href === value && !url.username && !url.password;
  } catch { return false; }
}

function record(value: unknown, fields: string[]): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid HAR structure');
  if (Object.keys(value).some(key => !fields.includes(key))) throw new Error('Unexpected field in benchmark HAR');
  return value as Record<string, unknown>;
}

function empty(value: unknown): boolean {
  return value === undefined || (Array.isArray(value) && value.length === 0);
}

export function validateReplayCapture(har: unknown): void {
  const log = record(record(har, ['log']).log, ['version', 'creator', 'entries']);
  if (log.version !== undefined && log.version !== '1.2') throw new Error('Unsupported fixture version');
  if (log.creator !== undefined) {
    const creator = record(log.creator, ['name', 'version']);
    if (creator.name !== 'SecCheck test fixture' || creator.version !== '1.0') throw new Error('Remove capture creator metadata');
  }
  if (!Array.isArray(log.entries) || !log.entries.length) throw new Error('Missing HAR entries');
  for (const item of log.entries) {
    const entry = record(item, ['request', 'response', 'cache', 'timings']);
    const common = ['headers', 'cookies', 'headersSize', 'bodySize', 'httpVersion'];
    const request = record(entry.request, [...common, 'method', 'url', 'queryString']);
    const response = record(entry.response, [...common, 'status', 'statusText', 'content', 'redirectURL']);
    const content = record(response.content ?? {}, ['size', 'mimeType']);
    record(entry.cache ?? {}, []);
    const timings = record(entry.timings ?? {}, ['send', 'wait', 'receive']);
    const sizes = [request.headersSize, request.bodySize, response.headersSize, response.bodySize, content.size];
    if (!validReplayUrl(request.url) ||
        (request.method !== undefined && request.method !== 'GET' && request.method !== 'HEAD') ||
        !Number.isInteger(response.status) || Number(response.status) < 100 || Number(response.status) > 599 ||
        ![undefined, '', 'OK'].includes(response.statusText as string | undefined) ||
        [request.httpVersion, response.httpVersion].some(v => v !== undefined &&
          (typeof v !== 'string' || !/^(?:HTTP\/(?:1\.0|1\.1|2|3))?$/.test(v))) ||
        sizes.some(size => size !== undefined && size !== -1 && size !== 0) ||
        Object.values(timings).some(v => v !== 0 && v !== -1) ||
        (content.mimeType !== undefined && (typeof content.mimeType !== 'string' ||
          !/^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i.test(content.mimeType))) ||
        !empty(request.headers) || !empty(request.cookies) || !empty(request.queryString) ||
        !empty(response.cookies) || (response.redirectURL !== undefined && response.redirectURL !== '')) {
      throw new Error('Replay requires scrubbed header-only captures');
    }
    if (!Array.isArray(response.headers)) throw new Error('Missing response headers');
    for (const raw of response.headers) {
      const header = record(raw, ['name', 'value']);
      if (typeof header.name !== 'string' || typeof header.value !== 'string' ||
          !policyHeaders.has(header.name.toLowerCase()) || header.value.length > 8192 ||
          /[\x00-\x1f\x7f]|[?&][^=\s]+=[^\s]+|\/\/[^/\s]+@|#\S+|nonce-|(?:cookie|authorization)\s*:/i.test(header.value)) {
        throw new Error('Private or malformed response header in replay capture');
      }
    }
  }
}
