import { debugExplanation } from '../explanation';
import type { Lead } from '../types';
import {
  maskSecret,
  maskLocation,
  sanitizeEvidenceExcerpt,
  extractSanitizedExcerptWindow,
  toExcerptEvidenceFields,
  MAX_EVIDENCE_EXCERPT_CHARS,
} from '../sieve/mask';

const SENSITIVE_JSON_KEYS = /^(password|password_hash|passwd|hash|secret|token|ssn|social_security|dob|date_of_birth|role|isadmin|is_admin|internal_.*|private_key)$/i;

export const MAX_BODY_BYTES = 512 * 1024; // 512 KiB UTF-8 byte bound

const utf8Encoder = new TextEncoder();

/**
 * Truncates `input` cleanly at <= `maxBytes` UTF-8 bytes without splitting surrogate pairs.
 */
export function boundBodyByUtf8Bytes(
  input: string,
  maxBytes: number = MAX_BODY_BYTES,
): { text: string; truncated: boolean; byteLength: number } {
  if (maxBytes <= 0 || input.length === 0) {
    return { text: '', truncated: input.length > 0, byteLength: 0 };
  }
  // Worst-case UTF-8 expansion is 3 bytes per BMP code unit (surrogate pairs are 2 units -> 4 bytes).
  if (input.length * 3 <= maxBytes) {
    const byteLength = utf8Encoder.encode(input).byteLength;
    return { text: input, truncated: false, byteLength };
  }
  const fullBytes = utf8Encoder.encode(input).byteLength;
  if (fullBytes <= maxBytes) {
    return { text: input, truncated: false, byteLength: fullBytes };
  }
  let lo = 0;
  let hi = input.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (utf8Encoder.encode(input.slice(0, mid)).byteLength <= maxBytes) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  // Avoid splitting a trailing high surrogate from its low surrogate.
  if (lo > 0) {
    const code = input.charCodeAt(lo - 1);
    if (code >= 0xd800 && code <= 0xdbff) {
      lo--;
    }
  }
  const sliced = input.slice(0, lo);
  return {
    text: sliced,
    truncated: true,
    byteLength: utf8Encoder.encode(sliced).byteLength,
  };
}

function nextLeadId(prefix: string): string {
  const uid = typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID().replace(/-/g, '').slice(0, 12)
    : Math.random().toString(36).slice(2, 14);
  return `LD-${prefix}-${uid}`;
}

export function detectBodyLeads(
  body: string,
  contentType: string,
  url: string,
  scopeStatus: Lead['scopeStatus'] = 'unknown'
): Lead[] {
  const leads: Lead[] = [];
  if (!body || typeof body !== 'string') return leads;

  const { text: boundedBody, truncated: bodyTruncated } = boundBodyByUtf8Bytes(body, MAX_BODY_BYTES);
  const truncationNote = bodyTruncated
    ? `analysis of body prefix only (truncated at ${MAX_BODY_BYTES} UTF-8 bytes; content beyond cap not inspected)`
    : null;

  const origin = (() => {
    try {
      return new URL(url).origin;
    } catch {
      return 'https://unknown';
    }
  })();

  // 1. ERR-001: Stack Traces & Debug Pages
  // Require multi-frame or exception corroboration to avoid false positives on documentation or help prose.
  const errorSignatures = [
    {
      name: 'Python Traceback / Werkzeug',
      regex: /(?:Traceback \(most recent call last\):[\s\S]{1,500}?\bFile\s+["'][^"']+["'],\s+line\s+\d+|Werkzeug Debugger)/i,
    },
    {
      name: 'Java Stack Trace',
      regex: /\bat [a-zA-Z0-9_.]+\([A-Za-z0-9_]+\.java:\d+\)[\s\S]{0,200}?\bat [a-zA-Z0-9_.]+\([A-Za-z0-9_]+\.java:\d+\)/,
    },
    {
      name: 'Laravel Error',
      regex: /(?:Whoops! There was an error\.|ErrorException in [^\s]+|QueryException in [^\s]+|Illuminate\\Database\\QueryException)/i,
    },
    {
      name: 'Spring Whitelabel Error',
      regex: /(?:Whitelabel Error Page[\s\S]{0,300}?(?:This application has no explicit mapping for \/error|There was an unexpected error))/i,
    },
    {
      name: 'ASP.NET YSOD',
      regex: /Server Error in ['\/].*Application|Yellow Screen of Death|\[HttpException \(0x[0-9a-fA-F]+\):/i,
    },
    {
      name: 'PHP Fatal Error / Warning',
      regex: /(?:Fatal error|Parse error|Warning):\s+.*in\s+.*\.php\s+on\s+line\s+\d+/i,
    },
    {
      name: 'Django Debug',
      regex: /You're seeing this error because you have <code>DEBUG = True<\/code>/i,
    },
  ];

  for (const sig of errorSignatures) {
    const sigMatch = sig.regex.exec(boundedBody);
    if (sigMatch !== null) {
      leads.push({
        id: nextLeadId('ERR-STACK'),
        ruleId: 'ERR-001',
        explain: debugExplanation,
        family: 'F7',
        tier: 'observed',
        potential: 'high',
        confidence: 0.95,
        title: `Detailed Debug Error Page / Stack Trace Disclosed (${sig.name})`,
        needs: ['review revealed source paths, framework versions, or internal queries'],
        doesNotProve: ['remote code execution'],
        evidence: {
          preview: maskSecret(`Disclosed ${sig.name}`),
          location: maskLocation(url),
          context: `Detected ${sig.name} in response body`,
          ...toExcerptEvidenceFields(
            extractSanitizedExcerptWindow(
              boundedBody,
              sigMatch.index,
              sigMatch[0].length,
              160,
              1400,
              MAX_EVIDENCE_EXCERPT_CHARS,
              bodyTruncated,
            ),
          ),
        },
        tags: ['stack-trace', 'debug-page', 'error-disclosure'],
        scopeStatus,
        timestamp: Date.now(),
        origin,
        url: maskLocation(url),
        sourceSensor: 'S1',
        remediation: 'Disable debug mode and implement generic error pages in production.',
      });
      break; // Only one ERR-001 per response
    }
  }

  // 2. API-001: Excess Data Exposure in JSON Responses
  if (contentType.toLowerCase().includes('application/json') || boundedBody.trim().startsWith('{') || boundedBody.trim().startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(boundedBody);
      const sensitiveKeysFound = new Set<string>();

      const inspectObject = (obj: unknown, depth = 0) => {
        if (typeof obj !== 'object' || obj === null || depth > 5) return;
        if (Array.isArray(obj)) {
          for (let i = 0; i < Math.min(obj.length, 5); i++) {
            inspectObject(obj[i], depth + 1);
          }
          return;
        }
        for (const [key, val] of Object.entries(obj)) {
          if (SENSITIVE_JSON_KEYS.test(key.trim())) {
            sensitiveKeysFound.add(key.trim());
          }
          if (typeof val === 'object' && val !== null) {
            inspectObject(val, depth + 1);
          }
        }
      };

      inspectObject(parsed);

      if (sensitiveKeysFound.size > 0) {
        const keyList = Array.from(sensitiveKeysFound);
        leads.push({
          id: nextLeadId('API-EXPOSURE'),
          ruleId: 'API-001',
          family: 'F7',
          tier: 'observed',
          potential: 'high',
          confidence: 0.9,
          title: `Excess Data Exposure: Sensitive JSON Properties Disclosed (${keyList.join(', ')})`,
          needs: ['verify if requesting user role is authorized to view these fields'],
          doesNotProve: ['privilege escalation without auth matrix verification'],
          evidence: {
            preview: maskSecret(`Found keys: ${keyList.join(', ')}`),
            location: maskLocation(url),
            extractedNames: keyList,
            context: `API returned ${keyList.length} sensitive property names. Raw values redacted.`,
          },
          tags: ['excessive-data', 'api-exposure', 'pii-exposure'],
          scopeStatus,
          timestamp: Date.now(),
          origin,
          url: maskLocation(url),
          sourceSensor: 'S1',
          remediation: 'Use explicit DTO/serializer allowlists rather than serializing internal entities directly.',
        });
      }
    } catch {
      // Body was not valid JSON, ignore
    }
  }

  // 3. TECH-001: Banner fingerprints (strictly against boundedBody)
  if (boundedBody.includes('"cluster_name"') && boundedBody.includes('"version"')) {
    leads.push({
      id: nextLeadId('TECH-ELASTIC'),
      ruleId: 'TECH-001',
      family: 'F7',
      tier: 'observed',
      potential: 'info',
      confidence: 1.0,
      title: 'Elasticsearch Cluster Banner Disclosed',
      needs: ['reconnaissance only'],
      doesNotProve: truncationNote
        ? ['unauthenticated Elasticsearch access', truncationNote]
        : ['unauthenticated Elasticsearch access'],
      evidence: {
        preview: maskSecret('Elasticsearch cluster info'),
        location: maskLocation(url),
        ...(truncationNote ? { context: truncationNote } : {}),
        ...toExcerptEvidenceFields(sanitizeEvidenceExcerpt(boundedBody, MAX_EVIDENCE_EXCERPT_CHARS, bodyTruncated)),
      },
      tags: ['banner', 'elasticsearch'],
      scopeStatus,
      timestamp: Date.now(),
      origin,
      url: maskLocation(url),
      sourceSensor: 'S1',
    });
  }

  // 4. GQL-001: GraphQL Introspection Enabled (strictly against boundedBody)
  if (
    (contentType.toLowerCase().includes('application/json') || boundedBody.trimStart().startsWith('{')) &&
    boundedBody.includes('__schema') &&
    boundedBody.includes('queryType')
  ) {
    leads.push({
      id: nextLeadId('GQL-INTROSPECT'),
      ruleId: 'GQL-001',
      family: 'F7',
      tier: 'strong',
      potential: 'medium',
      confidence: 0.9,
      title: 'GraphQL Introspection Enabled in Production',
      needs: ['confirm schema maps sensitive types/mutations not intended for clients'],
      doesNotProve: truncationNote
        ? ['exploitable query or mutation accessible without authorization', truncationNote]
        : ['exploitable query or mutation accessible without authorization'],
      evidence: {
        preview: maskSecret('__schema response detected'),
        location: maskLocation(url),
        context: truncationNote
          ? `GraphQL introspection response body contains __schema and queryType (${truncationNote})`
          : 'GraphQL introspection response body contains __schema and queryType',
        ...toExcerptEvidenceFields(sanitizeEvidenceExcerpt(boundedBody, MAX_EVIDENCE_EXCERPT_CHARS, bodyTruncated)),
      },
      tags: ['graphql', 'introspection', 'recon'],
      scopeStatus,
      timestamp: Date.now(),
      origin,
      url: maskLocation(url),
      sourceSensor: 'S1',
      remediation: 'Disable GraphQL introspection in production environments. Use query allowlisting or persisted queries instead.',
    });
  }

  return leads;
}
