import type { Lead } from '../types';
import {
  maskSecret,
  maskLocation,
  sanitizeEvidenceExcerpt,
  extractSanitizedExcerptWindow,
  toExcerptEvidenceFields,
} from '../sieve/mask';

export type ParamCategory =
  | 'redirect'
  | 'ssrf'
  | 'file'
  | 'idor'
  | 'debug'
  | 'callback'
  | 'general';

const REDIRECT_PARAMS = new Set([
  'redirect', 'redirect_uri', 'redirect_url', 'return', 'return_url',
  'next', 'url', 'dest', 'destination', 'target', 'goto', 'rurl', 'out', 'view', 'link',
]);

const SSRF_PARAMS = new Set([
  'webhook', 'feed', 'host', 'port', 'load_from', 'proxy', 'uri', 'fetch_url',
  'remote', 'source_url', 'api_url', 'endpoint', 'service',
]);

const FILE_PARAMS = new Set([
  'file', 'filepath', 'path', 'document', 'doc', 'folder', 'root',
  'pg', 'template', 'include', 'page', 'filename', 'read',
]);

const IDOR_PARAMS = new Set([
  'id', 'user_id', 'account_id', 'doc_id', 'order_id', 'profile_id',
  'uuid', 'uid', 'customer_id', 'member_id', 'team_id', 'org_id',
  'item', 'item_id', 'product_id', 'post_id', 'file_id', 'invoice_id',
]);

const DEBUG_PARAMS = new Set([
  'debug', 'test', 'dev', 'trace', 'verbose', 'dbg', 'source', 'benchmark',
]);

const CALLBACK_PARAMS = new Set([
  'callback', 'cb', 'jsonp', 'call',
]);

export function classifyParamName(paramName: string): ParamCategory {
  const norm = paramName.toLowerCase().trim();
  if (REDIRECT_PARAMS.has(norm)) return 'redirect';
  if (SSRF_PARAMS.has(norm)) return 'ssrf';
  if (FILE_PARAMS.has(norm)) return 'file';
  if (IDOR_PARAMS.has(norm)) return 'idor';
  if (DEBUG_PARAMS.has(norm)) return 'debug';
  if (CALLBACK_PARAMS.has(norm)) return 'callback';
  return 'general';
}

function nextLeadId(prefix: string): string {
  const uid = typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID().replace(/-/g, '').slice(0, 12)
    : Math.random().toString(36).slice(2, 14);
  return `LD-${prefix}-${uid}`;
}

export function detectParamLeads(
  url: string,
  scopeStatus: Lead['scopeStatus'] = 'unknown'
): Lead[] {
  const leads: Lead[] = [];
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return leads;
  }

  const origin = parsed.origin;
  const paramNames = Array.from(parsed.searchParams.keys());

  // Also parse parameters from the URL fragment (hash), common in SPAs and OAuth flows
  const hashParams = (() => {
    const hash = parsed.hash.slice(1); // remove leading '#'
    if (!hash.includes('=')) return new URLSearchParams();
    // Handle both #key=val and #/path?key=val formats
    const qIndex = hash.indexOf('?');
    const queryPart = qIndex >= 0 ? hash.slice(qIndex + 1) : hash;
    try { return new URLSearchParams(queryPart); } catch { return new URLSearchParams(); }
  })();
  for (const key of hashParams.keys()) {
    if (!paramNames.includes(key)) paramNames.push(key);
  }

  const pathLower = parsed.pathname.toLowerCase();
  // Action verbs (e.g. /post/42/edit, /file/123/download) elevate IDOR significance even on content paths
  const hasActionPath = /(?:^|\/)(edit|delete|update|modify|remove|download|export|share|transfer|view|print|generate)(?:[/?#]|$)/.test(pathLower);
  // Private / authenticated / administrative paths
  const isPrivateContext = /(?:^|\/)(account|accounts|profile|profiles|user|users|member|members|customer|customers|team|teams|org|orgs|organization|organizations|admin|settings|dashboard|order|orders|billing|invoice|invoices|subscription|subscriptions|payment|payments|manage|internal|portal|api\/v[0-9])(?:[/?#]|$)/.test(pathLower);
  // Pure public/content paths reduce IDOR potential to info whisper rather than dropping silently
  const isPublicContext = !hasActionPath && /(?:^|\/)(blog|article|post|posts|news|product|products|item|items|category|categories|tag|tags|page|pages|doc|docs|documentation|faq|help|about|contact|search|explore|discover)(?:[/?#]|$)/.test(pathLower);

  for (const name of paramNames) {
    const category = classifyParamName(name);

    if (category === 'redirect') {
      leads.push({
        id: nextLeadId('PAR-REDIR'),
        ruleId: 'PAR-002',
        family: 'F5',
        tier: 'whisper',
        potential: 'medium',
        confidence: 0.65,
        title: `Open Redirect Candidate Parameter: ${name}`,
        needs: ['test off-origin redirect validation logic on parameter'],
        doesNotProve: ['unvalidated open redirect'],
        evidence: {
          preview: maskSecret(name),
          location: maskLocation(url),
          extractedNames: [name],
          context: `Parameter '${name}' belongs to redirect class`,
          ...toExcerptEvidenceFields(sanitizeEvidenceExcerpt(`Parameter '${name}' (category: redirect) on ${maskLocation(url)}`)),
        },
        tags: ['open-redirect-param', 'redirect', 'param-lead'],
        scopeStatus,
        timestamp: Date.now(),
        origin,
        url,
        sourceSensor: 'S1',
      });
    } else if (category === 'ssrf') {
      leads.push({
        id: nextLeadId('PAR-SSRF'),
        ruleId: 'PAR-002',
        family: 'F5',
        tier: 'whisper',
        potential: 'high',
        confidence: 0.6,
        title: `SSRF Candidate Parameter: ${name}`,
        needs: ['verify if server performs server-side network requests to target value'],
        doesNotProve: ['server-side request forgery'],
        evidence: {
          preview: maskSecret(name),
          location: maskLocation(url),
          extractedNames: [name],
          context: `Parameter '${name}' matches SSRF naming pattern`,
          ...toExcerptEvidenceFields(sanitizeEvidenceExcerpt(`Parameter '${name}' (category: ssrf) on ${maskLocation(url)}`)),
        },
        tags: ['ssrf-param', 'ssrf', 'param-lead'],
        scopeStatus,
        timestamp: Date.now(),
        origin,
        url,
        sourceSensor: 'S1',
      });
    } else if (category === 'debug') {
      leads.push({
        id: nextLeadId('PAR-DEBUG'),
        ruleId: 'PAR-002',
        family: 'F5',
        tier: 'whisper',
        potential: 'low',
        confidence: 0.7,
        title: `Debug / Diagnostic Flag Parameter: ${name}`,
        needs: ['test parameter with boolean/verbose toggles'],
        doesNotProve: ['unauthorized debug disclosure'],
        evidence: {
          preview: maskSecret(name),
          location: maskLocation(url),
          extractedNames: [name],
          context: `Parameter '${name}' matches debug/diagnostic naming pattern`,
          ...toExcerptEvidenceFields(sanitizeEvidenceExcerpt(`Parameter '${name}' (category: debug) on ${maskLocation(url)}`)),
        },
        tags: ['debug-param', 'debug', 'param-lead'],
        scopeStatus,
        timestamp: Date.now(),
        origin,
        url,
        sourceSensor: 'S1',
      });
    } else if (category === 'idor') {
      // Adjust signal strength based on URL path and action context
      const idorPotential: Lead['potential'] = hasActionPath
        ? 'high'
        : (isPrivateContext ? 'high' : (isPublicContext ? 'info' : 'medium'));
      const idorConfidence = hasActionPath
        ? 0.70
        : (isPrivateContext ? 0.75 : (isPublicContext ? 0.35 : 0.55));

      leads.push({
        id: nextLeadId('PAR-IDOR'),
        ruleId: 'PAR-002',
        family: 'F5',
        tier: 'whisper',
        potential: idorPotential,
        confidence: idorConfidence,
        title: `IDOR Candidate Parameter: ${name}${hasActionPath ? ' (Action Path)' : ''}`,
        needs: ['verify whether parameter value controls access to another user\'s resource'],
        doesNotProve: [
          'insecure direct object reference without access control validation',
          'that the server fails to authorize the caller',
        ],
        evidence: {
          preview: maskSecret(name),
          location: maskLocation(url),
          extractedNames: [name],
          context: `Parameter '${name}' matches IDOR naming pattern; path context: ${hasActionPath ? 'action route (elevated priority ranking)' : (isPrivateContext ? 'authenticated/private context' : (isPublicContext ? 'public content path (informational signal)' : 'neutral context'))}; passive observation does not prove missing authorization.`,
          ...toExcerptEvidenceFields(
            sanitizeEvidenceExcerpt(
              `Parameter '${name}' (category: idor) on ${maskLocation(url)}\nPath classification: ${hasActionPath ? 'action route' : (isPrivateContext ? 'authenticated/private context' : (isPublicContext ? 'public content path' : 'neutral context'))}`,
            ),
          ),
        },
        tags: [
          'idor-param',
          'idor',
          'param-lead',
          ...(hasActionPath ? ['action-path'] : []),
          ...(isPublicContext ? ['public-context'] : []),
        ],
        scopeStatus,
        timestamp: Date.now(),
        origin,
        url,
        sourceSensor: 'S1',
      });
    }
  }

  return leads;
}

/**
 * Detect passive reflected inputs across DOM contexts (PAR-003).
 */
export function detectReflectedInput(
  html: string,
  params: Record<string, string>,
  url: string,
  scopeStatus: Lead['scopeStatus'] = 'unknown'
): Lead[] {
  const leads: Lead[] = [];
  if (html.length === 0) return leads;

  const origin = (() => {
    try {
      return new URL(url).origin;
    } catch {
      return 'https://unknown';
    }
  })();

  for (const [paramName, paramVal] of Object.entries(params)) {
    if (!paramVal || paramVal.length < 3) continue;

    // Skip high entropy secrets/tokens from reflection check
    if (paramVal.length > 64) continue;

    const idx = html.indexOf(paramVal);
    if (idx !== -1) {
      // Determine context
      const snippet = html.slice(Math.max(0, idx - 50), Math.min(html.length, idx + paramVal.length + 50));

      let contextTag = 'html-context';
      if (/<script[^>]*>[^<]*$/i.test(html.slice(0, idx))) {
        contextTag = 'script-context';
      } else if (/<[^>]*=[^>]*$/i.test(html.slice(0, idx))) {
        contextTag = 'attr-context';
      } else if (/<!--[^>]*$/i.test(html.slice(0, idx))) {
        contextTag = 'comment-context';
      }

      const sanitizedCtxSnippet = sanitizeEvidenceExcerpt(snippet, 120)?.excerpt ?? '';
      const excerptRes = extractSanitizedExcerptWindow(html, idx, paramVal.length, 240, 320);

      leads.push({
        id: nextLeadId('PAR-REFLECT'),
        ruleId: 'PAR-003',
        family: 'F5',
        tier: 'strong',
        potential: 'medium',
        confidence: 0.8,
        title: `Reflected Input Detected in ${contextTag}: ${paramName}`,
        needs: ['verify sanitization, encoding, and CSP script execution barriers'],
        doesNotProve: ['executable Cross-Site Scripting (XSS)'],
        evidence: {
          preview: maskSecret(`${paramName} reflected in ${contextTag}`),
          location: maskLocation(url),
          context: sanitizedCtxSnippet.length > 0
            ? `Parameter reflection found in ${contextTag}. Snippet: ${sanitizedCtxSnippet}`
            : `Parameter reflection found in ${contextTag}.`,
          extractedNames: [paramName],
          ...toExcerptEvidenceFields(excerptRes),
        },
        tags: ['reflected-input', contextTag, 'injection-lead'],
        scopeStatus,
        timestamp: Date.now(),
        origin,
        url,
        sourceSensor: 'S3',
        remediation: 'Ensure context-aware output encoding is applied before rendering user input.',
      });
    }
  }

  return leads;
}
