/** CORS response policy checks for the captured document or API response. */

import type { Finding, Hop, ApiHop } from '../../shared/types';
import { sanitizeEvidence, originFromUrl, parseVaryTokens, getRawHeaderValues } from '../utils';

const REF_CORS = 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS';

function canonicalizeOrigin(value: string): string | null {
  const trimmed = value.trim();
  const parsed = originFromUrl(trimmed);
  return parsed !== null ? parsed.toLowerCase() : null;
}

export function checkCors(hop: Hop | ApiHop): Finding[] {
  const isApi = 'method' in hop || 'normalizedPath' in hop;
  const contentType = hop.headers['content-type']?.toLowerCase() ?? '';

  if (!isApi && (contentType.includes('text/html') || contentType === '')) {
    return [];
  }

  const rawAcaoValues = getRawHeaderValues(hop, 'access-control-allow-origin')
    .map((v) => v.trim())
    .filter((v) => v.length > 0);
  if (rawAcaoValues.length === 0) return [];

  const allowOrigin = rawAcaoValues[0] ?? '';
  const rawAcacValues = getRawHeaderValues(hop, 'access-control-allow-credentials');
  const credentials = rawAcacValues.some((v) => v.trim().toLowerCase() === 'true');
  const normalizedOrigins = rawAcaoValues.map((v) => v.toLowerCase());
  const requestOrigin = (hop as ApiHop).requestOrigin?.trim();
  const normalizedRequestOrigin = requestOrigin !== undefined && requestOrigin.length > 0
    ? canonicalizeOrigin(requestOrigin)
    : null;
  const hopOrigin = originFromUrl(hop.url)?.toLowerCase() ?? null;
  const fromCache = hop.fromCache === true;
  const isNon2xxOrRedirect = hop.status < 200 || hop.status >= 300;
  const statusNotes = isNon2xxOrRedirect
    ? [`Observed on HTTP ${hop.status} response; confirm CORS policy on 2xx endpoints returning application data.`]
    : [];

  const findings: Finding[] = [];

  // Case 1: Reflected Origin with credentials enabled
  // Known-safe configuration protection: Echoing the server's OWN same-origin origin is safe!
  // Only flag potential reflection if requestOrigin is cross-origin.
  if (credentials && requestOrigin !== undefined && requestOrigin.length > 0) {
    const matchedReflection = rawAcaoValues.some((val) => {
      if (normalizedRequestOrigin !== null) {
        return canonicalizeOrigin(val) === normalizedRequestOrigin;
      }
      return val.toLowerCase() === requestOrigin.toLowerCase();
    });

    if (matchedReflection) {
      const isSameOrigin =
        hopOrigin !== null &&
        normalizedRequestOrigin !== null &&
        hopOrigin === normalizedRequestOrigin;

      if (!isSameOrigin) {
        findings.push({
          ruleId: 'CORS-001',
          category: 'cors',
          severity: 'medium',
          confidence: 'heuristic',
          provenance: 'response-header',
          outcome: fromCache ? 'partial-coverage' : 'fail',
          title: 'CORS allows cross-origin request Origin with credentials (potential reflection)',
          impact: 'Any cross-origin website can induce a user browser to make requests to this endpoint and read the response using victim credentials if the server dynamically reflects the origin.',
          evidence: sanitizeEvidence(`Request Origin: ${requestOrigin} -> ACAO: ${rawAcaoValues.join(', ')}; ACAC: true`),
          recommendation: 'Verify that the server does not dynamically reflect arbitrary Origin headers when Access-Control-Allow-Credentials is true. Validate incoming Origin headers against a strict, static allowlist.',
          reference: REF_CORS,
          limitations: [
            fromCache
              ? 'Response served from browser cache; CORS reflection behavior may differ on live origin hit.'
              : 'Passive observation only; did not actively probe endpoint with forged Origin headers.',
            ...statusNotes,
          ],
        });
      }
    }
  }

  // Case 2: Origin "null" allowed
  if (normalizedOrigins.includes('null')) {
    findings.push({
      ruleId: 'CORS-001',
      category: 'cors',
      severity: credentials ? 'high' : 'medium',
      confidence: 'deterministic',
      provenance: 'response-header',
      outcome: fromCache ? 'partial-coverage' : 'fail',
      title: "CORS allows the 'null' origin to read this response",
      impact: 'Allowing the "null" origin permits sandboxed iframes, local files, and data: URIs from arbitrary origins to read sensitive data.',
      evidence: sanitizeEvidence(`Access-Control-Allow-Origin: null${credentials ? '; Access-Control-Allow-Credentials: true' : ''}`),
      recommendation: 'Remove "null" from CORS allowlists. Sandboxed attacker iframes can forge a null origin.',
      reference: REF_CORS,
      limitations: [
        'Passive observation of ACAO: null.',
        credentials ? 'Credentials allowed with null origin' : 'Ambient credentials disabled (ACAC not true)',
        ...statusNotes,
      ],
    });
  }

  // Case 3: Wildcard ACAO (informational observation without evidence of sensitivity)
  if (rawAcaoValues.includes('*')) {
    findings.push({
      ruleId: 'CORS-001',
      category: 'cors',
      severity: 'info',
      confidence: 'heuristic',
      provenance: 'response-header',
      outcome: 'pass',
      title: 'CORS policy permits wildcard origin (Access-Control-Allow-Origin: *)',
      impact: 'Allows any website to read this response via browser JavaScript. Standard and safe for public APIs and resources; hazardous only if sensitive or authenticated user data is exposed.',
      evidence: sanitizeEvidence(`Access-Control-Allow-Origin: *${credentials ? '; Access-Control-Allow-Credentials: true (ignored by browsers with wildcard origin)' : ''}`),
      recommendation: 'Verify that this endpoint exposes only public resources. If user-specific or sensitive data is returned, specify an explicit trusted origin instead of wildcard.',
      reference: REF_CORS,
      limitations: [
        'Passive observation: wildcard CORS is permissible for public endpoints, hazardous only for sensitive endpoints.',
        'Browsers reject credentialed requests (cookies/HTTP auth) when Access-Control-Allow-Origin is "*".',
        ...statusNotes,
      ],
    });
  }

  // Case 4: Missing Vary: Origin when ACAO is dynamic or specific
  // Only applies when allowOrigin is an explicit web origin (http/https), not wildcard or null,
  // is not same-origin, and has not already been flagged as a direct CORS-001 vulnerability.
  const canonicalAllowOrigin = canonicalizeOrigin(allowOrigin);
  if (
    rawAcaoValues.length === 1 &&
    allowOrigin !== '*' &&
    allowOrigin.toLowerCase() !== 'null' &&
    canonicalAllowOrigin !== null &&
    !findings.some((f) => f.ruleId === 'CORS-001')
  ) {
    const isSameOrigin = hopOrigin !== null && hopOrigin === canonicalAllowOrigin;
    if (!isSameOrigin) {
      const rawVaryValues = getRawHeaderValues(hop, 'vary');
      const varyCombined = rawVaryValues.join(', ');
      const varyTokens = parseVaryTokens(varyCombined);
      if (!varyTokens.has('origin') && !varyTokens.has('*')) {
        findings.push({
          ruleId: 'CORS-002',
          category: 'cors',
          severity: 'low',
          confidence: 'deterministic',
          provenance: 'response-header',
          outcome: fromCache ? 'partial-coverage' : 'fail',
          title: 'CORS response specifies origin without "Vary: Origin"',
          impact: 'Without Vary: Origin, intermediate caches or CDN proxies can cache responses generated for one origin and serve them to different origins, leading to cache poisoning or credentialed data exposure.',
          evidence: sanitizeEvidence(`ACAO: ${allowOrigin}; Vary: ${varyCombined || '(absent)'}`),
          recommendation: 'Add "Vary: Origin" to the response headers whenever Access-Control-Allow-Origin is dynamically set based on the request Origin.',
          reference: REF_CORS,
          limitations: ['Passive header inspection.', ...statusNotes],
        });
      }
    }
  }

  return findings;
}
