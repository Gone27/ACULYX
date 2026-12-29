/** Cache-Control + Cookie Rule with Bounded Precision. */

import type { Finding, Hop } from '../../shared/types';
import { sanitizeEvidence, isSensitiveCookie, parseCacheControl, getRawHeaderValues } from '../utils';

const REFERENCE = 'https://owasp.org/www-project-secure-headers/#cache-control';
const CACHE_CONTROL_HEADER = 'cache-control';

export function checkCacheCookie(
  finalHop: Hop,
  alwaysSensitive: string[] = [],
  alwaysIgnore: string[] = []
): Finding[] {
  const setCookieHeaders = finalHop.rawHeaders
    .filter((h) => h.name.toLowerCase() === 'set-cookie')
    .map((h) => h.value);

  if (setCookieHeaders.length === 0) {
    return [];
  }

  const sensitiveCookies = setCookieHeaders.filter((headerVal) => {
    const name = headerVal.split('=')[0]?.trim() ?? '';
    const hasHttpOnly = /;\s*httponly/i.test(headerVal);
    return hasHttpOnly || isSensitiveCookie(name, alwaysSensitive, alwaysIgnore).isSensitive;
  });

  // Exemption: If only harmless tracking/preference cookies are set, skip no-store requirement.
  if (sensitiveCookies.length === 0) {
    return [];
  }

  const rawCacheValues = getRawHeaderValues(finalHop, CACHE_CONTROL_HEADER);
  const fromCache = finalHop.fromCache === true;

  if (rawCacheValues.length === 0) {
    return [{
      ruleId: 'CACHE-001',
      category: 'header',
      severity: 'medium',
      confidence: 'deterministic',
      provenance: 'response-header',
      outcome: fromCache ? 'partial-coverage' : 'fail',
      title: 'Cache-Control: no-store missing on a response that sets sensitive cookies',
      impact: 'Responses setting authentication cookies may be stored by intermediate web caches, exposing session tokens.',
      evidence: sanitizeEvidence('(header absent)'),
      recommendation: 'Add "Cache-Control: no-store" to responses that set authentication or session cookies.',
      reference: REFERENCE,
      limitations: fromCache
        ? ['Response served from browser cache; Cache-Control presence cannot be verified from cached hop.']
        : ['Passive response inspection; did not test intermediary proxy behavior.'],
    }];
  }

  const cacheControlValue = rawCacheValues.join(', ');
  const cc = parseCacheControl(rawCacheValues);

  // Full compliance: exact no-store present (known-safe).
  if (cc.has('no-store')) {
    return [];
  }

  // Mitigated for shared caches only: 'private' (without invalid value like =0).
  const isPrivateValid = cc.has('private') && cc.get('private') !== '0';
  if (isPrivateValid) {
    return [{
      ruleId: 'CACHE-001',
      category: 'header',
      severity: 'info',
      confidence: 'deterministic',
      provenance: 'response-header',
      outcome: 'pass',
      title: 'Cache-Control allows local caching for response with sensitive cookies (shared cache prevented by private)',
      impact: 'Intermediate proxy/CDN caching is prevented by "private", but local browser storage still persists the response.',
      evidence: sanitizeEvidence(cacheControlValue),
      recommendation: 'Shared CDN caching is prevented by "private", but add "Cache-Control: no-store" if local browser cache storage must be prohibited.',
      reference: REFERENCE,
      limitations: ['Passive inspection; shared proxy caching blocked by private, local storage remains allowed without no-store.'],
    }];
  }

  // Note: 'no-cache' requires revalidation before reuse, NOT no storage. Only 'no-store' prohibits storage.
  const isNoCacheOnly = cc.has('no-cache') && cc.get('no-cache') !== '0';
  if (isNoCacheOnly) {
    return [{
      ruleId: 'CACHE-001',
      category: 'header',
      severity: 'medium',
      confidence: 'deterministic',
      provenance: 'response-header',
      outcome: fromCache ? 'partial-coverage' : 'fail',
      title: 'Cache-Control: no-cache requires revalidation, not no-store, on response setting sensitive cookies',
      impact: '"no-cache" permits caches to store the response and only requires revalidation before reuse; it does not prohibit storing sensitive cookie responses like "no-store".',
      evidence: sanitizeEvidence(cacheControlValue),
      recommendation: 'Add "Cache-Control: no-store" to prevent storing responses that set sensitive authentication or session cookies.',
      reference: REFERENCE,
      limitations: fromCache ? ['Response served from browser cache.'] : ['Passive analysis; no-cache permits storage with revalidation.'],
    }];
  }

  return [{
    ruleId: 'CACHE-001',
    category: 'header',
    severity: 'medium',
    confidence: 'deterministic',
    provenance: 'response-header',
    outcome: fromCache ? 'partial-coverage' : 'fail',
    title: 'Cache-Control: no-store missing on a response that sets sensitive cookies',
    impact: 'Sensitive authentication tokens can be cached by shared CDN or proxy servers.',
    evidence: sanitizeEvidence(cacheControlValue),
    recommendation: 'Add "Cache-Control: no-store" to responses setting sensitive session cookies.',
    reference: REFERENCE,
    limitations: fromCache ? ['Response served from browser cache.'] : ['Passive analysis.'],
  }];
}
