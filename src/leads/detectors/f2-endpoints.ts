import { endpointCallExplanation } from '../explanation';
import type { Lead } from '../types';
import { maskSecret, maskLocation, extractSanitizedExcerptWindow, toExcerptEvidenceFields } from '../sieve/mask';

const SEMANTIC_TAGS: Record<string, string> = {
  admin: 'admin',
  internal: 'internal',
  debug: 'debug',
  export: 'export',
  upload: 'upload',
  webhook: 'webhook',
  impersonate: 'impersonate',
  reset: 'reset',
  invite: 'invite',
  billing: 'billing',
  v0: 'legacy-api',
  v1: 'api-v1',
  v2: 'api-v2',
  graphql: 'graphql',
};

/** Replace comments with spaces so detector offsets still point into the original source. */
function removeComments(source: string): string {
  const chars = source.split('');
  let quote: string | null = null;
  let escaped = false;
  for (let i = 0; i < source.length; i++) {
    const char = source[i] ?? '';
    const next = source[i + 1] ?? '';
    if (quote !== null) {
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === quote) quote = null;
      continue;
    }
    if (char === "'" || char === '"' || char === '`') { quote = char; continue; }
    if (char !== '/' || (next !== '/' && next !== '*')) continue;
    const line = next === '/';
    const start = i;
    i += 2;
    while (i < source.length) {
      if (line && (source[i] === '\n' || source[i] === '\r')) break;
      if (!line && source.startsWith('*/', i)) { i += 2; break; }
      i++;
    }
    for (let j = start; j < i; j++) {
      if (chars[j] !== '\n' && chars[j] !== '\r') chars[j] = ' ';
    }
    i--;
  }
  return chars.join('');
}

function nextLeadId(prefix: string): string {
  const uid = typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID().replace(/-/g, '').slice(0, 12)
    : Math.random().toString(36).slice(2, 14);
  return `LD-${prefix}-${uid}`;
}

export function detectEndpoints(
  code: string,
  url: string,
  scopeStatus: Lead['scopeStatus'] = 'unknown'
): Lead[] {
  const leads: Lead[] = [];
  if (!code || typeof code !== 'string') return leads;
  const scanCode = removeComments(code);

  const origin = (() => {
    try {
      return new URL(url).origin;
    } catch {
      return 'https://unknown';
    }
  })();

  const discoveredPaths = new Set<string>();

  // 1. END-001: Fetch / Axios / XHR / Beacon / URL Paths
  const fetchPatterns = [
    /(?:fetch|axios(?:\.[a-z]+)?|\$\.ajax|\.open|\.sendBeacon)\s*\(\s*["'`](\/[a-zA-Z0-9_\-./]+)["'`]/g,
    /new\s+(?:WebSocket|EventSource)\s*\(\s*["'`](\/[a-zA-Z0-9_\-./]+)["'`]/g,
    /(?:fetch|axios(?:\.[a-z]+)?|\$\.ajax|\.open|\.sendBeacon)\s*\(\s*`(\/[a-zA-Z0-9_\-./]*(?:\${[^`\r\n]+}[a-zA-Z0-9_\-./]*)+)`/g,
  ];

  for (const regex of fetchPatterns) {
    let match: RegExpExecArray | null;
    while ((match = regex.exec(scanCode)) !== null) {
      const rawPath = match[1];
      if (rawPath === undefined) continue;
      const path = rawPath.replace(/\${[^}]+}/g, '{param}');
      if (path.length > 2 && !discoveredPaths.has(path)) {
        discoveredPaths.add(path);

        const tags: string[] = ['endpoint', 'discovered-url'];
        let hasInterestingSemantic = false;

        const lowerPath = path.toLowerCase();
        for (const [keyword, tag] of Object.entries(SEMANTIC_TAGS)) {
          if (lowerPath.includes(keyword)) {
            tags.push(tag);
            hasInterestingSemantic = true;
          }
        }

        if (
          lowerPath.includes('/api/') ||
          lowerPath.includes('/rest/') ||
          lowerPath.startsWith('/api') ||
          tags.includes('api-v1') ||
          tags.includes('api-v2')
        ) {
          tags.push('api-endpoint');
        }

        const isSensitive = tags.includes('admin') || tags.includes('internal') || tags.includes('debug');

        leads.push({
          id: nextLeadId('END-HTTP'),
          explain: endpointCallExplanation,
          ruleId: hasInterestingSemantic ? 'END-004' : 'END-001',
          family: 'F2',
          tier: 'observed',
          potential: isSensitive ? 'high' : 'info',
          confidence: 0.9,
          title: `Discovered Endpoint: ${path}`,
          needs: ['verify authentication and authorization controls on endpoint'],
          doesNotProve: ['unauthenticated access', 'authorization bypass'],
          evidence: {
            preview: maskSecret(path),
            location: maskLocation(url),
            context: `Discovered from network client call in script: ${match[0].slice(0, 50)}`,
            extractedNames: [path],
            ...toExcerptEvidenceFields(extractSanitizedExcerptWindow(code, match.index, match[0].length, 160, 480)),
          },
          tags,
          scopeStatus,
          timestamp: Date.now(),
          origin,
          url,
          sourceSensor: 'S2',
        });
      }
    }
  }

  const routerPathRegex = /(?:<Route\s+[^>]*path=["']([^"']+)["']|path:\s*["'](\/[a-zA-Z0-9_\-./]+)["'])/g;
  let routeMatch: RegExpExecArray | null;
  while ((routeMatch = routerPathRegex.exec(scanCode)) !== null) {
    const r1 = routeMatch[1];
    const r2 = routeMatch[2];
    const route = r1 !== undefined && r1.length > 0 ? r1 : (r2 !== undefined && r2.length > 0 ? r2 : undefined);
    if (route !== undefined && route.length > 0 && !discoveredPaths.has(route)) {
      discoveredPaths.add(route);
      const tags = ['router-path'];
      for (const [kw, t] of Object.entries(SEMANTIC_TAGS)) {
        if (route.toLowerCase().includes(kw)) tags.push(t);
      }
      leads.push({
        id: nextLeadId('END-ROUTER'),
        ruleId: 'END-002',
        family: 'F2',
        tier: 'observed',
        potential: tags.includes('admin') ? 'medium' : 'info',
        confidence: 0.85,
        title: `Client Router Path Discovered: ${route}`,
        needs: ['verify corresponding backend route presence'],
        doesNotProve: ['backend endpoint exists'],
        evidence: {
          preview: maskSecret(route),
          location: maskLocation(url),
          extractedNames: [route],
          ...toExcerptEvidenceFields(extractSanitizedExcerptWindow(code, routeMatch.index, routeMatch[0].length, 160, 480)),
        },
        tags,
        scopeStatus,
        timestamp: Date.now(),
        origin,
        url,
        sourceSensor: 'S2',
      });
    }
  }

  // Webpack chunk map & Next.js manifest
  if (code.includes('__webpack_require__.u') || code.includes('_buildManifest')) {
    leads.push({
      id: nextLeadId('END-CHUNKMAP'),
      ruleId: 'END-002',
      family: 'F2',
      tier: 'observed',
      potential: 'info',
      confidence: 1.0,
      title: 'Webpack Chunk Map / Next.js Manifest Present',
      needs: ['extract all referenced chunk paths for endpoint harvesting'],
      doesNotProve: ['vulnerability'],
      evidence: {
        preview: maskSecret('__webpack_require__.u / _buildManifest'),
        location: maskLocation(url),
        context: 'Detected Webpack chunk map / Next.js _buildManifest marker in script',
      },
      tags: ['build-manifest', 'webpack', 'recon'],
      scopeStatus,
      timestamp: Date.now(),
      origin,
      url,
      sourceSensor: 'S2',
    });
  }

  const gqlQueryRegex = /(?:query|mutation|subscription)\s+([A-Za-z0-9_]+)\s*[{]/g;
  let gqlMatch: RegExpExecArray | null;
  const gqlOps: string[] = [];
  while ((gqlMatch = gqlQueryRegex.exec(scanCode)) !== null) {
    const op = gqlMatch[1];
    if (op !== undefined && op.length > 0) {
      gqlOps.push(op);
    }
  }

  if (discoveredPaths.has('/graphql') || gqlOps.length > 0 || scanCode.includes('__schema') || scanCode.includes('__typename')) {
    const gqlExcerptIdx = scanCode.search(/(?:query|mutation|subscription)\s+[A-Za-z0-9_]+\s*[{]|\/graphql|__schema|__typename/);
    leads.push({
      id: nextLeadId('END-GQL'),
      ruleId: 'END-003',
      family: 'F2',
      tier: 'observed',
      potential: 'medium',
      confidence: 0.9,
      title: 'GraphQL API Surface & Operation Names Discovered',
      needs: ['test introspection query on /graphql', 'check field suggestion disclosure'],
      doesNotProve: ['GraphQL introspection is enabled'],
      evidence: {
        preview: maskSecret(gqlOps.length > 0 ? gqlOps.join(', ') : '/graphql'),
        location: maskLocation(url),
        extractedNames: gqlOps,
        context: `Discovered ${gqlOps.length} GraphQL operation definitions`,
        ...(gqlExcerptIdx >= 0
          ? toExcerptEvidenceFields(extractSanitizedExcerptWindow(code, gqlExcerptIdx, 32, 160, 640))
          : {}),
      },
      tags: ['graphql', 'api-endpoint'],
      scopeStatus,
      timestamp: Date.now(),
      origin,
      url,
      sourceSensor: 'S2',
    });
  }

  return leads;
}
