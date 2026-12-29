import type { Lead } from '../types';
import { isCleanClipboardLocation } from '../../shared/reporting/clipboard';

const GRAPHQL_INTROSPECTION_QUERY = 'query ACULYXReadOnlyIntrospection { __schema { queryType { name } mutationType { name } types { kind name fields { name args { name type { kind name ofType { kind name ofType { kind name } } } } type { kind name ofType { kind name ofType { kind name } } } } } } }';

function safeHttpUrl(raw: string): URL | undefined {
  try {
    const url = new URL(raw);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return undefined;
    url.username = '';
    url.password = '';
    return url;
  } catch { return undefined; }
}

function htmlJsonString(value: string): string {
  return JSON.stringify(value).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026');
}

/** Creates an inert-by-default local CORS proof page. It never displays or sends response data anywhere. */
export function generateCorsProofHarness(rawTarget: string): string | undefined {
  const url = safeHttpUrl(rawTarget);
  if (!url) return undefined;
  // Query values can contain signed tokens or personal data; harness intentionally targets the path only.
  url.search = '';
  url.hash = '';
  const target = htmlJsonString(url.toString());
  return `<!doctype html>\n<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>ACULYX CORS proof check</title>\n<body><h1>ACULYX CORS proof check</h1><p>This page sends one credentialed GET to the configured target only after you click the button. It never displays or transmits the response body.</p><p id="target"></p><button id="run">Run authorized check</button><pre id="result" aria-live="polite">Not run.</pre>\n<script>\n'use strict';\nconst target = ${target};\ndocument.getElementById('target').textContent = 'Target: ' + target;\ndocument.getElementById('run').addEventListener('click', async () => {\n  const result = document.getElementById('result');\n  result.textContent = 'Requesting…';\n  try {\n    const response = await fetch(target, { method: 'GET', credentials: 'include', redirect: 'manual', mode: 'cors', cache: 'no-store' });\n    result.textContent = 'Cross-origin response was readable by this page. HTTP status: ' + response.status + '. Response body intentionally not read.';\n  } catch {\n    result.textContent = 'The browser did not expose a readable cross-origin response. This result does not prove the endpoint is safe.';\n  }\n});\n</script></body></html>`;
}

/** Creates a credential-free fixed GraphQL introspection cURL draft; never executes it. */
export function generateGraphqlIntrospectionCurl(rawTarget: string): string | undefined {
  const url = safeHttpUrl(rawTarget);
  if (!url) return undefined;
  url.search = '';
  url.hash = '';
  const body = JSON.stringify({ query: GRAPHQL_INTROSPECTION_QUERY });
  const shellQuote = (value: string): string => "'" + value.replace(/'/g, "'\\''") + "'";
  return `curl --request POST ${shellQuote(url.toString())} \\\n  --header 'Content-Type: application/json' \\\n  --data ${shellQuote(body)}`;
}

/** Credential-free Postman collection from in-scope, already-observed path candidates only. */
export function generateObservedPostmanCollection(leads: Lead[]): string {
  const requests = new Map<string, { name: string; rawUrl: string }>();
  for (const lead of leads) {
    if (lead.scopeStatus !== 'in-scope') continue;
    const base = safeHttpUrl(lead.url);
    if (!base) continue;
    const paths = lead.evidence.extractedNames ?? [];
    for (const candidate of paths) {
      if (candidate.length > 1024 || /[\r\n\x00-\x1f]/.test(candidate) || !candidate.startsWith('/') || candidate.startsWith('//') || candidate.includes('{')) continue;
      const candidatePath = candidate.split(/[?#]/, 1)[0] ?? '';
      if (!candidatePath.startsWith('/') || candidatePath.length > 512 ||
          !isCleanClipboardLocation(base.origin + candidatePath)) continue;
      let observed: URL;
      try { observed = new URL(candidatePath, base.origin); } catch { continue; }
      if (observed.origin !== base.origin || observed.username || observed.password) continue;
      const pathOnly = observed.pathname;
      const rawUrl = base.origin + pathOnly;
      if (!requests.has(rawUrl)) requests.set(rawUrl, { name: pathOnly.slice(0, 100), rawUrl });
    }
  }
  const collection = {
    info: { name: 'ACULYX Observed Endpoints (credentials omitted)', schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json', description: 'Generated from in-scope observed endpoint paths. Query strings, cookies, authorization headers, request bodies and response data are omitted. Review scope and program rules before sending.' },
    item: [...requests.values()].sort((a, b) => a.rawUrl.localeCompare(b.rawUrl)).map(item => ({ name: item.name, request: { method: 'GET', header: [], url: { raw: item.rawUrl, protocol: new URL(item.rawUrl).protocol.slice(0, -1), host: new URL(item.rawUrl).hostname.split('.'), path: item.rawUrl.split('/').slice(3) } } })),
  };
  return JSON.stringify(collection, null, 2);
}
