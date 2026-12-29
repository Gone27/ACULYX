import type {
  HunterProbeRequest,
  HunterLedgerEntry,
  HunterConfig,
  Lead,
} from '../types';
import { maskSecret, maskLocation } from '../sieve/mask';
import { GRAPHQL_INTROSPECTION_BODY, GRAPHQL_INTROSPECTION_OPERATION } from './graphql-contract';

let hunterCounter = 0;
function nextHunterId(): string {
  hunterCounter++;
  return `HNT-${Date.now().toString(36)}-${hunterCounter}`;
}

const ledger: HunterLedgerEntry[] = [];
const MAX_LEDGER_ENTRIES = 200;

let lastRequestTime = 0;

/**
 * Enforces token bucket rate limiter (default 1 req/sec, concurrency 1).
 */
async function throttle(maxReqPerSec: number): Promise<void> {
  const minIntervalMs = 1000 / Math.max(0.1, maxReqPerSec || 1);
  const now = Date.now();
  const elapsed = now - lastRequestTime;

  if (elapsed < minIntervalMs) {
    const delayMs = minIntervalMs - elapsed;
    await new Promise(resolve => setTimeout(resolve, delayMs));
  }
  lastRequestTime = Date.now();
}

export interface HunterProbeOutcome {
  /** Ledger entry (headers + status only; response bodies are never written to the ledger). */
  entry: HunterLedgerEntry;
  /** Bounded, in-memory-only body sample. Present only when the caller asked for one AND the probe actually ran. */
  body?: string;
}

const MAX_BODY_SAMPLE_BYTES = 32 * 1024;
export const HUNTER_REQUEST_TIMEOUT_MS = 10_000;

function isSignalAborted(signal: AbortSignal | undefined): boolean {
  return signal !== undefined && signal.aborted;
}

async function readBodyCapped(
  res: Response,
  limit: number,
  signal?: AbortSignal,
): Promise<string | undefined> {
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  const onAbort = (): void => {
    if (reader !== undefined) {
      void reader.cancel().catch(() => undefined);
    }
  };
  try {
    if (isSignalAborted(signal)) {
      throw new Error('Request aborted');
    }
    const cap = Math.max(0, Math.min(limit, MAX_BODY_SAMPLE_BYTES));
    if (cap === 0 || res.body === null) return undefined;
    reader = res.body.getReader();
    signal?.addEventListener('abort', onAbort, { once: true });
    const decoder = new TextDecoder('utf-8', { fatal: false });
    let out = '';
    let bytesRead = 0;
    while (bytesRead < cap) {
      if (isSignalAborted(signal)) {
        throw new Error('Request aborted');
      }
      const { done, value } = await reader.read();
      if (done || value === undefined) break;
      const slice = value.subarray(0, Math.min(value.length, cap - bytesRead));
      out += decoder.decode(slice, { stream: true });
      bytesRead += slice.length;
    }
    if (isSignalAborted(signal)) {
      throw new Error('Request aborted');
    }
    out += decoder.decode();
    return out;
  } catch (err) {
    if (isSignalAborted(signal)) {
      throw err instanceof Error ? err : new Error('Request aborted');
    }
    return undefined;
  } finally {
    signal?.removeEventListener('abort', onAbort);
  }
}

/**
 * Executes a strictly gated hunter probe request.
 */
export async function executeHunterProbe(
  probe: HunterProbeRequest,
  scopeStatus: Lead['scopeStatus'],
  config: HunterConfig,
  confirmedByUser = false,
  timeoutMs = HUNTER_REQUEST_TIMEOUT_MS,
): Promise<HunterLedgerEntry> {
  const outcome = await executeHunterProbeWithBody(probe, scopeStatus, config, confirmedByUser, 0, timeoutMs);
  return outcome.entry;
}

export async function executeHunterProbeWithBody(
  probe: HunterProbeRequest,
  scopeStatus: Lead['scopeStatus'],
  config: HunterConfig,
  confirmedByUser = false,
  bodyLimitBytes = 0,
  timeoutMs = HUNTER_REQUEST_TIMEOUT_MS,
): Promise<HunterProbeOutcome> {
  const entryId = nextHunterId();
  const timestamp = Date.now();

  // User Confirmation Gate: Probe must be explicitly authorized by the user
  if (!confirmedByUser) {
    const unconfirmedEntry: HunterLedgerEntry = {
      id: entryId,
      timestamp,
      request: probe,
      confirmedByUser: false,
      scopeStatus,
      resultNotes: 'Blocked: Probe was not explicitly confirmed by the user.',
    };
    recordLedgerEntry(unconfirmedEntry);
    return { entry: unconfirmedEntry };
  }

  // Scope Gating Check 1: strictly in-scope only
  if (scopeStatus !== 'in-scope') {
    const blockedEntry: HunterLedgerEntry = {
      id: entryId,
      timestamp,
      request: probe,
      confirmedByUser,
      scopeStatus,
      resultNotes: `Blocked: Target URL is ${scopeStatus}. Active validation is strictly forbidden outside declared scope.`,
    };
    recordLedgerEntry(blockedEntry);
    return { entry: blockedEntry };
  }

  // Active Tier Enabled Check
  if (!config.enabled) {
    const disabledEntry: HunterLedgerEntry = {
      id: entryId,
      timestamp,
      request: probe,
      confirmedByUser,
      scopeStatus,
      resultNotes: 'Blocked: Hunter active tier is disabled in configuration.',
    };
    recordLedgerEntry(disabledEntry);
    return { entry: disabledEntry };
  }

  // Method Safety Check: Only GET, HEAD, OPTIONS
  const method = (probe.method || '').toUpperCase();
  const isFixedGraphqlPost = method === 'POST' && probe.operation === GRAPHQL_INTROSPECTION_OPERATION && probe.body === GRAPHQL_INTROSPECTION_BODY;
  const allowedMethods = ['GET', 'HEAD', 'OPTIONS'];
  if (!allowedMethods.includes(method) && !isFixedGraphqlPost) {
    const rejectedEntry: HunterLedgerEntry = {
      id: entryId,
      timestamp,
      request: probe,
      confirmedByUser,
      scopeStatus,
      resultNotes: method === 'POST'
        ? 'Prohibited method: POST is reserved for the byte-exact read-only GraphQL introspection operation.'
        : `Prohibited method: Only GET, HEAD, OPTIONS, and the fixed GraphQL introspection POST are allowed. Method '${method}' is disallowed for safe verification.`,
    };
    recordLedgerEntry(rejectedEntry);
    return { entry: rejectedEntry };
  }

  // Rate Limiting
  await throttle(config.maxRequestsPerSecond > 0 ? config.maxRequestsPerSecond : 1);

  // Prepare Headers
  const reqHeaders: Record<string, string> = isFixedGraphqlPost
    ? { 'Content-Type': 'application/json', Accept: 'application/json' }
    : { ...(probe.headers !== undefined ? probe.headers : {}) };
  if (
    !isFixedGraphqlPost &&
    typeof config.programHeaderName === 'string' &&
    config.programHeaderName.length > 0 &&
    typeof config.programHeaderValue === 'string' &&
    config.programHeaderValue.length > 0
  ) {
    reqHeaders[config.programHeaderName] = config.programHeaderValue;
  }

  const effectiveTimeoutMs = Number.isFinite(timeoutMs) && timeoutMs > 0 ? Math.floor(timeoutMs) : HUNTER_REQUEST_TIMEOUT_MS;
  const controller = new AbortController();
  let timedOut = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const startTime = Date.now();

  const deadlinePromise = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      timedOut = true;
      try {
        controller.abort();
      } catch {
        // Ignore abort errors
      }
      reject(new Error(`Hunter probe timed out after ${effectiveTimeoutMs}ms`));
    }, effectiveTimeoutMs);
  });
  // Ensure losing timer branch never causes an unhandled rejection warning if work settles first
  deadlinePromise.catch(() => undefined);

  let settled = false;
  const runProbe = async (): Promise<HunterProbeOutcome> => {
    const res = await fetch(probe.targetUrl, {
      method: method,
      headers: reqHeaders,
      credentials: 'omit', // INVARIANT: zero cookies sent
      mode: 'cors',
      redirect: 'manual', // Scope safety: never auto-follow a redirect to a host that was not scope-checked
      signal: controller.signal,
      ...(isFixedGraphqlPost ? { body: GRAPHQL_INTROSPECTION_BODY } : {}),
    });

    const resHeaders: Record<string, string> = {};
    const body = bodyLimitBytes > 0 ? await readBodyCapped(res, bodyLimitBytes, controller.signal) : undefined;
    if (timedOut || isSignalAborted(controller.signal) || settled) {
      throw new Error(`Hunter probe timed out after ${effectiveTimeoutMs}ms`);
    }
    const elapsedMs = Date.now() - startTime;

    res.headers.forEach((val, key) => {
      // Discard set-cookie from retained header ledger
      if (key.toLowerCase() !== 'set-cookie') {
        resHeaders[key.toLowerCase()] = val;
      }
    });

    const entry: HunterLedgerEntry = {
      id: entryId,
      timestamp,
      request: probe,
      response: {
        status: res.status,
        headers: resHeaders,
        elapsedMs,
      },
      confirmedByUser: true,
      scopeStatus,
      resultNotes: res.type === 'opaqueredirect'
        ? `Probe answered with a redirect that was NOT followed (scope safety) in ${elapsedMs}ms`
        : `Completed probe (${res.status} ${res.statusText}) in ${elapsedMs}ms`,
    };

    settled = true;
    recordLedgerEntry(entry);
    return body !== undefined ? { entry, body } : { entry };
  };

  const probePromise = runProbe();
  // Prevent unhandled rejection if deadlinePromise settles first and probePromise later throws on abort
  probePromise.catch(() => undefined);

  try {
    return await Promise.race([probePromise, deadlinePromise]);
  } catch (err) {
    const elapsedMs = Date.now() - startTime;
    const msg = err instanceof Error ? err.message : String(err);
    const isTimeoutOrAbort = timedOut || (err instanceof Error && err.name === 'AbortError');
    const isCspError = !isTimeoutOrAbort && (msg.includes('Failed to fetch') || msg.includes('CSP') || msg.includes('Refused to connect'));
    const hint = isCspError
      ? ' (Active HTTP probes are blocked by passive CSP connect-src \'none\' in standard build. Use ACULYX Hunter build flavor).'
      : '';
    const errorEntry: HunterLedgerEntry = {
      id: entryId,
      timestamp,
      request: probe,
      confirmedByUser,
      scopeStatus,
      resultNotes: isTimeoutOrAbort
        ? `Probe timeout (inconclusive): deadline exceeded (${elapsedMs}ms)`
        : `Probe network error: ${msg}${hint} (${elapsedMs}ms)`,
    };
    if (!settled) {
      settled = true;
      recordLedgerEntry(errorEntry);
    }
    return { entry: errorEntry };
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

function recordLedgerEntry(entry: HunterLedgerEntry): void {
  ledger.push(entry);
  if (ledger.length > MAX_LEDGER_ENTRIES) {
    ledger.shift();
  }
}

export function getHunterLedger(): HunterLedgerEntry[] {
  return [...ledger];
}

export function clearHunterLedger(): void {
  ledger.length = 0;
}

export interface HunterCorsProbeResult {
  targetUrl: string;
  testedOrigin: string;
  originReflectedWithAcac: boolean;
  lead?: Lead | undefined;
  details: string;
}

/**
 * Actively probes a target endpoint with test Origin headers (null, evil.tld, target.evil.tld, eviltarget).
 * Emits a likely configuration signal when both ACAO (reflecting test origin) and ACAC (true) are observed;
 * because requests omit credentials, authenticated data impact is NOT verified and requires human review.
 * Gated by: confirmedByUser === true AND scopeStatus === 'in-scope' AND config.enabled === true.
 */
export async function executeHunterCorsProbe(
  targetUrl: string,
  scopeStatus: Lead['scopeStatus'],
  config: HunterConfig,
  confirmedByUser = false
): Promise<HunterCorsProbeResult[]> {
  const results: HunterCorsProbeResult[] = [];
  if (!confirmedByUser || scopeStatus !== 'in-scope' || !config.enabled) {
    return results;
  }

  let targetHost = '';
  try {
    targetHost = new URL(targetUrl).hostname;
  } catch {
    return results;
  }

  const candidateOrigins = [
    'null',
    'https://evil.tld',
    `https://${targetHost}.evil.tld`,
    `https://evil${targetHost}`,
  ];

  for (const testOrigin of candidateOrigins) {
    const probeRequest: HunterProbeRequest = {
      targetUrl,
      method: 'GET',
      headers: {
        Origin: testOrigin,
      },
      reason: `Active CORS configuration check testing arbitrary Origin reflection (${testOrigin}) with credentials omitted`,
    };

    const ledgerEntry = await executeHunterProbe(probeRequest, scopeStatus, config, confirmedByUser);
    if (!ledgerEntry.response) continue;

    const resHeaders = ledgerEntry.response.headers;
    const acao = resHeaders['access-control-allow-origin']?.trim();
    const acac = resHeaders['access-control-allow-credentials']?.trim().toLowerCase() === 'true';

    const originMatches =
      testOrigin === 'null'
        ? acao?.toLowerCase() === 'null'
        : acao?.toLowerCase() === testOrigin.toLowerCase();

    // Non-credentialed signal: probe uses credentials='omit', so ACAO reflection + ACAC=true
    // establishes permissive CORS configuration only — NOT authenticated user-data exfiltration.
    const originReflectedWithAcac = Boolean(originMatches && acac);

    let lead: Lead | undefined;
    if (originReflectedWithAcac) {
      lead = {
        id: `HNT-CORS-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
        ruleId: 'SEC-001',
        family: 'F3',
        tier: 'strong',
        potential: 'high',
        confidence: 0.75,
        title: `Likely CORS Configuration Issue: Arbitrary Origin (${testOrigin}) Reflected with ACAC (Impact Unverified)`,
        needs: ['Verify manually whether this endpoint returns sensitive or user-specific data to credentialed cross-origin requests'],
        doesNotProve: ['authenticated user-data exposure (probe ran with credentials omitted)'],
        evidence: {
          preview: maskSecret(`Origin: ${testOrigin} -> ACAO: ${acao ?? ''}; ACAC: true`),
          location: maskLocation(targetUrl),
          context: `Unauthenticated CORS check observed Origin reflection + ACAC: true for Origin: ${testOrigin} (credentials omitted)`,
        },
        tags: ['cors', 'origin-reflection', 'hunter'],
        scopeStatus,
        timestamp: Date.now(),
        origin: new URL(targetUrl).origin,
        url: targetUrl,
        sourceSensor: 'S1',
        remediation:
          'Remove dynamic Origin reflection. Implement a strict server-side allowlist for Access-Control-Allow-Origin when Access-Control-Allow-Credentials is true.',
      };
    }

    results.push({
      targetUrl,
      testedOrigin: testOrigin,
      originReflectedWithAcac,
      lead,
      details: originReflectedWithAcac
        ? `LIKELY CONFIG ISSUE: Server reflected Origin "${testOrigin}" with Access-Control-Allow-Credentials: true (credentials omitted; authenticated impact not verified)`
        : `Not reproduced: Server did not reflect "${testOrigin}" with credentials (ACAO: ${acao ?? 'none'}, ACAC: ${String(acac)}). Not proof of safety: the server may trust other origins or only reflect on other paths.`,
    });

    if (originReflectedWithAcac) {
      break;
    }
  }

  return results;
}
