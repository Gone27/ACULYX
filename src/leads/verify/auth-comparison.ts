import { compareResponseStructure, type StructuralDiff } from './structural-diff';
import type { Lead } from '../types';

export interface AuthComparisonInput { targetUrl: string; authorizationA: string; authorizationB: string; confirmedByUser: boolean; }
export interface AuthComparisonResult { status: 'compared' | 'blocked' | 'inconclusive'; targetOrigin?: string; accountA?: { status: number; contentType: string; sampledBytes: number }; accountB?: { status: number; contentType: string; sampledBytes: number }; structuralDiff?: StructuralDiff; note: string; }
export interface AuthComparisonDeps { resolveScope: (url: string) => Lead['scopeStatus']; hunterEnabled: boolean; fetchImpl?: typeof fetch; now?: () => number; allowComparison?: (origin: string) => boolean; }
const BODY_CAP = 16 * 1024;
const TIMEOUT_MS = 10_000;
const ORIGIN_COOLDOWN_MS = 30_000;
const lastComparisonByOrigin = new Map<string, number>();

function takeOriginSlot(origin: string, now: number): boolean {
  const previous = lastComparisonByOrigin.get(origin);
  if (previous !== undefined && now - previous < ORIGIN_COOLDOWN_MS) return false;
  if (!lastComparisonByOrigin.has(origin) && lastComparisonByOrigin.size >= 100) {
    const oldest = lastComparisonByOrigin.keys().next().value;
    if (oldest !== undefined) lastComparisonByOrigin.delete(oldest);
  }
  lastComparisonByOrigin.set(origin, now);
  return true;
}

function validAuthorization(value: string): boolean {
  return value.length >= 8 && value.length <= 8192 && !/[\r\n\x00-\x1f]/.test(value) && /^(?:Bearer|Basic)\s+[A-Za-z0-9._~+/-]+=*$/i.test(value);
}

async function readCapped(response: Response, cap: number): Promise<{ text: string; bytes: number; truncated: boolean }> {
  if (!response.body) return { text: '', bytes: 0, truncated: false };
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let text = '';
  let bytes = 0;
  let truncated = false;
  try {
    while (bytes < cap) {
      const { done, value } = await reader.read();
      if (done || value === undefined) break;
      const part = value.subarray(0, Math.min(value.length, cap - bytes));
      bytes += part.length;
      text += decoder.decode(part, { stream: true });
      if (part.length < value.length) { truncated = true; break; }
    }
    if (bytes >= cap) truncated = true;
    text += decoder.decode();
  } finally {
    if (truncated) void reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
  return { text, bytes, truncated };
}

export async function executeAuthComparison(input: AuthComparisonInput, deps: AuthComparisonDeps): Promise<AuthComparisonResult> {
  if (input.confirmedByUser !== true) return { status: 'blocked', note: 'Blocked: explicit confirmation is required.' };
  if (!deps.hunterEnabled) return { status: 'blocked', note: 'Blocked: Hunter is disabled.' };
  let url: URL;
  try { url = new URL(input.targetUrl); } catch { return { status: 'blocked', note: 'Blocked: target URL is invalid.' }; }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash || url.toString().length > 2048) return { status: 'blocked', note: 'Blocked: only credential-free HTTP(S) targets are supported.' };
  if (deps.resolveScope(url.toString()) !== 'in-scope') return { status: 'blocked', note: 'Blocked: exact target must be in scope.' };
  if (!validAuthorization(input.authorizationA) || !validAuthorization(input.authorizationB) || input.authorizationA === input.authorizationB) return { status: 'blocked', note: 'Blocked: provide two different, valid Authorization header values. Values are never retained.' };
  if (!(deps.allowComparison?.(url.origin) ?? takeOriginSlot(url.origin, deps.now?.() ?? Date.now()))) return { status: 'blocked', targetOrigin: url.origin, note: 'Blocked: this origin is on a 30-second comparison cooldown.' };
  const fetchImpl = deps.fetchImpl ?? fetch;
  const send = async (authorization: string) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    try {
      const response = await fetchImpl(url.toString(), { method: 'GET', headers: { Authorization: authorization, Accept: 'application/json, text/plain;q=0.9, */*;q=0.1' }, credentials: 'omit', redirect: 'manual', mode: 'cors', signal: controller.signal });
      const sample = await readCapped(response, BODY_CAP);
      const contentType = (response.headers.get('content-type') ?? '').split(';')[0]?.slice(0, 80) ?? '';
      let parsed: unknown;
      if (!sample.truncated && /(?:json|\+json)$/i.test(contentType)) {
        try { parsed = JSON.parse(sample.text) as unknown; } catch { parsed = undefined; }
      }
      return { summary: { status: response.status, contentType, sampledBytes: sample.bytes }, parsed, completeJson: parsed !== undefined };
    } catch {
      return undefined;
    } finally { clearTimeout(timer); }
  };
  const a = await send(input.authorizationA);
  await new Promise(resolve => setTimeout(resolve, 1000));
  // Revalidate scope immediately before the second account's request as scope may have changed during the first.
  if (deps.resolveScope(url.toString()) !== 'in-scope') return { status: 'blocked', targetOrigin: url.origin, ...(a ? { accountA: a.summary } : {}), note: 'Blocked: target scope changed before Account B request.' };
  const b = await send(input.authorizationB);
  if (!a || !b) return { status: 'inconclusive', targetOrigin: url.origin, ...(a ? { accountA: a.summary } : {}), ...(b ? { accountB: b.summary } : {}), note: 'One or both requests failed or timed out. Authorization values were discarded.' };
  if (a.completeJson && b.completeJson) {
    return { status: 'compared', targetOrigin: url.origin, accountA: a.summary, accountB: b.summary, structuralDiff: compareResponseStructure(a.parsed, b.parsed), note: 'Read-only responses compared structurally. Sensitive field values were excluded from the diff; differing structure is not by itself proof of IDOR.' };
  }
  return { status: 'inconclusive', targetOrigin: url.origin, accountA: a.summary, accountB: b.summary, note: 'JSON bodies were unavailable, malformed, or truncated; no structural conclusion was made. Authorization values and response contents were discarded.' };
}
