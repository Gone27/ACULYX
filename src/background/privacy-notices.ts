import { observePrivacy } from '../content/privacy-observer';
import { getDomain } from 'tldts';
import { ALERT_PREFIX, TRUST_PREFIX, MAX_SOURCES, approvals, featureNames, needsReview, type PrivacyNotice } from '../shared/privacy-alerts';
import { CapturePolicy } from './capture-policy';

// This grouping applies only to browser privacy notices. Browser grants and
// user approvals continue to use the exact origin, including scheme and port.
export function noticeDomain(host: string): string | null {
  return getDomain(host.replace(/\.$/, ''), { allowPrivateDomains: true, extractHostname: false });
}

function siteKey(url: URL): string {
  return noticeDomain(url.hostname) ?? url.hostname.replace(/\.$/, '');
}

export function cleanNotice(site: string, input: unknown): PrivacyNotice | null {
  if (input === null || typeof input !== 'object') return null;
  const data = input as Partial<PrivacyNotice>;
  if (data.site !== site || !Array.isArray(data.sources) || !Array.isArray(data.blocked)) return null;
  let firstParty: string;
  try {
    const page = new URL(site);
    if (page.origin !== site || !/^https?:$/.test(page.protocol)) return null;
    firstParty = siteKey(page);
  } catch { return null; }
  const blocked = Object.keys(featureNames).filter(name => data.blocked?.includes(name) === true);
  const sources = new Set<string>();
  for (const value of data.sources.slice(0, MAX_SOURCES)) {
    if (typeof value !== 'string' || value.length > 270) continue;
    try {
      const url = new URL(value);
      if (value === url.origin && /^https?:$/.test(url.protocol) && siteKey(url) !== firstParty) sources.add(value);
    } catch { /* Ignore invalid or non-canonical origins. */ }
  }
  const limited = data.limited === true || data.sources.length > MAX_SOURCES;
  return blocked.length || sources.size || limited ? { site, blocked, sources: [...sources], limited } : null;
}

/** Keep the notice out of tab history, exports, and the scoring pipeline. */
export class PrivacyNotices {
  private readonly pending = new Map<number, symbol>();
  private readonly pages = new Map<number, string>();
  readonly attention = new Set<number>();

  constructor(private readonly updateBadge: (tabId: number) => void) {}

  clear(tabId: number, stop = false, closing = false): void {
    this.pending.delete(tabId);
    this.pages.delete(tabId);
    if (this.attention.delete(tabId) && !closing) this.updateBadge(tabId);
    void chrome.storage?.session?.remove?.(ALERT_PREFIX + tabId)?.catch(() => undefined);
    if (stop) void chrome.tabs.sendMessage?.(tabId, { type: 'PRIVACY_STOP' }, { frameId: 0 })?.catch(() => undefined);
  }

  stopAll(): void {
    for (const id of new Set([...this.pages.keys(), ...this.pending.keys()])) this.clear(id, true);
  }

  recheck(site?: string): void {
    for (const [id, origin] of this.pages) {
      if (site === undefined || origin === site) this.refresh(id);
    }
  }

  refresh(tabId: number, install = false): void {
    const ticket = Symbol();
    this.pending.set(tabId, ticket);
    const current = (): boolean => this.pending.get(tabId) === ticket;
    const run = async (): Promise<void> => {
      const tab = await chrome.tabs.get(tabId);
      if (!current()) return;
      const url = tab.url;
      if (tab.incognito !== false || url === undefined || !/^https?:\/\//.test(url) || !(await CapturePolicy.isAllowed(url))) {
        if (current()) this.clear(tabId, !install || this.pages.has(tabId));
        return;
      }
      if (!current()) return;
      const site = new URL(url).origin;
      this.pages.set(tabId, site);
      if (install) {
        await chrome.scripting.executeScript({
          target: { tabId, frameIds: [0] }, func: observePrivacy,
          args: [site, Object.keys(featureNames), MAX_SOURCES, noticeDomain(new URL(site).hostname)],
        });
        if (!current()) return;
      }
      const raw: unknown = await chrome.tabs.sendMessage(tabId, { type: 'PRIVACY_READ' }, { frameId: 0 });
      if (!current()) return;
      const notice = cleanNotice(site, raw);
      const key = TRUST_PREFIX + site;
      const trusted = notice ? approvals((await chrome.storage.session.get(key))[key]) : [];
      if (!current()) return;
      if (notice) await chrome.storage.session.set({ [ALERT_PREFIX + tabId]: notice });
      else await chrome.storage.session.remove(ALERT_PREFIX + tabId);
      if (!current()) return;
      const warn = notice !== null && needsReview(notice, trusted);
      if (warn === this.attention.has(tabId)) return;
      if (warn) this.attention.add(tabId);
      else this.attention.delete(tabId);
      this.updateBadge(tabId);
    };
    void run().catch(() => {
      if (current()) this.clear(tabId);
    }).finally(() => {
      if (current()) this.pending.delete(tabId);
    });
  }
}
