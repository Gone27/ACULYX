/** Serialized by scripting.executeScript. All dependencies must be arguments or local. */
export function observePrivacy(site: string, features: string[], limit: number, domain: string | null): void {
  const isolated = globalThis as typeof globalThis & { __aculyxPrivacy?: boolean };
  if (location.origin !== site || isolated.__aculyxPrivacy === true || window.top !== window) return;
  isolated.__aculyxPrivacy = true;
  const blocked = new Set<string>();
  const sources = new Set<string>();
  const pageHost = location.hostname.replace(/\.$/, '');
  const lifecycle = new AbortController();
  let limited = false;
  let timer: number | undefined;
  let policy: ReportingObserver | undefined;
  let resources: PerformanceObserver | undefined;

  function notify(): void {
    if (timer !== undefined) return;
    timer = window.setTimeout(() => {
      timer = undefined;
      // Only signal a change. The worker checks monitoring before requesting a snapshot.
      try {
        void chrome.runtime.sendMessage({ type: 'PRIVACY_CHANGED' }).catch(() => undefined);
      } catch { stop(); }
    }, 200);
  }

  function read(message: unknown, sender: chrome.runtime.MessageSender, reply: (payload: unknown) => void): void {
    if (sender.id !== chrome.runtime.id || sender.tab || message === null || typeof message !== 'object' || !('type' in message)) return;
    if (message.type === 'PRIVACY_READ') reply({ site, blocked: [...blocked], sources: [...sources], limited });
    if (message.type === 'PRIVACY_STOP') stop();
  }

  function stop(): void {
    lifecycle.abort();
    policy?.disconnect();
    resources?.disconnect();
    clearTimeout(timer);
    sources.clear();
    blocked.clear();
    isolated.__aculyxPrivacy = false;
    try { chrome.runtime.onMessage.removeListener(read); } catch { /* Extension unloaded. */ }
  }

  chrome.runtime.onMessage.addListener(read);
  window.addEventListener('pagehide', event => { if (!event.persisted) stop(); }, { signal: lifecycle.signal });
  window.addEventListener('pageshow', event => { if (event.persisted) notify(); }, { signal: lifecycle.signal });

  if (typeof ReportingObserver !== 'undefined') {
    try {
      policy = new ReportingObserver(reports => {
        for (const report of reports) {
          const body = report.body as { featureId?: string; disposition?: string } | null;
          if (report.type !== 'permissions-policy-violation' || body?.disposition !== 'enforce') continue;
          const feature = body.featureId;
          if (feature === undefined || !features.includes(feature) || blocked.has(feature)) continue;
          blocked.add(feature);
          notify();
        }
      }, { buffered: true, types: ['permissions-policy-violation'] });
      policy.observe();
    } catch { /* Partial Reporting API support. Resource notices remain available. */ }
  }

  if (typeof PerformanceObserver !== 'undefined') {
    try {
      resources = new PerformanceObserver(list => {
        for (const entry of list.getEntries()) {
          if (entry.entryType !== 'resource') continue;
          let url: URL;
          try { url = new URL(entry.name); } catch { continue; }
          if (!['http:', 'https:'].includes(url.protocol) || sources.has(url.origin)) continue;
          // Sibling hosts must not exhaust the budget before a third party appears.
          const host = url.hostname.replace(/\.$/, '');
          if (host === pageHost || (domain !== null && (host === domain || host.endsWith('.' + domain)))) continue;
          if (sources.size === limit) {
            limited = true;
            resources?.disconnect();
            notify();
            break;
          }
          sources.add(url.origin);
          notify();
        }
      });
      resources.observe({ type: 'resource', buffered: true });
    } catch { /* Older implementations can omit resource timing support. */ }
  }
}
