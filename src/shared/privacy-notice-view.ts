import { ALERT_PREFIX, TRUST_PREFIX, approvals, featureNames, needsReview, type PrivacyNotice } from './privacy-alerts';

export function createPrivacyView(): (tab?: chrome.tabs.Tab) => void {
  const box = document.querySelector<HTMLDetailsElement>('#privacy-notice');
  if (!box) return () => undefined;
  const title = box.querySelector('summary');
  const body = box.querySelector('div');
  if (!title || !body) return () => undefined;
  let key = '';
  let site = '';
  let revision = 0;

  const clear = (): void => {
    box.hidden = true;
    box.open = false;
    title.textContent = '';
    body.replaceChildren();
  };

  const render = async (): Promise<void> => {
    const ticket = ++revision;
    const trustKey = TRUST_PREFIX + site;
    try {
      const data = await chrome.storage.session.get([key, trustKey]);
      if (ticket !== revision) return;
      const notice = data[key] as PrivacyNotice | undefined;
      if (!notice || notice.site !== site) return clear();
      const trusted = approvals(data[trustKey]);
      const pending = notice.sources.filter(origin => !trusted.includes(origin));
      const features = notice.blocked.map(id => featureNames[id as keyof typeof featureNames]);
      const warn = needsReview(notice, trusted);
      const summary = [];
      if (features.length) summary.push('Blocked by browser policy — ' + features.join(', '));
      if (pending.length) summary.push(pending.length === 1 ? '1 unapproved third party' : pending.length + ' unapproved third-party origins');
      if (notice.limited) summary.push('Partial coverage');
      const focused = body.contains(document.activeElement) ? (document.activeElement as HTMLElement).dataset.source : undefined;
      box.hidden = false;
      box.classList.toggle('attention', warn);
      title.textContent = summary.length > 0 ? summary.join(' · ') : 'Third parties approved for this session';
      body.replaceChildren();
      const note = (text: string): void => {
        const p = document.createElement('p');
        p.textContent = text;
        body.append(p);
      };
      note('Privacy on ' + site);
      if (features.length) note('The page tried to use a feature blocked by Permissions Policy. This does not show that it accessed your data.');
      if (notice.limited) note('The list reached its limit. Other resource requests may be missing. A partial list alone does not indicate a privacy violation.');
      if (notice.sources.length) {
        note('The page requested resources from these sites. Requests can fail. Approval only silences this alert on this site for this browser session.');
      }
      for (const origin of notice.sources) {
        const row = document.createElement('div');
        row.className = 'privacy-source';
        const name = document.createElement('span');
        name.textContent = origin;
        const button = document.createElement('button');
        const approved = trusted.includes(origin);
        button.type = 'button';
        button.dataset.source = origin;
        button.textContent = approved ? 'Revoke' : 'Approve';
        button.setAttribute('aria-label', button.textContent + ' ' + origin + ' for this site');
        const toggle = async (): Promise<void> => {
          if (ticket !== revision || button.hasAttribute('aria-disabled')) return;
          button.setAttribute('aria-disabled', 'true');
          try {
            const latest = approvals((await chrome.storage.session.get(trustKey))[trustKey]);
            if (ticket !== revision) return;
            const next = approved ? latest.filter(v => v !== origin) : [...new Set([...latest, origin])];
            if (next.length > 100) throw new Error('Limit reached');
            if (next.length) await chrome.storage.session.set({ [trustKey]: next });
            else await chrome.storage.session.remove(trustKey);
          } catch {
            if (ticket !== revision) return;
            const error = document.createElement('p');
            error.setAttribute('role', 'alert');
            error.textContent = 'Could not save this approval. Check browser session storage or revoke an approval and try again.';
            body.append(error);
            button.removeAttribute('aria-disabled');
          }
        };
        button.addEventListener('click', () => { void toggle(); });
        row.append(name, button);
        body.append(row);
        if (origin === focused) button.focus({ preventScroll: true });
      }
    } catch {
      if (ticket === revision) clear();
    }
  };

  chrome.storage.onChanged.addListener((changes, area) => {
    if (key && area === 'session' && (key in changes || TRUST_PREFIX + site in changes)) void render();
  });
  return tab => {
    ++revision;
    clear();
    key = site = '';
    if (tab?.url === undefined || tab.id === undefined || tab.incognito !== false || !/^https?:\/\//.test(tab.url)) return;
    site = new URL(tab.url).origin;
    key = ALERT_PREFIX + tab.id;
    void render();
  };
}
