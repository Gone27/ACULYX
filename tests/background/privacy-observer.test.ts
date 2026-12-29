import { expect, it, vi } from 'vitest';
import { observePrivacy } from '../../src/content/privacy-observer';

it('ignores report-only policies, deduplicates enforced blocks and stops pending notifications', () => {
  vi.useFakeTimers();
  type Observation = { type: string; body: { featureId: string; disposition: string } };
  type Receiver = (message: unknown, sender: chrome.runtime.MessageSender, reply: (payload: unknown) => void) => void;
  const listeners = new Set<Receiver>();
  const callbacks: Array<(reports: Observation[]) => void> = [];
  const disconnect = vi.fn();
  const sendMessage = vi.fn().mockResolvedValue(undefined);
  const page = new EventTarget();
  const site = 'https://fixture.example';
  vi.stubGlobal('window', Object.assign(page, { top: page, setTimeout }));
  vi.stubGlobal('location', new URL(site));
  vi.stubGlobal('__aculyxPrivacy', false);
  vi.stubGlobal('PerformanceObserver', undefined);
  vi.stubGlobal('ReportingObserver', class {
    constructor(receive: (reports: Observation[]) => void) { callbacks.push(receive); }
    observe = vi.fn();
    disconnect = disconnect;
  });
  vi.stubGlobal('chrome', {
    runtime: {
      id: 'local-test',
      sendMessage,
      onMessage: { addListener: (fn: Receiver) => listeners.add(fn), removeListener: (fn: Receiver) => listeners.delete(fn) },
    },
  });
  try {
    const report = (featureId: string, disposition: string): Observation =>
      ({ type: 'permissions-policy-violation', body: { featureId, disposition } });
    observePrivacy(site, ['camera', 'microphone'], 32, 'fixture.example');
    observePrivacy(site, ['camera', 'microphone'], 32, 'fixture.example');
    expect(callbacks).toHaveLength(1);
    const [receive] = callbacks;
    const [read] = listeners;
    if (!receive || !read) throw new Error('Observer not installed');
    receive([report('camera', 'report'), report('unrecognized', 'enforce'),
      { ...report('microphone', 'enforce'), type: 'deprecation' }]);
    vi.advanceTimersByTime(300);
    expect(sendMessage).not.toHaveBeenCalled();
    receive([report('camera', 'enforce'), report('camera', 'enforce')]);
    vi.advanceTimersByTime(300);
    expect(sendMessage).toHaveBeenCalledExactlyOnceWith({ type: 'PRIVACY_CHANGED' });
    const reply = vi.fn();
    read({ type: 'PRIVACY_READ' }, { id: 'different-extension' }, reply);
    expect(reply).not.toHaveBeenCalled();
    read({ type: 'PRIVACY_READ' }, { id: 'local-test' }, reply);
    expect(reply).toHaveBeenCalledWith({ site, blocked: ['camera'], sources: [], limited: false });
    receive([report('microphone', 'enforce')]);
    read({ type: 'PRIVACY_STOP' }, { id: 'local-test' }, reply);
    page.dispatchEvent(Object.assign(new Event('pageshow'), { persisted: true }));
    vi.advanceTimersByTime(300);
    expect(sendMessage).toHaveBeenCalledTimes(1);
    expect(listeners.size).toBe(0);
    expect(disconnect).toHaveBeenCalledOnce();
  } finally {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  }
});
