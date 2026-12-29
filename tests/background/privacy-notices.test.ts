import { describe, expect, it, vi } from 'vitest';
import { cleanNotice, noticeDomain, PrivacyNotices } from '../../src/background/privacy-notices';
import { approvals, MAX_SOURCES, needsReview } from '../../src/shared/privacy-alerts';

vi.mock('../../src/background/capture-policy', () => ({
  CapturePolicy: { isAllowed: vi.fn().mockResolvedValue(true) },
}));

const site = 'https://app.example.co.uk';
const origin = 'https://assets.vendor.co.uk';

describe('privacy notifications', () => {
  it('rejects another site and excludes paths, credentials, same-site sources and unknown features', () => {
    const raw = {
      site, blocked: ['camera', 'camera', 'unverified'],
      sources: [
        origin, origin, 'https://img.example.co.uk', 'http://app.example.co.uk:8080',
        origin + '/private', origin + '?secret', origin + '#fragment', 'https://user@assets.vendor.co.uk',
        'file:///tmp', 'data:text/plain,example', 'invalid',
      ],
    };
    expect(cleanNotice('https://other.test', raw)).toBeNull();
    expect(cleanNotice(site, raw)).toEqual({ site, blocked: ['camera'], sources: [origin], limited: false });
    expect(cleanNotice(site, { site, blocked: ['unknown'], sources: [site] })).toBeNull();
  });

  it.each([
    ['app.example.co.uk', 'static.example.co.uk.', false],
    ['app.example.co.uk.', 'cdn.example.co.uk', false],
    ['app.example.co.uk', 'notexample.co.uk', true],
    ['reader.github.io', 'content.reader.github.io', false],
    ['reader.github.io', 'other.github.io', true],
    ['tenant.pages.dev', 'other.pages.dev', true],
    ['cdn.example.com', 'images.example.com', false],
    ['cdn.example.com', 'example.com.elsewhere.test', true],
    ['127.0.0.1', '127.0.0.2', true],
    ['[::1]', '[::1]', false],
    ['localhost', 'localhost', false],
    ['github.io', 'reader.github.io', true],
  ] as const)('groups %s and %s with private suffixes enabled', (page, resource, expected) => {
    const root = 'https://' + page;
    const notice = cleanNotice(root, { site: root, blocked: [], sources: ['https://' + resource] });
    expect(notice !== null).toBe(expected);
  });

  it('keeps a public suffix and local address from being treated as site roots', () => {
    expect(noticeDomain('github.io')).toBeNull();
    expect(noticeDomain('127.0.0.1')).toBeNull();
    expect(noticeDomain('localhost')).toBeNull();
    expect(noticeDomain('reader.github.io')).toBe('reader.github.io');
    expect(cleanNotice('bad', { site: 'bad', blocked: ['camera'], sources: [] })).toBeNull();
  });

  it('separates coverage limits from alerts for blocked features and unapproved origins', () => {
    const notice = { site, blocked: [], sources: [origin], limited: false };
    expect(needsReview(notice, [origin])).toBe(false);
    expect(needsReview(notice, [origin + ':8443'])).toBe(true);
    expect(needsReview({ ...notice, blocked: ['microphone'] }, [origin])).toBe(true);
    expect(needsReview({ ...notice, limited: true }, [origin])).toBe(false);
    expect(needsReview({ ...notice, limited: true }, [])).toBe(true);
    expect(needsReview({ ...notice, limited: true, blocked: ['camera'] }, [origin])).toBe(true);
    expect(approvals([null, true, origin])).toEqual([origin]);
    expect(approvals({})).toEqual([]);
    const sources = Array.from({ length: 100 }, (_, i) => 'https://cdn' + i + '.vendor.test');
    expect(cleanNotice(site, { ...notice, sources })?.sources).toHaveLength(MAX_SOURCES);
  });

  it('fails closed on private tabs and ignores pending work after navigation', async () => {
    const executeScript = vi.fn();
    const sendMessage = vi.fn();
    const remove = vi.fn().mockResolvedValue(undefined);
    const get = vi.fn().mockResolvedValueOnce({ incognito: true, url: site }).mockResolvedValue({ incognito: false, url: site });
    vi.stubGlobal('chrome', { tabs: { get, sendMessage }, scripting: { executeScript }, storage: { session: { remove } } });
    try {
      const notices = new PrivacyNotices(vi.fn());
      notices.refresh(1, true);
      await vi.waitFor(() => expect(remove).toHaveBeenCalledWith('privacy.notice.1'));
      notices.refresh(2, true);
      notices.clear(2);
      await Promise.resolve();
      expect(executeScript).not.toHaveBeenCalled();
      expect(sendMessage).not.toHaveBeenCalled();
      expect(notices.attention.size).toBe(0);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
