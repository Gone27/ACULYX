/**
 * @file navigation-reset.test.ts
 * Regression tests for P1: Stop tab-associated findings leaking across top-level navigations.
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { LeadStore, globalLeadStore } from '../../src/leads/store/lead-store';
import { maskSecret, maskLocation } from '../../src/leads/sieve/mask';
import { getLeadsState } from '../../src/background/leads-handler';
import type { Lead } from '../../src/leads/types';

function makeLead(overrides: Partial<Lead>): Lead {
  return {
    id: `LD-TEST-${Math.random().toString(36).slice(2, 8)}`,
    ruleId: 'SEC-001',
    family: 'F1',
    tier: 'observed',
    potential: 'high',
    confidence: 0.9,
    title: 'Synthetic Secret Token',
    needs: ['confirm credential liveness'],
    doesNotProve: ['provider validity'],
    evidence: {
      preview: maskSecret('ghp_0123***wxyz'),
      location: maskLocation('http://127.0.0.1:3489/lead-lab/credential-setting'),
    },
    tags: ['secret'],
    scopeStatus: 'in-scope',
    timestamp: Date.now(),
    origin: 'http://127.0.0.1:3489',
    url: 'http://127.0.0.1:3489/lead-lab/credential-setting',
    sourceSensor: 'S2',
    ...overrides,
  };
}

describe('P1 Navigation Reset & Tab-to-Lead Isolation', () => {
  beforeEach(() => {
    globalLeadStore.clearAll();
  });

  it('clears origin A lead from getLeadsState(tabId, originB) after committed navigation while preserving origin A history', () => {
    const store = new LeadStore();
    const tabId = 42;
    const originA = 'http://127.0.0.1:3489';
    const originB = 'https://example.com';

    const leadA = makeLead({
      id: 'LD-LOC-1',
      origin: originA,
      url: `${originA}/lead-lab/credential-setting`,
      triageState: 'triaged',
      pinned: true,
    });

    store.addLead(leadA, tabId, 1);
    expect(store.getLeadsForTab(tabId, originA).map((l) => l.id)).toContain('LD-LOC-1');

    // Simulate committed top-level navigation to origin B (generation advances 1 -> 2)
    store.clearTabAssociations(tabId, 2);

    // Tab query for origin B must NOT leak origin A's lead
    const tabLeadsOnB = store.getLeadsForTab(tabId, originB);
    expect(tabLeadsOnB.map((l) => l.id)).not.toContain('LD-LOC-1');
    expect(tabLeadsOnB).toHaveLength(0);

    // Underlying origin A history & triage state must remain intact
    const originAHistory = store.getLeadsForOrigin(originA);
    expect(originAHistory).toHaveLength(1);
    expect(originAHistory[0]?.id).toBe('LD-LOC-1');
    expect(originAHistory[0]?.triageState).toBe('triaged');
    expect(originAHistory[0]?.pinned).toBe(true);

    // A genuinely fresh tab on origin B also sees zero leads from origin A
    const freshTabLeadsOnB = store.getLeadsForTab(99, originB);
    expect(freshTabLeadsOnB).toHaveLength(0);
  });

  it('integrates with getLeadsState and preserves cross-origin resource leads discovered on origin B', () => {
    const tabId = 7;
    const originA = 'http://127.0.0.1:3489';
    const originB = 'https://example.com';

    globalLeadStore.addLead(
      makeLead({
        id: 'LD-SEC-LOCAL',
        origin: originA,
        url: `${originA}/fixture`,
      }),
      tabId,
      1,
    );

    expect(getLeadsState(tabId, originA).leads.map((l) => l.id)).toContain('LD-SEC-LOCAL');

    // Committed navigation on tab 7 (generation 2): header lead already arrived at gen 2 before onCommitted runs
    const headerOnB = makeLead({
      id: 'LD-HDR-B',
      ruleId: 'CSP-101',
      family: 'F6',
      origin: originB,
      url: `${originB}/`,
      evidence: {
        preview: maskSecret('csp-allowlist'),
        location: maskLocation(`${originB}/`),
      },
    });
    globalLeadStore.addLead(headerOnB, tabId, 2);

    // Clear stale gen 1 links while preserving gen 2 links
    globalLeadStore.clearTabAssociations(tabId, 2);

    // Now discover a cross-origin resource lead while on origin B (e.g. external S3 bucket)
    const crossOriginAssetOnB = makeLead({
      id: 'LD-CLD-B',
      ruleId: 'CLD-001',
      family: 'F8',
      origin: 'https://assets-bucket.s3.amazonaws.com',
      url: 'https://assets-bucket.s3.amazonaws.com/bundle.js',
      evidence: {
        preview: maskSecret('assets-bucket.s3.amazonaws.com'),
        location: maskLocation(`${originB}/index.html`),
      },
    });
    globalLeadStore.addLead(crossOriginAssetOnB, tabId, 2, originB);

    const stateOnB = getLeadsState(tabId, originB);
    const idsOnB = stateOnB.leads.map((l) => l.id);

    // Prior localhost lead is gone; current-page header and cross-origin asset observed on B are present
    expect(idsOnB).not.toContain('LD-SEC-LOCAL');
    expect(idsOnB).toContain('LD-HDR-B');
    expect(idsOnB).toContain('LD-CLD-B');
  });

  it('handles same-origin navigation/reload without erasing persistent origin records', () => {
    const store = new LeadStore();
    const tabId = 15;
    const origin = 'https://app.example.com';

    store.addLead(
      makeLead({
        id: 'LD-APP-1',
        origin,
        url: `${origin}/page1`,
        evidence: {
          preview: maskSecret('key_1'),
          location: maskLocation(`${origin}/page1`),
        },
      }),
      tabId,
      1,
    );

    // Reload or navigate within same origin
    store.clearTabAssociations(tabId);

    // Persistent origin history remains available for that origin
    expect(store.getLeadsForOrigin(origin).map((l) => l.id)).toContain('LD-APP-1');
    expect(store.getLeadsForTab(tabId, origin)).toEqual([]);
  });

  it.each([false, true])('isolates equal masked records regardless of insertion order (reverse=%s)', reverse => {
    const store = new LeadStore();
    const contexts = [
      { origin: 'https://one.test', tab: 1 },
      { origin: 'https://two.test', tab: 2 },
      { origin: 'https://one.test', tab: 3 },
    ];
    if (reverse) contexts.reverse();
    const ids = contexts.map(({ origin, tab }) => store.addLead(makeLead({
      id: 'reused', family: 'F2', ruleId: 'END-001', origin, url: origin + '/page',
      evidence: { location: maskLocation('/same'), preview: maskSecret('same') },
    }), tab, 1));
    expect(new Set(ids).size).toBe(3);
    expect(store.updateLeadTriage(ids[0] ?? '', 'triaged', true)).toBe(true);
    contexts.forEach(({ origin, tab }, i) => {
      const rows = store.getLeadsForTab(tab, origin);
      expect(rows.map(row => row.id)).toEqual([ids[i]]);
      expect(rows[0]?.pinned === true).toBe(i === 0);
      expect(store.getLeadsForTab(tab, 'https://other.test')).toEqual([]);
    });
  });

  it.each([false, true])('preserves independent observations when URL masking makes identity ambiguous (reverse=%s)', reverse => {
    const store = new LeadStore();
    const origin = 'https://app.example.com';
    const observations = ['alpha-private-value', 'beta-private-value'].map((value, i) => makeLead({
      id: `query-${i}`, family: 'F2', ruleId: 'END-001', origin,
      url: `${origin}/report?record=${value}`,
      evidence: { location: maskLocation(`${origin}/report?record=${value}`), preview: maskSecret('shared preview') },
    }));
    if (reverse) observations.reverse();
    const ids = observations.map(row => store.addLead(row, 21, 4));
    expect(new Set(ids).size).toBe(2);
    expect(store.getLeadsForTab(21, origin)).toHaveLength(2);
    const [first, second] = ids;
    expect(first).toBeDefined();
    expect(second).toBeDefined();
    expect(store.updateLeadTriage(first ?? '', 'triaged', true)).toBe(true);
    expect(store.getLead(first ?? '')?.triageState).toBe('triaged');
    expect(store.getLead(second ?? '')?.triageState).toBeUndefined();
    const serialized = JSON.stringify(store.getAllLeads());
    expect(serialized).not.toContain('alpha-private-value');
    expect(serialized).not.toContain('beta-private-value');
  });

  it('keeps a repeated record in its own document and never transfers a pin on reload', () => {
    const store = new LeadStore();
    const row = makeLead({ id: 'repeat' });
    const first = store.addLead(row, 11, 2);
    expect(store.addLead({ ...row, id: 'copy' }, 11, 2)).toBe(first);
    store.updateLeadTriage(first ?? '', undefined, true);
    store.clearTabAssociations(11);
    const second = store.addLead(row, 11, 3);
    expect(second).not.toBe(first);
    expect(store.getLeadsForTab(11, row.origin)[0]?.pinned).not.toBe(true);
    expect(store.getLeadsForOrigin(row.origin)).toHaveLength(2);
  });

  it('evicts the least recently observed row and prunes the tab reference', () => {
    const store = new LeadStore();
    const removed = vi.fn();
    store.onLeadRemoved = removed;
    const rows = Array.from({ length: 201 }, (_, i) => makeLead({
      id: 'row-' + i, ruleId: 'test-' + i, timestamp: 1,
    }));
    for (const row of rows.slice(0, 200)) store.addLead(row, 7, 1);
    store.addLead({ ...rows[0] as Lead, timestamp: 2 }, 7, 1);
    store.addLead(rows[200] as Lead, 7, 1);
    expect(removed).toHaveBeenCalledWith('row-1');
    expect(store.getLead('row-0')?.timestamp).toBe(2);
    expect(store.getLeadsForTab(7, 'http://127.0.0.1:3489')).toHaveLength(200);
  });

  it.each([true, false])('isolates pin changes from eviction during a pending session write (pin first=%s)', async pinFirst => {
    let release = () => {};
    const pending = new Promise<void>(resolve => { release = resolve; });
    let saved: Record<string, unknown> = {};
    const set = vi.fn(async (data: Record<string, unknown>) => {
      const captured = structuredClone(data);
      await pending;
      saved = captured;
    });
    vi.stubGlobal('chrome', { storage: { session: {
      get: () => Promise.resolve(saved), set, remove: () => Promise.resolve(),
    } } });
    try {
      const store = new LeadStore();
      await store.init();
      const row = (i: number) => makeLead({ id: 'item-' + i, ruleId: 'test-' + i });
      for (let i = 0; i < 200; i++) store.addLead(row(i), 7, 1);
      const initial = store.flushSession();
      await Promise.resolve();
      expect(set).toHaveBeenCalledOnce();
      const pin = () => store.updateLeadTriage('item-0', undefined, true, undefined, { tabId: 7, generation: 1 });
      if (pinFirst) expect(pin()).toBe(true);
      store.addLead(row(200), 7, 1);
      expect(pin()).toBe(false);
      const latest = store.flushSession();
      release();
      await Promise.all([initial, latest]);
      const restored = new LeadStore();
      await restored.init();
      expect(restored.getLead('item-0')).toBeUndefined();
      expect(restored.getLead('item-200')).toBeDefined();
      expect(restored.getLeadsForOrigin(row(0).origin).some(item => item.pinned === true)).toBe(false);
      expect(restored.retention(row(0).origin)).toMatchObject({ total: 1, pinned: pinFirst ? 1 : 0 });
    } finally {
      release();
      vi.unstubAllGlobals();
    }
  });

  it('keeps two declaring pages separate even for a shared resource and rejects stale generations', () => {
    const store = new LeadStore();
    let generation = 1;
    store.setTabGenerationResolver(() => generation);
    store.setSourceResolver(tab => tab === 1 ? 'https://one.test' : 'https://two.test');
    const resource = makeLead({ origin: 'https://cdn.test', url: 'https://cdn.test/public' });
    const first = store.addLead(resource, 1);
    const second = store.addLead(resource, 2);
    expect(first).not.toEqual(second);
    expect(store.getLeadsForTab(1, 'https://one.test').map(l => l.id)).toEqual([first]);
    expect(store.getLeadsForTab(2, 'https://two.test').map(l => l.id)).toEqual([second]);
    expect(store.getLeadsForTab(1, 'https://two.test')).toEqual([]);
    generation++;
    expect(store.getLeadsForTab(1, 'https://one.test')).toEqual([]);
    expect(store.addLead(resource, 1, 1)).toBeUndefined();
  });

  it('does not restore ambiguous legacy associations and reports quota failures locally', async () => {
    const remove = vi.fn(() => Promise.resolve());
    vi.stubGlobal('chrome', { storage: { session: {
      get: () => Promise.resolve({ aculyx_session_leads_v2: { leads: [makeLead({})] } }),
      set: () => Promise.reject(new Error('quota')), remove,
    } } });
    vi.useFakeTimers();
    try {
      const store = new LeadStore();
      await store.init();
      const row = makeLead({});
      expect(store.getAllLeads()).toEqual([]);
      expect(store.retention(row.origin).notice).toContain('Older session');
      expect(remove).toHaveBeenCalledWith(['aculyx_session_leads_v2']);
      store.addLead(row, 9);
      await vi.advanceTimersByTimeAsync(160);
      expect(store.retention(row.origin).notice).toContain('memory only');
      expect(store.getLeadsForTab(9, row.origin)).toHaveLength(1);
      expect(remove).toHaveBeenCalledWith(['aculyx_session_leads_v3']);
    } finally {
      vi.useRealTimers();
      vi.unstubAllGlobals();
    }
  });

  it('repairs malformed session rows without retaining conflicting identities or touching local data', async () => {
    const safe = makeLead({ id: 'keep' });
    const other = makeLead({ id: 'collision' });
    const rows = [null, { source: safe.origin, lead: safe }, { source: safe.origin, lead: other },
      { source: safe.origin, lead: other }, { source: 'PRIVATE-CANARY', lead: makeLead({ id: 'bad' }) },
      { source: safe.origin, lead: makeLead({ id: 'bad-tab' }), membership: { tabId: -1, generation: 0 } }];
    const local = { set: vi.fn(), remove: vi.fn(), clear: vi.fn() };
    const set = vi.fn(() => Promise.resolve());
    const remove = vi.fn(() => Promise.resolve());
    const get = () => Promise.resolve({ aculyx_session_leads_v3: { version: 3, rows } });
    vi.stubGlobal('chrome', { storage: { local, session: { get, set, remove } } });
    try {
      const store = new LeadStore();
      await store.init();
      await store.flushSession();
      expect(store.retention(safe.origin).issue).toBe('session_invalid_rows');
      expect(store.getAllLeads().map(item => item.id)).toEqual(['keep']);
      expect(set).toHaveBeenCalledOnce();
      expect(JSON.stringify(set.mock.calls)).not.toMatch(/PRIVATE-CANARY|collision|bad-tab/);
      expect(remove).not.toHaveBeenCalled();
      for (const operation of Object.values(local)) expect(operation).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('distinguishes incompatible cache and unsuccessful cleanup without exposing raw errors', async () => {
    const get = () => Promise.resolve({ aculyx_session_leads_v3: { version: 0 } });
    const remove = vi.fn(() => Promise.resolve());
    vi.stubGlobal('chrome', { storage: { session: { get, remove } } });
    try {
      for (const failed of [false, true]) {
        if (failed) remove.mockRejectedValueOnce(new Error('PRIVATE-CANARY'));
        const store = new LeadStore();
        await store.init();
        await store.flushSession();
        expect(store.retention('').issue).toBe(failed ? 'session_cleanup' : 'session_schema');
        expect(store.retention('').notice).not.toContain('PRIVATE-CANARY');
        expect(remove).toHaveBeenLastCalledWith(['aculyx_session_leads_v3']);
      }
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('keeps a transient storage read error from deleting saved session data', async () => {
    const remove = vi.fn(() => Promise.resolve());
    const set = vi.fn(() => Promise.resolve());
    vi.stubGlobal('chrome', { storage: { session: {
      get: () => Promise.reject(new Error('unavailable')), remove, set,
    } } });
    try {
      const store = new LeadStore();
      await store.init();
      expect(store.getAllLeads()).toEqual([]);
      store.addLead(makeLead({}), 3);
      await store.flushSession();
      expect(store.retention('').issue).toBe('session_read');
      expect(remove).not.toHaveBeenCalled();
      expect(set).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('holds an early flush until the initial read settles and never writes over an unread cache', async () => {
    let fail!: (reason: Error) => void;
    const pending = new Promise<never>((_, reject) => { fail = reject; });
    const set = vi.fn(() => Promise.resolve());
    const remove = vi.fn(() => Promise.resolve());
    vi.stubGlobal('chrome', { storage: { session: { get: () => pending, set, remove } } });
    vi.useFakeTimers();
    try {
      const store = new LeadStore();
      store.addLead(makeLead({}), 3);
      await vi.advanceTimersByTimeAsync(200);
      const flushed = store.flushSession();
      await Promise.resolve();
      expect(set).not.toHaveBeenCalled();
      fail(new Error('read failed'));
      await flushed;
      expect(store.retention('').issue).toBe('session_read');
      expect(set).not.toHaveBeenCalled();
      expect(remove).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
      vi.unstubAllGlobals();
    }
  });

  it.each([false, true])('honors deletions during a delayed read (all sites = %s)', async all => {
    const old = makeLead({ id: 'old' });
    const other = makeLead({ id: 'unrelated', origin: 'https://other.test' });
    const get = () => Promise.resolve({ aculyx_session_leads_v3: {
      version: 3, rows: [old, other].map(lead => ({ source: lead.origin, lead })),
    } });
    const set = vi.fn(() => Promise.resolve());
    const remove = vi.fn(() => Promise.resolve());
    vi.stubGlobal('chrome', { storage: { session: { get, set, remove } } });
    try {
      const store = new LeadStore();
      if (all) store.clearAll();
      else store.clearForOrigin(old.origin);
      await store.flushSession();
      await store.init();
      expect(store.getAllLeads().map(row => row.id)).toEqual(all ? [] : ['unrelated']);
      if (all) {
        expect(set).not.toHaveBeenCalled();
        expect(remove).toHaveBeenCalledOnce();
      } else {
        expect(remove).not.toHaveBeenCalled();
        expect(JSON.stringify(set.mock.calls)).toContain('unrelated');
        expect(JSON.stringify(set.mock.calls)).not.toContain('"old"');
      }
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('clears a write warning only after a later save succeeds', async () => {
    const set = vi.fn(() => Promise.resolve()).mockRejectedValueOnce(new Error('quota'));
    const remove = vi.fn(() => Promise.resolve());
    vi.stubGlobal('chrome', { storage: { session: { get: () => Promise.resolve({}), set, remove } } });
    try {
      const store = new LeadStore();
      await store.init();
      store.addLead(makeLead({}), 1);
      await store.flushSession();
      expect(store.retention('').issue).toBe('session_write');
      store.clearTabAssociations(1);
      expect(store.retention('').issue).toBe('session_write');
      await store.flushSession();
      expect(store.retention('').notice).toBe('');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('serializes reset behind a save already in progress', async () => {
    const memory = new Map<string, unknown>();
    let finishSave = () => {};
    const pending = new Promise<void>(resolve => { finishSave = resolve; });
    const set = vi.fn(async (data: Record<string, unknown>) => {
      await pending;
      for (const [key, value] of Object.entries(data)) memory.set(key, value);
    });
    vi.stubGlobal('chrome', { storage: { session: {
      get: () => Promise.resolve({}), set,
      remove: (keys: string[]) => {
        for (const key of keys) memory.delete(key);
        return Promise.resolve();
      },
    } } });
    vi.useFakeTimers();
    try {
      const store = new LeadStore();
      await store.init();
      store.addLead(makeLead({}), 1);
      await vi.advanceTimersByTimeAsync(160);
      expect(set).toHaveBeenCalledOnce();
      store.clearAll();
      finishSave();
      await vi.advanceTimersByTimeAsync(1);
      expect(memory.size).toBe(0);
    } finally {
      vi.useRealTimers();
      vi.unstubAllGlobals();
    }
  });

  it('summarizes detached records only and never exposes paths, evidence, or row IDs', async () => {
    const store = new LeadStore();
    const row = makeLead({ id: 'private-row-id', timestamp: 500, pinned: true, title: 'private summary fixture' });
    const other = makeLead({ id: 'another', origin: 'https://other.test' });
    store.addLead(row, 5);
    store.addLead({ ...row, timestamp: 700 }, 5);
    store.addLead({ ...row, timestamp: 100 }, 5);
    store.addLead({ ...row, sourceSensor: 'S1', id: 'second', pinned: false }, 5);
    store.addLead({ ...row, id: 'live' }, 6);
    store.addLead(other, 7);
    store.clearTabAssociations(7);
    expect(store.sessionHistory(row.origin).count).toBe(0);
    store.clearTabAssociations(5);
    const result = store.sessionHistory(row.origin);
    expect(result).toMatchObject({ count: 2, pinned: 1, firstSeen: 100, lastSeen: 700, observations: { S2: 3, S1: 1 } });
    for (const value of [row.id, row.title, row.url, row.evidence.location, row.evidence.preview]) {
      expect(JSON.stringify(result)).not.toContain(value);
    }
    expect(await store.clearSessionHistory(other.origin, result.revision)).toBe(false);
    expect(await store.clearSessionHistory(row.origin, result.revision)).toBe(true);
    expect(await store.clearSessionHistory(row.origin, result.revision)).toBe(false);
    expect(store.getLeadsForTab(6, row.origin).map(lead => lead.id)).toEqual(['live']);
    expect(store.sessionHistory(other.origin).count).toBe(1);
    expect(store.sessionHistory(row.origin).count).toBe(0);
    expect(store.getLead(row.id)).toBeUndefined();
  });

  it('rejects an expired confirmation or an altered set of earlier pages', async () => {
    vi.useFakeTimers();
    try {
      const store = new LeadStore();
      const row = makeLead({});
      store.addLead(row, 10);
      store.clearTabAssociations(10);
      const expired = store.sessionHistory(row.origin);
      vi.advanceTimersByTime(61_000);
      expect(await store.clearSessionHistory(row.origin, expired.revision)).toBe(false);
      const current = store.sessionHistory(row.origin);
      store.addLead(row, 11);
      store.clearTabAssociations(11);
      expect(await store.clearSessionHistory(row.origin, current.revision)).toBe(false);
      expect(store.sessionHistory(row.origin).count).toBe(2);
    } finally { vi.useRealTimers(); }
  });

  it('preserves bounded counts after restart and never persists a removal confirmation', async () => {
    const row = makeLead({ id: 'observed', timestamp: 800 });
    let saved: Record<string, unknown> = { aculyx_session_leads_v3: {
      version: 3, rows: [{ source: row.origin, lead: row, stats: { firstSeen: 50, count: 90000 } }],
      evictions: [[row.origin, 10, 3], ['https://other.test', 10, 2]],
    } };
    vi.stubGlobal('chrome', { storage: { session: {
      get: () => Promise.resolve(saved),
      set: (payload: Record<string, unknown>) => { saved = structuredClone(payload); return Promise.resolve(); },
      remove: () => Promise.resolve(),
    } } });
    try {
      const store = new LeadStore();
      await store.init();
      const result = store.sessionHistory(row.origin);
      expect(result).toMatchObject({ capped: true, observations: { S2: 65535 }, evicted: 10, evictedPinned: 3 });
      expect(store.retention('https://other.test').total).toBe(0);
      store.addLead(makeLead({ id: 'live', timestamp: 1000 }), 12);
      await store.flushSession();
      expect(JSON.stringify(saved)).not.toContain(result.revision);
      const restored = new LeadStore();
      await restored.init();
      expect(await restored.clearSessionHistory(row.origin, result.revision)).toBe(false);
      expect(restored.sessionHistory(row.origin)).toMatchObject({ count: 1, firstSeen: 50, lastSeen: 800, evicted: 10, evictedPinned: 3 });
    } finally { vi.unstubAllGlobals(); }
  });

  it('handles tab closure/ID reuse and session persistence across worker restarts', async () => {
    const storeMap = new Map<string, unknown>();
    vi.stubGlobal('chrome', {
      storage: {
        session: {
          get: vi.fn((keys: string[]) => {
            const out: Record<string, unknown> = {};
            for (const k of keys) out[k] = storeMap.get(k);
            return Promise.resolve(out);
          }),
          set: vi.fn((obj: Record<string, unknown>) => {
            for (const [k, v] of Object.entries(obj)) storeMap.set(k, v);
            return Promise.resolve();
          }),
          remove: vi.fn((keys: string[]) => {
            for (const k of keys) storeMap.delete(k);
            return Promise.resolve();
          }),
        },
      },
    });

    try {
      const store1 = new LeadStore();
      await store1.init();

      const tabId = 55;
      store1.addLead(
        makeLead({
          id: 'LD-TAB-OLD',
          origin: 'https://old.example',
          url: 'https://old.example/',
          evidence: {
            preview: maskSecret('old_tok'),
            location: maskLocation('https://old.example/app.js'),
          },
        }),
        tabId,
        1,
      );

      // Tab closes -> clearTabAssociations removes tab link
      store1.clearTabAssociations(tabId);

      // Reused tabId opens new site with gen 2 lead
      store1.addLead(
        makeLead({
          id: 'LD-TAB-NEW',
          origin: 'https://new.example',
          url: 'https://new.example/',
          evidence: {
            preview: maskSecret('new_tok'),
            location: maskLocation('https://new.example/app.js'),
          },
        }),
        tabId,
        2,
      );

      // Flush debounced session save
      await new Promise((r) => setTimeout(r, 200));

      // Simulate service worker restart into fresh LeadStore instance
      const store2 = new LeadStore();
      await store2.init();

      const restoredNew = store2.getLeadsForTab(tabId, 'https://new.example').map((l) => l.id);
      expect(restoredNew).toContain('LD-TAB-NEW');
      expect(restoredNew).not.toContain('LD-TAB-OLD');
      expect(store2.getLeadsForOrigin('https://old.example').map((l) => l.id)).toContain('LD-TAB-OLD');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('Plan A matrix: enforces tab/generation/origin context in updateLeadTriage and setVerdict and preserves reviewer decisions across unambiguous merges', () => {
    const store = new LeadStore();
    store.setTabGenerationResolver((tabId) => (tabId === 10 ? 2 : 1));
    store.setSourceResolver((tabId) => (tabId === 10 ? 'https://alpha.example' : 'https://beta.example'));

    const maskedPreview = maskSecret('unique_secret_token_alpha');
    const loc = maskLocation('https://cdn.example/app.js');
    const verdict = {
      status: 'confirmed' as const,
      evidenceStatus: 'reproduced' as const,
      scopeStatus: 'in-scope' as const,
      securityAssessment: 'confirmed' as const,
      method: 'passive' as const,
      summary: 'Checked by analyst',
      checks: [],
      missing: [],
      verifiedAt: 2000,
    };
    const leadA = makeLead({
      id: 'LD-A',
      origin: 'https://cdn.example',
      url: 'https://cdn.example/app.js',
      evidence: { preview: maskedPreview, location: loc },
      timestamp: 1000,
    });
    const leadB = makeLead({
      id: 'LD-B',
      origin: 'https://cdn.example',
      url: 'https://cdn.example/app.js',
      evidence: { preview: maskedPreview, location: loc },
      timestamp: 1100,
    });

    const idA = store.addLead(leadA, 10, 2);
    const idB = store.addLead(leadB, 20, 1);
    if (idA === undefined || idB === undefined) throw new Error('Expected added leads');
    expect(idA).not.toBe(idB);

    // Context mismatch in updateLeadTriage / setVerdict is rejected
    expect(store.updateLeadTriage(idA, 'triaged', true, undefined, { tabId: 20, generation: 1 })).toBe(false);
    expect(store.updateLeadTriage(idA, 'triaged', true, undefined, { tabId: 10, generation: 1 })).toBe(false);
    expect(store.updateLeadTriage(idA, 'triaged', true, undefined, { origin: 'https://beta.example' })).toBe(false);

    // Matching context succeeds
    expect(store.updateLeadTriage(idA, 'triaged', true, undefined, { tabId: 10, generation: 2, origin: 'https://cdn.example' })).toBe(true);
    expect(store.setVerdict(idA, verdict, { tabId: 10, generation: 2 })).toBe(true);
    expect(store.setVerdict(idA, { ...verdict, status: 'false_positive', verifiedAt: 2100 }, { tabId: 20, generation: 1 })).toBe(false);

    // Re-observing unambiguous same lead preserves reviewer triage, pin, and verdict
    const mergedId = store.addLead(
      makeLead({
        origin: 'https://cdn.example',
        url: 'https://cdn.example/app.js',
        evidence: { preview: maskedPreview, location: loc, context: 'const flag = true' },
        timestamp: 2500,
      }),
      10,
      2,
    );
    expect(mergedId).toBe(idA);
    const updatedA = store.getLead(idA);
    expect(updatedA?.triageState).toBe('triaged');
    expect(updatedA?.pinned).toBe(true);
    expect(updatedA?.verdict?.status).toBe('confirmed');
    expect(updatedA?.evidence.context).toBe('const flag = true');

    // Tab 20 remains untouched by Tab 10 actions
    const untouchedB = store.getLead(idB);
    expect(untouchedB?.triageState).toBeUndefined();
    expect(untouchedB?.pinned).toBeUndefined();
    expect(untouchedB?.verdict).toBeUndefined();
  });

  it('Plan A matrix: quota failures do not resurrect deleted records and back/forward generations stay isolated', async () => {
    const mockStorage: Record<string, unknown> = {};
    const fakeSession = {
      get: vi.fn((keys: string[]) => Promise.resolve(Object.fromEntries(keys.map((k) => [k, mockStorage[k]])))),
      set: vi.fn(() => Promise.reject(new Error('QUOTA_BYTES quota exceeded'))),
      remove: vi.fn((keys: string[]) => {
        for (const k of keys) delete mockStorage[k];
        return Promise.resolve();
      }),
    };
    vi.stubGlobal('chrome', { storage: { session: fakeSession } });

    try {
      const store = new LeadStore();
      await store.init();
      const firstId = store.addLead(
        makeLead({ origin: 'https://spa.example', url: 'https://spa.example/a', evidence: { preview: maskSecret('v1_literal_preview'), location: maskLocation('app.js:1') } }),
        5,
        1,
      );
      expect(firstId).toBeDefined();
      await new Promise((r) => setTimeout(r, 200));
      expect(store.retention('https://spa.example').notice).toContain('memory only');
      expect(fakeSession.remove).toHaveBeenCalled();

      // Forward/back generation increments detach gen 1 while preserving origin history
      store.clearTabAssociations(5, 2);
      expect(store.getLeadsForTab(5, 'https://spa.example')).toHaveLength(0);
      expect(store.sessionHistory('https://spa.example').count).toBe(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
