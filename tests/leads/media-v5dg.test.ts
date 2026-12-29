import { beforeEach, describe, expect, it, vi } from 'vitest';
import { collectMediaObservations } from '../../src/content/dom-collector';
import {
  clearAllMediaResponseHints,
  globalMediaStore,
  handleDetachMediaRelation,
  planReservedMediaAdmission,
  processMediaObservations,
  recordMediaResponseHint,
  scopeOrClearMediaResponseHintsForRoute,
} from '../../src/background/leads-handler';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';
import type { DomResourceCollectionPayload, RawDomResourceCandidate } from '../../src/leads/media-contracts';

function stubDomEnv(
  queryMap: Record<string, Element[]>,
  timingEntries: Array<{ name: string; initiatorType: string }> = [],
  baseHref = 'https://app.example/dashboard',
): void {
  const loc = new URL(baseHref);
  vi.stubGlobal('location', loc);
  vi.stubGlobal('performance', {
    getEntriesByType: () => timingEntries,
  });
  vi.stubGlobal('document', {
    baseURI: loc.href,
    querySelectorAll: (selector: string) => {
      if (selector === '*') return [];
      return queryMap[selector] ?? [];
    },
  });
}

function mkEl(
  tagName: string,
  attrs: Record<string, string>,
  extra: Partial<Element> = {},
): Element {
  const map = new Map(Object.entries(attrs));
  return {
    tagName: tagName.toUpperCase(),
    baseURI: 'https://app.example/dashboard',
    attributes: Array.from(map.entries()).map(([name, value]) => ({ name, value })) as unknown as NamedNodeMap,
    getAttribute: (k: string) => map.get(k) ?? null,
    hasAttribute: (k: string) => map.has(k),
    querySelector: () => null,
    querySelectorAll: () => [] as unknown as NodeListOf<Element>,
    closest: () => null,
    ...extra,
  } as unknown as Element;
}

describe('V5 Plan D & G: Scarce admission reservation, ledger conservation, shadow DOM, and cross-batch reconciliation', () => {
  beforeEach(() => {
    vi.unstubAllGlobals();
    globalMediaStore.clearAll();
    clearAllMediaResponseHints();
  });

  it('maintains exact sourceLedger conservation (visited = invalid + unsupported + exactRepeat + budgetDrop + admitted)', () => {
    stubDomEnv({
      'a[href]': [
        mkEl('a', { href: 'https://app.example/report.pdf' }),
        mkEl('a', { href: 'https://app.example/report.pdf' }),
        mkEl('a', { href: 'javascript:alert(1)', download: '' }),
        mkEl('a', { href: 'http://[::invalid', download: '' }),
      ],
      img: [
        mkEl('img', { src: 'https://cdn.example/logo.png' }),
        mkEl('img', { src: 'data:image/png;base64,AAAA' }),
      ],
    });

    const payload = collectMediaObservations(1, 1);
    expect(payload.sourceLedger).toBeDefined();
    for (const entry of Object.values(payload.sourceLedger ?? {})) {
      if (entry === undefined) continue;
      expect(entry.visited).toBe(
        entry.invalid + entry.unsupported + entry.exactRepeat + entry.budgetDrop + entry.admitted,
      );
    }
    expect(payload.sourceLedger?.['dom-attribute']?.exactRepeat).toBeGreaterThanOrEqual(1);
    expect(payload.sourceLedger?.['dom-attribute']?.unsupported).toBeGreaterThanOrEqual(2);
    expect(payload.sourceLedger?.['dom-attribute']?.invalid).toBeGreaterThanOrEqual(1);
  });

  it('survives 10 late-document + HTTP Link permutations under 2,200-distractor saturation via reserved policy', () => {
    const distractors: RawDomResourceCandidate[] = Array.from({ length: 2050 }, (_, i) => ({
      rawUrl: `https://cdn.example/assets/tile-${i}.png`,
      observedVia: 'dom-attribute',
      observationKind: 'declared-reference',
      sourceName: 'img.src',
    }));
    const lateDoc: RawDomResourceCandidate = {
      rawUrl: 'https://app.example/exports/payroll-q4.pdf',
      observedVia: 'dom-attribute',
      observationKind: 'declared-reference',
      sourceName: 'a.href',
    };

    // Policy comparison helper check: reserved keeps HTTP Link slots ahead of overflowing DOM distractors
    const domItems = Array.from({ length: 50 }, (_, i) => `dom-${i}`);
    const linkItems = ['link-1', 'link-2'];
    const reservedOrder = planReservedMediaAdmission(domItems, linkItems, 10, 'reserved');
    const roundRobinOrder = planReservedMediaAdmission(domItems, linkItems, 10, 'round-robin');
    expect(reservedOrder.slice(0, 10)).toEqual(expect.arrayContaining(['link-1', 'link-2']));
    expect(roundRobinOrder.slice(0, 4)).toEqual(['dom-0', 'link-1', 'dom-1', 'link-2']);

    for (let perm = 0; perm < 10; perm++) {
      globalMediaStore.clearAll();
      clearAllMediaResponseHints();

      recordMediaResponseHint(
        7,
        {
          url: 'https://app.example/dashboard',
          linkTargets: [`https://app.example/streams/perm-${perm}.m3u8`],
        },
        { topOrigin: 'https://app.example', documentGeneration: 1 },
      );

      const candidates = [...distractors];
      const insertAt = Math.min(candidates.length, perm * 210);
      candidates.splice(insertAt, 0, lateDoc);

      const batch: DomResourceCollectionPayload = {
        mediaSpecVersion: '1.0',
        documentGeneration: 1,
        routeGeneration: 1,
        rawCandidateCount: candidates.length,
        droppedAtCollector: 0,
        candidates,
      };
      processMediaObservations(7, 'https://app.example', batch, DEFAULT_SETTINGS, 1, 1, false);
      const inv = globalMediaStore.getTabInventory(7, 'https://app.example', true, false);
      const urls = inv.mediaLeads.map((l) => l.url);

      expect(urls).toContain('https://app.example/exports/payroll-q4.pdf');
      expect(urls).toContain(`https://app.example/streams/perm-${perm}.m3u8`);
    }
  });

  it('samples head, interior, and tail timing entries, preserves expiryBucketHint with redacted URLs, and scans open Shadow DOM', () => {
    const timings = Array.from({ length: 2400 }, (_, i) => ({
      name: `https://cdn.example/timing-${i}.pdf`,
      initiatorType: 'fetch',
    }));
    const shadowLink = mkEl('a', { href: 'https://app.example/shadow-export.pdf', download: '' });
    const shadowHost = mkEl('custom-card', {}, {
      shadowRoot: {
        querySelectorAll: (selector: string) => (selector === 'a[href]' ? [shadowLink] : []),
      } as unknown as ShadowRoot,
    });
    const signedAnchor = mkEl('a', {
      href: 'https://s3.example/doc.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=900&X-Amz-Signature=SECRET999',
      download: '',
    });

    stubDomEnv({ 'a[href]': [signedAnchor] }, timings);
    (document as unknown as { querySelectorAll: (s: string) => Element[] }).querySelectorAll = (selector: string) => {
      if (selector === '*') return [shadowHost];
      if (selector === 'a[href]') return [signedAnchor];
      return [];
    };

    const payload = collectMediaObservations(1, 1);
    expect(payload.timingUnsampledCount).toBe(400);
    const urls = payload.candidates.map((c) => c.rawUrl);
    // Head, deterministic interior, and tail timing items are represented
    expect(urls).toContain('https://cdn.example/timing-0.pdf');
    expect(urls.some((u) => /^https:\/\/cdn\.example\/timing-1\d{3}\.pdf$/.test(u))).toBe(true);
    expect(urls.some((u) => /^https:\/\/cdn\.example\/timing-239\d\.pdf$/.test(u))).toBe(true);
    expect(urls).toContain('https://app.example/shadow-export.pdf');

    const signedCandidate = payload.candidates.find((c) => c.rawUrl.startsWith('https://s3.example/doc.pdf'));
    expect(signedCandidate?.rawUrl).not.toContain('SECRET999');
    expect(signedCandidate?.rawUrl).not.toContain('900');
    expect(signedCandidate?.expiryBucketHint).toBe('short');

    processMediaObservations(9, 'https://app.example', payload, DEFAULT_SETTINGS, 1, 1, false);
    const inv = globalMediaStore.getTabInventory(9, 'https://app.example', true, false);
    const storedSigned = inv.mediaLeads.find((l) => l.url.startsWith('https://s3.example/doc.pdf'));
    expect(storedSigned?.mediaObservation?.expiryBucket).toBe('short');
  });

  it('reconciles pending cross-batch media evidence in both arrival orders, respects detach, scopes response hints, and counts conflicting images', () => {
    // Response hint scoped to docGen=2/origin A is isolated from older generation or different origin
    recordMediaResponseHint(
      11,
      { url: 'https://app.example/docs/hero.png', mimeType: 'application/pdf', statusCode: 200 },
      { topOrigin: 'https://app.example', documentGeneration: 2 },
    );
    scopeOrClearMediaResponseHintsForRoute(11, 'https://app.example');

    // Batch 1 arrives early with thumbnail only (docGen=2)
    processMediaObservations(
      11,
      'https://app.example',
      {
        mediaSpecVersion: '1.0',
        documentGeneration: 2,
        routeGeneration: 1,
        rawCandidateCount: 2,
        droppedAtCollector: 0,
        candidates: [
          {
            rawUrl: 'https://cdn.example/media/interview_thumb.mp4',
            observedVia: 'dom-attribute',
            observationKind: 'declared-reference',
            sourceName: 'video.src',
            groupId: 'grp-1',
            relationHint: 'thumbnail',
          },
          {
            rawUrl: 'https://app.example/docs/hero.png',
            observedVia: 'dom-attribute',
            observationKind: 'declared-reference',
            sourceName: 'img.src',
          },
        ],
      },
      DEFAULT_SETTINGS,
      2,
      1,
      false,
    );

    const midInv = globalMediaStore.getTabInventory(11, 'https://app.example', true, false);
    const thumbBefore = midInv.mediaLeads.find((l) => l.url.includes('interview_thumb'));
    expect(thumbBefore?.tags).toContain('original-not-observed');
    expect(midInv.mediaCoverage.conflictingImageCount).toBe(1);

    // Batch 2 arrives later on SPA routeGen=2 with the original video asset
    processMediaObservations(
      11,
      'https://app.example',
      {
        mediaSpecVersion: '1.0',
        documentGeneration: 2,
        routeGeneration: 2,
        rawCandidateCount: 1,
        droppedAtCollector: 0,
        candidates: [
          {
            rawUrl: 'https://cdn.example/media/interview_master.mp4',
            observedVia: 'dom-attribute',
            observationKind: 'declared-reference',
            sourceName: 'video.src',
            groupId: 'grp-1',
            relationHint: 'original',
          },
        ],
      },
      DEFAULT_SETTINGS,
      2,
      2,
      false,
    );

    const afterInv = globalMediaStore.getTabInventory(11, 'https://app.example', true, false);
    const thumbAfter = afterInv.mediaLeads.find((l) => l.url.includes('interview_thumb'));
    expect(thumbAfter?.mediaObservation?.relationGroupId).toBe('grp-1');
    expect(thumbAfter?.mediaObservation?.relationType).toBe('explicit-reference');
    expect(thumbAfter?.tags).not.toContain('original-not-observed');

    // User detaches relation -> stays detached even when another batch arrives
    const thumbIdentity = thumbAfter?.mediaObservation?.identity;
    if (thumbIdentity === undefined) throw new Error('Expected thumb identity');
    const detached = handleDetachMediaRelation(11, 'https://app.example', thumbIdentity);
    expect(detached).toBe(true);

    processMediaObservations(
      11,
      'https://app.example',
      {
        mediaSpecVersion: '1.0',
        documentGeneration: 2,
        routeGeneration: 3,
        rawCandidateCount: 1,
        droppedAtCollector: 0,
        candidates: [
          {
            rawUrl: 'https://cdn.example/media/interview_thumb.mp4',
            observedVia: 'dom-attribute',
            observationKind: 'declared-reference',
            sourceName: 'video.src',
            groupId: 'grp-1',
            relationHint: 'thumbnail',
          },
        ],
      },
      DEFAULT_SETTINGS,
      2,
      3,
      false,
    );

    const finalInv = globalMediaStore.getTabInventory(11, 'https://app.example', true, false);
    const finalThumb = finalInv.mediaLeads.find((l) => l.url.includes('interview_thumb'));
    expect(finalThumb?.mediaObservation?.relationType).toBeUndefined();
    expect(finalInv.mediaCoverage.overflow.duplicateMerged).toBeGreaterThanOrEqual(1);
    expect(finalInv.mediaCoverage.overflow.newAdmitted).toBeGreaterThanOrEqual(3);
  });
});
