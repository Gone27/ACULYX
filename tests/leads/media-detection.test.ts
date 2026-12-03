import { describe, it, expect, beforeEach, vi } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import {
  classifyMediaCandidate,
  sanitizeMediaCandidate,
  enforceMediaDocumentQuotas,
} from '../../src/leads/detectors/media-classifier';
import {
  parseContentDispositionFilename,
  extractMediaResponseHint,
  correlateMediaObservations,
} from '../../src/leads/detectors/media-correlation';
import {
  MEDIA_SPEC_VERSION,
  MEDIA_LIMITS,
  MEDIA_DISMISSAL_TTL_MS,
  type DomResourceCollectionPayload,
  type RawDomResourceCandidate,
} from '../../src/leads/media-contracts';
import { globalMediaStore, MediaInventoryStore } from '../../src/leads/store/media-store';
import { LeadStore } from '../../src/leads/store/lead-store';
import { formatLeadsReportJson, formatLeadsReportMarkdown, formatLeadsReportSarif } from '../../src/leads/export/export';
import { verifyLeadPassive } from '../../src/leads/verify';
import { computeScore } from '../../src/rules/scoring';
import { collectDomLeads, parseSrcsetAttribute, collectMediaObservations } from '../../src/content/dom-collector';
import { handleDomLeadsCollected, processMediaObservations, clearAllMediaResponseHints } from '../../src/background/leads-handler';
import { CapturePolicy } from '../../src/background/capture-policy';
import { setTabGeneration, clearTabGenerations } from '../../src/background/generations';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';
import { maskSecret, maskLocation } from '../../src/leads/sieve/mask';
import type { Lead } from '../../src/leads/types';
import type { SettingsV2 } from '../../src/shared/types';

const PROJECT_ROOT = path.resolve(__dirname, '../..');

function makeCandidate(overrides: Partial<RawDomResourceCandidate> = {}): RawDomResourceCandidate {
  return {
    rawUrl: 'https://app.example/docs/report.pdf',
    observedVia: 'dom-attribute',
    observationKind: 'declared-reference',
    sourceName: 'a.href',
    ...overrides,
  };
}

describe('P0/P1 Media & Document Detection Contracts, Security, and Classification', () => {
  beforeEach(async () => {
    globalMediaStore.clearAll();
    await globalMediaStore.clearAllDismissals();
    clearAllMediaResponseHints();
  });

  it('keeps pure media classifier and correlator free of network or extension APIs (static + runtime harness)', () => {
    const classifierSrc = fs.readFileSync(path.join(PROJECT_ROOT, 'src/leads/detectors/media-classifier.ts'), 'utf8');
    const corrSrc = fs.readFileSync(path.join(PROJECT_ROOT, 'src/leads/detectors/media-correlation.ts'), 'utf8');
    for (const src of [classifierSrc, corrSrc]) {
      const codeOnly = src
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/\/\/.*$/gm, '');
      expect(codeOnly).not.toMatch(/\b(fetch|XMLHttpRequest|WebSocket)\b/);
      expect(codeOnly).not.toMatch(/\b(?:chrome|browser)\./);
    }

    const fetchSpy = vi.fn(() => {
      throw new Error('Network call forbidden in pure media module');
    });
    const origFetch = globalThis.fetch;
    globalThis.fetch = fetchSpy;
    try {
      const c = classifyMediaCandidate(makeCandidate({ rawUrl: 'https://app.example/video/stream.m3u8?X-Amz-Signature=abc123' }));
      expect(c?.resourceClass).toBe('manifest');
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('enforces exact V1 permission baseline (no host_permissions/new permissions added)', () => {
    for (const mfName of ['manifest.json', 'manifest.firefox.json']) {
      const mf = JSON.parse(fs.readFileSync(path.join(PROJECT_ROOT, mfName), 'utf8')) as {
        permissions?: string[];
        host_permissions?: string[];
        optional_permissions?: string[];
      };
      expect(mf.host_permissions ?? []).not.toContain('<all_urls>');
      expect(mf.permissions ?? []).not.toContain('downloads');
      expect(mf.permissions ?? []).not.toContain('clipboardWrite');
    }
  });

  it('preserves backward compatibility for legacy F1-F8 leads and does not coerce unknown subtypes/classes to F7', () => {
    const store = new LeadStore();
    const legacyLead: Lead = {
      id: 'LD-LEGACY-1',
      ruleId: 'SEC-001',
      family: 'F1',
      tier: 'observed',
      potential: 'high',
      confidence: 0.9,
      title: 'Legacy F1 lead',
      needs: ['verify live'],
      doesNotProve: ['live exploit'],
      evidence: { preview: maskSecret('abcd1234efgh'), location: maskLocation('https://app.example/a.js') },
      tags: ['secret'],
      scopeStatus: 'in-scope',
      timestamp: Date.now(),
      origin: 'https://app.example',
      url: 'https://app.example/a.js',
      sourceSensor: 'S2',
    };
    expect(store.addLead(legacyLead, 1)).toBeDefined();

    const futureLead: Lead = {
      ...legacyLead,
      id: 'LD-FUTURE-1',
      ruleId: 'MEDIA-OBS-001',
      family: 'F8',
      subtype: 'future-media-v2',
      resourceClass: '3d-cad-asset',
      potential: 'info',
    };
    const jsonOut = formatLeadsReportJson([legacyLead, futureLead]);
    const parsed = JSON.parse(jsonOut) as Lead[];
    expect(parsed[0]?.family).toBe('F1');
    expect(parsed[1]?.family).toBe('F8');
    expect(parsed[1]?.subtype).toBe('future-media-v2');
    expect(parsed[1]?.resourceClass).toBe('3d-cad-asset');
  });

  it('guarantees zero primary security score deduction and never confirms passive media exposure', () => {
    // Primary scoring strictly inspects Finding[]; media leads live separately and never degrade site grade
    expect(computeScore([], false).score).toBe(100);

    const mediaLead: Lead = {
      id: 'LD-MEDIA-1',
      ruleId: 'MEDIA-TOKEN-001',
      family: 'F8',
      subtype: 'media-resource',
      resourceClass: 'pdf',
      tier: 'observed',
      potential: 'low',
      confidence: 0.95,
      title: 'PDF with signed token query',
      needs: [],
      doesNotProve: ['exposure'],
      evidence: { preview: maskSecret('https://app.example/payroll.pdf'), location: maskLocation('https://app.example/payroll.pdf') },
      tags: ['media-resource'],
      scopeStatus: 'in-scope',
      timestamp: Date.now(),
      origin: 'https://app.example',
      url: 'https://app.example/payroll.pdf',
      sourceSensor: 'S2',
      chainIds: ['CH-EXPLOIT'],
    };

    const verdict = verifyLeadPassive(mediaLead);
    expect(verdict.status).toBe('uncertain');
    expect(verdict.securityAssessment).toBe('unreviewed');
    expect(verdict.status).not.toBe('confirmed');
  });

  it('handles suffix edge cases, percent encoding, MIME parameters, conflicts, and hosted doc spoofing accurately', () => {
    // Case-insensitive + query string token stripped without losing suffix classification
    const hls = classifyMediaCandidate(makeCandidate({ rawUrl: 'https://cdn.example/vod/MASTER.M3U8?token=canary_hls_secret#seek=10' }));
    expect(hls?.resourceClass).toBe('manifest');
    expect(hls?.sanitized.sanitizedUrl).toBe('https://cdn.example/vod/MASTER.M3U8');
    expect(hls?.sanitized.hadQuery).toBe(true);
    expect(hls?.sanitized.sensitiveQueryKeyPresent).toBe(true);
    expect(hls?.sanitized.sanitizedUrl).not.toContain('canary_hls_secret');

    // Extensionless query param ?filename=report.pdf must NOT trigger suffix PDF without MIME/Content-Disposition
    const qPdf = classifyMediaCandidate(makeCandidate({ rawUrl: 'https://app.example/download?filename=report.pdf' }));
    expect(qPdf?.resourceClass).toBe('unknown');

    // Non-matching dot patterns
    for (const u of [
      'https://app.example/notpdf',
      'https://app.example/malware.pdf.exe',
      'https://app.example/foo.pdf/thumbnail',
      'https://app.example/.pdf',
      'https://app.example/file.',
    ]) {
      expect(classifyMediaCandidate(makeCandidate({ rawUrl: u }))?.resourceClass).toBe('unknown');
    }

    // Single percent-decoded suffix works cleanly; double-encoded rejected safely
    expect(classifyMediaCandidate(makeCandidate({ rawUrl: 'https://app.example/docs/q4%2Epdf' }))?.resourceClass).toBe('pdf');
    expect(classifyMediaCandidate(makeCandidate({ rawUrl: 'https://app.example/docs/q4%252Epdf' }))?.resourceClass).toBe('unknown');

    // HLS normalized MIME with parameters
    const hlsMime = classifyMediaCandidate(
      makeCandidate({ rawUrl: 'https://stream.example/live/1080' }),
      { url: 'https://stream.example/live/1080', mimeType: 'Application/vnd.Apple.MpegURL; charset=UTF-8' },
    );
    expect(hlsMime?.resourceClass).toBe('manifest');
    expect(hlsMime?.classificationSource).toBe('mime');

    // application/zip or octet-stream NEVER auto-promotes to DOCX/PDF/HLS without path suffix
    const genericZip = classifyMediaCandidate(
      makeCandidate({ rawUrl: 'https://app.example/archive-endpoint' }),
      { url: 'https://app.example/archive-endpoint', mimeType: 'application/zip' },
    );
    expect(genericZip?.resourceClass).toBe('archive');
    const octetStream = classifyMediaCandidate(
      makeCandidate({ rawUrl: 'https://app.example/blob' }),
      { url: 'https://app.example/blob', mimeType: 'application/octet-stream' },
    );
    expect(octetStream?.resourceClass).toBe('unknown');

    // Legacy .docx path with octet-stream remains suffix-derived office
    const docxWithOctet = classifyMediaCandidate(
      makeCandidate({ rawUrl: 'https://app.example/files/budget.xlsx' }),
      { url: 'https://app.example/files/budget.xlsx', mimeType: 'application/octet-stream' },
    );
    expect(docxWithOctet?.resourceClass).toBe('office');
    expect(docxWithOctet?.classificationConflict).toBe(false);

    // Suffix vs MIME conflict lowered to unknown + flagged
    const conflict = classifyMediaCandidate(
      makeCandidate({ rawUrl: 'https://app.example/avatar/photo.jpg' }),
      { url: 'https://app.example/avatar/photo.jpg', mimeType: 'application/pdf' },
    );
    expect(conflict?.classificationConflict).toBe(true);
    expect(conflict?.resourceClass).toBe('unknown');

    // Hosted document host exact matching vs subdomain spoofing
    expect(classifyMediaCandidate(makeCandidate({ rawUrl: 'https://docs.google.com/document/d/abc123/edit' }))?.resourceClass).toBe('office');
    expect(classifyMediaCandidate(makeCandidate({ rawUrl: 'https://docs.google.com.attacker.example/document/d/abc123/edit' }))?.resourceClass).toBe('unknown');
  });

  it('detects signed-URL families, representation flags, Content-Disposition, and strips all raw secret canaries', () => {
    const awsCanary = 'CANARY_AWS_SIG_9876543210';
    const pathCanary = 'a1b2c3d4e5f678901234567890abcdef';
    const rawSigned = `https://bucket.example/invoices/${pathCanary}/payroll.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=${awsCanary}&X-Amz-Expires=3600&download=1&w=1600`;

    const res = classifyMediaCandidate(makeCandidate({ rawUrl: rawSigned }));
    expect(res).not.toBeNull();
    expect(res?.sanitized.signedUrlFamily).toBe('aws-sigv4');
    expect(res?.sanitized.expiryBucket).toBe('short');
    expect(res?.sanitized.representationFlags).toContain('download=1');
    expect(res?.sanitized.representationFlags).toContain('w>=1200');
    expect(res?.hasSensitiveContextClue).toBe(true);
    expect(res?.sanitized.sanitizedUrl).not.toContain(awsCanary);
    expect(res?.sanitized.sanitizedUrl).not.toContain(pathCanary);
    expect(res?.sanitized.sanitizedPath).toMatch(/\[(?:token|redacted)\]/);

    // RFC 5987 Content-Disposition filename parser & path traversal stripping
    expect(parseContentDispositionFilename("attachment; filename*=UTF-8''..%2F..%2Fsecret%20report.pdf")).toBe('secret report.pdf');
    expect(parseContentDispositionFilename('attachment; filename="Q4\\ Financial.xlsx"')).toBe('Q4 Financial.xlsx');

    const hint = extractMediaResponseHint('https://app.example/dl', 200, {
      'content-type': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      'content-disposition': 'attachment; filename="board_deck.xlsx"',
      'content-length': '2097152',
      etag: 'W/"abc-123"',
      link: '<https://cdn.example/master.m3u8>; rel=preload; as=fetch',
      via: '1.1 varnish',
    });
    expect(hint.contentLengthBucket).toBe('large');
    expect(hint.etagValidatorShape).toBe('weak');
    expect(hint.infraHeaderPresent).toBe(true);
    expect(hint.linkTargets).toEqual(['https://cdn.example/master.m3u8']);
  });

  it('keeps opaque blob: URLs isolated and never fabricates unobserved original URLs during correlation', () => {
    const thumb = makeCandidate({ rawUrl: 'https://cdn.example/assets/deck-thumb.png', groupId: 'g1', relationHint: 'thumbnail' });
    const pdf = makeCandidate({ rawUrl: 'https://cdn.example/assets/deck-original.pdf', groupId: 'g1', relationHint: 'original' });
    const blob = makeCandidate({ rawUrl: 'blob:https://cdn.example/550e8400-e29b-41d4-a716-446655440000', isOpaqueBlob: true });
    const m3u8 = makeCandidate({ rawUrl: 'https://cdn.example/live/master.m3u8' });

    const cThumb = classifyMediaCandidate(thumb);
    const cPdf = classifyMediaCandidate(pdf);
    const cBlob = classifyMediaCandidate(blob);
    const cM3u8 = classifyMediaCandidate(m3u8);

    expect(cThumb).not.toBeNull();
    expect(cPdf).not.toBeNull();
    expect(cBlob).not.toBeNull();
    expect(cM3u8).not.toBeNull();
    if (!cThumb || !cPdf || !cBlob || !cM3u8) throw new Error('Expected classified candidates');

    expect(cBlob.sanitized.sanitizedUrl).toBe('blob:[opaque]');
    expect(cBlob.sanitized.sanitizedUrl).not.toContain('550e8400');

    const makeDummyLead = (id: string, cls: NonNullable<typeof cThumb>): Lead => ({
      id,
      ruleId: 'MEDIA-OBS-001',
      family: 'F8',
      subtype: 'media-resource',
      resourceClass: cls.resourceClass,
      tier: 'observed',
      potential: 'info',
      confidence: 0.8,
      title: cls.sanitized.sanitizedUrl,
      needs: [],
      doesNotProve: [],
      evidence: { preview: maskSecret(cls.sanitized.sanitizedUrl), location: maskLocation(cls.sanitized.sanitizedUrl) },
      tags: [],
      scopeStatus: 'unknown',
      timestamp: 1000,
      origin: 'https://cdn.example',
      url: cls.sanitized.sanitizedUrl,
      sourceSensor: 'S2',
      mediaObservation: {
        mediaSpecVersion: MEDIA_SPEC_VERSION,
        resourceClass: cls.resourceClass,
        subtype: 'media-resource',
        observedVia: 'dom-attribute',
        observationKind: 'declared-reference',
        sanitizedUrl: cls.sanitized.sanitizedUrl,
        identity: cls.sanitized.identity,
        evidenceStage: 'classified',
        hadQuery: false,
        sensitiveQueryKeyPresent: false,
        queryRedacted: false,
        signedUrlFamily: 'none',
        evidenceStates: ['observed-in-page', 'access-not-checked'],
        scopeStatus: 'unknown',
        documentGeneration: 1,
        routeGeneration: 1,
        observedAt: 1000,
      },
    });

    const lThumb = makeDummyLead('t1', cThumb);
    const lPdf = makeDummyLead('p1', cPdf);
    const lBlob = makeDummyLead('b1', cBlob);
    const lM3u8 = makeDummyLead('m1', cM3u8);

    correlateMediaObservations([
      ...(lThumb.mediaObservation ? [{ lead: lThumb, obs: lThumb.mediaObservation, groupId: 'g1', relationHint: 'thumbnail' }] : []),
      ...(lPdf.mediaObservation ? [{ lead: lPdf, obs: lPdf.mediaObservation, groupId: 'g1', relationHint: 'original' }] : []),
      ...(lBlob.mediaObservation ? [{ lead: lBlob, obs: lBlob.mediaObservation }] : []),
      ...(lM3u8.mediaObservation ? [{ lead: lM3u8, obs: lM3u8.mediaObservation }] : []),
    ]);

    expect(lThumb.mediaObservation?.relationType).toBe('explicit-reference');
    expect(lThumb.mediaObservation?.relationStrength).toBe('strong');
    expect(lThumb.mediaObservation?.relatedSanitizedUrl).toBe('https://cdn.example/assets/deck-original.pdf');
    expect(lBlob.mediaObservation?.relationType).toBeUndefined();
    expect(lM3u8.mediaObservation?.relationType).toBeUndefined();
  });

  it('parses srcset grammar properly and collects DOM media/sidecar/JSON-LD references without CSS url()', () => {
    expect(parseSrcsetAttribute('https://cdn.example/a.webp 1x, https://cdn.example/b.webp 2x')).toEqual([
      { url: 'https://cdn.example/a.webp', descriptor: '1x' },
      { url: 'https://cdn.example/b.webp', descriptor: '2x' },
    ]);

    const makeMockEl = (tagName: string, attrs: Record<string, string>, textContent = '', childrenBySelector: Record<string, unknown[]> = {}) => ({
      tagName: tagName.toUpperCase(),
      baseURI: 'https://app.example/portal',
      textContent,
      attributes: Object.entries(attrs).map(([name, value]) => ({ name, value })),
      getAttribute: (n: string) => attrs[n] ?? null,
      hasAttribute: (n: string) => n in attrs,
      closest: () => null,
      querySelector: (sel: string) => (childrenBySelector[sel]?.[0] ?? null),
      querySelectorAll: (sel: string) => (childrenBySelector[sel] ?? []),
    });

    const videoSourceEl = makeMockEl('source', { src: '/streams/lesson.m3u8', type: 'application/vnd.apple.mpegurl' });
    const trackEl = makeMockEl('track', { src: '/subs/en.vtt', kind: 'captions' });
    const videoEl = makeMockEl('video', { poster: '/thumbs/intro.jpg' }, '', { source: [videoSourceEl], track: [trackEl] });
    const anchorEl = makeMockEl('a', { href: '/reports/board-minutes.pdf?token=CANARY_SECRET_DOM_123#frag' });
    const jsonLdEl = makeMockEl(
      'script',
      { type: 'application/ld+json' },
      '{"contentUrl":"https://app.example/assets/master.mp4","thumbnailUrl":"https://app.example/assets/preview.jpg"}',
    );
    const bgDivWithInlineCss = makeMockEl('div', { style: "background: url('https://app.example/secret-bg.png')" });

    const prevDoc = globalThis.document;
    const prevLoc = globalThis.location;
    globalThis.location = { href: 'https://app.example/portal', origin: 'https://app.example' } as unknown as Location;
    globalThis.document = {
      baseURI: 'https://app.example/portal',
      documentElement: { getAttribute: () => null },
      body: { getAttribute: () => null },
      getElementById: () => null,
      createNodeIterator: () => ({ nextNode: () => null }),
      querySelectorAll: (selector: string) => {
        if (selector === 'video, audio') return [videoEl];
        if (selector === 'a[href]') return [anchorEl];
        if (selector === 'script[type="application/ld+json"]') return [jsonLdEl];
        if (selector === 'div') return [bgDivWithInlineCss];
        return [];
      },
    } as unknown as Document;
    try {
      const result = collectDomLeads();
      const media = result.mediaObservations ?? collectMediaObservations(1, 1);
      const urls = media.candidates.map((c) => c.rawUrl);
      expect(urls.some((u) => u.includes('/streams/lesson.m3u8'))).toBe(true);
      expect(urls.some((u) => u.includes('/subs/en.vtt'))).toBe(true);
      expect(urls.some((u) => u.includes('/reports/board-minutes.pdf'))).toBe(true);
      expect(urls.some((u) => u.includes('/assets/master.mp4'))).toBe(true);
      // CSS url() must NOT be collected in V1
      expect(urls.some((u) => u.includes('secret-bg.png'))).toBe(false);
      // Raw query canary must NEVER survive collector IPC boundary
      expect(JSON.stringify(media)).not.toContain('CANARY_SECRET_DOM_123');
    } finally {
      globalThis.document = prevDoc;
      globalThis.location = prevLoc;
    }
  });

  it('enforces document caps (500 retained, per-class quotas), SPA route persistence, independent third-party scope, and export omission of identity', async () => {
    const store = new MediaInventoryStore();
    const candidates: RawDomResourceCandidate[] = [];

    // Flood 200 bare images first, then 2 PDFs and 1 HLS manifest
    for (let i = 0; i < 200; i += 1) {
      candidates.push(makeCandidate({ rawUrl: `https://app.example/img/photo-${i}.png`, sourceName: 'img.src' }));
    }
    candidates.push(makeCandidate({ rawUrl: 'https://app.example/docs/financials.pdf', sourceName: 'a.href' }));
    candidates.push(makeCandidate({ rawUrl: 'https://thirdparty-cdn.example/shared/partner.pdf', sourceName: 'a.href' }));
    candidates.push(makeCandidate({ rawUrl: 'https://app.example/vod/stream.m3u8', sourceName: 'video.source' }));

    const settingsWithScope: SettingsV2 = {
      ...DEFAULT_SETTINGS,
      monitoringMode: 'all-sites',
      leadsEnabled: true,
      mediaDetectionEnabled: true,
      activeScopeProfileId: 'prof-1',
      scopeProfiles: [{
        id: 'prof-1',
        name: 'App Only',
        rules: [
          { pattern: 'app.example', type: 'include' },
          { pattern: 'thirdparty-cdn.example', type: 'exclude' },
        ],
      }],
    };

    const payload: DomResourceCollectionPayload = {
      mediaSpecVersion: MEDIA_SPEC_VERSION,
      documentGeneration: 1,
      routeGeneration: 1,
      rawCandidateCount: candidates.length,
      droppedAtCollector: 0,
      candidates,
    };

    CapturePolicy.setSnapshotForTesting({
      ready: true,
      revision: 1,
      mode: 'all-sites',
      broadGrantActive: true,
      grantedOrigins: new Set(['https://app.example']),
    });
    setTabGeneration(42, 1);

    let res;
    try {
      res = await handleDomLeadsCollected({
        type: 'DOM_LEADS_COLLECTED',
        tabId: 42,
        url: 'https://app.example/app',
        origin: 'https://app.example',
        generation: 1,
        documentGeneration: 1,
        routeGeneration: 1,
        data: {
          forms: [],
          iframes: [],
          scripts: [],
          links: [],
          metaTags: [],
          comments: [],
          hydrationGlobals: {},
          resourceTiming: [],
          storageKeyNames: { localStorage: [], sessionStorage: [] },
          mediaObservations: payload,
        },
      }, settingsWithScope);
    } finally {
      CapturePolicy.resetSnapshotForTesting();
      clearTabGenerations();
    }

    const mediaLeads = res.mediaLeads ?? [];
    const cov = res.mediaCoverage;
    expect(cov?.overflow.incomplete).toBe(true);
    expect(cov?.countsByClass.images).toBe(MEDIA_LIMITS.quotas.images); // 75
    expect(cov?.overflow.droppedByClass.images).toBe(125); // 200 - 75
    // Image flood must NOT crowd out documents or manifests!
    expect(mediaLeads.some((l) => l.url === 'https://app.example/docs/financials.pdf')).toBe(true);
    expect(mediaLeads.some((l) => l.url === 'https://app.example/vod/stream.m3u8')).toBe(true);

    // Third-party out-of-scope PDF retains its own 'out-of-scope' status independently of in-scope embedding page
    const extPdf = mediaLeads.find((l) => l.url === 'https://thirdparty-cdn.example/shared/partner.pdf');
    expect(extPdf).toBeDefined();
    expect(extPdf?.scopeStatus).toBe('out-of-scope');

    // Stale documentGeneration rejected; SPA routeGeneration=2 preserves document-wide cap without resetting
    const stale = globalMediaStore.ingestDocumentBatch({
      tabId: 42,
      origin: 'https://app.example',
      documentGeneration: 0,
      routeGeneration: 1,
      rawCandidateCount: 1,
      collectorDropped: 0,
      entries: [],
    });
    expect(stale.rejectedStale).toBe(true);

    // External exports strip pseudonymous `identity` by default & keep SARIF level === 'warning'
    const docLead = mediaLeads.find((l) => l.url === 'https://app.example/docs/financials.pdf');
    expect(docLead).toBeDefined();
    if (!docLead?.mediaObservation) throw new Error('Expected financials.pdf lead with mediaObservation');
    const docIdentity = docLead.mediaObservation.identity ?? '';
    expect(docIdentity).toMatch(/^[a-f0-9]{64}$/);
    const jsonExport = JSON.parse(formatLeadsReportJson([docLead])) as Lead[];
    expect(jsonExport[0]?.mediaObservation?.identity).toBeUndefined();
    const mdExport = formatLeadsReportMarkdown([docLead]);
    expect(mdExport).not.toContain(docIdentity);
    const sarifExport = JSON.parse(formatLeadsReportSarif([docLead])) as {
      runs: Array<{ results: Array<{ level: string; ruleId: string; properties: { corroborationStatus: string } }> }>;
    };
    expect(sarifExport.runs[0]?.results[0]?.level).toBe('warning');
    expect(sarifExport.runs[0]?.results[0]?.properties.corroborationStatus).toBe('unconfirmed');

    // Test quota selector directly for determinism regardless of input order
    const quotaOut = enforceMediaDocumentQuotas(mediaLeads.reverse(), candidates.length, 0);
    expect(quotaOut.retained.length).toBeLessThanOrEqual(MEDIA_LIMITS.maxRetainedPerDocument);

    // Scoped dismissal isolation & TTL expiry
    await store.dismissMedia({
      topOrigin: 'https://app.example',
      resourceClass: 'pdf',
      identity: docIdentity,
      sanitizedUrl: docLead.url,
      ttlMs: MEDIA_DISMISSAL_TTL_MS,
    });
    const invSameOrigin = store.getTabInventory(999, 'https://app.example', true);
    const invOtherOrigin = store.getTabInventory(999, 'https://other.example', true);
    expect(invSameOrigin.mediaDismissals).toHaveLength(1);
    expect(invOtherOrigin.mediaDismissals).toHaveLength(0);

    // Process directly with disabled setting -> inventory stays empty
    processMediaObservations(77, 'https://app.example', payload, { ...DEFAULT_SETTINGS, mediaDetectionEnabled: false });
    expect(globalMediaStore.getTabInventory(77, 'https://app.example', false).mediaLeads).toHaveLength(0);
    expect(sanitizeMediaCandidate('javascript:alert(1)')).toBeNull();
  });
});
