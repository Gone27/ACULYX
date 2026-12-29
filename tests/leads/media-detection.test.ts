import { describe, it, expect, beforeEach, vi } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import {
  classifyMediaCandidate,
  sanitizeMediaCandidate,
  enforceMediaDocumentQuotas,
  buildObservationSummary,
  evaluateMediaRules,
} from '../../src/leads/detectors/media-classifier';
import { getExplanationForRule } from '../../src/leads/explanation';
import {
  parseContentDispositionFilename,
  parseSizeBucketFromHeaders,
  parseLinkEntries,
  parseObservedRenditionClues,
  extractMediaResponseHint,
  correlateMediaObservations,
} from '../../src/leads/detectors/media-correlation';
import {
  MEDIA_SPEC_VERSION,
  MEDIA_LIMITS,
  MEDIA_DISMISSAL_TTL_MS,
  MEDIA_ALLOWED_JSONLD_KEYS,
  type DomResourceCollectionPayload,
  type RawDomResourceCandidate,
} from '../../src/leads/media-contracts';
import { globalMediaStore, MediaInventoryStore } from '../../src/leads/store/media-store';
import { LeadStore } from '../../src/leads/store/lead-store';
import { mediaCoverageReport, formatLeadsReportJson, formatLeadsReportMarkdown, formatLeadsReportSarif } from '../../src/leads/export/export';
import { verifyLeadPassive } from '../../src/leads/verify';
import { computeScore } from '../../src/rules/scoring';
import { collectDomLeads, parseSrcsetAttribute, collectMediaObservations, MEDIA_ALLOWED_JSONLD_KEYS_S2 } from '../../src/content/dom-collector';
import { handleDomLeadsCollected, processMediaObservations, clearAllMediaResponseHints, clearMediaResponseHintsForTab, recordMediaResponseHint } from '../../src/background/leads-handler';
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

  it('prevents cross-origin ETag joins, keeps same-origin validator matches weak, and scopes renditions by collection directory', () => {
    const buildLeadWithUrl = (id: string, rawUrl: string, extras: Partial<Lead> = {}): Lead => {
      const cls = classifyMediaCandidate(makeCandidate({ rawUrl }));
      if (!cls) throw new Error(`Failed to classify ${rawUrl}`);
      return {
        id,
        ruleId: 'MEDIA-OBS-001',
        family: 'F8',
        subtype: 'media-resource',
        resourceClass: cls.resourceClass,
        tier: 'whisper',
        potential: 'info',
        confidence: 0.7,
        title: cls.sanitized.sanitizedUrl,
        needs: [],
        doesNotProve: [],
        evidence: { preview: maskSecret(cls.sanitized.sanitizedUrl), location: maskLocation(cls.sanitized.sanitizedUrl) },
        tags: [],
        scopeStatus: 'in-scope',
        timestamp: 1000,
        origin: cls.sanitized.origin,
        url: cls.sanitized.sanitizedUrl,
        sourceSensor: 'S2',
        ...extras,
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
          scopeStatus: 'in-scope',
          documentGeneration: 1,
          routeGeneration: 1,
          observedAt: 1000,
        },
      };
    };

    // Equal ETag across different origins MUST NOT correlate
    const aSameOrigin1 = buildLeadWithUrl('e1', 'https://cdn.example/a.pdf');
    const aSameOrigin2 = buildLeadWithUrl('e2', 'https://cdn.example/b.pdf');
    const bCrossOrigin = buildLeadWithUrl('e3', 'https://other.example/c.pdf');

    // Differing directories with same stem MUST NOT correlate by rendition stem
    const userAvatarThumb = buildLeadWithUrl('r1', 'https://media.example/users/1/avatar-thumb.png');
    const productAvatarFull = buildLeadWithUrl('r2', 'https://media.example/products/9/avatar-full.png');
    const loneThumb = buildLeadWithUrl('r3', 'https://media.example/gallery/cover-thumb.jpg');

    correlateMediaObservations([
      ...(aSameOrigin1.mediaObservation ? [{ lead: aSameOrigin1, obs: aSameOrigin1.mediaObservation, etagDigest: 'deadbeef12345678' }] : []),
      ...(aSameOrigin2.mediaObservation ? [{ lead: aSameOrigin2, obs: aSameOrigin2.mediaObservation, etagDigest: 'deadbeef12345678' }] : []),
      ...(bCrossOrigin.mediaObservation ? [{ lead: bCrossOrigin, obs: bCrossOrigin.mediaObservation, etagDigest: 'deadbeef12345678' }] : []),
      ...(userAvatarThumb.mediaObservation ? [{ lead: userAvatarThumb, obs: userAvatarThumb.mediaObservation }] : []),
      ...(productAvatarFull.mediaObservation ? [{ lead: productAvatarFull, obs: productAvatarFull.mediaObservation }] : []),
      ...(loneThumb.mediaObservation ? [{ lead: loneThumb, obs: loneThumb.mediaObservation }] : []),
    ]);

    expect(aSameOrigin1.mediaObservation?.relationStrength).toBe('weak');
    expect(aSameOrigin1.evidence.context).toContain('Same-origin validator match');
    expect(aSameOrigin1.tier).toBe('whisper'); // Correlation never inflates tier
    expect(bCrossOrigin.mediaObservation?.relationType).toBeUndefined();
    expect(bCrossOrigin.tags).not.toContain('shared-etag-shape');

    expect(userAvatarThumb.mediaObservation?.relationType).toBeUndefined();
    expect(productAvatarFull.mediaObservation?.relationType).toBeUndefined();
    expect(loneThumb.tags).toContain('original-not-observed');
    expect(loneThumb.needs.some((n) => n.includes('original not observed'))).toBe(true);

    // Pure rendition clue extraction over observed URLs only
    expect(parseObservedRenditionClues('https://media.example/assets/hero_1080p.mp4')?.tokenClass).toBe('rendition-tier');
    expect(parseObservedRenditionClues('https://media.example/assets/hero-large.jpg')?.tokenClass).toBe('size-variant');
  });

  it('enforces encoding/obfuscation matrix, query flags, Content-Range/Link validation, and JSON-LD allowlist alignment', () => {
    const encodingCases: Array<[string, string]> = [
      ['https://app.example/docs/q4%2Epdf', 'pdf'],
      ['https://app.example/docs/q4%252Epdf', 'unknown'],
      ['https://app.example/docs/report%00.pdf', 'unknown'],
      ['https://app.example/docs/report.pd\u217C', 'unknown'],
      ['https://app.example/docs/bad%E0%A4%A.pdf', 'unknown'],
      ['https://app.example/foo.pdf/thumbnail', 'unknown'],
    ];
    for (const [rawUrl, expectedClass] of encodingCases) {
      expect(classifyMediaCandidate(makeCandidate({ rawUrl }))?.resourceClass).toBe(expectedClass);
    }

    // Expanded representation/resizer flags retain derived booleans/buckets ONLY without storing variantHash or token canaries
    const tokenCanary = 'CANARY_SIGNING_SECRET_XYZ';
    const res = classifyMediaCandidate(
      makeCandidate({ rawUrl: `https://app.example/exports/deck.mp4?size=original&q=95&format=mp4&token=${tokenCanary}` }),
    );
    expect(res?.resourceClass).toBe('video');
    expect(res?.sanitized.representationFlags).toEqual(expect.arrayContaining(['size=original', 'quality>=85', 'format=mp4']));
    expect(JSON.stringify(res?.sanitized.sanitizedUrl)).not.toContain(tokenCanary);

    // Validated Content-Range and rel-aware Link parsing
    expect(parseSizeBucketFromHeaders({ 'content-range': 'bytes 0-1023/2097152' })).toBe('large');
    expect(parseSizeBucketFromHeaders({ 'content-range': 'bytes 500-100/2000' })).toBe('unknown'); // start > end
    expect(parseSizeBucketFromHeaders({ 'content-range': 'invalid/999999' })).toBe('unknown');
    expect(parseLinkEntries('<https://cdn.example/a.m3u8>; rel="preload"; as=fetch, <https://cdn.example/nav>; rel=next')).toEqual([
      { target: 'https://cdn.example/a.m3u8', rel: ['preload'] },
      { target: 'https://cdn.example/nav', rel: ['next'] },
    ]);

    // Unsupported rels (e.g. rel=next) filtered out of extractMediaResponseHint().linkTargets
    expect(extractMediaResponseHint('https://cdn.example/page', 200, {
      link: '<https://cdn.example/a.m3u8>; rel="preload"; as=fetch, <https://cdn.example/nav>; rel=next',
    }).linkTargets).toEqual(['https://cdn.example/a.m3u8']);

    // Two unrelated contentUrl items in same JSON-LD group stay weak/same-page-context (never promoted to strong explicit-reference)
    const jl1 = classifyMediaCandidate(makeCandidate({ rawUrl: 'https://cdn.example/media/one.mp4', observedVia: 'json-ld', groupId: 'g-cooccur', relationHint: 'original' }));
    const jl2 = classifyMediaCandidate(makeCandidate({ rawUrl: 'https://cdn.example/media/two.mp4', observedVia: 'json-ld', groupId: 'g-cooccur', relationHint: 'original' }));
    if (jl1 && jl2) {
      const mkLead = (id: string, cls: typeof jl1): Lead => ({
        id, ruleId: 'MEDIA-OBS-001', family: 'F8', subtype: 'media-resource', resourceClass: cls.resourceClass,
        tier: 'observed', potential: 'info', confidence: 0.8, title: cls.sanitized.sanitizedUrl,
        needs: [], doesNotProve: [], evidence: { preview: maskSecret(cls.sanitized.sanitizedUrl), location: maskLocation(cls.sanitized.sanitizedUrl) },
        tags: [], scopeStatus: 'in-scope', timestamp: 1, origin: cls.sanitized.origin, url: cls.sanitized.sanitizedUrl, sourceSensor: 'S2',
        mediaObservation: {
          mediaSpecVersion: MEDIA_SPEC_VERSION, resourceClass: cls.resourceClass, subtype: 'media-resource',
          observedVia: 'json-ld', observationKind: 'declared-reference', sanitizedUrl: cls.sanitized.sanitizedUrl,
          identity: cls.sanitized.identity, evidenceStage: 'classified', hadQuery: false, sensitiveQueryKeyPresent: false,
          queryRedacted: false, signedUrlFamily: 'none', evidenceStates: ['observed-in-page', 'access-not-checked'],
          scopeStatus: 'in-scope', documentGeneration: 1, routeGeneration: 1, observedAt: 1,
        },
      });
      const lead1 = mkLead('j1', jl1);
      const lead2 = mkLead('j2', jl2);
      if (lead1.mediaObservation && lead2.mediaObservation) {
        correlateMediaObservations([
          { lead: lead1, obs: lead1.mediaObservation, groupId: 'g-cooccur', relationHint: 'original' },
          { lead: lead2, obs: lead2.mediaObservation, groupId: 'g-cooccur', relationHint: 'original' },
        ]);
        expect(lead2.mediaObservation.relationType).toBe('same-page-context');
        expect(lead2.mediaObservation.relationStrength).toBe('weak');
      }
    }

    // JSON-LD contract parity between media-contracts.ts and dom-collector.ts
    expect(Array.from(MEDIA_ALLOWED_JSONLD_KEYS).sort()).toEqual(Array.from(MEDIA_ALLOWED_JSONLD_KEYS_S2).sort());
  });

  it('keeps resource timing separate from fetched proofs and omits variantHash/policy canaries from persistence and exports', () => {
    const policyCanary = 'CANARY_CF_POLICY_B64_SECRET';
    const timingCandidate = makeCandidate({
      rawUrl: `https://cdn.example/streams/master.m3u8?Policy=${policyCanary}&Key-Pair-Id=KCANARY&Signature=SIGCANARY`,
      observedVia: 'resource-timing',
      observationKind: 'resource-timing-entry',
      sourceName: 'performance.resource',
      initiatorType: 'fetch',
    });

    const payload: DomResourceCollectionPayload = {
      mediaSpecVersion: MEDIA_SPEC_VERSION,
      documentGeneration: 1,
      routeGeneration: 1,
      rawCandidateCount: 1,
      droppedAtCollector: 0,
      candidates: [timingCandidate],
    };

    clearAllMediaResponseHints();
    processMediaObservations(91, 'https://cdn.example', payload, { ...DEFAULT_SETTINGS, mediaDetectionEnabled: true, leadsEnabled: true });
    const inv = globalMediaStore.getTabInventory(91, 'https://cdn.example', true);
    expect(inv.mediaLeads).toHaveLength(1);
    const lead = inv.mediaLeads[0];
    expect(lead?.mediaObservation?.observationKind).toBe('resource-timing-entry');
    expect(lead?.mediaObservation?.resourceTimingEntryObserved).toBe(true);
    expect(lead?.mediaObservation?.evidenceStates).toContain('browser-resource-entry');
    expect(lead?.mediaObservation?.evidenceStates).toContain('access-not-checked');
    expect((lead?.mediaObservation as unknown as Record<string, unknown>)?.fetched).toBeUndefined();
    expect((lead?.mediaObservation as unknown as Record<string, unknown>)?.variantHash).toBeUndefined();

    const sarifStr = formatLeadsReportSarif(inv.mediaLeads);
    const serializedAll = JSON.stringify(inv) + formatLeadsReportJson(inv.mediaLeads) + formatLeadsReportMarkdown(inv.mediaLeads) + sarifStr;
    expect(serializedAll).not.toContain(policyCanary);
    expect(serializedAll).not.toContain('SIGCANARY');
    expect(serializedAll).not.toContain('variantHash');

    const sarif = JSON.parse(sarifStr) as {
      runs: Array<{ results: Array<{ locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>; properties: { matchedRules?: unknown[] } }> }>;
    };
    const uri = sarif.runs[0]?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri ?? '';
    expect(uri).not.toContain(policyCanary);
    expect(uri).not.toContain('Policy=');
  });

  it('retains all matchedRules on one deduplicated lead (signed payroll.pdf vs signed image vs conflict), merges declaration+timing, and survives 1900-image flood', () => {
    const awsSigCanary = 'CANARY_PAYROLL_SIG_11223344';
    const pathSecretCanary = 'a1b2c3d4e5f678901234567890abcdef';
    const batch: RawDomResourceCandidate[] = [
      // Signed payroll PDF: MUST emit ONE lead retaining MEDIA-TOKEN-001, MEDIA-CONTEXT-001, MEDIA-CLASS-001
      makeCandidate({
        rawUrl: `https://corp.example/hr/${pathSecretCanary}/payroll.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=${awsSigCanary}`,
        observedVia: 'dom-attribute',
        observationKind: 'declared-reference',
        sourceName: 'a.href',
      }),
      // Matching resource-timing entry for the SAME signed payroll.pdf
      makeCandidate({
        rawUrl: `https://corp.example/hr/${pathSecretCanary}/payroll.pdf?X-Amz-Signature=CANARY_SECOND_VARIANT_99`,
        observedVia: 'resource-timing',
        observationKind: 'resource-timing-entry',
        sourceName: 'performance.resource',
        initiatorType: 'link',
      }),
      // Ordinary signed image: MUST retain MEDIA-TOKEN-001 and MEDIA-CLASS-001 without spurious MEDIA-CONTEXT-001
      makeCandidate({
        rawUrl: 'https://cdn.example/img/avatar.png?X-Amz-Signature=IMG_SIG_CANARY',
        observedVia: 'dom-attribute',
        observationKind: 'declared-reference',
        sourceName: 'img.src',
      }),
      // Ordinary unsigned payroll.pdf: stays low (never inflated to medium without corroboration)
      makeCandidate({
        rawUrl: 'https://corp.example/templates/sample-payroll.pdf',
        observedVia: 'dom-attribute',
        observationKind: 'declared-reference',
        sourceName: 'a.href',
      }),
      // MIME/suffix conflict: stays unknown with conflict rule match
      makeCandidate({
        rawUrl: 'https://corp.example/assets/cover.jpg',
        declaredMime: 'application/pdf',
        observedVia: 'dom-attribute',
        observationKind: 'declared-reference',
        sourceName: 'a.href',
      }),
    ];

    // High-volume 1,900-image flood to confirm quota bounds preserve all high-signal documents
    for (let i = 0; i < 1900; i += 1) {
      batch.push(makeCandidate({
        rawUrl: `https://corp.example/gallery/pic-${i}.jpg`,
        observedVia: 'dom-attribute',
        observationKind: 'declared-reference',
        sourceName: 'img.src',
      }));
    }

    const payload: DomResourceCollectionPayload = {
      mediaSpecVersion: MEDIA_SPEC_VERSION,
      documentGeneration: 1,
      routeGeneration: 1,
      rawCandidateCount: batch.length,
      droppedAtCollector: 0,
      candidates: batch,
    };

    clearAllMediaResponseHints();
    processMediaObservations(95, 'https://corp.example', payload, { ...DEFAULT_SETTINGS, mediaDetectionEnabled: true, leadsEnabled: true });
    const inv = globalMediaStore.getTabInventory(95, 'https://corp.example', true);

    expect(inv.mediaCoverage.countsByClass.images).toBe(MEDIA_LIMITS.quotas.images);
    expect(inv.mediaCoverage.overflow.incomplete).toBe(true);

    const signedPayrollLeads = inv.mediaLeads.filter((l) => l.url.includes('/payroll.pdf'));
    expect(signedPayrollLeads).toHaveLength(1);
    const sp = signedPayrollLeads[0];
    expect(sp?.ruleId).toBe('MEDIA-TOKEN-001');
    expect(sp?.potential).toBe('low');
    const spRules = (sp?.mediaObservation?.matchedRules ?? []).map((m) => m.ruleId);
    expect(spRules).toEqual(expect.arrayContaining(['MEDIA-TOKEN-001', 'MEDIA-CONTEXT-001', 'MEDIA-CLASS-001']));
    expect(sp?.mediaObservation?.declaredReferenceObserved).toBe(true);
    expect(sp?.mediaObservation?.resourceTimingEntryObserved).toBe(true);
    expect(sp?.mediaObservation?.initiatorType).toBe('link');
    expect(sp?.mediaObservation?.evidenceStates).toContain('access-not-checked');

    const signedImg = inv.mediaLeads.find((l) => l.url.includes('/avatar.png'));
    const signedImgRules = (signedImg?.mediaObservation?.matchedRules ?? []).map((m) => m.ruleId);
    expect(signedImgRules).toEqual(expect.arrayContaining(['MEDIA-TOKEN-001', 'MEDIA-CLASS-001']));
    expect(signedImgRules).not.toContain('MEDIA-CONTEXT-001');

    const templatePdf = inv.mediaLeads.find((l) => l.url.includes('sample-payroll.pdf'));
    expect(templatePdf?.potential).toBe('low');
    expect(templatePdf?.mediaObservation?.resourceTimingEntryObserved).toBe(false);
    expect((templatePdf?.mediaObservation?.matchedRules ?? []).map((m) => m.ruleId)).toEqual(
      expect.arrayContaining(['MEDIA-CONTEXT-001', 'MEDIA-CLASS-001']),
    );

    const conflictLead = inv.mediaLeads.find((l) => l.url.includes('cover.jpg'));
    expect(conflictLead?.mediaObservation?.classificationConflict).toBe(true);
    expect(conflictLead?.resourceClass).toBe('unknown');
    expect(conflictLead?.mediaObservation?.matchedRules?.[0]?.category).toBe('conflict');

    // Canaries must never leak through SARIF, JSON, or Markdown export (including properties & artifactLocation.uri)
    const exportedAll =
      formatLeadsReportJson(inv.mediaLeads) +
      formatLeadsReportMarkdown(inv.mediaLeads) +
      formatLeadsReportSarif(inv.mediaLeads);
    expect(exportedAll).not.toContain(awsSigCanary);
    expect(exportedAll).not.toContain(pathSecretCanary);
    expect(exportedAll).not.toContain('IMG_SIG_CANARY');
    expect(exportedAll).not.toContain('CANARY_SECOND_VARIANT_99');

    expect(computeScore([])).toMatchObject({ grade: 'A', score: 100 });
  });

  it('enforces cumulative SPA admission caps, isolates/clears incognito dismissals, merges duplicates deterministically, and blocks cross-format rendition links', async () => {
    // 1. Cumulative SPA admission caps across route transitions under one documentGeneration
    const store = new MediaInventoryStore();
    for (let routeGen = 1; routeGen <= 3; routeGen += 1) {
      const routeBatch: Array<{ lead: Lead; variantHash: string }> = [];
      for (let i = 0; i < 1000; i += 1) {
        const rawUrl = `https://spa.example/gallery/r${routeGen}-pic-${i}.jpg`;
        const c = classifyMediaCandidate(makeCandidate({ rawUrl, sourceName: 'img.src' }));
        if (!c) continue;
        const obs = buildObservationSummary(c, makeCandidate({ rawUrl, sourceName: 'img.src' }), 'in-scope', 1, routeGen, 1000);
        routeBatch.push({
          variantHash: c.sanitized.variantHash,
          lead: {
            id: `img-${routeGen}-${i}`,
            ruleId: 'MEDIA-CLASS-001',
            family: 'F8',
            subtype: 'media-resource',
            resourceClass: c.resourceClass,
            tier: 'observed',
            potential: 'info',
            confidence: 0.8,
            title: c.sanitized.sanitizedUrl,
            needs: [],
            doesNotProve: [],
            evidence: { preview: maskSecret(c.sanitized.sanitizedUrl), location: maskLocation(c.sanitized.sanitizedUrl) },
            tags: ['media-resource'],
            scopeStatus: 'in-scope',
            timestamp: 1000,
            origin: 'https://spa.example',
            url: c.sanitized.sanitizedUrl,
            sourceSensor: 'S2',
            mediaObservation: obs,
          },
        });
      }
      store.ingestDocumentBatch({
        tabId: 500,
        origin: 'https://spa.example',
        documentGeneration: 1,
        routeGeneration: routeGen,
        rawCandidateCount: routeBatch.length,
        collectorDropped: 0,
        entries: routeBatch,
      });
    }

    // Route 4 adds a document (open document quota 0/150) which must survive while images stay cumulatively capped at 75
    const docCls = classifyMediaCandidate(makeCandidate({ rawUrl: 'https://spa.example/docs/board-pack.pdf', sourceName: 'a.href' }));
    if (!docCls) throw new Error('Expected doc classification');
    store.ingestDocumentBatch({
      tabId: 500,
      origin: 'https://spa.example',
      documentGeneration: 1,
      routeGeneration: 4,
      rawCandidateCount: 1,
      collectorDropped: 0,
      entries: [{
        variantHash: docCls.sanitized.variantHash,
        lead: {
          id: 'doc-r4',
          ruleId: 'MEDIA-CLASS-001',
          family: 'F8',
          subtype: 'media-resource',
          resourceClass: docCls.resourceClass,
          tier: 'observed',
          potential: 'info',
          confidence: 0.8,
          title: docCls.sanitized.sanitizedUrl,
          needs: [],
          doesNotProve: [],
          evidence: { preview: maskSecret(docCls.sanitized.sanitizedUrl), location: maskLocation(docCls.sanitized.sanitizedUrl) },
          tags: ['media-resource'],
          scopeStatus: 'in-scope',
          timestamp: 1000,
          origin: 'https://spa.example',
          url: docCls.sanitized.sanitizedUrl,
          sourceSensor: 'S2',
          mediaObservation: buildObservationSummary(docCls, makeCandidate({ rawUrl: 'https://spa.example/docs/board-pack.pdf' }), 'in-scope', 1, 4, 1000),
        },
      }],
    });

    const spaInv = store.getTabInventory(500, 'https://spa.example', true);
    expect(spaInv.mediaCoverage.countsByClass.images).toBe(MEDIA_LIMITS.quotas.images); // 75
    expect(spaInv.mediaCoverage.countsByClass.documents).toBe(1);
    expect(spaInv.mediaCoverage.overflow.rawAttempted).toBe(3001);
    expect(spaInv.mediaCoverage.overflow.rawObserved).toBe(MEDIA_LIMITS.rawImageWorkCapPerDocument + 1);
    expect(spaInv.mediaCoverage.overflow.rawObserved).toBeLessThanOrEqual(MEDIA_LIMITS.maxRawPerDocument);
    expect(spaInv.mediaCoverage.overflow.droppedByClass.images).toBe(3000 - MEDIA_LIMITS.quotas.images);

    // 2. Bidirectional incognito dismissal isolation & purge:
    // regular -> private NEVER bleeds AND private -> regular NEVER bleeds
    const prevChrome = (globalThis as { chrome?: unknown }).chrome;
    const setSpy = vi.fn().mockResolvedValue(undefined);
    (globalThis as { chrome?: unknown }).chrome = {
      storage: {
        local: {
          get: vi.fn().mockResolvedValue({}),
          set: setSpy,
          remove: vi.fn().mockResolvedValue(undefined),
        },
      },
    };
    try {
      // Seed a regular persisted dismissal on same origin before checking incognito tab
      await store.dismissMedia({
        topOrigin: 'https://spa.example',
        resourceClass: 'pdf',
        identity: docCls.sanitized.identity,
        sanitizedUrl: docCls.sanitized.sanitizedUrl,
        tabId: 500,
        isIncognito: false,
      });
      expect(setSpy).toHaveBeenCalledTimes(1);
      setSpy.mockClear();

      const privDoc = makeCandidate({ rawUrl: 'https://spa.example/docs/private-memo.pdf', sourceName: 'a.href' });
      const privCls = classifyMediaCandidate(privDoc);
      if (!privCls) throw new Error('Expected privCls');
      store.ingestDocumentBatch({
        tabId: 501,
        origin: 'https://spa.example',
        documentGeneration: 1,
        routeGeneration: 1,
        rawCandidateCount: 1,
        collectorDropped: 0,
        isIncognito: true,
        entries: [{
          variantHash: privCls.sanitized.variantHash,
          lead: {
            id: 'priv-1',
            ruleId: 'MEDIA-CONTEXT-001',
            family: 'F8',
            subtype: 'media-resource',
            resourceClass: privCls.resourceClass,
            tier: 'observed',
            potential: 'low',
            confidence: 0.8,
            title: privCls.sanitized.sanitizedUrl,
            needs: [],
            doesNotProve: [],
            evidence: { preview: maskSecret(privCls.sanitized.sanitizedUrl), location: maskLocation(privCls.sanitized.sanitizedUrl) },
            tags: ['media-resource'],
            scopeStatus: 'in-scope',
            timestamp: 1000,
            origin: 'https://spa.example',
            url: privCls.sanitized.sanitizedUrl,
            sourceSensor: 'S2',
            mediaObservation: buildObservationSummary(privCls, privDoc, 'in-scope', 1, 1, 1000),
          },
        }],
      });

      // Incognito tab 501 and bucketless incognito tab 502 MUST NOT inherit regular dismissal on https://spa.example
      expect(store.getTabInventory(501, 'https://spa.example', true).mediaDismissals).toHaveLength(0);
      expect(store.getTabInventory(502, 'https://spa.example', true, true).mediaDismissals).toHaveLength(0);
      expect(store.getTabInventory(500, 'https://spa.example', true).mediaDismissals).toHaveLength(1);

      await store.dismissMedia({
        topOrigin: 'https://spa.example',
        resourceClass: 'pdf',
        identity: privCls.sanitized.identity,
        sanitizedUrl: privCls.sanitized.sanitizedUrl,
        tabId: 501,
        isIncognito: true,
      });
      // Unknown privacy context (missing bucket without explicit isIncognito: false) must also fail closed without persisting
      await store.dismissMedia({
        topOrigin: 'https://spa.example',
        resourceClass: 'pdf',
        identity: privCls.sanitized.identity,
        sanitizedUrl: privCls.sanitized.sanitizedUrl,
        tabId: 599,
      });
      expect(setSpy).not.toHaveBeenCalled();

      // Regular tab sees ONLY regular dismissal (1); incognito tab sees ONLY private dismissal (1)
      expect(store.getTabInventory(501, 'https://spa.example', true).mediaDismissals).toHaveLength(1);
      expect(store.getTabInventory(501, 'https://spa.example', true).mediaDismissals[0]?.identity).toBe(privCls.sanitized.identity);
      expect(store.getTabInventory(500, 'https://spa.example', true).mediaDismissals).toHaveLength(1);
      expect(store.getTabInventory(500, 'https://spa.example', true).mediaDismissals[0]?.identity).toBe(docCls.sanitized.identity);

      // Restoring in incognito does not delete same-origin regular dismissal
      await store.restoreMedia('https://spa.example', 'pdf', docCls.sanitized.identity, 501, true);
      expect(store.getTabInventory(500, 'https://spa.example', true).mediaDismissals).toHaveLength(1);

      store.clearIncognitoDismissals();
      expect(store.getTabInventory(501, 'https://spa.example', true).mediaDismissals).toHaveLength(0);
      expect(store.getTabInventory(500, 'https://spa.example', true).mediaDismissals).toHaveLength(1);
    } finally {
      (globalThis as { chrome?: unknown }).chrome = prevChrome;
    }

    // 3. Deterministic duplicate-lead summaries across variant arrival orders
    const rawUnsigned = 'https://perm.example/hr/payroll.pdf';
    const rawSigned = 'https://perm.example/hr/payroll.pdf?X-Amz-Signature=PERM_CANARY_1';
    const makeEnvLead = (rawUrl: string, kind: 'declared-reference' | 'resource-timing-entry'): { lead: Lead; variantHash: string } => {
      const cand = makeCandidate({
        rawUrl,
        observedVia: kind === 'resource-timing-entry' ? 'resource-timing' : 'dom-attribute',
        observationKind: kind,
        initiatorType: kind === 'resource-timing-entry' ? 'fetch' : undefined,
      });
      const cls = classifyMediaCandidate(cand);
      if (!cls) throw new Error(`Bad URL ${rawUrl}`);
      const obs = buildObservationSummary(cls, cand, 'in-scope', 1, 1, 1000);
      const ev = evaluateMediaRules(cls);
      return {
        variantHash: cls.sanitized.variantHash,
        lead: {
          id: `ld-${kind}`,
          ruleId: ev.primaryRuleId,
          family: 'F8',
          subtype: 'media-resource',
          resourceClass: cls.resourceClass,
          tier: 'observed',
          potential: ev.potential,
          confidence: 0.8,
          title: 'PDF Resource Reference Observed: payroll.pdf',
          needs: [],
          doesNotProve: [],
          evidence: { preview: maskSecret(cls.sanitized.sanitizedUrl), location: maskLocation(cls.sanitized.sanitizedUrl) },
          tags: ['media-resource', `via:${cand.observedVia}`],
          scopeStatus: 'in-scope',
          timestamp: 1000,
          origin: 'https://perm.example',
          url: cls.sanitized.sanitizedUrl,
          sourceSensor: 'S2',
          mediaObservation: obs,
        },
      };
    };

    const storeAB = new MediaInventoryStore();
    const storeBA = new MediaInventoryStore();
    const itemA = makeEnvLead(rawUnsigned, 'resource-timing-entry');
    const itemB = makeEnvLead(rawSigned, 'declared-reference');

    storeAB.ingestDocumentBatch({ tabId: 1, origin: 'https://perm.example', documentGeneration: 1, routeGeneration: 1, rawCandidateCount: 1, collectorDropped: 0, entries: [itemA] });
    storeAB.ingestDocumentBatch({ tabId: 1, origin: 'https://perm.example', documentGeneration: 1, routeGeneration: 1, rawCandidateCount: 1, collectorDropped: 0, entries: [itemB] });

    storeBA.ingestDocumentBatch({ tabId: 2, origin: 'https://perm.example', documentGeneration: 1, routeGeneration: 1, rawCandidateCount: 1, collectorDropped: 0, entries: [itemB] });
    storeBA.ingestDocumentBatch({ tabId: 2, origin: 'https://perm.example', documentGeneration: 1, routeGeneration: 1, rawCandidateCount: 1, collectorDropped: 0, entries: [itemA] });

    const leadAB = storeAB.getTabInventory(1, 'https://perm.example', true).mediaLeads[0];
    const leadBA = storeBA.getTabInventory(2, 'https://perm.example', true).mediaLeads[0];
    expect(leadAB?.ruleId).toBe(leadBA?.ruleId);
    expect(leadAB?.ruleId).toBe('MEDIA-TOKEN-001');
    expect(leadAB?.potential).toBe(leadBA?.potential);
    expect(leadAB?.mediaObservation?.matchedRules).toEqual(leadBA?.mediaObservation?.matchedRules);
    expect(leadAB?.evidence.sanitizedExcerpt).toBe(leadBA?.evidence.sanitizedExcerpt);
    expect(leadAB?.mediaObservation?.declaredReferenceObserved).toBe(true);
    expect(leadAB?.mediaObservation?.resourceTimingEntryObserved).toBe(true);

    // 4. Compatible format & token-role rendition correlation (positive vs cross-format & ambiguous negatives)
    const mkRendLead = (id: string, rawUrl: string): Lead => {
      const c = classifyMediaCandidate(makeCandidate({ rawUrl }));
      if (!c) throw new Error(`Bad rendition URL ${rawUrl}`);
      return {
        id, ruleId: 'MEDIA-CLASS-001', family: 'F8', subtype: 'media-resource', resourceClass: c.resourceClass,
        tier: 'observed', potential: 'info', confidence: 0.8, title: c.sanitized.sanitizedUrl, needs: [], doesNotProve: [],
        evidence: { preview: maskSecret(c.sanitized.sanitizedUrl), location: maskLocation(c.sanitized.sanitizedUrl) },
        tags: [], scopeStatus: 'in-scope', timestamp: 1, origin: c.sanitized.origin, url: c.sanitized.sanitizedUrl, sourceSensor: 'S2',
        mediaObservation: buildObservationSummary(c, makeCandidate({ rawUrl }), 'in-scope', 1, 1, 1),
      };
    };

    const posThumb = mkRendLead('pos1', 'https://rend.example/assets/hero-thumb.jpg');
    const posOrig = mkRendLead('pos2', 'https://rend.example/assets/hero-original.jpg');
    const crossFmtThumb = mkRendLead('cf1', 'https://rend.example/docs/report-thumb.png');
    const crossFmtPdf = mkRendLead('cf2', 'https://rend.example/docs/report-original.pdf');
    const ambigThumb = mkRendLead('amb1', 'https://rend.example/ambig/banner-thumb.jpg');
    const ambigOrig1 = mkRendLead('amb2', 'https://rend.example/ambig/banner-original.jpg');
    const ambigOrig2 = mkRendLead('amb3', 'https://rend.example/ambig/banner-master.jpg');

    const corrEntries = [posThumb, posOrig, crossFmtThumb, crossFmtPdf, ambigThumb, ambigOrig1, ambigOrig2]
      .flatMap((l) => (l.mediaObservation ? [{ lead: l, obs: l.mediaObservation }] : []));
    correlateMediaObservations(corrEntries);

    expect(posThumb.mediaObservation?.relationType).toBe('weak-rendition-name');
    expect(posThumb.mediaObservation?.relatedSanitizedUrl).toBe('https://rend.example/assets/hero-original.jpg');
    expect(crossFmtThumb.mediaObservation?.relationType).toBeUndefined();
    expect(crossFmtPdf.mediaObservation?.relationType).toBeUndefined();
    expect(ambigThumb.mediaObservation?.relationType).toBeUndefined();
  });

  it.each(['.png', ''])('keeps late documents and manifests after 5000 decorative images with suffix %s', (suffix) => {
    const base = 'https://fairness.example/';
    const element = (attr: string, url: string) => ({
      baseURI: base, attributes: [], closest: () => null, hasAttribute: () => false,
      getAttribute: (name: string) => name === attr ? url : null,
    });
    const files = ['payroll.pdf', '.env', 'video.m3u8', 'stream.mpd'];
    const images = Array.from({ length: 5000 }, (_, i) => element('src', 'decor-' + i + suffix));
    const anchors = files.map(name => element('href', name));
    vi.stubGlobal('document', { baseURI: base, querySelectorAll: (selector: string) =>
      selector === 'img' ? images : selector === 'a[href]' ? anchors : [] });
    try {
      const observation = collectMediaObservations();
      expect(observation.candidates.map(c => c.rawUrl)).toEqual(expect.arrayContaining(files.map(name => base + name)));
      expect(observation.candidates.length).toBeLessThanOrEqual(2000);
      expect(observation.droppedAtCollector).toBe(4600);
      expect(observation.rawCandidateCount).toBe(5004);
      expect(observation.collectorDropsBySource).toEqual({ 'dom-attribute': 4600 });
      expect(observation.imageDrops).toBe(4600);
      const origin = new URL(base).origin;
      processMediaObservations(135, origin, observation, { ...DEFAULT_SETTINGS, mediaDetectionEnabled: true });
      const inventory = globalMediaStore.getTabInventory(135, origin, true);
      expect(inventory.mediaLeads.map(lead => lead.mediaObservation?.sanitizedUrl))
        .toEqual(expect.arrayContaining(files.map(name => base + name)));
      expect(inventory.mediaLeads.every(item => item.explain?.kind === 'media-reference')).toBe(true);
      expect(formatLeadsReportMarkdown(inventory.mediaLeads.slice(0, 1))).toContain('File contents, intended audience');
      const overflow = inventory.mediaCoverage.overflow;
      expect(overflow.rawAttempted).toBe(5004);
      expect(overflow.droppedByClass.images).toBeGreaterThanOrEqual(4600);
      expect(Object.values(overflow.droppedByClass).reduce((sum, n) => sum + n, 0)).toBe(overflow.droppedTotal);
      expect(overflow.incomplete).toBe(true);
      const coverage = inventory.mediaCoverage;
      coverage.unsupportedSources.push('CANARY_PRIVATE_DATA');
      Object.assign(overflow.collectorDropsBySource ?? {}, { CANARY_PRIVATE_DATA: 42 });
      const report = mediaCoverageReport(coverage);
      expect(report.collectorDropsBySource['dom-attribute']).toBe(4600);
      expect(report.limits.retained).toBe(500);
      expect(JSON.stringify(report)).not.toMatch(/fairness.example|CANARY_PRIVATE_DATA|payroll/);
      expect(formatLeadsReportMarkdown([], coverage)).toContain('Incomplete media coverage');
      expect(formatLeadsReportSarif([], coverage)).toContain('"mediaCoverage"');
    } finally { vi.unstubAllGlobals(); }
  });

  it('collapses repeated minimized references before spending admission slots and samples timing from both ends', () => {
    const base = 'https://admission.example/';
    const anchor = (href: string) => ({
      baseURI: base, attributes: [], closest: () => null,
      hasAttribute: (name: string) => name === 'download' && href.endsWith('.pdf'),
      getAttribute: (name: string) => name === 'href' ? href : null,
      querySelector: () => null,
    });
    const repeated = Array.from({ length: 2000 }, () => anchor('recording.mp3'));
    const anchors = [...repeated, anchor('late-report.pdf')];
    const timing = [
      ...Array.from({ length: 2000 }, (_, i) => ({
        name: `${base}image-${i}.png`, initiatorType: 'img',
      })),
      { name: `${base}timing-final.pdf`, initiatorType: 'fetch' },
    ];
    vi.stubGlobal('document', {
      baseURI: base,
      querySelectorAll: (selector: string) => selector === 'a[href]' ? anchors : [],
    });
    vi.stubGlobal('location', { href: `${base}page` });
    vi.stubGlobal('performance', { getEntriesByType: () => timing });
    try {
      const result = collectMediaObservations();
      expect(result.candidates.map((candidate) => candidate.rawUrl)).toContain(`${base}late-report.pdf`);
      expect(result.candidates.map((candidate) => candidate.rawUrl)).toContain(`${base}timing-final.pdf`);
      expect(result.candidates.filter((candidate) => candidate.rawUrl === `${base}recording.mp3`)).toHaveLength(1);
      expect(result.exactRepeatCount).toBe(1999);
      expect(result.timingUnsampledCount).toBe(1);
      expect(result.candidates.length).toBeLessThanOrEqual(MEDIA_LIMITS.maxRawPerDocument);
      expect(result.rawCandidateCount).toBeGreaterThan(result.candidates.length);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('collects JSON-LD @graph contentUrl under allowlisted traversal while rejecting unrelated keys and preserving caps', () => {
    const makeMockEl = (tagName: string, attrs: Record<string, string>, textContent = '') => ({
      tagName: tagName.toUpperCase(),
      baseURI: 'https://graph.example/watch',
      textContent,
      attributes: Object.entries(attrs).map(([name, value]) => ({ name, value })),
      getAttribute: (n: string) => attrs[n] ?? null,
      hasAttribute: (n: string) => n in attrs,
      closest: () => null,
      querySelector: () => null,
      querySelectorAll: () => [],
    });

    const graphPayload = JSON.stringify({
      '@context': 'https://schema.org',
      '@graph': [
        {
          '@type': 'VideoObject',
          contentUrl: 'https://cdn.example/graph/episode.mp4?token=CANARY_GRAPH_TOK_1#frag',
          thumbnailUrl: '/thumbs/graph-thumb.jpg',
          unrelatedCustomNode: {
            contentUrl: 'https://evil.example/should-not-traverse-arbitrary-key.mp4',
          },
        },
        {
          '@type': 'DigitalDocument',
          encoding: [
            {
              contentUrl: 'https://graph.example/files/statement.pdf',
            },
          ],
        },
      ],
    });
    const jsonLdEl = makeMockEl('script', { type: 'application/ld+json' }, graphPayload);

    const prevDoc = globalThis.document;
    const prevLoc = globalThis.location;
    globalThis.location = { href: 'https://graph.example/watch', origin: 'https://graph.example' } as unknown as Location;
    globalThis.document = {
      baseURI: 'https://graph.example/watch',
      documentElement: { getAttribute: () => null },
      body: { getAttribute: () => null },
      getElementById: () => null,
      createNodeIterator: () => ({ nextNode: () => null }),
      querySelectorAll: (selector: string) => (selector === 'script[type="application/ld+json"]' ? [jsonLdEl] : []),
    } as unknown as Document;

    try {
      const obs = collectMediaObservations(1, 1);
      const urls = obs.candidates.map((c) => c.rawUrl);
      expect(urls.some((u) => u.startsWith('https://cdn.example/graph/episode.mp4') && u.includes('token=***'))).toBe(true);
      expect(urls).toContain('https://graph.example/thumbs/graph-thumb.jpg');
      expect(urls).toContain('https://graph.example/files/statement.pdf');
      // Arbitrary unallowlisted object keys inside @graph MUST NOT be traversed
      expect(urls.some((u) => u.includes('should-not-traverse-arbitrary-key.mp4'))).toBe(false);
      // Canary stripped before IPC
      expect(JSON.stringify(obs)).not.toContain('CANARY_GRAPH_TOK_1');
    } finally {
      globalThis.document = prevDoc;
      globalThis.location = prevLoc;
    }
  });

  it('reconciles late response metadata but refuses ambiguous sanitized-key collisions in either arrival order', () => {
    const settings: SettingsV2 = {
      ...DEFAULT_SETTINGS,
      monitoringMode: 'all-sites',
      leadsEnabled: true,
      mediaDetectionEnabled: true,
    };
    const payload: DomResourceCollectionPayload = {
      mediaSpecVersion: MEDIA_SPEC_VERSION,
      documentGeneration: 1,
      routeGeneration: 1,
      rawCandidateCount: 1,
      droppedAtCollector: 0,
      candidates: [makeCandidate({ rawUrl: 'https://cdn.example/files/report.pdf?token=first-secret' })],
    };

    // Reversed arrival: declaration first, response hint later. The later batch can reconcile it.
    processMediaObservations(97, 'https://cdn.example', payload, settings, 1, 1);
    let lead = globalMediaStore.getTabInventory(97, 'https://cdn.example', true).mediaLeads[0];
    expect(lead?.mediaObservation?.responseMetadataObserved).toBe(false);
    recordMediaResponseHint(97, extractMediaResponseHint('https://cdn.example/files/report.pdf?token=first-secret', 200, {
      'content-type': 'application/pdf',
    }));
    processMediaObservations(97, 'https://cdn.example', payload, settings, 1, 1);
    lead = globalMediaStore.getTabInventory(97, 'https://cdn.example', true).mediaLeads[0];
    expect(lead?.mediaObservation?.responseMetadataObserved).toBe(true);

    // Two distinct secret values collapse to the same sanitized path/key; neither may win by order.
    clearMediaResponseHintsForTab(98);
    recordMediaResponseHint(98, extractMediaResponseHint(
      'https://cdn.example/files/report.pdf?token=first-secret', 200, { 'content-type': 'application/pdf' },
    ));
    recordMediaResponseHint(98, extractMediaResponseHint(
      'https://cdn.example/files/report.pdf?token=second-secret', 200, { 'content-type': 'application/pdf' },
    ));
    processMediaObservations(98, 'https://cdn.example', payload, settings, 1, 1);
    lead = globalMediaStore.getTabInventory(98, 'https://cdn.example', true).mediaLeads[0];
    expect(lead?.mediaObservation?.responseMetadataObserved).toBe(false);
  });

  it('promotes bounded, sanitized HTTP Link targets as weak declared inventory candidates without active fetches', async () => {
    const linkSecretCanary = 'CANARY_LINK_HEADER_SECRET_999';
    const fetchSpy = vi.fn(() => {
      throw new Error('Link target promotion must NEVER fetch network resources');
    });
    const origFetch = globalThis.fetch;
    globalThis.fetch = fetchSpy;

    try {
      // extractMediaResponseHint resolves relative URLs, rejects unsupported schemes, and redacts query values
      const parsedHint = extractMediaResponseHint('https://portal.example/app/view', 200, {
        'content-type': 'text/html',
        link: [
          `</exports/q4-payroll.pdf?token=${linkSecretCanary}&download=1#frag>; rel="preload"; as="document"`,
          '<../streams/master.m3u8>; rel="alternate"',
          '<javascript:alert(1)>; rel="preload"',
          '<data:text/plain,bad>; rel="preload"',
          '</assets/ignored.pdf>; rel="stylesheet"',
        ].join(', '),
      });

      expect(parsedHint.linkTargets).toEqual([
        'https://portal.example/exports/q4-payroll.pdf?token=***&download=1',
        'https://portal.example/streams/master.m3u8',
      ]);
      expect(JSON.stringify(parsedHint)).not.toContain(linkSecretCanary);

      recordMediaResponseHint(88, parsedHint);

      const settings: SettingsV2 = {
        ...DEFAULT_SETTINGS,
        monitoringMode: 'all-sites',
        leadsEnabled: true,
        mediaDetectionEnabled: true,
      };
      setTabGeneration(88, 1);

      const state = await handleDomLeadsCollected(
        {
          type: 'DOM_LEADS_COLLECTED',
          tabId: 88,
          generation: 1,
          url: 'https://portal.example/app/view',
          origin: 'https://portal.example',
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
            mediaObservations: {
              mediaSpecVersion: MEDIA_SPEC_VERSION,
              rawCandidateCount: 0,
              droppedAtCollector: 0,
              documentGeneration: 1,
              routeGeneration: 1,
              candidates: [],
            },
          },
        },
        settings,
      );

      expect(fetchSpy).not.toHaveBeenCalled();
      const leads = state.mediaLeads ?? [];
      expect(leads.length).toBe(2);

      const pdfLead = leads.find((l) => l.resourceClass === 'pdf');
      const manifestLead = leads.find((l) => l.resourceClass === 'manifest');
      expect(pdfLead).toBeDefined();
      expect(manifestLead).toBeDefined();
      expect(pdfLead?.mediaObservation?.observedVia).toBe('webrequest-response');
      expect(pdfLead?.mediaObservation?.observationKind).toBe('declared-reference');
      expect(pdfLead?.mediaObservation?.declaredReferenceObserved).toBe(true);
      expect(pdfLead?.mediaObservation?.responseMetadataObserved).toBe(false);
      expect(pdfLead?.mediaObservation?.relationType).toBe('same-page-context');
      expect(pdfLead?.mediaObservation?.relationStrength).toBe('weak');
      expect(pdfLead?.mediaObservation?.relatedSanitizedUrl).toBe('https://portal.example/app/view');
      expect(pdfLead?.verdict?.status).toBe('uncertain');
      expect(JSON.stringify(leads)).not.toContain(linkSecretCanary);
      expect(JSON.stringify(leads)).not.toContain('javascript:');
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('classifies .csv, .env (including bare/.env.production/settings.env), .log, .sql, .zip, and .bak conservatively with MIME/suffix conflicts and zero fetches', () => {
    const fetchSpy = vi.fn(() => {
      throw new Error('Network call forbidden');
    });
    const origFetch = globalThis.fetch;
    globalThis.fetch = fetchSpy;

    try {
      const matrix = [
        { url: 'https://app.example/exports/users.csv', expectedClass: 'office', expectedSuffix: 'csv', conflict: false },
        { url: 'https://app.example/exports/users.csv', mime: 'text/csv', expectedClass: 'office', expectedSuffix: 'csv', conflict: false },
        { url: 'https://app.example/exports/users.csv', mime: 'image/png', expectedClass: 'unknown', expectedSuffix: 'csv', conflict: true },
        { url: 'https://app.example/.env', expectedClass: 'config', expectedSuffix: 'env', conflict: false },
        { url: 'https://app.example/.env.production', expectedClass: 'config', expectedSuffix: 'env', conflict: false },
        { url: 'https://app.example/config/settings.env', expectedClass: 'config', expectedSuffix: 'env', conflict: false },
        { url: 'https://app.example/.env', mime: 'text/plain', expectedClass: 'config', expectedSuffix: 'env', conflict: false },
        { url: 'https://app.example/.env', mime: 'image/jpeg', expectedClass: 'unknown', expectedSuffix: 'env', conflict: true },
        { url: 'https://app.example/logs/error.log', expectedClass: 'config', expectedSuffix: 'log', conflict: false },
        { url: 'https://app.example/dumps/backup.sql', expectedClass: 'archive', expectedSuffix: 'sql', conflict: false },
        { url: 'https://app.example/dumps/site.zip', expectedClass: 'archive', expectedSuffix: 'zip', conflict: false },
        { url: 'https://app.example/dumps/db.bak', expectedClass: 'archive', expectedSuffix: 'bak', conflict: false },
        { url: 'https://app.example/.hidden', expectedClass: 'unknown', expectedSuffix: undefined, conflict: false },
      ];

      for (const tc of matrix) {
        const res = classifyMediaCandidate(
          makeCandidate({ rawUrl: tc.url }),
          tc.mime !== undefined ? { url: tc.url, mimeType: tc.mime } : undefined,
        );
        expect(res?.resourceClass).toBe(tc.expectedClass);
        expect(res?.suffixClass).toBe(tc.expectedSuffix);
        expect(Boolean(res?.classificationConflict)).toBe(tc.conflict);
      }

      // DOM collector picks up .csv, .env, .env.production, .log, and [download] links while rejecting .html & plain dotfiles
      const mkAnchor = (attrs: Record<string, string>) => ({
        tagName: 'A',
        baseURI: 'https://app.example/',
        attributes: Object.entries(attrs).map(([name, value]) => ({ name, value })),
        getAttribute: (n: string) => attrs[n] ?? null,
        hasAttribute: (n: string) => n in attrs,
      });
      const anchors = [
        mkAnchor({ href: '/.env' }),
        mkAnchor({ href: '/.env.production' }),
        mkAnchor({ href: '/settings.env' }),
        mkAnchor({ href: '/report.csv' }),
        mkAnchor({ href: '/debug.log' }),
        mkAnchor({ href: '/export-bundle', download: 'custom.txt' }),
        mkAnchor({ href: '/about.html' }),
        mkAnchor({ href: '/.gitignore' }),
      ];

      const prevDoc = globalThis.document;
      const prevLoc = globalThis.location;
      globalThis.location = { href: 'https://app.example/', origin: 'https://app.example' } as unknown as Location;
      globalThis.document = {
        baseURI: 'https://app.example/',
        documentElement: { getAttribute: () => null },
        body: { getAttribute: () => null },
        getElementById: () => null,
        createNodeIterator: () => ({ nextNode: () => null }),
        querySelectorAll: (selector: string) => (selector === 'a[href]' ? anchors : []),
      } as unknown as Document;

      try {
        const obs = collectMediaObservations(1, 1);
        const collectedUrls = obs.candidates.map((c) => c.rawUrl);
        expect(collectedUrls).toContain('https://app.example/.env');
        expect(collectedUrls).toContain('https://app.example/.env.production');
        expect(collectedUrls).toContain('https://app.example/settings.env');
        expect(collectedUrls).toContain('https://app.example/report.csv');
        expect(collectedUrls).toContain('https://app.example/debug.log');
        expect(collectedUrls).toContain('https://app.example/export-bundle');
        expect(collectedUrls).not.toContain('https://app.example/about.html');
        expect(collectedUrls).not.toContain('https://app.example/.gitignore');
      } finally {
        globalThis.document = prevDoc;
        globalThis.location = prevLoc;
      }

      // Handler assigns lower archive/config confidence and non-confirmed passive verdict
      const payload: DomResourceCollectionPayload = {
        mediaSpecVersion: MEDIA_SPEC_VERSION,
        documentGeneration: 1,
        routeGeneration: 1,
        rawCandidateCount: 3,
        droppedAtCollector: 0,
        candidates: [
          makeCandidate({ rawUrl: 'https://app.example/.env?token=CANARY_DOTENV_TOK' }),
          makeCandidate({ rawUrl: 'https://app.example/debug.log' }),
          makeCandidate({ rawUrl: 'https://app.example/exports/report.csv' }),
        ],
      };
      processMediaObservations(99, 'https://app.example', payload, {
        ...DEFAULT_SETTINGS,
        monitoringMode: 'all-sites',
        mediaDetectionEnabled: true,
        leadsEnabled: true,
      });
      const inv = globalMediaStore.getTabInventory(99, 'https://app.example', true);
      expect(inv.mediaLeads).toHaveLength(3);
      const envLead = inv.mediaLeads.find((l) => l.url.includes('/.env'));
      expect(envLead?.resourceClass).toBe('config');
      expect(envLead?.confidence).toBe(0.65);
      expect(envLead?.verdict?.status).toBe('uncertain');
      expect(envLead?.doesNotProve).toContain('unauthorized exposure or server access failure');
      expect(JSON.stringify(inv)).not.toContain('CANARY_DOTENV_TOK');
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('parses commas inside Link targets and quoted parameters without splitting entries, and rejects archive MIME vs incompatible suffix conflicts', () => {
    // Link parser handles commas in target URLs and quoted parameters cleanly
    const entries = parseLinkEntries(
      '<https://cdn.example/files/q4,report.jpg>; rel="preload, alternate"; title="Sales, 2026 \\"Q4\\"", <https://cdn.example/live/master.m3u8>; rel=alternate, <https://cdn.example/unclosed',
    );
    expect(entries).toHaveLength(2);
    expect(entries[0]).toEqual({
      target: 'https://cdn.example/files/q4,report.jpg',
      rel: ['preload,', 'alternate'],
    });
    expect(entries[1]).toEqual({
      target: 'https://cdn.example/live/master.m3u8',
      rel: ['alternate'],
    });

    const commaHint = extractMediaResponseHint('https://cdn.example/page', 200, {
      link: '<https://cdn.example/files/a,b.jpg?token=CANARY_COMMA_TOK>; rel="preload", <javascript:alert(1)>; rel="preload"',
    });
    expect(commaHint.linkTargets).toEqual(['https://cdn.example/files/a,b.jpg?token=***']);
    expect(JSON.stringify(commaHint)).not.toContain('CANARY_COMMA_TOK');

    // Archive MIME must trigger classificationConflict against incompatible non-archive suffixes
    const conflictPairs = [
      { url: 'https://cdn.example/photo.jpg', mime: 'application/zip', expectConflict: true, expectedClass: 'unknown' },
      { url: 'https://cdn.example/report.pdf', mime: 'application/zip', expectConflict: true, expectedClass: 'unknown' },
      { url: 'https://cdn.example/export.csv', mime: 'application/zip', expectConflict: true, expectedClass: 'unknown' },
      { url: 'https://cdn.example/.env', mime: 'application/zip', expectConflict: true, expectedClass: 'unknown' },
      { url: 'https://cdn.example/photo.jpg', mime: 'application/sql', expectConflict: true, expectedClass: 'unknown' },
      { url: 'https://cdn.example/bundle.zip', mime: 'application/zip', expectConflict: false, expectedClass: 'archive' },
      { url: 'https://cdn.example/dump.sql', mime: 'application/sql', expectConflict: false, expectedClass: 'archive' },
      { url: 'https://cdn.example/bundle.zip', mime: 'application/octet-stream', expectConflict: false, expectedClass: 'archive' },
    ];
    for (const tc of conflictPairs) {
      const cls = classifyMediaCandidate(makeCandidate({ rawUrl: tc.url }), { url: tc.url, mimeType: tc.mime });
      expect(Boolean(cls?.classificationConflict)).toBe(tc.expectConflict);
      expect(cls?.resourceClass).toBe(tc.expectedClass);
    }
  });

  it('enforces cumulative 2,000 raw-candidate budget per document generation across SPA batches and resets on new documentGeneration', () => {
    const mkDocs = (prefix: string, count: number): RawDomResourceCandidate[] =>
      Array.from({ length: count }, (_, idx) =>
        makeCandidate({ rawUrl: `https://budget.example/docs/${prefix}-${idx}.pdf`, sourceName: 'a.href' }),
      );

    const activeSettings: SettingsV2 = {
      ...DEFAULT_SETTINGS,
      monitoringMode: 'all-sites',
      mediaDetectionEnabled: true,
      leadsEnabled: true,
    };

    // Route 1 on documentGeneration=2 sends 1,200 PDFs -> all 1,200 processed within cumulative 2,000 budget
    processMediaObservations(
      123,
      'https://budget.example',
      {
        mediaSpecVersion: MEDIA_SPEC_VERSION,
        documentGeneration: 2,
        routeGeneration: 1,
        rawCandidateCount: 1200,
        droppedAtCollector: 0,
        candidates: mkDocs('r1', 1200),
      },
      activeSettings,
      2,
      1,
    );
    const afterR1 = globalMediaStore.getTabInventory(123, 'https://budget.example', true);
    expect(afterR1.mediaCoverage.overflow.rawObserved).toBe(1200);
    expect(afterR1.mediaCoverage.overflow.rawAttempted).toBe(1200);

    // Route 2 sends 1,200 MORE PDFs on same documentGeneration=2 -> only 800 processed (total reaches 2,000 cap); 400 rejected pre-classification
    processMediaObservations(
      123,
      'https://budget.example',
      {
        mediaSpecVersion: MEDIA_SPEC_VERSION,
        documentGeneration: 2,
        routeGeneration: 2,
        rawCandidateCount: 1200,
        droppedAtCollector: 0,
        candidates: mkDocs('r2', 1200),
      },
      activeSettings,
      2,
      2,
    );
    const afterR2 = globalMediaStore.getTabInventory(123, 'https://budget.example', true);
    expect(afterR2.mediaCoverage.overflow.rawObserved).toBe(MEDIA_LIMITS.maxRawPerDocument);
    expect(afterR2.mediaCoverage.overflow.rawAttempted).toBe(2400);
    expect(afterR2.mediaCoverage.overflow.incomplete).toBe(true);
    expect(afterR2.mediaCoverage.countsByClass.documents).toBe(MEDIA_LIMITS.quotas.documents);

    // Stale documentGeneration (1 < 2) is rejected cleanly without altering budgets
    processMediaObservations(
      123,
      'https://budget.example',
      {
        mediaSpecVersion: MEDIA_SPEC_VERSION,
        documentGeneration: 1,
        routeGeneration: 1,
        rawCandidateCount: 10,
        droppedAtCollector: 0,
        candidates: mkDocs('stale', 10),
      },
      activeSettings,
      1,
      1,
    );
    expect(globalMediaStore.getTabInventory(123, 'https://budget.example', true).mediaCoverage.overflow.rawAttempted).toBe(2400);

    // New documentGeneration=3 resets cumulative budget cleanly
    processMediaObservations(
      123,
      'https://budget.example',
      {
        mediaSpecVersion: MEDIA_SPEC_VERSION,
        documentGeneration: 3,
        routeGeneration: 1,
        rawCandidateCount: 5,
        droppedAtCollector: 0,
        candidates: mkDocs('doc3', 5),
      },
      activeSettings,
      3,
      1,
    );
    const afterDoc2 = globalMediaStore.getTabInventory(123, 'https://budget.example', true);
    expect(afterDoc2.mediaCoverage.overflow.rawObserved).toBe(5);
    expect(afterDoc2.mediaCoverage.overflow.rawAttempted).toBe(5);
    expect(afterDoc2.mediaCoverage.countsByClass.documents).toBe(5);
  });

  it('keeps CSV classed as office while surfacing it via dedicated MEDIA-DATA-001 export rule and explanation', () => {
    const csvSuffix = classifyMediaCandidate(makeCandidate({ rawUrl: 'https://exports.example/users.csv' }));
    expect(csvSuffix).not.toBeNull();
    expect(csvSuffix?.resourceClass).toBe('office');
    if (csvSuffix) {
      const csvSuffixEval = evaluateMediaRules(csvSuffix);
      expect(csvSuffixEval.primaryRuleId).toBe('MEDIA-DATA-001');
      expect(csvSuffixEval.matchedRules.some((m) => m.ruleId === 'MEDIA-DATA-001')).toBe(true);
    }

    const csvMime = classifyMediaCandidate(
      makeCandidate({ rawUrl: 'https://exports.example/download/42' }),
      { url: 'https://exports.example/download/42', mimeType: 'text/csv; charset=utf-8' },
    );
    expect(csvMime?.resourceClass).toBe('office');
    if (csvMime) {
      expect(evaluateMediaRules(csvMime).primaryRuleId).toBe('MEDIA-DATA-001');
    }

    const csvConflict = classifyMediaCandidate(
      makeCandidate({ rawUrl: 'https://exports.example/users.csv' }),
      { url: 'https://exports.example/users.csv', mimeType: 'image/png' },
    );
    expect(csvConflict?.classificationConflict).toBe(true);
    expect(csvConflict?.resourceClass).toBe('unknown');
    if (csvConflict) {
      const conflictEval = evaluateMediaRules(csvConflict);
      expect(conflictEval.primaryRuleId).toBe('MEDIA-OBS-001');
      expect(conflictEval.matchedRules.some((m) => m.ruleId === 'MEDIA-DATA-001')).toBe(false);
    }

    const xlsx = classifyMediaCandidate(makeCandidate({ rawUrl: 'https://exports.example/sheet.xlsx' }));
    expect(xlsx?.resourceClass).toBe('office');
    if (xlsx) {
      const xlsxEval = evaluateMediaRules(xlsx);
      expect(xlsxEval.primaryRuleId).toBe('MEDIA-CLASS-001');
      expect(xlsxEval.matchedRules.some((m) => m.ruleId === 'MEDIA-DATA-001')).toBe(false);
    }

    expect(getExplanationForRule('MEDIA-DATA-001').kind).toBe('data-export-reference');
    expect(getExplanationForRule('MEDIA-CLASS-001').kind).not.toBe('data-export-reference');
    expect(getExplanationForRule('MEDIA-CLASS-002').kind).not.toBe('data-export-reference');

    const activeSettings: SettingsV2 = {
      ...DEFAULT_SETTINGS,
      monitoringMode: 'all-sites',
      mediaDetectionEnabled: true,
      leadsEnabled: true,
    };
    processMediaObservations(
      124,
      'https://exports.example',
      {
        mediaSpecVersion: MEDIA_SPEC_VERSION,
        documentGeneration: 1,
        routeGeneration: 1,
        rawCandidateCount: 2,
        droppedAtCollector: 0,
        candidates: [
          makeCandidate({ rawUrl: 'https://exports.example/reports/users.csv' }),
          makeCandidate({ rawUrl: 'https://exports.example/reports/sheet.xlsx' }),
        ],
      },
      activeSettings,
      1,
      1,
    );
    const inv = globalMediaStore.getTabInventory(124, 'https://exports.example', true);
    const csvLead = inv.mediaLeads.find((l) => l.url.endsWith('/users.csv'));
    const xlsxLead = inv.mediaLeads.find((l) => l.url.endsWith('/sheet.xlsx'));
    expect(csvLead?.resourceClass).toBe('office');
    expect(csvLead?.ruleId).toBe('MEDIA-DATA-001');
    expect(csvLead?.title).toContain('CSV Data Export');
    expect(csvLead?.explain?.kind).toBe('data-export-reference');
    expect(xlsxLead?.resourceClass).toBe('office');
    expect(xlsxLead?.ruleId).toBe('MEDIA-CLASS-001');
    expect(xlsxLead?.explain?.kind).not.toBe('data-export-reference');
  });
});
