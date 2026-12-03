/**
 * Bounded per-document storage for V1 Media & Document inventory (`F8`, `subtype: 'media-resource'`)
 * plus origin/spec-versioned local dismissals with 7-day TTL (§16.1, §16.8–§16.10, §7).
 *
 * Guarantees:
 * - Separate from LeadStore's 200-item F1–F7 `originLeads` budget so media bursts never evict security leads.
 * - Retains independent per-asset `scopeStatus` (including third-party `out-of-scope` CDN assets).
 * - Preserves document-wide raw/retained limits (2,000 / 500) across SPA `routeGeneration` transitions.
 * - Never persists raw URLs, query parameters, fragments, or response bodies.
 */

import {
  sha256Hex,
  maskLocation,
  maskSecret,
  sanitizeEvidenceExcerpt,
  MAX_EVIDENCE_EXCERPT_CHARS,
} from '../sieve/mask';
import { redactAllSecrets } from '../../shared/reporting/report-builder';
import {
  enforceMediaDocumentQuotas,
  mapClassToQuotaBucket,
} from '../detectors/media-classifier';
import {
  MEDIA_SPEC_VERSION,
  MEDIA_DISMISSAL_TTL_MS,
  MEDIA_CSS_URL_SUPPORTED,
  VALID_MEDIA_OBSERVED_VIA,
  VALID_MEDIA_OBSERVATION_KINDS,
  VALID_MEDIA_RELATION_TYPES,
  VALID_MEDIA_RELATION_STRENGTHS,
  VALID_MEDIA_SIGNED_FAMILIES,
  type MediaCoverageSummary,
  type MediaDismissalRecord,
  type MediaObservationMetadata,
  type MediaQuotaBucket,
} from '../media-contracts';
import type { Lead } from '../types';

const MEDIA_DISMISSALS_STORAGE_KEY = 'aculyx_media_dismissals_v1';
const MAX_STORED_DISMISSALS = 500;
const MAX_STORED_MEDIA_TABS = 30;

interface TabMediaDocumentBucket {
  origin: string;
  documentGeneration: number;
  routeGeneration: number;
  rawObserved: number;
  collectorDropped: number;
  timingBufferFull: boolean;
  isIncognito: boolean;
  /** Map keyed by sanitized identity -> lead + unique transient variant hashes (kept only in RAM). */
  items: Map<string, { lead: Lead; variants: Set<string> }>;
  updatedAt: number;
}

/** Sanitizes additive MediaObservationMetadata cleanly; rejects non-http/https and strips tokens. */
export function sanitizeMediaObservation(
  raw: unknown,
  options: { includeIdentity?: boolean } = { includeIdentity: true },
): MediaObservationMetadata | undefined {
  if (typeof raw !== 'object' || raw === null) return undefined;
  const r = raw as Record<string, unknown>;

  const rawSanitizedUrl = typeof r.sanitizedUrl === 'string' ? r.sanitizedUrl : '';
  const maskedUrl = maskLocation(rawSanitizedUrl);
  const sanitizedUrl = rawSanitizedUrl === 'blob:[opaque]'
    ? 'blob:[opaque]'
    : (maskedUrl.length > 0 ? maskedUrl : redactAllSecrets(rawSanitizedUrl.slice(0, 512)));
  if (sanitizedUrl.length === 0) return undefined;

  const resourceClass = typeof r.resourceClass === 'string' && r.resourceClass.length > 0
    ? redactAllSecrets(r.resourceClass.slice(0, 32))
    : 'unknown';
  const subtype = typeof r.subtype === 'string' && r.subtype.length > 0
    ? redactAllSecrets(r.subtype.slice(0, 48))
    : 'media-resource';

  const observedVia = typeof r.observedVia === 'string' && VALID_MEDIA_OBSERVED_VIA.has(r.observedVia)
    ? (r.observedVia as MediaObservationMetadata['observedVia'])
    : 'dom-attribute';
  const observationKind = typeof r.observationKind === 'string' && VALID_MEDIA_OBSERVATION_KINDS.has(r.observationKind)
    ? (r.observationKind as MediaObservationMetadata['observationKind'])
    : 'declared-reference';

  const scopeStatus: Lead['scopeStatus'] =
    r.scopeStatus === 'in-scope' || r.scopeStatus === 'out-of-scope' ? r.scopeStatus : 'unknown';

  const signedUrlFamily = typeof r.signedUrlFamily === 'string' && VALID_MEDIA_SIGNED_FAMILIES.has(r.signedUrlFamily)
    ? (r.signedUrlFamily as MediaObservationMetadata['signedUrlFamily'])
    : 'none';

  const relationType = typeof r.relationType === 'string' && VALID_MEDIA_RELATION_TYPES.has(r.relationType)
    ? (r.relationType as MediaObservationMetadata['relationType'])
    : undefined;
  const relationStrength = typeof r.relationStrength === 'string' && VALID_MEDIA_RELATION_STRENGTHS.has(r.relationStrength)
    ? (r.relationStrength as MediaObservationMetadata['relationStrength'])
    : undefined;

  const evidenceStage: MediaObservationMetadata['evidenceStage'] =
    r.evidenceStage === 'observed' || r.evidenceStage === 'classified' || r.evidenceStage === 'correlated' || r.evidenceStage === 'potential-exposure'
      ? r.evidenceStage
      : 'observed';

  const allowedStates = new Set<MediaObservationMetadata['evidenceStates'][number]>([
    'observed-in-page',
    'declared-reference',
    'browser-resource-entry',
    'response-metadata-observed',
    'relationship-inferred',
    'access-not-checked',
  ]);
  const evidenceStates = Array.isArray(r.evidenceStates)
    ? r.evidenceStates.filter((s): s is MediaObservationMetadata['evidenceStates'][number] => typeof s === 'string' && allowedStates.has(s as MediaObservationMetadata['evidenceStates'][number]))
    : ['observed-in-page' as const, 'access-not-checked' as const];

  const identity =
    options.includeIdentity === true && typeof r.identity === 'string' && /^[a-f0-9]{16,128}$/i.test(r.identity)
      ? r.identity.toLowerCase()
      : undefined;

  return {
    mediaSpecVersion: MEDIA_SPEC_VERSION,
    resourceClass,
    subtype,
    observedVia,
    observationKind,
    ...(typeof r.sourceName === 'string' && r.sourceName.length > 0
      ? { sourceName: redactAllSecrets(r.sourceName.slice(0, 64)) }
      : {}),
    ...(typeof r.initiatorType === 'string' && r.initiatorType.length > 0
      ? { initiatorType: redactAllSecrets(r.initiatorType.slice(0, 32)) }
      : {}),
    sanitizedUrl,
    ...(identity !== undefined ? { identity } : {}),
    ...(typeof r.variantCount === 'number' && Number.isFinite(r.variantCount)
      ? { variantCount: Math.max(1, Math.min(10000, Math.floor(r.variantCount))) }
      : {}),
    ...(typeof r.mimeType === 'string' && r.mimeType.length > 0
      ? { mimeType: redactAllSecrets(r.mimeType.slice(0, 128)) }
      : {}),
    ...(typeof r.suffixClass === 'string' && r.suffixClass.length > 0
      ? { suffixClass: redactAllSecrets(r.suffixClass.slice(0, 24)) }
      : {}),
    ...(r.hostedService === true ? { hostedService: true } : {}),
    ...(r.classificationConflict === true ? { classificationConflict: true } : {}),
    evidenceStage,
    hadQuery: r.hadQuery === true,
    sensitiveQueryKeyPresent: r.sensitiveQueryKeyPresent === true,
    queryRedacted: r.queryRedacted === true,
    signedUrlFamily,
    ...(Array.isArray(r.representationFlags)
      ? { representationFlags: r.representationFlags.filter((f): f is string => typeof f === 'string').slice(0, 8).map((f) => redactAllSecrets(f.slice(0, 32))) }
      : {}),
    ...(r.listingQueryClue === true ? { listingQueryClue: true } : {}),
    ...(typeof r.expiryBucket === 'string' ? { expiryBucket: r.expiryBucket as MediaObservationMetadata['expiryBucket'] } : {}),
    ...(typeof r.sizeBucket === 'string' ? { sizeBucket: r.sizeBucket as MediaObservationMetadata['sizeBucket'] } : {}),
    ...(typeof r.etagShape === 'string' ? { etagShape: r.etagShape as MediaObservationMetadata['etagShape'] } : {}),
    ...(r.dispositionMismatch === true ? { dispositionMismatch: true } : {}),
    ...(relationType !== undefined ? { relationType } : {}),
    ...(relationStrength !== undefined ? { relationStrength } : {}),
    ...(typeof r.relatedSanitizedUrl === 'string' && r.relatedSanitizedUrl.length > 0
      ? { relatedSanitizedUrl: r.relatedSanitizedUrl === 'blob:[opaque]' ? 'blob:[opaque]' : maskLocation(r.relatedSanitizedUrl) }
      : {}),
    ...(typeof r.relationGroupId === 'string' && r.relationGroupId.length > 0
      ? { relationGroupId: redactAllSecrets(r.relationGroupId.slice(0, 48)) }
      : {}),
    evidenceStates,
    scopeStatus,
    documentGeneration: typeof r.documentGeneration === 'number' && Number.isFinite(r.documentGeneration) ? Math.max(1, Math.floor(r.documentGeneration)) : 1,
    routeGeneration: typeof r.routeGeneration === 'number' && Number.isFinite(r.routeGeneration) ? Math.max(1, Math.floor(r.routeGeneration)) : 1,
    observedAt: typeof r.observedAt === 'number' && Number.isFinite(r.observedAt) ? r.observedAt : Date.now(),
    ...(typeof r.isBareImage === 'boolean' ? { isBareImage: r.isBareImage } : {}),
    ...(typeof r.hasSensitiveContextClue === 'boolean' ? { hasSensitiveContextClue: r.hasSensitiveContextClue } : {}),
  };
}

export function buildMediaDismissalKey(topOrigin: string, resourceClass: string, identity: string): string {
  return sha256Hex(`${MEDIA_SPEC_VERSION}|${topOrigin}|${resourceClass}|${identity}`).slice(0, 24);
}

export class MediaInventoryStore {
  private readonly tabBuckets = new Map<number, TabMediaDocumentBucket>();
  private readonly dismissals = new Map<string, MediaDismissalRecord>();
  private dismissalsLoaded = false;

  private hasStorageLocal(): boolean {
    return typeof chrome !== 'undefined' && Boolean(chrome?.storage?.local);
  }

  public async ensureDismissalsLoaded(): Promise<void> {
    if (this.dismissalsLoaded) return;
    this.dismissalsLoaded = true;
    if (!this.hasStorageLocal()) return;
    try {
      const res = await chrome.storage.local.get([MEDIA_DISMISSALS_STORAGE_KEY]);
      const rawList = res[MEDIA_DISMISSALS_STORAGE_KEY] as unknown;
      if (!Array.isArray(rawList)) return;
      const now = Date.now();
      let pruned = false;
      for (const item of rawList) {
        if (typeof item !== 'object' || item === null) continue;
        const r = item as Partial<MediaDismissalRecord>;
        if (
          typeof r.key !== 'string' ||
          typeof r.topOrigin !== 'string' ||
          typeof r.resourceClass !== 'string' ||
          typeof r.identity !== 'string' ||
          typeof r.sanitizedUrl !== 'string' ||
          r.specVersion !== MEDIA_SPEC_VERSION ||
          typeof r.expiresAt !== 'number' ||
          r.expiresAt <= now
        ) {
          pruned = true;
          continue;
        }
        const maskedDismissed = maskLocation(r.sanitizedUrl);
        this.dismissals.set(r.key, {
          key: r.key,
          topOrigin: redactAllSecrets(r.topOrigin.slice(0, 200)),
          resourceClass: redactAllSecrets(r.resourceClass.slice(0, 32)),
          identity: r.identity.slice(0, 128),
          specVersion: MEDIA_SPEC_VERSION,
          sanitizedUrl: maskedDismissed.length > 0 ? maskedDismissed : redactAllSecrets(r.sanitizedUrl.slice(0, 512)),
          dismissedAt: typeof r.dismissedAt === 'number' ? r.dismissedAt : now,
          expiresAt: r.expiresAt,
        });
      }
      if (pruned) {
        await this.persistDismissals();
      }
    } catch {
      // Fallback safely
    }
  }

  private async persistDismissals(): Promise<void> {
    if (!this.hasStorageLocal()) return;
    try {
      const now = Date.now();
      const valid = Array.from(this.dismissals.values())
        .filter((d) => d.expiresAt > now && d.specVersion === MEDIA_SPEC_VERSION)
        .slice(-MAX_STORED_DISMISSALS);
      await chrome.storage.local.set({ [MEDIA_DISMISSALS_STORAGE_KEY]: valid });
    } catch {
      // Ignore storage quota errors
    }
  }

  private getOrResetBucket(
    tabId: number,
    origin: string,
    documentGeneration: number,
    routeGeneration: number,
    isIncognito: boolean,
  ): TabMediaDocumentBucket | null {
    const existing = this.tabBuckets.get(tabId);
    if (existing !== undefined) {
      if (existing.origin === origin && documentGeneration < existing.documentGeneration) {
        // Stale document generation rejected fail-closed (§16.10)
        return null;
      }
      if (existing.origin !== origin || documentGeneration > existing.documentGeneration) {
        // New document resets per-document counters cleanly
        const fresh: TabMediaDocumentBucket = {
          origin,
          documentGeneration,
          routeGeneration,
          rawObserved: 0,
          collectorDropped: 0,
          timingBufferFull: false,
          isIncognito,
          items: new Map(),
          updatedAt: Date.now(),
        };
        this.tabBuckets.set(tabId, fresh);
        return fresh;
      }
      // Same document, possible SPA route change: preserve document caps & counters!
      existing.routeGeneration = Math.max(existing.routeGeneration, routeGeneration);
      existing.updatedAt = Date.now();
      return existing;
    }

    if (this.tabBuckets.size >= MAX_STORED_MEDIA_TABS) {
      // Evict oldest inactive tab bucket
      let oldestTab: number | undefined;
      let oldestTime = Infinity;
      for (const [k, b] of this.tabBuckets) {
        if (b.updatedAt < oldestTime) {
          oldestTime = b.updatedAt;
          oldestTab = k;
        }
      }
      if (oldestTab !== undefined) this.tabBuckets.delete(oldestTab);
    }

    const bucket: TabMediaDocumentBucket = {
      origin,
      documentGeneration,
      routeGeneration,
      rawObserved: 0,
      collectorDropped: 0,
      timingBufferFull: false,
      isIncognito,
      items: new Map(),
      updatedAt: Date.now(),
    };
    this.tabBuckets.set(tabId, bucket);
    return bucket;
  }

  /** Ingests classified/correlated F8 media leads for a document, enforcing per-document & per-class quotas. */
  public ingestDocumentBatch(params: {
    tabId: number;
    origin: string;
    documentGeneration: number;
    routeGeneration: number;
    rawCandidateCount: number;
    collectorDropped: number;
    timingBufferFull?: boolean | undefined;
    isIncognito?: boolean | undefined;
    entries: Array<{ lead: Lead; variantHash: string }>;
  }): { rejectedStale: boolean } {
    const {
      tabId,
      origin,
      documentGeneration,
      routeGeneration,
      rawCandidateCount,
      collectorDropped,
      timingBufferFull = false,
      isIncognito = false,
      entries,
    } = params;

    const bucket = this.getOrResetBucket(tabId, origin, documentGeneration, routeGeneration, isIncognito);
    if (!bucket) return { rejectedStale: true };

    bucket.rawObserved += Math.max(0, rawCandidateCount);
    bucket.collectorDropped += Math.max(0, collectorDropped);
    if (timingBufferFull) bucket.timingBufferFull = true;

    for (const { lead, variantHash } of entries) {
      const obs = sanitizeMediaObservation(lead.mediaObservation, { includeIdentity: true });
      if (!obs) continue;
      const key = obs.identity ?? lead.id;
      const existing = bucket.items.get(key);
      if (existing !== undefined) {
        existing.variants.add(variantHash);
        const existingObs = existing.lead.mediaObservation;
        if (existingObs) {
          existingObs.variantCount = existing.variants.size;
          if (obs.observationKind === 'response-metadata' && existingObs.observationKind !== 'response-metadata') {
            existingObs.observationKind = 'response-metadata';
            if (obs.mimeType !== undefined) existingObs.mimeType = obs.mimeType;
            if (obs.sizeBucket !== undefined) existingObs.sizeBucket = obs.sizeBucket;
            if (obs.etagShape !== undefined) existingObs.etagShape = obs.etagShape;
            if (!existingObs.evidenceStates.includes('response-metadata-observed')) {
              existingObs.evidenceStates = [...existingObs.evidenceStates, 'response-metadata-observed'];
            }
          }
          if (obs.relationType !== undefined && existingObs.relationType === undefined) {
            existingObs.relationType = obs.relationType;
            existingObs.relationStrength = obs.relationStrength;
            existingObs.relatedSanitizedUrl = obs.relatedSanitizedUrl;
          }
        }
        existing.lead.timestamp = Math.max(existing.lead.timestamp, lead.timestamp);
      } else {
        const cleanLoc = maskLocation(obs.sanitizedUrl);
        const excerptResult =
          typeof lead.evidence.sanitizedExcerpt === 'string' && lead.evidence.sanitizedExcerpt.length > 0
            ? sanitizeEvidenceExcerpt(
                lead.evidence.sanitizedExcerpt,
                MAX_EVIDENCE_EXCERPT_CHARS,
                lead.evidence.excerptTruncated === true,
              )
            : undefined;
        const cleanLead: Lead = {
          ...lead,
          family: 'F8',
          subtype: typeof lead.subtype === 'string' && lead.subtype.length > 0 ? lead.subtype : 'media-resource',
          resourceClass: obs.resourceClass,
          evidence: {
            preview: maskSecret(obs.sanitizedUrl),
            location: cleanLoc.length > 0 ? cleanLoc : maskSecret(obs.sanitizedUrl),
            ...(lead.evidence.context !== undefined && lead.evidence.context.length > 0
              ? { context: redactAllSecrets(lead.evidence.context.slice(0, 600)) }
              : {}),
            ...(lead.evidence.extractedNames !== undefined
              ? { extractedNames: lead.evidence.extractedNames.slice(0, 12).map((n) => redactAllSecrets(n.slice(0, 150))) }
              : {}),
            ...(excerptResult !== undefined ? { sanitizedExcerpt: excerptResult.excerpt } : {}),
            ...(excerptResult !== undefined && excerptResult.truncated ? { excerptTruncated: true } : {}),
          },
          mediaObservation: obs,
        };
        const variants = new Set<string>([variantHash]);
        bucket.items.set(key, { lead: cleanLead, variants });
      }
    }

    return { rejectedStale: false };
  }

  /** Returns retained leads, overflow/coverage metadata, and active non-expired dismissals for a tab/origin. */
  public getTabInventory(
    tabId: number | undefined,
    origin: string,
    enabled: boolean,
  ): {
    mediaLeads: Lead[];
    mediaCoverage: MediaCoverageSummary;
    mediaDismissals: MediaDismissalRecord[];
  } {
    const emptyCounts: Record<MediaQuotaBucket, number> = {
      documents: 0,
      manifestsAndSidecars: 0,
      audioVideo: 0,
      images: 0,
      unknownOther: 0,
    };
    const emptyDropped = { ...emptyCounts };
    const unsupportedSources: string[] = [];
    if (!MEDIA_CSS_URL_SUPPORTED) {
      unsupportedSources.push('CSS url() styles omitted in V1');
    }
    unsupportedSources.push(
      'Cross-origin iframe DOM & external stylesheets omitted',
      'Service Worker cache & IndexedDB contents omitted',
    );

    const bucket = tabId !== undefined && tabId >= 0
      ? this.tabBuckets.get(tabId)
      : Array.from(this.tabBuckets.values()).find((b) => b.origin === origin);

    const now = Date.now();
    const activeDismissals = Array.from(this.dismissals.values()).filter(
      (d) => d.topOrigin === origin && d.expiresAt > now && d.specVersion === MEDIA_SPEC_VERSION,
    );

    if (!enabled || !bucket) {
      return {
        mediaLeads: [],
        mediaDismissals: activeDismissals,
        mediaCoverage: {
          mediaSpecVersion: MEDIA_SPEC_VERSION,
          enabled,
          documentGeneration: bucket?.documentGeneration ?? 1,
          routeGeneration: bucket?.routeGeneration ?? 1,
          overflow: {
            rawObserved: bucket?.rawObserved ?? 0,
            retainedTotal: 0,
            droppedTotal: bucket?.collectorDropped ?? 0,
            droppedByClass: emptyDropped,
            incomplete: !enabled ? false : (Boolean(bucket?.timingBufferFull) || (bucket?.collectorDropped ?? 0) > 0),
          },
          countsByClass: emptyCounts,
          bareImageCount: 0,
          actionableCount: 0,
          unsupportedSources,
          blindSpots: [
            ...unsupportedSources,
            'Resource absence is never proof that media assets are restricted or absent.',
          ],
        },
      };
    }

    const allLeads = Array.from(bucket.items.values()).map((e) => e.lead);
    const { retained, overflow, countsByClass } = enforceMediaDocumentQuotas(
      allLeads,
      bucket.rawObserved,
      bucket.collectorDropped,
    );

    const blindSpots = [
      ...unsupportedSources,
      ...(bucket.timingBufferFull ? ['Browser Performance Resource Timing buffer reached capacity; some timing entries may be missing.'] : []),
      ...(overflow.incomplete ? [`Document cap reached: ${overflow.droppedTotal} candidate(s) truncated cleanly by quota.`] : []),
    ];

    let bareImageCount = 0;
    let actionableCount = 0;
    for (const item of retained) {
      if (item.mediaObservation?.isBareImage === true) bareImageCount += 1;
      else actionableCount += 1;
    }

    return {
      mediaLeads: retained,
      mediaDismissals: activeDismissals,
      mediaCoverage: {
        mediaSpecVersion: MEDIA_SPEC_VERSION,
        enabled,
        documentGeneration: bucket.documentGeneration,
        routeGeneration: bucket.routeGeneration,
        overflow,
        countsByClass,
        bareImageCount,
        actionableCount,
        unsupportedSources,
        blindSpots,
      },
    };
  }

  public async dismissMedia(params: {
    topOrigin: string;
    resourceClass: string;
    identity: string;
    sanitizedUrl: string;
    tabId?: number | undefined;
    ttlMs?: number | undefined;
  }): Promise<void> {
    await this.ensureDismissalsLoaded();
    const now = Date.now();
    const ttl = params.ttlMs ?? MEDIA_DISMISSAL_TTL_MS;
    const key = buildMediaDismissalKey(params.topOrigin, params.resourceClass, params.identity);
    const record: MediaDismissalRecord = {
      key,
      topOrigin: redactAllSecrets(params.topOrigin.slice(0, 200)),
      resourceClass: redactAllSecrets(params.resourceClass.slice(0, 32)),
      identity: params.identity.slice(0, 128),
      specVersion: MEDIA_SPEC_VERSION,
      sanitizedUrl: params.sanitizedUrl === 'blob:[opaque]' ? 'blob:[opaque]' : maskLocation(params.sanitizedUrl),
      dismissedAt: now,
      expiresAt: now + ttl,
    };
    this.dismissals.set(key, record);

    const isIncog = params.tabId !== undefined && this.tabBuckets.get(params.tabId)?.isIncognito === true;
    if (!isIncog) {
      await this.persistDismissals();
    }
  }

  public async restoreMedia(topOrigin: string, resourceClass: string, identity: string): Promise<void> {
    await this.ensureDismissalsLoaded();
    const key = buildMediaDismissalKey(topOrigin, resourceClass, identity);
    if (this.dismissals.delete(key)) {
      await this.persistDismissals();
    }
  }

  public async clearAllDismissals(): Promise<void> {
    this.dismissals.clear();
    if (this.hasStorageLocal()) {
      await chrome.storage.local.remove([MEDIA_DISMISSALS_STORAGE_KEY]).catch(() => undefined);
    }
  }

  public clearTab(tabId: number): void {
    this.tabBuckets.delete(tabId);
  }

  public clearAll(): void {
    this.tabBuckets.clear();
  }
}

export const globalMediaStore = new MediaInventoryStore();
export { mapClassToQuotaBucket };
