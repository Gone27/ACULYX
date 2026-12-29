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
  selectPrimaryRuleFromMatches,
} from '../detectors/media-classifier';
import {
  correlateMediaObservations,
  type MediaCorrelationEntry,
} from '../detectors/media-correlation';
import { readExplanation } from '../explanation';
import { verifyLeadPassive } from '../verify/passive';
import {
  MEDIA_SPEC_VERSION,
  MEDIA_DISMISSAL_TTL_MS,
  MEDIA_LIMITS,
  MEDIA_UNSUPPORTED_SOURCES,
  VALID_MEDIA_OBSERVED_VIA,
  VALID_MEDIA_OBSERVATION_KINDS,
  VALID_MEDIA_RELATION_TYPES,
  VALID_MEDIA_RELATION_STRENGTHS,
  VALID_MEDIA_SIGNED_FAMILIES,
  type MediaCoverageSummary,
  type MediaObservedVia,
  type MediaDismissalRecord,
  type MediaObservationMetadata,
  type MediaQuotaBucket,
  type MediaSourceLedger,
  type RawDomResourceCandidate,
} from '../media-contracts';
import type { Lead } from '../types';

const MEDIA_DISMISSALS_STORAGE_KEY = 'aculyx_media_dismissals_v1';
const MAX_STORED_DISMISSALS = 500;
const MAX_STORED_MEDIA_TABS = 30;

interface TabMediaDocumentBucket {
  origin: string;
  documentGeneration: number;
  routeGeneration: number;
  rawAttempted: number;
  rawObserved: number;
  rawImageProcessed: number;
  collectorDropped: number;
  collectorDropsBySource: Partial<Record<MediaObservedVia, number>>;
  admissionDroppedByClass: Record<MediaQuotaBucket, number>;
  sourceLedger: MediaSourceLedger;
  workerRejected: number;
  duplicateMerged: number;
  newAdmitted: number;
  evictedByQuota: number;
  detachedRelationKeys: Set<string>;
  correlationHints: Map<string, { groupId?: string | undefined; relationHint?: RawDomResourceCandidate['relationHint']; etagDigest?: string | undefined }>;
  timingBufferFull: boolean;
  isIncognito: boolean;
  /** Map keyed by sanitized identity -> lead + unique transient variant hashes (kept only in RAM, strictly bounded <= 500). */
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
    ...(r.basenameMismatch === true ? { basenameMismatch: true } : {}),
    ...(typeof r.declaredReferenceObserved === 'boolean' ? { declaredReferenceObserved: r.declaredReferenceObserved } : {}),
    ...(typeof r.resourceTimingEntryObserved === 'boolean' ? { resourceTimingEntryObserved: r.resourceTimingEntryObserved } : {}),
    ...(typeof r.responseMetadataObserved === 'boolean' ? { responseMetadataObserved: r.responseMetadataObserved } : {}),
    ...(Array.isArray(r.matchedRules)
      ? {
          matchedRules: r.matchedRules
            .filter((m: unknown): m is { ruleId: string; category: string; detail: string } => {
              if (typeof m !== 'object' || m === null) return false;
              const rec = m as Record<string, unknown>;
              return typeof rec.ruleId === 'string' && typeof rec.category === 'string' && typeof rec.detail === 'string';
            })
            .slice(0, 12)
            .map((m) => ({
              ruleId: redactAllSecrets(m.ruleId.slice(0, 32)),
              category: m.category as NonNullable<MediaObservationMetadata['matchedRules']>[number]['category'],
              detail: redactAllSecrets(m.detail.slice(0, 160)),
            })),
        }
      : {}),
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

function createEmptyClassCounts(): Record<MediaQuotaBucket, number> {
  return {
    documents: 0,
    manifestsAndSidecars: 0,
    audioVideo: 0,
    images: 0,
    unknownOther: 0,
  };
}

function buildDeterministicMediaExcerpt(obs: MediaObservationMetadata): string {
  const matchedList = (obs.matchedRules ?? []).map((m) => `${m.ruleId} (${m.category})`).join(', ');
  return [
    `Resource class: ${obs.resourceClass}`,
    `Sanitized URL: ${obs.sanitizedUrl}`,
    ...(matchedList.length > 0 ? [`Matched rules: ${matchedList}`] : []),
    `Observed via: ${obs.observedVia} (${obs.sourceName ?? 'unknown'}) | Kind: ${obs.observationKind}`,
    `MIME: ${obs.mimeType ?? 'unknown'}${typeof obs.suffixClass === 'string' && obs.suffixClass.length > 0 ? ` | Suffix: .${obs.suffixClass}` : ''}${obs.classificationConflict === true ? ' (MIME/suffix mismatch)' : ''}`,
    `Query/Token Clues: ${obs.signedUrlFamily}${obs.sensitiveQueryKeyPresent ? ' (query values redacted)' : ''}`,
    `States: ${obs.evidenceStates.join(', ')}`,
  ].join('\n');
}

function mergeLeadIntoExisting(
  existingEntry: { lead: Lead; variants: Set<string> },
  incomingLead: Lead,
  incomingObs: MediaObservationMetadata,
  variantHash: string,
): void {
  existingEntry.variants.add(variantHash);
  const baseLead = existingEntry.lead;
  const existingObs = baseLead.mediaObservation;
  if (!existingObs) return;

  existingObs.variantCount = existingEntry.variants.size;
  if (incomingObs.declaredReferenceObserved === true) existingObs.declaredReferenceObserved = true;
  if (incomingObs.resourceTimingEntryObserved === true) existingObs.resourceTimingEntryObserved = true;
  if (incomingObs.responseMetadataObserved === true) existingObs.responseMetadataObserved = true;
  if (incomingObs.hadQuery) existingObs.hadQuery = true;
  if (incomingObs.sensitiveQueryKeyPresent) existingObs.sensitiveQueryKeyPresent = true;
  if (incomingObs.queryRedacted) existingObs.queryRedacted = true;
  if (incomingObs.listingQueryClue === true) existingObs.listingQueryClue = true;
  if (incomingObs.hasSensitiveContextClue === true) existingObs.hasSensitiveContextClue = true;
  if (incomingObs.isBareImage === false) existingObs.isBareImage = false;
  if (incomingObs.hostedService === true) existingObs.hostedService = true;
  if (incomingObs.classificationConflict === true) existingObs.classificationConflict = true;
  if (incomingObs.dispositionMismatch === true) existingObs.dispositionMismatch = true;
  if (incomingObs.basenameMismatch === true) existingObs.basenameMismatch = true;

  if (existingObs.signedUrlFamily === 'none' && incomingObs.signedUrlFamily !== 'none') {
    existingObs.signedUrlFamily = incomingObs.signedUrlFamily;
  } else if (incomingObs.signedUrlFamily !== 'none' && existingObs.signedUrlFamily === 'generic-token') {
    existingObs.signedUrlFamily = incomingObs.signedUrlFamily;
  }

  if (existingObs.expiryBucket === undefined || existingObs.expiryBucket === 'none') {
    if (incomingObs.expiryBucket !== undefined && incomingObs.expiryBucket !== 'none') {
      existingObs.expiryBucket = incomingObs.expiryBucket;
    }
  }

  if (incomingObs.representationFlags && incomingObs.representationFlags.length > 0) {
    const mergedFlags = new Set([...(existingObs.representationFlags ?? []), ...incomingObs.representationFlags]);
    existingObs.representationFlags = [...mergedFlags].sort().slice(0, 8);
  }

  if (incomingObs.initiatorType !== undefined && (existingObs.initiatorType === undefined || incomingObs.initiatorType < existingObs.initiatorType)) {
    existingObs.initiatorType = incomingObs.initiatorType;
  }

  // Merge states canonically in deterministic order
  const canonicalOrder: MediaObservationMetadata['evidenceStates'] = [
    'observed-in-page',
    'declared-reference',
    'browser-resource-entry',
    'response-metadata-observed',
    'relationship-inferred',
    'access-not-checked',
  ];
  const stateSet = new Set([...existingObs.evidenceStates, ...incomingObs.evidenceStates]);
  existingObs.evidenceStates = canonicalOrder.filter((s) => stateSet.has(s));

  if (incomingObs.mimeType !== undefined && existingObs.mimeType === undefined) {
    existingObs.mimeType = incomingObs.mimeType;
  } else if (incomingObs.mimeType !== undefined && existingObs.mimeType !== undefined && incomingObs.mimeType < existingObs.mimeType) {
    existingObs.mimeType = incomingObs.mimeType;
  }
  if (incomingObs.sizeBucket !== undefined && existingObs.sizeBucket === undefined) {
    existingObs.sizeBucket = incomingObs.sizeBucket;
  }
  if (incomingObs.etagShape !== undefined && existingObs.etagShape === undefined) {
    existingObs.etagShape = incomingObs.etagShape;
  }

  // Deterministic observationKind & observedVia selection regardless of arrival order:
  // response-metadata > declared-reference > resource-timing-entry
  const kindRank = (k: MediaObservationMetadata['observationKind']): number =>
    k === 'response-metadata' ? 3 : (k === 'declared-reference' ? 2 : 1);
  if (kindRank(incomingObs.observationKind) > kindRank(existingObs.observationKind)) {
    existingObs.observationKind = incomingObs.observationKind;
  }
  if (incomingObs.observedVia !== existingObs.observedVia) {
    if (existingObs.observedVia === 'resource-timing' || (incomingObs.observedVia !== 'resource-timing' && incomingObs.observedVia < existingObs.observedVia)) {
      existingObs.observedVia = incomingObs.observedVia;
    }
  }
  if (incomingObs.sourceName !== undefined && (existingObs.sourceName === undefined || incomingObs.sourceName < existingObs.sourceName)) {
    existingObs.sourceName = incomingObs.sourceName;
  }

  if (incomingObs.relationType !== undefined && existingObs.relationType === undefined) {
    existingObs.relationType = incomingObs.relationType;
    existingObs.relationStrength = incomingObs.relationStrength;
    existingObs.relatedSanitizedUrl = incomingObs.relatedSanitizedUrl;
    if (incomingObs.relationGroupId !== undefined) {
      existingObs.relationGroupId = incomingObs.relationGroupId;
    }
  }

  // Merge matchedRules and recompute deterministic primary rule, potential, confidence, excerpt & verdict
  const combinedRuleMap = new Map<string, NonNullable<MediaObservationMetadata['matchedRules']>[number]>();
  for (const r of [...(existingObs.matchedRules ?? []), ...(incomingObs.matchedRules ?? [])]) {
    if (!combinedRuleMap.has(r.ruleId)) {
      combinedRuleMap.set(r.ruleId, r);
    }
  }
  const mergedSelection = selectPrimaryRuleFromMatches(Array.from(combinedRuleMap.values()));
  existingObs.matchedRules = mergedSelection.matchedRules.slice(0, 12);

  baseLead.ruleId = mergedSelection.primaryRuleId;
  baseLead.explain = readExplanation(incomingLead.explain ?? baseLead.explain, baseLead.ruleId);
  baseLead.potential = mergedSelection.potential;
  baseLead.confidence = existingObs.classificationConflict === true
    ? 0.55
    : (existingObs.resourceClass === 'archive' || existingObs.resourceClass === 'config'
        ? 0.65
        : (existingObs.mimeType !== undefined ? 0.9 : 0.8));
  baseLead.tags = Array.from(new Set([...baseLead.tags, ...incomingLead.tags])).sort().slice(0, 20);
  baseLead.needs = Array.from(new Set([...baseLead.needs, ...incomingLead.needs])).sort();
  baseLead.doesNotProve = Array.from(new Set([...baseLead.doesNotProve, ...incomingLead.doesNotProve])).sort();

  const rebuiltExcerpt = buildDeterministicMediaExcerpt(existingObs);
  const excerptRes = sanitizeEvidenceExcerpt(rebuiltExcerpt, MAX_EVIDENCE_EXCERPT_CHARS);
  baseLead.evidence = {
    ...baseLead.evidence,
    context: `Observed via ${existingObs.observedVia}${existingObs.mimeType !== undefined ? `; MIME: ${existingObs.mimeType}` : '; MIME: unknown'}${existingObs.sensitiveQueryKeyPresent ? `; redacted tokenized query (${existingObs.signedUrlFamily})` : ''}`,
    ...(excerptRes !== undefined ? { sanitizedExcerpt: excerptRes.excerpt } : {}),
  };
  baseLead.timestamp = Math.max(baseLead.timestamp, incomingLead.timestamp);
  baseLead.verdict = verifyLeadPassive(baseLead);
}

export class MediaInventoryStore {
  private readonly tabBuckets = new Map<number, TabMediaDocumentBucket>();
  private readonly dismissals = new Map<string, MediaDismissalRecord>();
  /** Ephemeral in-memory dismissals for incognito / unknown-privacy tabs; never persisted or visible to regular tabs. */
  private readonly privateDismissals = new Map<number, Map<string, MediaDismissalRecord>>();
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
          rawAttempted: 0,
          rawObserved: 0,
          rawImageProcessed: 0,
          collectorDropped: 0,
          collectorDropsBySource: {},
          admissionDroppedByClass: createEmptyClassCounts(),
          sourceLedger: {},
          workerRejected: 0,
          duplicateMerged: 0,
          newAdmitted: 0,
          evictedByQuota: 0,
          detachedRelationKeys: new Set(),
          correlationHints: new Map(),
          timingBufferFull: false,
          isIncognito,
          items: new Map(),
          updatedAt: Date.now(),
        };
        this.tabBuckets.set(tabId, fresh);
        return fresh;
      }
      // Same document, possible SPA route change: preserve document caps & counters!
      if (isIncognito) existing.isIncognito = true;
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
      if (oldestTab !== undefined) {
        this.tabBuckets.delete(oldestTab);
        this.privateDismissals.delete(oldestTab);
      }
    }

    const bucket: TabMediaDocumentBucket = {
      origin,
      documentGeneration,
      routeGeneration,
      rawAttempted: 0,
      rawObserved: 0,
      rawImageProcessed: 0,
      collectorDropped: 0,
      collectorDropsBySource: {},
      admissionDroppedByClass: createEmptyClassCounts(),
      sourceLedger: {},
      workerRejected: 0,
      duplicateMerged: 0,
      newAdmitted: 0,
      evictedByQuota: 0,
      detachedRelationKeys: new Set(),
      correlationHints: new Map(),
      timingBufferFull: false,
      isIncognito,
      items: new Map(),
      updatedAt: Date.now(),
    };
    this.tabBuckets.set(tabId, bucket);
    return bucket;
  }

  /**
   * Checks remaining cumulative document-generation raw processing budget and image-class headroom
   * before expensive classification/correlation across SPA routes.
   */
  public peekDocumentWorkBudget(params: {
    tabId: number;
    origin: string;
    documentGeneration: number;
    routeGeneration: number;
    isIncognito?: boolean | undefined;
  }): { rejectedStale: boolean; remainingTotal: number; remainingImages: number } {
    const bucket = this.getOrResetBucket(
      params.tabId,
      params.origin,
      params.documentGeneration,
      params.routeGeneration,
      params.isIncognito === true,
    );
    if (!bucket) {
      return { rejectedStale: true, remainingTotal: 0, remainingImages: 0 };
    }
    const remainingTotal = Math.max(0, MEDIA_LIMITS.maxRawPerDocument - bucket.rawObserved);
    const remainingImages = Math.max(
      0,
      Math.min(remainingTotal, MEDIA_LIMITS.rawImageWorkCapPerDocument - bucket.rawImageProcessed),
    );
    return { rejectedStale: false, remainingTotal, remainingImages };
  }

  /** Ingests classified/correlated F8 media leads for a document, enforcing cumulative per-document work & per-class admission quotas. */
  public ingestDocumentBatch(params: {
    tabId: number;
    origin: string;
    documentGeneration: number;
    routeGeneration: number;
    rawCandidateCount: number;
    collectorDropped: number;
    collectorDropsBySource?: Partial<Record<MediaObservedVia, number>> | undefined;
    imageDrops?: number | undefined;
    timingBufferFull?: boolean | undefined;
    isIncognito?: boolean | undefined;
    preDroppedByClass?: Partial<Record<MediaQuotaBucket, number>> | undefined;
    sourceLedger?: MediaSourceLedger | undefined;
    workerRejected?: number | undefined;
    entries: Array<{
      lead: Lead;
      variantHash: string;
      groupId?: string | undefined;
      relationHint?: RawDomResourceCandidate['relationHint'];
      etagDigest?: string | undefined;
    }>;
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
      preDroppedByClass,
      entries,
    } = params;

    const bucket = this.getOrResetBucket(tabId, origin, documentGeneration, routeGeneration, isIncognito);
    if (!bucket) return { rejectedStale: true };

    const safeCollectorDropped = Math.max(0, collectorDropped);
    const preDroppedSum = preDroppedByClass !== undefined
      ? Object.values(preDroppedByClass).reduce((sum, n) => sum + Math.max(0, n ?? 0), 0)
      : 0;
    const incomingAttempted = Math.max(rawCandidateCount, entries.length + preDroppedSum + safeCollectorDropped);
    let unassigned = safeCollectorDropped;
    for (const source of VALID_MEDIA_OBSERVED_VIA) {
      const key = source as MediaObservedVia;
      const count = params.collectorDropsBySource?.[key];
      if (typeof count !== 'number' || !Number.isSafeInteger(count) || count <= 0) continue;
      const accepted = Math.min(count, unassigned);
      bucket.collectorDropsBySource[key] = (bucket.collectorDropsBySource[key] ?? 0) + accepted;
      unassigned -= accepted;
    }
    bucket.rawAttempted += incomingAttempted;
    bucket.collectorDropped += safeCollectorDropped;
    // The collector knows the image hint only. Avoid inferring other classes from unread items.
    const images = typeof params.imageDrops === 'number' && Number.isSafeInteger(params.imageDrops)
      ? Math.min(safeCollectorDropped, Math.max(0, params.imageDrops)) : 0;
    bucket.admissionDroppedByClass.images += images;
    bucket.admissionDroppedByClass.unknownOther += safeCollectorDropped - images;
    if (timingBufferFull) bucket.timingBufferFull = true;
    if (typeof params.workerRejected === 'number' && Number.isSafeInteger(params.workerRejected) && params.workerRejected > 0) {
      bucket.workerRejected += params.workerRejected;
    }
    if (params.sourceLedger !== undefined) {
      for (const [srcKey, entry] of Object.entries(params.sourceLedger)) {
        const src = srcKey as MediaObservedVia;
        if (!VALID_MEDIA_OBSERVED_VIA.has(src) || entry === undefined) continue;
        const acc = bucket.sourceLedger[src] ?? {
          visited: 0, invalid: 0, unsupported: 0, exactRepeat: 0, budgetDrop: 0, admitted: 0,
        };
        acc.visited += Math.max(0, entry.visited);
        acc.invalid += Math.max(0, entry.invalid);
        acc.unsupported += Math.max(0, entry.unsupported);
        acc.exactRepeat += Math.max(0, entry.exactRepeat);
        acc.budgetDrop += Math.max(0, entry.budgetDrop);
        acc.admitted += Math.max(0, entry.admitted);
        bucket.sourceLedger[src] = acc;
      }
    }

    if (preDroppedByClass !== undefined) {
      for (const bucketKey of Object.keys(bucket.admissionDroppedByClass) as MediaQuotaBucket[]) {
        const dropped = preDroppedByClass[bucketKey] ?? 0;
        if (dropped > 0) {
          bucket.admissionDroppedByClass[bucketKey] += dropped;
        }
      }
    }

    const pendingNew: Array<{ key: string; lead: Lead; variants: Set<string> }> = [];
    const seenNewKeys = new Set<string>();

    for (const entryItem of entries) {
      const { lead, variantHash, groupId, relationHint, etagDigest } = entryItem;
      const obs = sanitizeMediaObservation(lead.mediaObservation, { includeIdentity: true });
      if (!obs) continue;

      const clsBucket = mapClassToQuotaBucket(String(obs.resourceClass ?? 'unknown'));
      if (bucket.rawObserved >= MEDIA_LIMITS.maxRawPerDocument) {
        bucket.admissionDroppedByClass[clsBucket] += 1;
        continue;
      }
      if (clsBucket === 'images' && bucket.rawImageProcessed >= MEDIA_LIMITS.rawImageWorkCapPerDocument) {
        bucket.admissionDroppedByClass.images += 1;
        continue;
      }

      bucket.rawObserved += 1;
      if (clsBucket === 'images') {
        bucket.rawImageProcessed += 1;
      }

      const key = obs.identity ?? lead.id;
      const existing = bucket.items.get(key);
      if (existing !== undefined) {
        bucket.duplicateMerged += 1;
        mergeLeadIntoExisting(existing, lead, obs, variantHash);
        const priorHint = bucket.correlationHints.get(key);
        if (groupId !== undefined || relationHint !== undefined || etagDigest !== undefined) {
          bucket.correlationHints.set(key, {
            groupId: groupId ?? priorHint?.groupId,
            relationHint: relationHint ?? priorHint?.relationHint,
            etagDigest: etagDigest ?? priorHint?.etagDigest,
          });
        }
        continue;
      }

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
        explain: readExplanation(lead.explain, lead.ruleId),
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

      const pendingIdx = seenNewKeys.has(key)
        ? pendingNew.findIndex((p) => p.key === key)
        : -1;
      if (pendingIdx >= 0) {
        bucket.duplicateMerged += 1;
        const prev = pendingNew[pendingIdx];
        if (prev) mergeLeadIntoExisting(prev, cleanLead, obs, variantHash);
      } else {
        bucket.newAdmitted += 1;
        seenNewKeys.add(key);
        pendingNew.push({ key, lead: cleanLead, variants: new Set<string>([variantHash]) });
        if (groupId !== undefined || relationHint !== undefined || etagDigest !== undefined) {
          bucket.correlationHints.set(key, { groupId, relationHint, etagDigest });
        }
      }
    }

    if (pendingNew.length > 0) {
      // Pre-count current retained class distribution to enforce cumulative per-document admission caps in RAM.
      const existingByKey = new Map<string, { lead: Lead; variants: Set<string> }>();
      for (const [k, v] of bucket.items) existingByKey.set(k, v);
      for (const p of pendingNew) existingByKey.set(p.key, { lead: p.lead, variants: p.variants });

      const allCandidates = Array.from(existingByKey.values()).map((e) => e.lead);
      const { retained } = enforceMediaDocumentQuotas(allCandidates, bucket.rawObserved, bucket.collectorDropped);
      const retainedIds = new Set(retained.map((l) => l.mediaObservation?.identity ?? l.id));

      bucket.items.clear();
      for (const [k, v] of existingByKey) {
        if (retainedIds.has(k)) {
          bucket.items.set(k, v);
        } else {
          bucket.evictedByQuota += 1;
          bucket.correlationHints.delete(k);
          const clsBucket = mapClassToQuotaBucket(String(v.lead.resourceClass ?? 'unknown'));
          bucket.admissionDroppedByClass[clsBucket] += 1;
        }
      }
    }

    // Reconcile pending/cross-batch evidence in either arrival order (excluding user-detached and conflicting items)
    if (bucket.items.size >= 2) {
      const correlationBatch: MediaCorrelationEntry[] = [];
      for (const [k, item] of bucket.items) {
        if (bucket.detachedRelationKeys.has(k)) continue;
        const obs = item.lead.mediaObservation;
        if (!obs || obs.classificationConflict === true) continue;
        const hints = bucket.correlationHints.get(k);
        correlationBatch.push({
          lead: item.lead,
          obs,
          groupId: hints?.groupId ?? obs.relationGroupId,
          relationHint: hints?.relationHint,
          etagDigest: hints?.etagDigest,
        });
      }
      if (correlationBatch.length >= 2) {
        correlateMediaObservations(correlationBatch);
        for (const entry of correlationBatch) {
          const rebuilt = sanitizeEvidenceExcerpt(buildDeterministicMediaExcerpt(entry.obs), MAX_EVIDENCE_EXCERPT_CHARS);
          if (rebuilt !== undefined) {
            entry.lead.evidence = { ...entry.lead.evidence, sanitizedExcerpt: rebuilt.excerpt };
          }
          entry.lead.verdict = verifyLeadPassive(entry.lead);
        }
      }
    }

    return { rejectedStale: false };
  }

  /**
   * Detaches an inferred relation for a media identity in a tab and suppresses re-attaching it across future batches.
   */
  public detachMediaRelation(tabId: number | undefined, origin: string, identity: string): boolean {
    const bucket = tabId !== undefined && tabId >= 0
      ? this.tabBuckets.get(tabId)
      : Array.from(this.tabBuckets.values()).find((b) => b.origin === origin);
    if (!bucket || bucket.origin !== origin) return false;
    bucket.detachedRelationKeys.add(identity);
    const entry = bucket.items.get(identity);
    if (!entry) return false;
    const obs = entry.lead.mediaObservation;
    if (obs) {
      delete obs.relationType;
      delete obs.relationStrength;
      delete obs.relatedSanitizedUrl;
      delete obs.relationGroupId;
      obs.evidenceStates = obs.evidenceStates.filter((s) => s !== 'relationship-inferred');
      if (obs.evidenceStage === 'correlated') obs.evidenceStage = 'classified';
      const rebuilt = sanitizeEvidenceExcerpt(buildDeterministicMediaExcerpt(obs), MAX_EVIDENCE_EXCERPT_CHARS);
      entry.lead.evidence = {
        ...entry.lead.evidence,
        context: `Observed via ${obs.observedVia}${obs.mimeType !== undefined ? `; MIME: ${obs.mimeType}` : '; MIME: unknown'} (inferred relation detached)`,
        ...(rebuilt !== undefined ? { sanitizedExcerpt: rebuilt.excerpt } : {}),
      };
    }
    entry.lead.tags = entry.lead.tags.filter((t) => t !== 'sidecar-correlated' && t !== 'shared-etag-shape');
    entry.lead.verdict = verifyLeadPassive(entry.lead);
    return true;
  }

  /** Returns retained leads, overflow/coverage metadata, and active non-expired dismissals for a tab/origin. */
  public getTabInventory(
    tabId: number | undefined,
    origin: string,
    enabled: boolean,
    isIncognitoOverride?: boolean,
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
    const unsupportedSources = [...MEDIA_UNSUPPORTED_SOURCES];

    const bucket = tabId !== undefined && tabId >= 0
      ? this.tabBuckets.get(tabId)
      : Array.from(this.tabBuckets.values()).find((b) => b.origin === origin);

    const now = Date.now();
    const isIncogTab =
      isIncognitoOverride === true ||
      bucket?.isIncognito === true ||
      (tabId !== undefined && this.privateDismissals.has(tabId));

    const privMap = tabId !== undefined ? this.privateDismissals.get(tabId) : undefined;
    const activeDismissals = isIncogTab
      ? (privMap !== undefined
          ? Array.from(privMap.values()).filter(
              (d) => d.topOrigin === origin && d.expiresAt > now && d.specVersion === MEDIA_SPEC_VERSION,
            )
          : [])
      : Array.from(this.dismissals.values()).filter(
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
            rawAttempted: bucket?.rawAttempted ?? 0,
            rawObserved: bucket?.rawObserved ?? 0,
            retainedTotal: 0,
            droppedTotal: bucket?.collectorDropped ?? 0,
            droppedByClass: emptyDropped,
            collectorDropsBySource: { ...bucket?.collectorDropsBySource },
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
    const { retained, overflow: selectionOverflow, countsByClass } = enforceMediaDocumentQuotas(
      allLeads,
      bucket.rawObserved,
      bucket.collectorDropped,
    );

    const droppedByClass: Record<MediaQuotaBucket, number> = {
      documents: bucket.admissionDroppedByClass.documents + selectionOverflow.droppedByClass.documents,
      manifestsAndSidecars: bucket.admissionDroppedByClass.manifestsAndSidecars + selectionOverflow.droppedByClass.manifestsAndSidecars,
      audioVideo: bucket.admissionDroppedByClass.audioVideo + selectionOverflow.droppedByClass.audioVideo,
      images: bucket.admissionDroppedByClass.images + selectionOverflow.droppedByClass.images,
      unknownOther: bucket.admissionDroppedByClass.unknownOther + selectionOverflow.droppedByClass.unknownOther,
    };
    const droppedTotal = Object.values(droppedByClass).reduce((sum, n) => sum + n, 0);
    const clonedLedger: MediaSourceLedger = {};
    for (const [k, v] of Object.entries(bucket.sourceLedger)) {
      if (v !== undefined) clonedLedger[k as MediaObservedVia] = { ...v };
    }
    const overflow = {
      sourceLedger: clonedLedger,
      workerRejected: bucket.workerRejected,
      duplicateMerged: bucket.duplicateMerged,
      newAdmitted: bucket.newAdmitted,
      evictedByQuota: bucket.evictedByQuota,
      rawAttempted: bucket.rawAttempted,
      collectorDropsBySource: { ...bucket.collectorDropsBySource },
      rawObserved: bucket.rawObserved,
      retainedTotal: retained.length,
      droppedTotal,
      droppedByClass,
      incomplete: droppedTotal > 0 || bucket.timingBufferFull || bucket.rawAttempted > bucket.rawObserved || bucket.workerRejected > 0,
    };

    const blindSpots = [
      ...unsupportedSources,
      ...(bucket.timingBufferFull ? ['Browser Performance Resource Timing buffer reached capacity; some timing entries may be missing.'] : []),
      ...(droppedTotal > 0 ? [String(droppedTotal) + ' candidates exceeded collection or inventory limits.'] : []),
      ...(bucket.rawAttempted > bucket.rawObserved + droppedTotal ? ['Some references could not be processed.'] : []),
    ];

    let bareImageCount = 0;
    let actionableCount = 0;
    let conflictingImageCount = 0;
    for (const item of retained) {
      const obs = item.mediaObservation;
      if (obs?.classificationConflict === true &&
          (obs.mimeType?.startsWith('image/') === true ||
           (typeof obs.suffixClass === 'string' && /^(?:png|jpe?g|gif|webp|avif|svg|ico|bmp)$/i.test(obs.suffixClass)))) {
        conflictingImageCount += 1;
      }
      if (obs?.isBareImage === true) bareImageCount += 1;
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
        conflictingImageCount,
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
    isIncognito?: boolean | undefined;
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

    const bucket = params.tabId !== undefined ? this.tabBuckets.get(params.tabId) : undefined;
    const unknownPrivacyForTab = params.tabId !== undefined && bucket === undefined && params.isIncognito !== false;
    const isPrivateSession =
      params.isIncognito === true ||
      bucket?.isIncognito === true ||
      unknownPrivacyForTab;

    if (isPrivateSession) {
      const privKey = params.tabId ?? -1;
      let tabPriv = this.privateDismissals.get(privKey);
      if (!tabPriv) {
        tabPriv = new Map();
        this.privateDismissals.set(privKey, tabPriv);
      }
      tabPriv.set(key, record);
      return;
    }

    this.dismissals.set(key, record);
    await this.persistDismissals();
  }

  public async restoreMedia(
    topOrigin: string,
    resourceClass: string,
    identity: string,
    tabId?: number,
    isIncognito?: boolean,
  ): Promise<void> {
    await this.ensureDismissalsLoaded();
    const key = buildMediaDismissalKey(topOrigin, resourceClass, identity);
    const bucket = tabId !== undefined ? this.tabBuckets.get(tabId) : undefined;
    const unknownPrivacyForTab = tabId !== undefined && bucket === undefined && isIncognito !== false;
    const isPrivateTab =
      isIncognito === true ||
      bucket?.isIncognito === true ||
      unknownPrivacyForTab ||
      (tabId !== undefined && this.privateDismissals.has(tabId));
    if (tabId !== undefined) {
      this.privateDismissals.get(tabId)?.delete(key);
    }
    if (isPrivateTab) return;
    if (this.dismissals.delete(key)) {
      await this.persistDismissals();
    }
  }

  public async clearAllDismissals(): Promise<void> {
    this.dismissals.clear();
    this.privateDismissals.clear();
    if (this.hasStorageLocal()) {
      await chrome.storage.local.remove([MEDIA_DISMISSALS_STORAGE_KEY]).catch(() => undefined);
    }
  }

  public clearIncognitoDismissals(): void {
    this.privateDismissals.clear();
  }

  public clearTab(tabId: number): void {
    this.tabBuckets.delete(tabId);
    this.privateDismissals.delete(tabId);
  }

  public clearAll(): void {
    this.tabBuckets.clear();
    this.privateDismissals.clear();
  }
}

export const globalMediaStore = new MediaInventoryStore();
export { mapClassToQuotaBucket };
