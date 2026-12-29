import {
  ML_FEATURE_NAMES,
  ML_FEATURE_SCHEMA_VERSION,
  extractReviewPriorityFeatures,
  type MlFeatureName,
} from '../../leads/ml/features';
import { sha256Hex } from '../../leads/sieve/mask';
import type { Lead } from '../../leads/types';

export const FEATURE_SNAPSHOT_SCHEMA_VERSION = 3 as const;

export type EvaluationSamplingStratum =
  | 'top-band'
  | 'mid-band'
  | 'lower-band'
  | 'consistency-re-review';

export type ReviewUsefulnessRating = 'useful' | 'not-useful' | 'unrated';

export interface FeatureSnapshotQueueContext {
  ephemeralSessionAlias: string;
  ephemeralCaseAlias: string;
  projectGroupAlias: string;
  candidateCount: number;
  rankPosition: number;
  samplingStratum: EvaluationSamplingStratum;
  rankerVersion: string;
  policyCohort: 'default-balanced' | 'high-confidence-first';
  coarseDayBucket: string;
  reviewUsefulness?: ReviewUsefulnessRating;
}

export interface FeatureSnapshotV3 {
  schemaVersion: typeof FEATURE_SNAPSHOT_SCHEMA_VERSION;
  featureSchemaVersion: typeof ML_FEATURE_SCHEMA_VERSION;
  features: Record<MlFeatureName, number>;
  missingFeatures: MlFeatureName[];
}

const featureNameSet = new Set<string>(ML_FEATURE_NAMES);
const snapshotKeys = new Set(['schemaVersion', 'featureSchemaVersion', 'features', 'missingFeatures']);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const prototype = Reflect.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/**
 * Build a v3 snapshot only after a distinct, explicit opt-in. This pure helper
 * neither collects features nor persists or transmits them.
 */
export function createFeatureSnapshot(
  features: unknown,
  missingFeatures: readonly string[],
  explicitlyOptedIn: boolean,
): FeatureSnapshotV3 | undefined {
  const missingInput: unknown = missingFeatures;
  if (explicitlyOptedIn !== true || !isPlainRecord(features) || !Array.isArray(missingInput)) return undefined;
  const featureKeys = Object.keys(features);
  if (featureKeys.length !== ML_FEATURE_NAMES.length || featureKeys.some(key => !featureNameSet.has(key))) return undefined;
  const normalized = {} as Record<MlFeatureName, number>;
  for (const name of ML_FEATURE_NAMES) {
    const value = features[name];
    if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 1) return undefined;
    normalized[name] = value;
  }
  const missing: unknown[] = missingInput;
  const validMissing = missing.filter((name): name is MlFeatureName =>
    typeof name === 'string' && featureNameSet.has(name));
  if (validMissing.length !== missing.length || new Set(validMissing).size !== validMissing.length) return undefined;
  return {
    schemaVersion: FEATURE_SNAPSHOT_SCHEMA_VERSION,
    featureSchemaVersion: ML_FEATURE_SCHEMA_VERSION,
    features: normalized,
    missingFeatures: validMissing,
  };
}

/** Strictly validate the allowlisted v3 payload; reject unknown keys and values. */
export function isFeatureSnapshotV3(value: unknown): value is FeatureSnapshotV3 {
  if (!isPlainRecord(value) || Object.keys(value).some(key => !snapshotKeys.has(key)) ||
      Object.keys(value).length !== snapshotKeys.size ||
      value.schemaVersion !== FEATURE_SNAPSHOT_SCHEMA_VERSION ||
      value.featureSchemaVersion !== ML_FEATURE_SCHEMA_VERSION ||
      !isPlainRecord(value.features) || !Array.isArray(value.missingFeatures)) return false;
  const featureKeys = Object.keys(value.features);
  if (featureKeys.length !== ML_FEATURE_NAMES.length || featureKeys.some(key => !featureNameSet.has(key))) return false;
  for (const name of ML_FEATURE_NAMES) {
    const feature = value.features[name];
    if (typeof feature !== 'number' || !Number.isFinite(feature) || feature < 0 || feature > 1) return false;
  }
  const missing: unknown[] = value.missingFeatures as unknown[];
  const validMissing = missing.filter((name): name is MlFeatureName =>
    typeof name === 'string' && featureNameSet.has(name));
  return validMissing.length === missing.length && new Set(validMissing).size === validMissing.length;
}

export function buildAnonymousProjectGroupAlias(groupSeed: string): string {
  const normalized = groupSeed.trim().toLowerCase();
  return `proj-${sha256Hex(normalized).slice(0, 12)}`;
}

export function formatCoarseDayBucket(timestampMs: number): string {
  const date = new Date(Number.isFinite(timestampMs) ? timestampMs : Date.now());
  return Number.isFinite(date.getTime()) ? date.toISOString().slice(0, 10) : '1970-01-01';
}

export interface BlindedSampleItem {
  leadId: string;
  rankPosition: number;
  samplingStratum: EvaluationSamplingStratum;
  isConsistencyReReview: boolean;
}

/**
 * Selects a blinded evaluation pool across rank bands (top, mid, lower) plus ~10% delayed
 * consistency re-reviews so lower-ranked bands are not systematically starved of human labels.
 */
export function sampleEvaluationCandidates(
  leads: readonly Lead[],
  seed = 1,
): BlindedSampleItem[] {
  if (leads.length === 0) return [];
  const items: BlindedSampleItem[] = [];
  for (let i = 0; i < leads.length; i++) {
    const lead = leads[i];
    if (lead === undefined) continue;
    const band: EvaluationSamplingStratum =
      i < 10 ? 'top-band' : (i < 25 ? 'mid-band' : 'lower-band');
    const hashByte = Number.parseInt(sha256Hex(`${seed}|${lead.id}`).slice(0, 2), 16);
    const isConsistencyReReview = Number.isFinite(hashByte) && (hashByte % 10 === 0);
    items.push({
      leadId: lead.id,
      rankPosition: i,
      samplingStratum: isConsistencyReReview ? 'consistency-re-review' : band,
      isConsistencyReReview,
    });
  }
  return items;
}

export interface EphemeralSnapshotEntry {
  snapshot: FeatureSnapshotV3;
  context: FeatureSnapshotQueueContext;
}

/**
 * RAM-only pre-review feature buffer keyed by `(tabId, leadId)`.
 * Never persists unreviewed items; entries are evicted on tab removal, navigation,
 * incognito isolation, or opt-out.
 */
export class EphemeralSnapshotBuffer {
  private readonly byTab = new Map<number, Map<string, EphemeralSnapshotEntry>>();
  private readonly maxPerTab = 250;
  private salt: string | undefined;

  public recordDisplay(params: {
    tabId: number;
    leads: readonly Lead[];
    optedIn: boolean;
    isIncognito: boolean;
    assignedGroupId?: string | null;
    rankerVersion?: string;
    now?: number;
  }): void {
    if (params.optedIn !== true || params.isIncognito === true || !Number.isInteger(params.tabId) || params.tabId < 0) {
      return;
    }
    let tabMap = this.byTab.get(params.tabId);
    if (!tabMap) {
      tabMap = new Map();
      this.byTab.set(params.tabId, tabMap);
    }
    const now = params.now ?? Date.now();
    const dayBucket = formatCoarseDayBucket(now);
    // Distinct displays must never complete each other's partial queues.
    const sessionAlias = 'sess-' + crypto.randomUUID().replaceAll('-', '').slice(0, 12);
    this.salt ??= crypto.randomUUID();
    const sampled = sampleEvaluationCandidates(params.leads, params.tabId);
    const groupSeed =
      typeof params.assignedGroupId === 'string' && params.assignedGroupId.length > 0
        ? params.assignedGroupId
        : sessionAlias;

    for (let i = 0; i < params.leads.length; i++) {
      const lead = params.leads[i];
      if (lead === undefined || tabMap.has(lead.id)) continue;
      if (tabMap.size >= this.maxPerTab) {
        const oldest = tabMap.keys().next().value;
        if (oldest !== undefined) tabMap.delete(oldest);
      }
      const featureMap = extractReviewPriorityFeatures(lead);
      const snapshot = createFeatureSnapshot(featureMap, [], true);
      if (!snapshot) continue;
      const sampleMeta = sampled[i];
      tabMap.set(lead.id, {
        snapshot,
        context: {
          ephemeralSessionAlias: sessionAlias,
          ephemeralCaseAlias: `case-${sha256Hex(`${lead.id}|${sessionAlias}`).slice(0, 12)}`,
          // Never derive a durable group alias from origin, account, profile name, or tab ID.
          projectGroupAlias: buildAnonymousProjectGroupAlias(this.salt + '|' + groupSeed),
          candidateCount: params.leads.length,
          rankPosition: sampleMeta?.rankPosition ?? i,
          samplingStratum: sampleMeta?.samplingStratum ?? (i < 10 ? 'top-band' : 'lower-band'),
          rankerVersion: params.rankerVersion ?? '1.0.0',
          policyCohort: 'default-balanced',
          coarseDayBucket: dayBucket,
        },
      });
    }
  }

  public getPreReview(tabId: number, leadId: string): EphemeralSnapshotEntry | undefined {
    return this.byTab.get(tabId)?.get(leadId);
  }

  public remove(tabId: number, leadId: string): void {
    const tab = this.byTab.get(tabId);
    tab?.delete(leadId);
    if (tab?.size === 0) this.byTab.delete(tabId);
  }

  public forgetRecord(leadId: string): void {
    for (const tabId of this.byTab.keys()) this.remove(tabId, leadId);
  }

  public clearTab(tabId: number): void {
    this.byTab.delete(tabId);
  }

  public clearAll(): void {
    this.byTab.clear();
    this.salt = undefined;
  }

  public sizeForTesting(): number {
    let total = 0;
    for (const m of this.byTab.values()) total += m.size;
    return total;
  }
}

export const globalEphemeralSnapshotBuffer = new EphemeralSnapshotBuffer();
