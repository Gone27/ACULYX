import type { Lead } from '../../leads/types';
import { sha256Hex } from '../../leads/sieve/mask';
import { REVIEW_DATA_KEY as KEY, SCORE_VERSION } from '../constants';
import {
  formatCoarseDayBucket,
  isFeatureSnapshotV3,
  type EphemeralSnapshotEntry,
  type FeatureSnapshotQueueContext,
  type FeatureSnapshotV3,
  type ReviewUsefulnessRating,
} from './feature-snapshot';
import {
  globalBlindedStudy,
  type PublicStudySessionView,
  type StudyCondition,
  type StudySessionRecord,
} from './study-session';

export const dispositionReasons = {
  'reviewed-impact': 'Confirmed by manual review',
  'expected-behavior': 'False positive · expected behavior',
  'test-fixture': 'False positive · sample or placeholder',
  'wrong-context': 'False positive · incorrect context',
  'insufficient-evidence': 'Uncertain · insufficient evidence',
} as const;

export type Reason = keyof typeof dispositionReasons;
export const falsePositiveReasons = ['expected-behavior', 'wrong-context', 'test-fixture'] as const;
export type FalsePositiveReason = typeof falsePositiveReasons[number];
export function isFalsePositiveReason(value: unknown): value is FalsePositiveReason {
  return falsePositiveReasons.some(reason => reason === value);
}

export function isReason(value: unknown): value is Reason {
  return typeof value === 'string' && Object.hasOwn(dispositionReasons, value);
}

export interface ProjectGroupRecord {
  id: string;
  label: string;
  createdAt: number;
}

export type DispositionRequest =
  | {
      type: 'REVIEW_DATA';
      action:
        | 'summary'
        | 'export'
        | 'enable'
        | 'disable'
        | 'clear'
        | 'enable_features'
        | 'disable_features'
        | 'create_group';
      expectedRevision?: number | undefined;
    }
  | { type: 'REVIEW_DATA'; action: 'select_group'; groupId: string | null; expectedRevision?: number | undefined }
  | { type: 'REVIEW_DATA'; action: 'remove_assignment'; groupId?: string | null; expectedRevision?: number | undefined }
  | { type: 'REVIEW_DATA'; action: 'group_impact' | 'delete_group'; groupId: string; expectedRevision?: number | undefined; expectedSessionRevision?: number | undefined }
  | { type: 'REVIEW_DATA'; action: 'study_start' | 'study_begin' | 'study_pause' | 'study_resume' | 'study_finish' | 'study_cancel' | 'study_reveal' | 'study_status'; sessionId?: string | undefined; expectedSessionRevision?: number | undefined; condition?: StudyCondition | undefined }
  | { type: 'REVIEW_DATA'; action: 'study_answer'; sessionId: string; expectedSessionRevision?: number | undefined; taskId: string; decision: 'answer' | 'skip'; choice?: string | undefined }
  | { type: 'REVIEW_DATA'; action: 'remove'; tabId: number; leadId: string; expectedRevision?: number | undefined }
  | {
      type: 'REVIEW_DATA';
      action: 'record';
      tabId: number;
      leadId: string;
      reason: Reason;
      usefulness?: ReviewUsefulnessRating | undefined;
      expectedRevision?: number | undefined;
    };

export interface DispositionRow {
  reason: Reason;
  family: string;
  rule: string;
  ruleset: string;
  version: string;
  reviewedAt: number;
  projectGroupId?: string | undefined;
  projectGroupAlias?: string | undefined;
  usefulness?: ReviewUsefulnessRating | undefined;
  featureSnapshot?: FeatureSnapshotV3 | undefined;
  snapshotContext?: FeatureSnapshotQueueContext | undefined;
  consistencyAgreement?: boolean | undefined;
}

type Row = DispositionRow;
type Corpus = {
  enabled: boolean;
  featuresEnabled?: boolean;
  revision?: number;
  activeGroupId?: string | null;
  nextGroupSeq?: number;
  groups?: Record<string, ProjectGroupRecord>;
  studySessions?: Record<string, StudySessionRecord>;
  records: Record<string, Row>;
};

const TTL = 180 * 86400000;
const EXPIRING_SOON_WINDOW_MS = 14 * 86400000;
const MAX_ROWS = 2000;
const MAX_GROUPS = 200;
const rulePattern = /^[A-Z]{2,8}-[0-9]{3}$/;
const mediaRulePattern = /^MEDIA-(?:TOKEN-001|QRY-004|CONTEXT-001|DATA-001|CLASS-00[12]|OBS-001)$/;
const versionPattern = /^\d+(?:\.\d+){1,3}$/;
const groupIdPattern = /^grp-[0-9a-f]{12}$/;
const sessionIdPattern = /^sess-[0-9a-f]{12}$/;

const contextKeys = new Set([
  'ephemeralSessionAlias', 'ephemeralCaseAlias', 'projectGroupAlias', 'candidateCount',
  'rankPosition', 'samplingStratum', 'rankerVersion', 'policyCohort', 'coarseDayBucket', 'reviewUsefulness',
]);

function validRating(value: unknown): value is ReviewUsefulnessRating {
  return value === 'useful' || value === 'not-useful' || value === 'unrated';
}

function validGroupRecord(value: unknown, now: number): value is ProjectGroupRecord {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const g = value as Partial<ProjectGroupRecord>;
  return (
    typeof g.id === 'string' && groupIdPattern.test(g.id) &&
    typeof g.label === 'string' && /^Group \d{2,4}$/.test(g.label) &&
    typeof g.createdAt === 'number' && Number.isSafeInteger(g.createdAt) &&
    g.createdAt <= now && g.createdAt > now - TTL
  );
}

function validStudyRecord(value: unknown, now: number): value is StudySessionRecord {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const s = value as Partial<StudySessionRecord>;
  const dayMs = typeof s.coarseDate === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s.coarseDate) ? Date.parse(s.coarseDate) : NaN;
  return (
    s.schemaVersion === 1 &&
    typeof s.sessionId === 'string' && sessionIdPattern.test(s.sessionId) &&
    (s.projectGroupId === undefined || (typeof s.projectGroupId === 'string' && groupIdPattern.test(s.projectGroupId))) &&
    typeof s.taskSetVersion === 'string' && versionPattern.test(s.taskSetVersion) &&
    (s.assignedCondition === undefined || s.assignedCondition === 'A' || s.assignedCondition === 'B') &&
    typeof s.expectedCount === 'number' && Number.isSafeInteger(s.expectedCount) && s.expectedCount >= 1 &&
    typeof s.answeredCount === 'number' && Number.isSafeInteger(s.answeredCount) && s.answeredCount >= 0 &&
    typeof s.skippedCount === 'number' && Number.isSafeInteger(s.skippedCount) && s.skippedCount >= 0 &&
    typeof s.coarseDate === 'string' && Number.isFinite(dayMs) && dayMs > now - TTL - 86400000 &&
    (s.completionState === 'finished' || s.completionState === 'incomplete' || s.completionState === 'cancelled') &&
    typeof s.conditionRevealed === 'boolean'
  );
}

function validContext(ctx: unknown): ctx is FeatureSnapshotQueueContext {
  if (typeof ctx !== 'object' || ctx === null || Array.isArray(ctx) ||
      Object.keys(ctx).some(key => !contextKeys.has(key))) return false;
  const c = ctx as Partial<FeatureSnapshotQueueContext>;
  return (
    typeof c.ephemeralSessionAlias === 'string' && sessionIdPattern.test(c.ephemeralSessionAlias) &&
    typeof c.ephemeralCaseAlias === 'string' && /^case-[0-9a-f]{12}$/.test(c.ephemeralCaseAlias) &&
    typeof c.projectGroupAlias === 'string' && /^proj-[0-9a-f]{12}$/.test(c.projectGroupAlias) &&
    typeof c.candidateCount === 'number' && Number.isSafeInteger(c.candidateCount) && c.candidateCount >= 1 &&
    typeof c.rankPosition === 'number' && Number.isSafeInteger(c.rankPosition) &&
    c.rankPosition >= 0 && c.rankPosition < c.candidateCount &&
    typeof c.samplingStratum === 'string' &&
    ['top-band', 'mid-band', 'lower-band', 'consistency-re-review'].includes(c.samplingStratum) &&
    typeof c.rankerVersion === 'string' && versionPattern.test(c.rankerVersion) &&
    (c.policyCohort === 'default-balanced' || c.policyCohort === 'high-confidence-first') &&
    (c.reviewUsefulness === undefined || validRating(c.reviewUsefulness)) &&
    typeof c.coarseDayBucket === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(c.coarseDayBucket) &&
    Number.isFinite(Date.parse(c.coarseDayBucket)) &&
    formatCoarseDayBucket(Date.parse(c.coarseDayBucket)) === c.coarseDayBucket
  );
}

function validRow(row: Partial<Row>, now: number): boolean {
  const baseValid =
    typeof row.family === 'string' && typeof row.rule === 'string' &&
    typeof row.version === 'string' && typeof row.ruleset === 'string' &&
    isReason(row.reason) && /^F[1-8]$/.test(row.family ?? '') &&
    (rulePattern.test(row.rule) || (row.family === 'F8' && mediaRulePattern.test(row.rule))) &&
    versionPattern.test(row.version ?? '') && versionPattern.test(row.ruleset ?? '') &&
    typeof row.reviewedAt === 'number' && Number.isSafeInteger(row.reviewedAt) &&
    row.reviewedAt <= now && row.reviewedAt > now - TTL;
  if (!baseValid) return false;
  if (row.usefulness !== undefined && !validRating(row.usefulness)) return false;
  if (row.consistencyAgreement !== undefined && typeof row.consistencyAgreement !== 'boolean') return false;
  if (row.projectGroupId !== undefined && (typeof row.projectGroupId !== 'string' || !groupIdPattern.test(row.projectGroupId))) {
    return false;
  }
  if (row.featureSnapshot !== undefined || row.snapshotContext !== undefined || row.projectGroupAlias !== undefined) {
    return isFeatureSnapshotV3(row.featureSnapshot) && validContext(row.snapshotContext) &&
      row.projectGroupAlias === row.snapshotContext.projectGroupAlias;
  }
  return true;
}

function reviewLabel(reason: Reason) {
  switch (reason) {
    case 'reviewed-impact': return 'confirmed';
    case 'insufficient-evidence': return 'uncertain';
    case 'test-fixture': return 'excluded';
    default: return 'false_positive';
  }
}

export function formatUsefulnessStats(usefulCount: number, notUsefulCount: number, totalCount: number): string {
  const ratedCount = usefulCount + notUsefulCount;
  if (ratedCount === 0 || totalCount <= 0) return 'No ratings yet';
  return `${ratedCount}/${totalCount} rated · ${usefulCount}/${ratedCount} useful among rated responses`;
}

// Alias maps exist only for one preview. Keep local group IDs and precise
// v3 review time out of the file, including nested snapshot context.
function previewRows(rows: Row[]) {
  const aliases = new Map<string, string>();
  const alias = (prefix: string, id: string): string => {
    const mapKey = `${prefix}|${id}`;
    let token = aliases.get(mapKey);
    if (token === undefined) {
      token = prefix + crypto.randomUUID().replaceAll('-', '').slice(0, 12);
      aliases.set(mapKey, token);
    }
    return token;
  };
  return rows.map(row => {
    const context = row.snapshotContext;
    const { projectGroupId: assignedGroupId, ...rest } = row;
    const output = { ...rest, label: reviewLabel(row.reason) };
    // Export UTC days for both schemas. Retention still uses the exact local time.
    output.reviewedAt = Date.parse(formatCoarseDayBucket(row.reviewedAt));
    const groupToken =
      typeof assignedGroupId === 'string' && groupIdPattern.test(assignedGroupId)
        ? alias('proj-', assignedGroupId)
        : context
          ? alias('proj-', context.projectGroupAlias)
          : undefined;
    if (groupToken !== undefined) {
      output.projectGroupAlias = groupToken;
    }
    if (context) {
      output.snapshotContext = {
        ...context,
        projectGroupAlias: groupToken ?? alias('proj-', context.projectGroupAlias),
        ephemeralSessionAlias: alias('sess-', context.ephemeralSessionAlias),
        ephemeralCaseAlias: alias('case-', context.ephemeralCaseAlias),
      };
    }
    return output;
  });
}

export function summarizeReviews(
  rows: readonly Pick<Row, 'reason' | 'family' | 'reviewedAt' | 'projectGroupId' | 'featureSnapshot' | 'snapshotContext' | 'usefulness' | 'consistencyAgreement'>[] |
    readonly Pick<Row, 'reason' | 'family'>[],
  now = Date.now(),
  studySessions: readonly StudySessionRecord[] = [],
) {
  const counts = { confirmed: 0, false_positive: 0, uncertain: 0, excluded: 0 };
  const families = new Set<string>();
  const sessions = new Map<string, {
    count: number; cases: Set<string>; positions: Set<number>; valid: boolean;
  }>();
  let historicalLabelCount = 0;
  let featureRowCount = 0;
  let usefulCount = 0;
  let notUsefulCount = 0;
  let groupedReviewCount = 0;
  let unassignedReviewCount = 0;
  let consistencyReReviewCount = 0;
  let consistencyAgreementCount = 0;
  let expiringSoonCount = 0;

  for (const rawRow of rows) {
    const row = rawRow as Partial<Row>;
    const label = reviewLabel(rawRow.reason);
    counts[label]++;
    if (label === 'confirmed' || label === 'false_positive') families.add(rawRow.family);

    if (typeof row.projectGroupId === 'string' && groupIdPattern.test(row.projectGroupId)) {
      groupedReviewCount++;
    } else {
      unassignedReviewCount++;
    }

    if (row.featureSnapshot !== undefined && isFeatureSnapshotV3(row.featureSnapshot)) {
      featureRowCount++;
      const ctx = row.snapshotContext;
      if (validContext(ctx)) {
        const group = sessions.get(ctx.ephemeralSessionAlias) ?? {
          count: ctx.candidateCount, cases: new Set<string>(), positions: new Set<number>(), valid: true,
        };
        if (group.count !== ctx.candidateCount || group.cases.has(ctx.ephemeralCaseAlias) ||
            group.positions.has(ctx.rankPosition)) group.valid = false;
        group.cases.add(ctx.ephemeralCaseAlias);
        group.positions.add(ctx.rankPosition);
        sessions.set(ctx.ephemeralSessionAlias, group);
      }
    } else {
      historicalLabelCount++;
    }

    if (row.usefulness === 'useful') usefulCount++;
    else if (row.usefulness === 'not-useful') notUsefulCount++;

    if (row.snapshotContext?.samplingStratum === 'consistency-re-review' || row.consistencyAgreement !== undefined) {
      consistencyReReviewCount++;
      if (row.consistencyAgreement === true) consistencyAgreementCount++;
    }

    if (typeof row.reviewedAt === 'number' && row.reviewedAt <= now - (TTL - EXPIRING_SOON_WINDOW_MS)) {
      expiringSoonCount++;
    }
  }

  const eligible = counts.confirmed + counts.false_positive;
  const ratedCount = usefulCount + notUsefulCount;
  const totalReviews = rows.length;
  const reviewThresholdMet =
    eligible >= 500 && counts.confirmed >= 100 && counts.false_positive >= 100 && families.size >= 2;
  const completeStudyCount = studySessions.filter((s) => s.completionState === 'finished').length;
  const incompleteStudyCount = studySessions.filter((s) => s.completionState !== 'finished').length;
  return {
    ...counts,
    eligible,
    families: families.size,
    historicalLabelCount,
    featureRowCount,
    groupedReviewCount,
    unassignedReviewCount,
    completeQueueCount: [...sessions.values()].filter(group => group.valid && group.positions.size === group.count).length,
    usefulCount,
    notUsefulCount,
    ratedCount,
    unratedCount: totalReviews - ratedCount,
    completeStudyCount,
    incompleteStudyCount,
    consistencyReReviewCount,
    consistencyAgreementCount,
    expiringSoonCount: reviewThresholdMet ? 0 : expiringSoonCount,
    reviewThresholdMet,
  };
}

export interface DispositionReply {
  type: 'REVIEW_DATA_RESULT';
  ok: boolean;
  error?: string | undefined;
  enabled: boolean;
  featuresEnabled: boolean;
  revision?: number | undefined;
  count: number;
  activeGroupId?: string | null | undefined;
  groups?: ProjectGroupRecord[] | undefined;
  studySessions?: StudySessionRecord[] | undefined;
  studyView?: PublicStudySessionView | undefined;
  groupImpact?: { groupId: string; label: string; reviewCount: number; sessionCount: number; activeInProgress?: boolean } | undefined;
  summary?: ReturnType<typeof summarizeReviews>;
  json?: string;
}

let tail: Promise<unknown> = Promise.resolve();

/** Called only in the worker. Serialize reads with corrections, TTL cleanup, export and reset. */
export function updateDispositions(
  request: DispositionRequest,
  resolveLead?: () => Promise<Lead | undefined>,
  resolveEphemeralSnapshot?: () => EphemeralSnapshotEntry | undefined,
): Promise<DispositionReply> {
  const task = tail.then(async (): Promise<DispositionReply> => {
    const stored = (await chrome.storage.local.get(KEY))[KEY] as Partial<Corpus> | undefined;
    const now = Date.now();
    const records: Record<string, Row> = {};
    const groups: Record<string, ProjectGroupRecord> = {};
    const studySessions: Record<string, StudySessionRecord> = {};

    let enabled = stored?.enabled === true;
    let featuresEnabled = enabled && stored?.featuresEnabled === true;
    let revision = typeof stored?.revision === 'number' && Number.isSafeInteger(stored.revision) && stored.revision >= 0
      ? stored.revision : 0;
    let nextGroupSeq = typeof stored?.nextGroupSeq === 'number' && Number.isSafeInteger(stored.nextGroupSeq) && stored.nextGroupSeq >= 1
      ? stored.nextGroupSeq : 1;
    let changed = !enabled && stored !== undefined;
    let pendingClearStudyGroupId: string | null = null;

    if (enabled && stored?.groups && typeof stored.groups === 'object' && !Array.isArray(stored.groups)) {
      for (const [gid, gval] of Object.entries(stored.groups)) {
        if (!groupIdPattern.test(gid) || !validGroupRecord(gval, now) || gval.id !== gid) {
          changed = true;
          continue;
        }
        groups[gid] = { id: gval.id, label: gval.label, createdAt: gval.createdAt };
      }
    }

    let activeGroupId: string | null =
      enabled && typeof stored?.activeGroupId === 'string' && groups[stored.activeGroupId] !== undefined
        ? stored.activeGroupId
        : null;
    if (enabled && stored?.activeGroupId !== undefined && stored.activeGroupId !== null && activeGroupId === null) changed = true;

    if (enabled && stored?.studySessions && typeof stored.studySessions === 'object' && !Array.isArray(stored.studySessions)) {
      for (const [sid, sval] of Object.entries(stored.studySessions)) {
        if (!sessionIdPattern.test(sid) || !validStudyRecord(sval, now) || sval.sessionId !== sid) {
          changed = true;
          continue;
        }
        const cleanedSession: StudySessionRecord = { ...sval };
        if (cleanedSession.projectGroupId !== undefined && groups[cleanedSession.projectGroupId] === undefined) {
          delete cleanedSession.projectGroupId;
          changed = true;
        }
        studySessions[sid] = cleanedSession;
      }
    }

    for (const [key, row] of Object.entries(enabled ? stored?.records ?? {} : {})) {
      if (!/^[a-f0-9]{64}$/.test(key) || typeof row !== 'object' || row === null) {
        changed = true;
        continue;
      }
      const clean: Row = {
        reason: row.reason,
        family: row.family,
        rule: row.rule,
        ruleset: row.ruleset,
        version: row.version,
        reviewedAt: row.reviewedAt,
        ...(typeof row.projectGroupId === 'string' && groups[row.projectGroupId] !== undefined
          ? { projectGroupId: row.projectGroupId } : {}),
        ...(validRating(row.usefulness) ? { usefulness: row.usefulness } : {}),
        ...(typeof row.consistencyAgreement === 'boolean' ? { consistencyAgreement: row.consistencyAgreement } : {}),
      };
      if (!validRow(clean, now)) {
        changed = true;
        continue;
      }
      if (featuresEnabled && isFeatureSnapshotV3(row.featureSnapshot) && validContext(row.snapshotContext) &&
          row.projectGroupAlias === row.snapshotContext.projectGroupAlias) {
        clean.featureSnapshot = row.featureSnapshot;
        clean.snapshotContext = row.snapshotContext;
        clean.projectGroupAlias = row.projectGroupAlias;
      }
      if (Object.keys(clean).length !== Object.keys(row).length) changed = true;
      records[key] = clean;
    }

    const sortedGroups = (): ProjectGroupRecord[] =>
      Object.values(groups).sort((a, b) => a.createdAt - b.createdAt || a.label.localeCompare(b.label));
    const sortedSessions = (): StudySessionRecord[] =>
      Object.values(studySessions).sort((a, b) => a.sessionId.localeCompare(b.sessionId));

    const result = (
      ok: boolean,
      extra: Partial<Pick<DispositionReply, 'error' | 'groupImpact' | 'studyView'>> = {},
    ): DispositionReply => ({
      type: 'REVIEW_DATA_RESULT',
      ok,
      enabled,
      featuresEnabled,
      revision,
      count: Object.keys(records).length,
      activeGroupId,
      groups: sortedGroups(),
      studySessions: sortedSessions(),
      studyView: globalBlindedStudy.getPublicView(),
      ...extra,
    });

    const expectedRev = 'expectedRevision' in request ? request.expectedRevision : undefined;
    if (typeof expectedRev === 'number' && expectedRev !== revision) {
      return result(false, { error: 'conflict' });
    }

    switch (request.action) {
      case 'remove':
      case 'record': {
        if (!enabled || (request.action === 'record' && (!isReason(request.reason) ||
            (request.usefulness !== undefined && !validRating(request.usefulness))))) return result(false);
        const lead = await resolveLead?.();
        if (!lead) return result(false);
        // Masked evidence alone cannot identify a record across tabs or documents.
        const key = sha256Hex(JSON.stringify([request.tabId, request.leadId, lead.origin, lead.family,
          lead.ruleId, lead.evidence.location, lead.evidence.preview]));
        if (request.action === 'remove') {
          if (!(key in records)) return result(false);
          delete records[key];
          changed = true;
          break;
        }

        const priorRow = records[key];
        // A correction keeps its original snapshot. Missing or historical data
        // stays label-only even if the user has since enabled recording.
        const frozen = priorRow ? undefined : featuresEnabled ? resolveEphemeralSnapshot?.() : undefined;
        const featureSnapshot = priorRow?.featureSnapshot ?? frozen?.snapshot;
        const baseContext = priorRow?.snapshotContext ?? frozen?.context;

        // Omitting usefulness on correction keeps prior rating; explicit 'unrated' clears it across both fields.
        const nextUsefulness: ReviewUsefulnessRating | undefined =
          request.usefulness === 'unrated'
            ? undefined
            : request.usefulness !== undefined
              ? request.usefulness
              : priorRow?.usefulness;

        let snapshotContext: FeatureSnapshotQueueContext | undefined;
        if (featuresEnabled && isFeatureSnapshotV3(featureSnapshot) && validContext(baseContext)) {
          snapshotContext = { ...baseContext };
          if (nextUsefulness !== undefined) {
            snapshotContext.reviewUsefulness = nextUsefulness;
          } else {
            delete snapshotContext.reviewUsefulness;
          }
        }

        const effectiveGroupId = priorRow?.projectGroupId ?? (activeGroupId !== null && groups[activeGroupId] ? activeGroupId : undefined);
        const consistencyAgreement = priorRow !== undefined
          ? reviewLabel(priorRow.reason) === reviewLabel(request.reason)
          : undefined;

        const row: Row = {
          reason: request.reason,
          family: lead.family,
          rule: lead.ruleId,
          ruleset: SCORE_VERSION,
          version: chrome.runtime.getManifest().version,
          reviewedAt: now,
          ...(effectiveGroupId !== undefined ? { projectGroupId: effectiveGroupId } : {}),
          ...(nextUsefulness !== undefined ? { usefulness: nextUsefulness } : {}),
          ...(snapshotContext && featureSnapshot ? {
            featureSnapshot, snapshotContext, projectGroupAlias: snapshotContext.projectGroupAlias,
          } : {}),
          ...(consistencyAgreement !== undefined ? { consistencyAgreement } : {}),
        };
        if (!validRow(row, now)) return result(false);
        if (!(key in records) && Object.keys(records).length >= MAX_ROWS) return result(false);
        records[key] = row;
        changed = true;
        break;
      }
      case 'create_group': {
        if (!enabled || Object.keys(groups).length >= MAX_GROUPS) return result(false);
        const id = 'grp-' + crypto.randomUUID().replaceAll('-', '').slice(0, 12);
        const label = `Group ${String(nextGroupSeq).padStart(2, '0')}`;
        nextGroupSeq++;
        groups[id] = { id, label, createdAt: now };
        activeGroupId = id;
        changed = true;
        break;
      }
      case 'select_group': {
        if (!enabled) return result(false);
        if (request.groupId !== null && groups[request.groupId] === undefined) return result(false, { error: 'unknown_group' });
        activeGroupId = request.groupId;
        changed = true;
        break;
      }
      case 'remove_assignment': {
        if (!enabled) return result(false);
        const targetGroupId = request.groupId !== undefined ? request.groupId : activeGroupId;
        if (targetGroupId !== null) {
          for (const row of Object.values(records)) {
            if (row.projectGroupId === targetGroupId) delete row.projectGroupId;
          }
          for (const session of Object.values(studySessions)) {
            if (session.projectGroupId === targetGroupId) delete session.projectGroupId;
          }
          if (activeGroupId === targetGroupId) activeGroupId = null;
        } else {
          activeGroupId = null;
        }
        changed = true;
        break;
      }
      case 'group_impact': {
        const g = groups[request.groupId];
        if (!enabled || !g) return result(false, { error: 'unknown_group' });
        const reviewCount = Object.values(records).filter((r) => r.projectGroupId === g.id).length;
        const activeInProgress = globalBlindedStudy.hasActiveInProgressForGroup(g.id);
        const sessionCount = Object.values(studySessions).filter((s) => s.projectGroupId === g.id).length + (activeInProgress ? 1 : 0);
        return result(true, { groupImpact: { groupId: g.id, label: g.label, reviewCount, sessionCount, activeInProgress } });
      }
      case 'delete_group': {
        if (request.expectedSessionRevision !== undefined
            && request.expectedSessionRevision !== globalBlindedStudy.getPublicView().sessionRevision) {
          return result(false, { error: 'conflict' });
        }
        if (!enabled || !groups[request.groupId]) return result(false, { error: 'unknown_group' });
        for (const [key, row] of Object.entries(records)) {
          if (row.projectGroupId === request.groupId) delete records[key];
        }
        for (const [sid, session] of Object.entries(studySessions)) {
          if (session.projectGroupId === request.groupId) delete studySessions[sid];
        }
        delete groups[request.groupId];
        if (activeGroupId === request.groupId) activeGroupId = null;
        pendingClearStudyGroupId = request.groupId;
        changed = true;
        break;
      }
      case 'study_status':
        return result(true, { studyView: globalBlindedStudy.getPublicView() });
      case 'study_start': {
        const res = globalBlindedStudy.start({ consentEnabled: enabled, projectGroupId: activeGroupId, now });
        if (!res.ok) return result(false, { error: res.error, studyView: globalBlindedStudy.getPublicView() });
        return result(true, { studyView: res.view });
      }
      case 'study_begin': {
        const res = globalBlindedStudy.begin({
          consentEnabled: enabled,
          projectGroupId: activeGroupId,
          sessionId: request.sessionId,
          expectedRevision: request.expectedSessionRevision,
          ...(request.condition !== undefined ? { condition: request.condition } : {}),
        });
        if (!res.ok) return result(false, { error: res.error, studyView: globalBlindedStudy.getPublicView() });
        return result(true, { studyView: res.view });
      }
      case 'study_answer': {
        const res = globalBlindedStudy.recordTaskDecision({
          consentEnabled: enabled,
          sessionId: request.sessionId,
          expectedRevision: request.expectedSessionRevision,
          taskId: request.taskId,
          decision: request.decision,
          choice: request.choice,
        });
        if (!res.ok) return result(false, { error: res.error, studyView: globalBlindedStudy.getPublicView() });
        return result(true, { studyView: res.view });
      }
      case 'study_pause': {
        const res = globalBlindedStudy.pause({
          sessionId: request.sessionId,
          expectedRevision: request.expectedSessionRevision,
        });
        if (!res.ok) return result(false, { error: res.error, studyView: globalBlindedStudy.getPublicView() });
        return result(true, { studyView: res.view });
      }
      case 'study_resume': {
        const res = globalBlindedStudy.resume({
          consentEnabled: enabled,
          projectGroupId: activeGroupId,
          sessionId: request.sessionId,
          expectedRevision: request.expectedSessionRevision,
        });
        if (!res.ok) {
          if (res.incompleteRecord) {
            studySessions[res.incompleteRecord.sessionId] = res.incompleteRecord;
            changed = true;
            revision++;
            await chrome.storage.local.set({
              [KEY]: { enabled, featuresEnabled, revision, activeGroupId, nextGroupSeq, groups, studySessions, records },
            });
          }
          return result(false, { error: res.error, studyView: globalBlindedStudy.getPublicView() });
        }
        return result(true, { studyView: res.view });
      }
      case 'study_finish': {
        const res = globalBlindedStudy.finish({
          consentEnabled: enabled,
          sessionId: request.sessionId,
          expectedRevision: request.expectedSessionRevision,
        });
        if (!res.ok) {
          return result(false, { error: res.error, studyView: globalBlindedStudy.getPublicView() });
        }
        studySessions[res.record.sessionId] = res.record;
        changed = true;
        break;
      }
      case 'study_reveal': {
        if (request.sessionId === undefined || request.sessionId.length === 0) return result(false, { error: 'missing_session' });
        const persisted = studySessions[request.sessionId];
        if (!persisted || persisted.completionState !== 'finished') {
          const current = globalBlindedStudy.getPublicView();
          if (current.sessionId === request.sessionId && current.state === 'finished') globalBlindedStudy.reset();
          return result(false, { error: 'Study session is missing or was deleted and cannot be revealed.', studyView: globalBlindedStudy.getPublicView() });
        }
        const res = globalBlindedStudy.revealCondition(request.sessionId);
        if (!res.ok) return result(false, { error: res.error, studyView: globalBlindedStudy.getPublicView() });
        persisted.conditionRevealed = true;
        changed = true;
        break;
      }
      case 'study_cancel': {
        const canceled = globalBlindedStudy.cancel({
          sessionId: request.sessionId,
          expectedRevision: request.expectedSessionRevision,
        });
        if (!canceled.ok) {
          return result(false, { error: canceled.error ?? 'cancel_conflict', studyView: globalBlindedStudy.getPublicView() });
        }
        if (canceled.record) {
          studySessions[canceled.record.sessionId] = canceled.record;
          changed = true;
        }
        break;
      }
      case 'enable_features':
        if (!enabled) return result(false);
        featuresEnabled = true;
        changed = true;
        break;
      case 'disable_features':
        featuresEnabled = false;
        for (const row of Object.values(records)) {
          delete row.featureSnapshot;
          delete row.snapshotContext;
          delete row.projectGroupAlias;
        }
        changed = true;
        break;
      case 'disable':
      case 'clear':
        globalBlindedStudy.reset();
        if (request.action === 'disable') {
          enabled = false;
          featuresEnabled = false;
          activeGroupId = null;
          for (const gid of Object.keys(groups)) delete groups[gid];
        }
        for (const sid of Object.keys(studySessions)) delete studySessions[sid];
        for (const key of Object.keys(records)) delete records[key];
        changed = true;
        break;
      case 'enable':
        enabled = true;
        changed = true;
        break;
      case 'summary':
      case 'export':
        break;
      default:
        return result(false);
    }

    if (changed) {
      revision++;
      if (!enabled) {
        await chrome.storage.local.remove(KEY);
      } else {
        const nextCorpus: Corpus = {
          enabled,
          featuresEnabled,
          revision,
          activeGroupId,
          nextGroupSeq,
          groups,
          studySessions,
          records,
        };
        await chrome.storage.local.set({ [KEY]: nextCorpus });
      }
    }
    if (pendingClearStudyGroupId !== null) {
      globalBlindedStudy.clearIfGroup(pendingClearStudyGroupId);
    }

    const reply = result(true);
    const shouldIncludeSummary = request.action !== 'record' && request.action !== 'remove';
    if (shouldIncludeSummary) {
      reply.summary = summarizeReviews(Object.values(records), now, sortedSessions());
    }
    if (request.action === 'export') {
      const hasV3Rows = featuresEnabled || Object.values(records).some((r) => r.featureSnapshot !== undefined);
      reply.json = JSON.stringify(
        {
          schemaVersion: hasV3Rows ? 3 : 2,
          summary: reply.summary,
          rows: previewRows(Object.values(records)),
          studySessions: sortedSessions().map((s) => ({
            schemaVersion: s.schemaVersion,
            taskSetVersion: s.taskSetVersion,
            ...(s.projectGroupId !== undefined && s.projectGroupId.length > 0 ? { hasProjectGroup: true } : {}),
            expectedCount: s.expectedCount,
            answeredCount: s.answeredCount,
            skippedCount: s.skippedCount,
            coarseDate: s.coarseDate,
            completionState: s.completionState,
            ...(s.conditionRevealed && s.assignedCondition ? { assignedCondition: s.assignedCondition } : {}),
          })),
        },
        null,
        2,
      );
    }
    return reply;
  });
  tail = task.catch(() => undefined);
  return task;
}

export async function purgeExpiredDispositionsOnStartup(): Promise<boolean> {
  try {
    const reply = await updateDispositions({ type: 'REVIEW_DATA', action: 'summary' });
    return reply.ok && reply.featuresEnabled;
  } catch {
    return false;
  }
}
