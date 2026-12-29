import { DEFAULT_SETTINGS } from './constants';
import type { SettingsV2 } from './types';

import { normalizeCookieList as normalizeCookieArray } from './settings-inputs';

function normalizeSettingsV2(raw: SettingsV2): SettingsV2 {
  return {
    ...DEFAULT_SETTINGS,
    ...raw,
    schemaVersion: 2,
    sensitiveCookieNames: normalizeCookieArray(raw.sensitiveCookieNames),
    ignoredCookieNames: normalizeCookieArray(raw.ignoredCookieNames),
    severityFilter: Array.isArray(raw.severityFilter) ? [...raw.severityFilter] : [...DEFAULT_SETTINGS.severityFilter],
    scopeProfiles: Array.isArray(raw.scopeProfiles) ? raw.scopeProfiles : [],
    activeScopeProfileId: raw.activeScopeProfileId ?? null,
    theme: raw.theme ?? DEFAULT_SETTINGS.theme ?? 'system',
    density: raw.density ?? DEFAULT_SETTINGS.density ?? 'comfortable',
    reducedMotion: raw.reducedMotion ?? DEFAULT_SETTINGS.reducedMotion ?? 'system',
    leadsEnabled: raw.leadsEnabled !== false,
    mediaDetectionEnabled: raw.mediaDetectionEnabled !== false,
    mlShadowEnabled: raw.mlShadowEnabled === true,
    deepModeEnabled: raw.deepModeEnabled === true,
    credentialLivenessEnabled: raw.credentialLivenessEnabled === true,
    evaluationMode: raw.evaluationMode === true,
    operatingMode: raw.operatingMode === 'hunter' ? 'hunter' : 'normal',
    hunterConfig: raw.hunterConfig ?? { enabled: false, maxRequestsPerSecond: 1 },
  };
}

export interface RetentionValidationResult {
  ok: boolean;
  value?: number;
  error?: string;
}

/**
 * Validates raw retention-days user input before numeric conversion.
 * Blank strings, negatives, decimals, and out-of-range integers never
 * silently become 0; only the explicit No-age-limit choice produces 0.
 */
export function validateRetentionDaysInput(raw: string, noAgeLimit: boolean): RetentionValidationResult {
  if (noAgeLimit) {
    return { ok: true, value: 0 };
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return {
      ok: false,
      error: 'Enter a whole number of days between 1 and 365, or check No age limit.',
    };
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 365) {
    return {
      ok: false,
      error: 'Retention days must be between 1 and 365 (or check No age limit).',
    };
  }
  return { ok: true, value: parsed };
}

export function validateMaxHistoryInput(raw: string): RetentionValidationResult {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return { ok: false, error: 'Max history per origin must be a whole number between 1 and 50.' };
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 50) {
    return { ok: false, error: 'Max history per origin must be between 1 and 50.' };
  }
  return { ok: true, value: parsed };
}

export const SETTINGS_PATCHABLE_KEYS = [
  'monitoringMode',
  'severityFilter',
  'retainHistoryDays',
  'maxHistoryPerOrigin',
  'sensitiveCookieNames',
  'ignoredCookieNames',
  'evaluationMode',
  'scopeProfiles',
  'activeScopeProfileId',
  'theme',
  'density',
  'reducedMotion',
  'leadsEnabled',
  'mediaDetectionEnabled',
  'mlShadowEnabled',
  'deepModeEnabled',
  'operatingMode',
  'hunterConfig',
  'credentialLivenessEnabled',
] as const satisfies readonly (keyof SettingsV2)[];

export type PatchableSettingKey = (typeof SETTINGS_PATCHABLE_KEYS)[number];

export function canonicalSettingValue(s: SettingsV2, key: PatchableSettingKey): unknown {
  const norm = normalizeSettingsV2(s);
  switch (key) {
    case 'severityFilter':
    case 'sensitiveCookieNames':
    case 'ignoredCookieNames':
      return [...(norm[key] ?? [])].sort();
    case 'scopeProfiles':
      return norm.scopeProfiles ?? [];
    case 'activeScopeProfileId':
      return norm.activeScopeProfileId ?? null;
    case 'theme':
      return norm.theme ?? DEFAULT_SETTINGS.theme ?? 'system';
    case 'density':
      return norm.density ?? DEFAULT_SETTINGS.density ?? 'comfortable';
    case 'reducedMotion':
      return norm.reducedMotion ?? DEFAULT_SETTINGS.reducedMotion ?? 'system';
    case 'leadsEnabled':
      return norm.leadsEnabled !== false;
    case 'mediaDetectionEnabled':
      return norm.mediaDetectionEnabled !== false;
    case 'mlShadowEnabled':
      return norm.mlShadowEnabled === true;
    case 'deepModeEnabled':
      return norm.deepModeEnabled === true;
    case 'credentialLivenessEnabled':
      return norm.credentialLivenessEnabled === true;
    case 'operatingMode':
      return norm.operatingMode === 'hunter' ? 'hunter' : 'normal';
    case 'hunterConfig':
      return norm.hunterConfig ?? { enabled: false, maxRequestsPerSecond: 1 };
    default:
      return norm[key];
  }
}

export function settingsFieldEquals(a: SettingsV2, b: SettingsV2, key: PatchableSettingKey): boolean {
  return JSON.stringify(canonicalSettingValue(a, key)) === JSON.stringify(canonicalSettingValue(b, key));
}

/** Computes a minimal patch of only fields whose values changed from `baseline` to `draft`. */
export function computeChangedFieldsPatch(
  baseline: SettingsV2,
  draft: SettingsV2,
): { patch: Partial<SettingsV2>; changedKeys: PatchableSettingKey[] } {
  const normBase = normalizeSettingsV2(baseline);
  const normDraft = normalizeSettingsV2(draft);
  const patch: Partial<SettingsV2> = {};
  const changedKeys: PatchableSettingKey[] = [];

  for (const key of SETTINGS_PATCHABLE_KEYS) {
    if (!settingsFieldEquals(normBase, normDraft, key)) {
      (patch as Record<string, unknown>)[key] = normDraft[key];
      changedKeys.push(key);
    }
  }
  return { patch, changedKeys };
}

/** Refresh clean fields while retaining the original comparison point for each draft.
 * A retry acknowledges only the snapshot shown in the conflict notice. */
export function reconcileEditor(
  baseline: SettingsV2,
  draft: SettingsV2,
  fresh: SettingsV2,
  acknowledge: boolean,
): { baseline: SettingsV2; touched: Set<PatchableSettingKey> } {
  const touched = new Set(computeChangedFieldsPatch(baseline, draft).changedKeys);
  const next = { ...fresh };
  for (const key of SETTINGS_PATCHABLE_KEYS) {
    // Mode-specific controls are managed separately from live form refresh.
    const managedSeparately = key === 'operatingMode' || key === 'hunterConfig';
    const keepOriginal = touched.has(key) ? !acknowledge : managedSeparately;
    if (keepOriginal && !settingsFieldEquals(fresh, draft, key)) {
      Object.assign(next, { [key]: baseline[key] });
    }
  }
  return { baseline: next, touched };
}

export function describeSettingsConflict(conflict: Omit<SettingsConflict, 'field'> & { field: string }): string {
  const { field, savedValue, proposedValue } = conflict;
  // Avoid displaying private lists or structured configuration in a status message.
  if (typeof savedValue !== 'number' || typeof proposedValue !== 'number') return field + ' changed elsewhere';
  return field + ' changed elsewhere (saved ' + savedValue + ', yours ' + proposedValue + ')';
}

export interface SettingsConflict {
  field: PatchableSettingKey;
  savedValue: unknown;
  proposedValue: unknown;
}

const MODE_RESTRICTIVENESS: Record<SettingsV2['monitoringMode'], number> = {
  off: 0,
  'per-site': 1,
  'all-sites': 2,
};

export type MergePatchResult =
  | { ok: true; merged: SettingsV2 }
  | { ok: false; reason: 'reset_invalidated' | 'conflict'; conflicts: SettingsConflict[]; latest: SettingsV2 };

/**
 * Reconciles a sparse touched-field patch against the latest committed settings.
 * - Rejects saves from an older reset generation.
 * - Flags per-field conflicts where another editor modified the same field concurrently.
 * - Protects more restrictive monitoring modes unless conflict resolution is confirmed.
 */
export function mergeSettingsPatchSafely(params: {
  baseline: SettingsV2;
  latest: SettingsV2;
  patch: Partial<SettingsV2>;
  baselineResetGen: number;
  currentResetGen: number;
  allowConflictOverride?: boolean;
}): MergePatchResult {
  const normBase = normalizeSettingsV2(params.baseline);
  const normLatest = normalizeSettingsV2(params.latest);

  if (params.baselineResetGen !== params.currentResetGen) {
    return {
      ok: false,
      reason: 'reset_invalidated',
      conflicts: [],
      latest: normLatest,
    };
  }

  const conflicts: SettingsConflict[] = [];
  const draftShadow = normalizeSettingsV2({ ...normBase, ...params.patch, schemaVersion: 2 });

  for (const key of SETTINGS_PATCHABLE_KEYS) {
    if (!(key in params.patch)) continue;
    const latestChanged = !settingsFieldEquals(normBase, normLatest, key);
    const sameTarget = settingsFieldEquals(normLatest, draftShadow, key);
    if (latestChanged && !sameTarget && params.allowConflictOverride !== true) {
      conflicts.push({
        field: key,
        savedValue: canonicalSettingValue(normLatest, key),
        proposedValue: canonicalSettingValue(draftShadow, key),
      });
    } else if (
      key === 'monitoringMode' &&
      !sameTarget &&
      MODE_RESTRICTIVENESS[normLatest.monitoringMode] < MODE_RESTRICTIVENESS[draftShadow.monitoringMode] &&
      latestChanged &&
      params.allowConflictOverride !== true
    ) {
      conflicts.push({
        field: 'monitoringMode',
        savedValue: normLatest.monitoringMode,
        proposedValue: draftShadow.monitoringMode,
      });
    }
  }

  if (conflicts.length > 0) {
    return {
      ok: false,
      reason: 'conflict',
      conflicts,
      latest: normLatest,
    };
  }

  const merged = normalizeSettingsV2({
    ...normLatest,
    ...params.patch,
    schemaVersion: 2,
    ...(typeof params.latest.resetGeneration === 'number' && params.latest.resetGeneration > 0
      ? { resetGeneration: params.latest.resetGeneration }
      : {}),
  });

  return { ok: true, merged };
}
