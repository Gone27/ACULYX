/**
 * settings.ts
 *
 * Single settings service and authoritative read/write path for extension settings.
 * Enforces schema v2 validation, idempotent migration from legacy v1 shapes,
 * in-memory caching with storage.onChanged invalidation, and change subscriptions.
 *
 * WS1: Implements atomic settings transitions via SettingsTransitionPipeline with
 * lastAppliedSettings snapshot and delta detection for cookie list changes and mode transitions.
 */

import { DEFAULT_SETTINGS, STORAGE_KEYS } from './constants';
import { normalizeCookieList } from './settings-inputs';
import type { Severity, SettingsV2, ScopeProfile, ScopeRule } from './types';
import { validateScopeRule } from './scope/validate';
import { computeChangedFieldsPatch, mergeSettingsPatchSafely } from './settings-patch';
import {
  storageWriteBarrier,
  getStorageResetEpoch,
  isStorageEpochStale,
} from './write-barrier';

// ---------------------------------------------------------------------------
// Helpers: normalization and validation
// ---------------------------------------------------------------------------

const VALID_MODES = new Set<SettingsV2['monitoringMode']>(['per-site', 'all-sites', 'off']);
const VALID_SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low', 'info', 'pass']);

export { normalizeCookieList } from './settings-inputs';

/**
 * Resolves overlaps between sensitive and ignored cookie lists.
 * Invariant: if a cookie name is in both lists, "ignored" wins.
 */
export function resolveCookieOverlaps(
  sensitive: string[],
  ignored: string[]
): { sensitive: string[]; ignored: string[]; overlaps: string[] } {
  const ignoredSet = new Set(ignored);
  const overlaps: string[] = [];
  const filteredSensitive: string[] = [];

  for (const name of sensitive) {
    if (ignoredSet.has(name)) {
      overlaps.push(name);
    } else {
      filteredSensitive.push(name);
    }
  }

  return {
    sensitive: filteredSensitive,
    ignored,
    overlaps,
  };
}

/**
 * Detects whether cookie lists (sensitive or ignored) have changed between two settings versions.
 */
export function haveCookieListsChanged(prev: SettingsV2, next: SettingsV2): boolean {
  const prevSens = prev.sensitiveCookieNames ?? prev.alwaysSensitiveCookies ?? [];
  const nextSens = next.sensitiveCookieNames ?? next.alwaysSensitiveCookies ?? [];
  const prevIgn = prev.ignoredCookieNames ?? prev.alwaysIgnoreCookies ?? [];
  const nextIgn = next.ignoredCookieNames ?? next.alwaysIgnoreCookies ?? [];

  if (prevSens.length !== nextSens.length || prevIgn.length !== nextIgn.length) {
    return true;
  }
  const prevSensSet = new Set(prevSens);
  if (nextSens.some((s) => !prevSensSet.has(s))) return true;

  const prevIgnSet = new Set(prevIgn);
  if (nextIgn.some((s) => !prevIgnSet.has(s))) return true;

  return false;
}

/**
 * Clamps an integer value to [min, max]. Falls back to defaultValue if invalid.
 */
function clampNumber(val: unknown, min: number, max: number, defaultValue: number): number {
  if (typeof val !== 'number' || !Number.isFinite(val)) {
    if (typeof val === 'string') {
      const parsed = parseInt(val, 10);
      if (Number.isFinite(parsed)) return Math.max(min, Math.min(max, parsed));
    }
    return defaultValue;
  }
  return Math.max(min, Math.min(max, Math.round(val)));
}

/**
 * Sanitizes and validates a severity filter array.
 */
function sanitizeSeverityFilter(raw: unknown): Severity[] {
  if (!Array.isArray(raw)) return [...DEFAULT_SETTINGS.severityFilter];
  const filtered = raw.filter((s): s is Severity => typeof s === 'string' && VALID_SEVERITIES.has(s as Severity));
  return filtered.length > 0 ? Array.from(new Set(filtered)) : [...DEFAULT_SETTINGS.severityFilter];
}

// ---------------------------------------------------------------------------
// Migration logic (v1 → v2)
// ---------------------------------------------------------------------------

export class UnsupportedSchemaError extends Error {
  constructor(public readonly version: number) {
    super(`Unsupported settings schema version: ${version}`);
    this.name = 'UnsupportedSchemaError';
  }
}

/**
 * Idempotently migrates any raw/legacy settings object to canonical SettingsV2.
 * Preserves all valid existing v1 settings without dropping user preferences.
 * Throws UnsupportedSchemaError if given a future schema version (> 2).
 */
export function migrateSettings(raw: unknown): SettingsV2 {
  if (raw == null || typeof raw !== 'object') {
    return { ...DEFAULT_SETTINGS };
  }

  const obj = raw as Record<string, unknown>;

  // Check if raw is a future unsupported schema
  if (typeof obj.schemaVersion === 'number' && obj.schemaVersion > 2) {
    throw new UnsupportedSchemaError(obj.schemaVersion);
  }

  // Detect mode
  let monitoringMode: SettingsV2['monitoringMode'] = DEFAULT_SETTINGS.monitoringMode;
  if (typeof obj.monitoringMode === 'string' && VALID_MODES.has(obj.monitoringMode as SettingsV2['monitoringMode'])) {
    monitoringMode = obj.monitoringMode as SettingsV2['monitoringMode'];
  }

  // Detect severity filter
  const severityFilter = sanitizeSeverityFilter(obj.severityFilter);

  // Detect retention
  const retainHistoryDays = clampNumber(obj.retainHistoryDays, 0, 365, DEFAULT_SETTINGS.retainHistoryDays);
  const maxHistoryPerOrigin = clampNumber(obj.maxHistoryPerOrigin, 1, 50, DEFAULT_SETTINGS.maxHistoryPerOrigin);

  // Map cookie lists: prefer v2 names, fallback to legacy v1 names
  const rawSensitive = obj.sensitiveCookieNames ?? obj.alwaysSensitiveCookies;
  const rawIgnored = obj.ignoredCookieNames ?? obj.alwaysIgnoreCookies;

  const normalizedSensitive = normalizeCookieList(rawSensitive);
  const normalizedIgnored = normalizeCookieList(rawIgnored);
  const { sensitive, ignored } = resolveCookieOverlaps(normalizedSensitive, normalizedIgnored);

  // Map evaluation mode: prefer v2 evaluationMode, fallback to legacy isPro
  const evaluationMode = typeof obj.evaluationMode === 'boolean'
    ? obj.evaluationMode
    : typeof obj.isPro === 'boolean'
      ? obj.isPro
      : DEFAULT_SETTINGS.evaluationMode;

  // Preserve legacy allowedOrigins as a read-only hint if present
  let legacyAllowedOrigins: string[] | undefined;
  if (Array.isArray(obj.allowedOrigins) && obj.allowedOrigins.length > 0) {
    legacyAllowedOrigins = obj.allowedOrigins
      .filter((o): o is string => typeof o === 'string' && o.trim().length > 0)
      .map((o) => o.trim());
  } else if (Array.isArray(obj.legacyAllowedOrigins) && obj.legacyAllowedOrigins.length > 0) {
    legacyAllowedOrigins = obj.legacyAllowedOrigins
      .filter((o): o is string => typeof o === 'string' && o.trim().length > 0)
      .map((o) => o.trim());
  }

  const VALID_THEMES = new Set(['system', 'dark', 'light']);
  const VALID_DENSITIES = new Set(['comfortable', 'compact']);
  const VALID_MOTIONS = new Set(['system', 'always', 'never']);

  const theme: NonNullable<SettingsV2['theme']> =
    typeof obj.theme === 'string' && VALID_THEMES.has(obj.theme)
      ? (obj.theme as NonNullable<SettingsV2['theme']>)
      : 'system';

  const density: NonNullable<SettingsV2['density']> =
    typeof obj.density === 'string' && VALID_DENSITIES.has(obj.density)
      ? (obj.density as NonNullable<SettingsV2['density']>)
      : 'comfortable';

  const reducedMotion: NonNullable<SettingsV2['reducedMotion']> =
    typeof obj.reducedMotion === 'string' && VALID_MOTIONS.has(obj.reducedMotion)
      ? (obj.reducedMotion as NonNullable<SettingsV2['reducedMotion']>)
      : 'system';

  // Scope profiles
  const scopeProfiles: ScopeProfile[] = [];
  if (Array.isArray(obj.scopeProfiles)) {
    for (const item of obj.scopeProfiles) {
      if (
        typeof item === 'object' &&
        item !== null &&
        typeof (item as Record<string, unknown>).id === 'string' &&
        typeof (item as Record<string, unknown>).name === 'string' &&
        Array.isArray((item as Record<string, unknown>).rules)
      ) {
        const rawProfile = item as Record<string, unknown>;
        const rawRules = Array.isArray(rawProfile.rules) ? rawProfile.rules : [];
        const sanitizedRules: ScopeRule[] = [];
        for (const r of rawRules) {
          if (
            typeof r === 'object' &&
            r !== null &&
            typeof (r as Record<string, unknown>).pattern === 'string' &&
            ((r as Record<string, unknown>).pattern as string).trim().length > 0
          ) {
            const ruleObj = r as Record<string, unknown>;
            const rawType = typeof ruleObj.type === 'string' ? ruleObj.type.trim().toLowerCase() : '';

            // Fail-closed: Never coerce an unknown, misspelled, or invalid type to 'include'
            if (rawType !== 'include' && rawType !== 'exclude') {
              // eslint-disable-next-line no-console
              console.warn(
                `[ACULYX] Rejected malformed scope rule with invalid type "${String(ruleObj.type)}" for pattern "${String(ruleObj.pattern)}". Rule dropped fail-closed.`,
              );
              continue;
            }

            const rule: ScopeRule = {
              pattern: ((ruleObj.pattern as string) ?? '').trim(),
              type: rawType,
            };
            if (typeof ruleObj.description === 'string' && ruleObj.description.trim().length > 0) {
              rule.description = ruleObj.description.trim();
            }

            // Validate rule pattern syntax fail-closed
            const validation = validateScopeRule(rule);
            if (!validation.valid) {
              // eslint-disable-next-line no-console
              console.warn(
                `[ACULYX] Rejected invalid scope rule: ${validation.error}. Rule dropped fail-closed.`,
              );
              continue;
            }

            sanitizedRules.push(rule);
          }
        }
        const profile: ScopeProfile = {
          id: ((rawProfile.id as string) ?? '').trim(),
          name: ((rawProfile.name as string) ?? '').trim(),
          rules: sanitizedRules,
        };
        if (typeof rawProfile.notes === 'string' && rawProfile.notes.trim().length > 0) {
          profile.notes = rawProfile.notes.trim();
        }
        if (typeof rawProfile.lastReviewed === 'number' && Number.isFinite(rawProfile.lastReviewed)) {
          profile.lastReviewed = rawProfile.lastReviewed;
        }
        scopeProfiles.push(profile);
      }
    }
  }

  let activeScopeProfileId: string | null = null;
  if (typeof obj.activeScopeProfileId === 'string' && obj.activeScopeProfileId.trim().length > 0) {
    activeScopeProfileId = obj.activeScopeProfileId.trim();
  }

  const leadsEnabled: boolean = typeof obj.leadsEnabled === 'boolean'
    ? obj.leadsEnabled
    : (DEFAULT_SETTINGS.leadsEnabled ?? true);

  const deepModeEnabled: boolean = typeof obj.deepModeEnabled === 'boolean'
    ? obj.deepModeEnabled
    : (DEFAULT_SETTINGS.deepModeEnabled ?? false);

  let hunterConfig: import('../leads/types').HunterConfig = DEFAULT_SETTINGS.hunterConfig ?? {
    enabled: false,
    maxRequestsPerSecond: 1,
  };
  if (typeof obj.hunterConfig === 'object' && obj.hunterConfig !== null) {
    const rawHunter = obj.hunterConfig as Record<string, unknown>;
    const customHeaders: Record<string, string> = {};
    if (typeof rawHunter.customHeaders === 'object' && rawHunter.customHeaders !== null && !Array.isArray(rawHunter.customHeaders)) {
      for (const [k, v] of Object.entries(rawHunter.customHeaders as Record<string, unknown>)) {
        if (typeof v === 'string' && k.trim().length > 0) {
          customHeaders[k.trim()] = v;
        }
      }
    }
    hunterConfig = {
      enabled: typeof rawHunter.enabled === 'boolean' ? rawHunter.enabled : false,
      maxRequestsPerSecond: typeof rawHunter.maxRequestsPerSecond === 'number' && Number.isFinite(rawHunter.maxRequestsPerSecond)
        ? Math.max(0.1, Math.min(10, rawHunter.maxRequestsPerSecond))
        : 1,
      ...(typeof rawHunter.customUserAgent === 'string' && rawHunter.customUserAgent.trim().length > 0
        ? { customUserAgent: rawHunter.customUserAgent.trim() }
        : {}),
      ...(Object.keys(customHeaders).length > 0 ? { customHeaders } : {}),
    };
  }

  // New or missing mode state resolves strictly to 'normal'. Never infer 'hunter' from build/manifest.
  const operatingMode: SettingsV2['operatingMode'] =
    obj.operatingMode === 'hunter' ? 'hunter' : 'normal';

  const result: SettingsV2 = {
    schemaVersion: 2,
    monitoringMode,
    severityFilter,
    retainHistoryDays,
    maxHistoryPerOrigin,
    sensitiveCookieNames: sensitive,
    ignoredCookieNames: ignored,
    evaluationMode,
    scopeProfiles,
    activeScopeProfileId,
    theme,
    density,
    reducedMotion,
    leadsEnabled,
    mediaDetectionEnabled: typeof obj.mediaDetectionEnabled === 'boolean'
      ? obj.mediaDetectionEnabled
      : (DEFAULT_SETTINGS.mediaDetectionEnabled ?? true),
    mlShadowEnabled: typeof obj.mlShadowEnabled === 'boolean'
      ? obj.mlShadowEnabled
      : (DEFAULT_SETTINGS.mlShadowEnabled ?? false),
    deepModeEnabled,
    operatingMode,
    hunterConfig,
    credentialLivenessEnabled: typeof obj.credentialLivenessEnabled === 'boolean'
      ? obj.credentialLivenessEnabled
      : false,
  };

  if (legacyAllowedOrigins !== undefined && legacyAllowedOrigins.length > 0) {
    result.legacyAllowedOrigins = legacyAllowedOrigins;
  }

  if (typeof obj.resetGeneration === 'number' && Number.isSafeInteger(obj.resetGeneration) && obj.resetGeneration > 0) {
    result.resetGeneration = obj.resetGeneration;
  }

  return result;
}

// ---------------------------------------------------------------------------
// Transition Pipeline (WS1 1C)
// ---------------------------------------------------------------------------

export interface SettingsTransitionHooks {
  onRescoreTabs?: (previous: SettingsV2, next: SettingsV2) => Promise<void> | void;
  onModeChange?: (previousMode: SettingsV2['monitoringMode'], newMode: SettingsV2['monitoringMode']) => Promise<void> | void;
  onCredentialLivenessDisabled?: (previous: SettingsV2, next: SettingsV2) => Promise<void> | void;
  onSettingsApplied?: (settings: SettingsV2) => Promise<void> | void;
}

export class SettingsTransitionPipeline {
  private lastAppliedSettings: SettingsV2 | null = null;
  private hooks: SettingsTransitionHooks = {};

  public registerHooks(hooks: SettingsTransitionHooks): void {
    this.hooks = { ...this.hooks, ...hooks };
  }

  public getLastAppliedSettings(): SettingsV2 | null {
    return this.lastAppliedSettings !== null ? { ...this.lastAppliedSettings } : null;
  }

  public setLastAppliedSettings(settings: SettingsV2 | null): void {
    this.lastAppliedSettings = settings !== null ? { ...settings } : null;
  }

  public areEqual(a: SettingsV2, b: SettingsV2): boolean {
    // Canonicalize both inputs first so omitted legacy/default fields cannot
    // create false differences. Compare the complete normalized schema, not a
    // hand-maintained list that can silently omit new security-sensitive flags.
    const canonical = (settings: SettingsV2): string => {
      const normalized = migrateSettings(settings);
      return JSON.stringify({
        ...normalized,
        severityFilter: [...normalized.severityFilter].sort(),
        sensitiveCookieNames: [...normalized.sensitiveCookieNames].sort(),
        ignoredCookieNames: [...normalized.ignoredCookieNames].sort(),
        legacyAllowedOrigins: [...(normalized.legacyAllowedOrigins ?? [])].sort(),
      });
    };
    return canonical(a) === canonical(b);
  }

  public async transition(
    incoming: unknown,
    _source: 'storage' | 'message' = 'storage'
  ): Promise<SettingsV2> {
    // 1. Validation & Version Check:
    if (
      typeof incoming === 'object' &&
      incoming !== null &&
      typeof (incoming as Record<string, unknown>).schemaVersion === 'number' &&
      ((incoming as Record<string, unknown>).schemaVersion as number) > 2
    ) {
      throw new UnsupportedSchemaError((incoming as Record<string, unknown>).schemaVersion as number);
    }

    const validated = migrateSettings(incoming);

    // 2. Deduplication against lastAppliedSettings
    if (this.lastAppliedSettings !== null && this.areEqual(this.lastAppliedSettings, validated)) {
      return { ...this.lastAppliedSettings };
    }

    const previous = this.lastAppliedSettings ?? { ...DEFAULT_SETTINGS, monitoringMode: 'off' };

    // 3. Delta Detection
    const cookieListsChanged = haveCookieListsChanged(previous, validated);
    const scopeProfileChanged =
      (previous.activeScopeProfileId ?? null) !== (validated.activeScopeProfileId ?? null) ||
      JSON.stringify(previous.scopeProfiles ?? []) !== JSON.stringify(validated.scopeProfiles ?? []);
    const modeChanged = previous.monitoringMode !== validated.monitoringMode;

    // 4. Update state atomically
    this.lastAppliedSettings = { ...validated };
    cachedSettings = { ...validated };

    // Update subscribers first so all local caches and listeners are current BEFORE side-effect hooks run
    for (const cb of listeners) {
      try {
        cb(validated);
      } catch {
        // Ignore listener errors
      }
    }

    // 5. Execution of Side Effects
    if (
      previous.credentialLivenessEnabled === true &&
      validated.credentialLivenessEnabled !== true &&
      this.hooks.onCredentialLivenessDisabled
    ) {
      await this.hooks.onCredentialLivenessDisabled(previous, validated);
    }

    if (modeChanged && this.hooks.onModeChange) {
      await this.hooks.onModeChange(previous.monitoringMode, validated.monitoringMode);
    }

    if ((cookieListsChanged || scopeProfileChanged) && this.hooks.onRescoreTabs) {
      await this.hooks.onRescoreTabs(previous, validated);
    }

    if (this.hooks.onSettingsApplied) {
      await this.hooks.onSettingsApplied(validated);
    }

    return { ...validated };
  }
}

export const settingsTransitionPipeline = new SettingsTransitionPipeline();

// ---------------------------------------------------------------------------
// Settings Service
// ---------------------------------------------------------------------------

let cachedSettings: SettingsV2 | null = null;
let hydrationPromise: Promise<SettingsV2> | null = null;
const listeners = new Set<(settings: SettingsV2) => void>();
let storageListenerRegistered = false;

function ensureStorageListener(): void {
  if (
    storageListenerRegistered ||
    typeof chrome === 'undefined' ||
    typeof chrome.storage === 'undefined' ||
    typeof chrome.storage.onChanged === 'undefined'
  ) {
    return;
  }
  chrome.storage.onChanged.addListener((changes, areaName) => {
    const change = changes[STORAGE_KEYS.SETTINGS];
    if (areaName === 'local' && change !== undefined) {
      const newRaw: unknown = change.newValue;
      void settingsTransitionPipeline.transition(newRaw, 'storage').catch(() => {
        // If unsupported future schema or invalid data is written, fail closed
        cachedSettings = { ...DEFAULT_SETTINGS, monitoringMode: 'off' };
      });
    }
  });
  storageListenerRegistered = true;
}

// Web Locks serialize the read/merge/write across extension documents and the worker.
let localCommitQueue = Promise.resolve();
export async function withSettingsCommitLock<T>(commit: () => Promise<T>): Promise<T> {
  if (typeof navigator !== 'undefined' && typeof navigator.locks?.request === 'function') {
    return await navigator.locks.request('aculyx-settings-commit', commit);
  }
  const result = localCommitQueue.then(commit);
  localCommitQueue = result.then(() => undefined, () => undefined);
  return result;
}

export const SettingsService = {
  /**
   * Reads settings from memory cache or chrome.storage.local.
   * Auto-migrates and writes back if legacy schema is detected.
   * Fails closed if storage read throws or future schema version is encountered.
   */
  async getSettings(): Promise<SettingsV2> {
    ensureStorageListener();
    if (cachedSettings !== null) {
      return { ...cachedSettings };
    }
    if (hydrationPromise !== null) {
      return hydrationPromise.then((s) => ({ ...s }));
    }

    if (
      typeof chrome === 'undefined' ||
      typeof chrome.storage === 'undefined' ||
      typeof chrome.storage.local === 'undefined'
    ) {
      cachedSettings = { ...DEFAULT_SETTINGS };
      settingsTransitionPipeline.setLastAppliedSettings(cachedSettings);
      return { ...cachedSettings };
    }

    hydrationPromise = (async (): Promise<SettingsV2> => {
      try {
        const data = await chrome.storage.local.get(STORAGE_KEYS.SETTINGS);
        const raw: unknown = data[STORAGE_KEYS.SETTINGS];

        if (
          typeof raw === 'object' &&
          raw !== null &&
          typeof (raw as Record<string, unknown>)['schemaVersion'] === 'number' &&
          ((raw as Record<string, unknown>)['schemaVersion'] as number) > 2
        ) {
          throw new UnsupportedSchemaError((raw as Record<string, unknown>)['schemaVersion'] as number);
        }

        const migrated = migrateSettings(raw);

        // If storage was missing schemaVersion 2, persist the migrated v2 record
        const hasSchemaV2 =
          typeof raw === 'object' &&
          raw !== null &&
          (raw as Record<string, unknown>)['schemaVersion'] === 2;
        if (!hasSchemaV2) {
          const opEpoch = getStorageResetEpoch();
          if (!isStorageEpochStale(opEpoch)) {
            await storageWriteBarrier.enter();
            if (!isStorageEpochStale(opEpoch)) {
              const writePromise = chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: migrated });
              await storageWriteBarrier.track(writePromise);
            }
          }
        }

        cachedSettings = migrated;
        settingsTransitionPipeline.setLastAppliedSettings(migrated);
        return { ...migrated };
      } catch (err) {
        // Fail closed on storage read error or unsupported schema
        cachedSettings = { ...DEFAULT_SETTINGS, monitoringMode: 'off' };
        throw err;
      } finally {
        hydrationPromise = null;
      }
    })();

    return hydrationPromise.then((s) => ({ ...s }));
  },

  /**
   * Returns a promise that resolves to valid hydrated settings, failing closed to Off mode.
   */
  async whenReady(): Promise<SettingsV2> {
    if (cachedSettings !== null) {
      return { ...cachedSettings };
    }
    try {
      return await this.getSettings();
    } catch {
      return this.getCachedSettings();
    }
  },

  /**
   * Checks whether settings have finished initial storage hydration.
   */
  isReady(): boolean {
    if (cachedSettings !== null) {
      return true;
    }
    if (
      typeof chrome === 'undefined' ||
      typeof chrome.storage === 'undefined' ||
      typeof chrome.storage.local === 'undefined'
    ) {
      return true;
    }
    return false;
  },

  /**
   * Routes an incoming settings update through the single atomic transition pipeline.
   */
  async transition(incoming: unknown, source: 'storage' | 'message' = 'storage'): Promise<SettingsV2> {
    ensureStorageListener();
    return settingsTransitionPipeline.transition(incoming, source);
  },

  /**
   * Validates and applies a patch to current settings, writes to storage, and returns updated settings.
   */
  async updateSettings(patch: Partial<SettingsV2>, epoch?: number): Promise<SettingsV2> {
    ensureStorageListener();
    const opEpoch = epoch ?? getStorageResetEpoch();
    if (isStorageEpochStale(opEpoch)) {
      return this.getCachedSettings();
    }
    await storageWriteBarrier.enter();
    if (isStorageEpochStale(opEpoch)) {
      return this.getCachedSettings();
    }

    if (
      typeof chrome !== 'undefined' &&
      typeof chrome.storage !== 'undefined' &&
      typeof chrome.storage.local !== 'undefined'
    ) {
      const data = await chrome.storage.local.get(STORAGE_KEYS.SETTINGS);
      if (isStorageEpochStale(opEpoch)) {
        return this.getCachedSettings();
      }
      const raw: unknown = data[STORAGE_KEYS.SETTINGS];
      if (
        typeof raw === 'object' &&
        raw !== null &&
        typeof (raw as Record<string, unknown>)['schemaVersion'] === 'number' &&
        ((raw as Record<string, unknown>)['schemaVersion'] as number) > 2
      ) {
        throw new UnsupportedSchemaError((raw as Record<string, unknown>)['schemaVersion'] as number);
      }
    }

    const current = await this.whenReady();
    if (isStorageEpochStale(opEpoch)) {
      return this.getCachedSettings();
    }
    const merged = migrateSettings({ ...current, ...patch, schemaVersion: 2 });

    if (
      typeof chrome !== 'undefined' &&
      typeof chrome.storage !== 'undefined' &&
      typeof chrome.storage.local !== 'undefined'
    ) {
      if (isStorageEpochStale(opEpoch)) {
        return this.getCachedSettings();
      }
      const setPromise = chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: merged });
      await storageWriteBarrier.track(setPromise);
    }

    if (isStorageEpochStale(opEpoch)) {
      return this.getCachedSettings();
    }

    return await settingsTransitionPipeline.transition(merged, 'storage');
  },

  /**
   * Serialized, conflict-aware partial settings commit.
   * Reads the latest committed settings inside `storageWriteBarrier`, computes a diff
   * from `baseline` -> `draft` so untouched fields are never overwritten, verifies
   * `resetGeneration` matches, and rejects stale/conflicting saves cleanly.
   */
  async applySettingsPatch(params: {
    baseline: SettingsV2;
    draft: SettingsV2;
    baselineResetGen: number;
    allowConflictOverride?: boolean;
    epoch?: number;
  }): Promise<
    | { ok: true; settings: SettingsV2; resetGeneration: number }
    | {
        ok: false;
        reason: 'reset_invalidated' | 'conflict' | 'stale_epoch';
        latest: SettingsV2;
        resetGeneration: number;
        conflicts: Array<{ field: string; savedValue: unknown; proposedValue: unknown }>;
      }
  > {
    ensureStorageListener();
    const opEpoch = params.epoch ?? getStorageResetEpoch();
    if (isStorageEpochStale(opEpoch)) {
      const latest = this.getCachedSettings();
      return { ok: false, reason: 'stale_epoch', latest, resetGeneration: latest.resetGeneration ?? 0, conflicts: [] };
    }

    return withSettingsCommitLock(async () => {
      await storageWriteBarrier.enter();
      let latest = this.getCachedSettings();
      if (typeof chrome !== 'undefined' && chrome.storage?.local?.get !== undefined) {
        // A failed read must never turn a stale snapshot into a write.
        const storedData = await chrome.storage.local.get(STORAGE_KEYS.SETTINGS);
        if (storedData[STORAGE_KEYS.SETTINGS] !== undefined) {
          latest = migrateSettings(storedData[STORAGE_KEYS.SETTINGS]);
          cachedSettings = { ...latest };
          settingsTransitionPipeline.setLastAppliedSettings(cachedSettings);
        }
      }
      const currentResetGen = typeof latest.resetGeneration === 'number' ? latest.resetGeneration : 0;

      if (isStorageEpochStale(opEpoch)) {
        return { ok: false, reason: 'stale_epoch', latest, resetGeneration: currentResetGen, conflicts: [] };
      }

      const { patch } = computeChangedFieldsPatch(params.baseline, params.draft);
      const reconciled = mergeSettingsPatchSafely({
        baseline: params.baseline,
        latest,
        patch,
        baselineResetGen: params.baselineResetGen,
        currentResetGen,
        ...(params.allowConflictOverride !== undefined ? { allowConflictOverride: params.allowConflictOverride } : {}),
      });

      if (!reconciled.ok) {
        return {
          ok: false,
          reason: reconciled.reason,
          latest: reconciled.latest,
          resetGeneration: currentResetGen,
          conflicts: reconciled.conflicts,
        };
      }

      if (
        typeof chrome !== 'undefined' &&
        typeof chrome.storage !== 'undefined' &&
        typeof chrome.storage.local !== 'undefined'
      ) {
        if (isStorageEpochStale(opEpoch)) {
          return { ok: false, reason: 'stale_epoch', latest, resetGeneration: currentResetGen, conflicts: [] };
        }
        const setPromise = chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: reconciled.merged });
        await storageWriteBarrier.track(setPromise);
      }

      const committed = await settingsTransitionPipeline.transition(reconciled.merged, 'storage');
      return {
        ok: true,
        settings: committed,
        resetGeneration: typeof committed.resetGeneration === 'number' ? committed.resetGeneration : 0,
      };
    });
  },

  /**
   * Subscribes to settings updates. Returns an unsubscribe function.
   */
  onSettingsChanged(cb: (settings: SettingsV2) => void): () => void {
    ensureStorageListener();
    listeners.add(cb);
    return () => {
      listeners.delete(cb);
    };
  },

  /**
   * Returns in-memory cached settings synchronously, or fail-closed (mode off) if not yet loaded.
   */
  getCachedSettings(): SettingsV2 {
    if (cachedSettings !== null) {
      return { ...cachedSettings };
    }
    if (
      typeof chrome === 'undefined' ||
      typeof chrome.storage === 'undefined' ||
      typeof chrome.storage.local === 'undefined'
    ) {
      return { ...DEFAULT_SETTINGS };
    }
    return { ...DEFAULT_SETTINGS, monitoringMode: 'off' };
  },

  /**
   * Resets the in-memory cache and pipeline (primarily for unit tests).
   */
  clearCache(): void {
    cachedSettings = null;
    hydrationPromise = null;
    settingsTransitionPipeline.setLastAppliedSettings(null);
  },
};
