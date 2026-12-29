/**
 * capture-policy.ts
 *
 * Single authoritative fail-closed capture policy across navigation, API,
 * and page-signal paths.
 */

import { isRestrictedUrl } from '../shared/gating';
import { originFromUrl } from '../rules/utils';
import { SettingsService } from '../shared/settings';
import { PermissionsService, normalizePermissionOrigin } from './permissions';
import { incognitoTabIds } from './capture';
import { getTabGeneration } from './generations';
import { ScopeEngine } from '../shared/scope/engine';
import type { ScopeProfile, SettingsV2 } from '../shared/types';

export interface CapturePolicySnapshot {
  readonly ready: boolean;
  readonly revision: number;
  readonly mode: SettingsV2['monitoringMode'];
  readonly broadGrantActive: boolean;
  readonly grantedOrigins: Set<string>;
  readonly activeScopeProfile?: ScopeProfile | null | undefined;
  readonly activeScopeUnresolved?: boolean | undefined;
}

export interface CapturePolicyResult {
  allowed: boolean;
  reason?:
    | 'off'
    | 'broad-access-conflict'
    | 'restricted-url'
    | 'out-of-scope'
    | 'not-permitted'
    | 'invalid-url'
    | 'settings-error'
    | 'all-sites-missing-grant';
  monitoringState?: string;
}

let currentSnapshot: CapturePolicySnapshot = {
  ready: false,
  revision: 0,
  mode: 'off',
  broadGrantActive: false,
  grantedOrigins: new Set(),
};

let currentRevision = 0;
let latestCompletedRevision = 0;

/**
 * Evaluates whether a URL satisfies the active scope profile when one is configured.
 * When an active profile is configured, only explicitly `in-scope` targets pass
 * (unmatched `unknown` targets and `out-of-scope` exclusions are both denied fail-closed).
 * If `activeScopeProfileId` is configured but missing, capture fails closed.
 */
export function isUrlAllowedByActiveScope(
  url: string,
  profile: ScopeProfile | null | undefined,
  unresolved: boolean = false,
): boolean {
  if (unresolved) return false;
  if (!profile) return true;
  const evalResult = new ScopeEngine(profile).evaluate(url);
  return evalResult.status === 'in-scope';
}

function resolveActiveScopeFromSettings(settings: Pick<SettingsV2, 'activeScopeProfileId' | 'scopeProfiles'>): {
  profile: ScopeProfile | null;
  unresolved: boolean;
} {
  const activeId = settings.activeScopeProfileId;
  if (typeof activeId !== 'string' || activeId.length === 0) {
    return { profile: null, unresolved: false };
  }
  const profile = settings.scopeProfiles?.find((p) => p.id === activeId);
  if (!profile) {
    return { profile: null, unresolved: true };
  }
  return { profile, unresolved: false };
}

/**
 * Pure synchronous evaluation of whether traffic for a URL qualifies for capture
 * at the earliest listener boundary, using an immutable policy snapshot.
 */
export function isCaptureAllowedAtBoundary(
  url: string,
  snapshot: CapturePolicySnapshot,
): boolean {
  if (!snapshot.ready) return false;
  if (!url || isRestrictedUrl(url)) return false;
  if (snapshot.mode === 'off') return false;
  if (!isUrlAllowedByActiveScope(url, snapshot.activeScopeProfile, snapshot.activeScopeUnresolved === true)) {
    return false;
  }

  if (snapshot.mode === 'per-site') {
    if (snapshot.broadGrantActive) return false; // Broad conflict
    const origin = originFromUrl(url);
    if (origin === null) return false;
    const normalized = normalizePermissionOrigin(origin);
    if (snapshot.grantedOrigins.has(normalized)) return true;
    try {
      const u = new URL(url);
      const withoutPort = `${u.protocol}//${u.hostname}`;
      if (snapshot.grantedOrigins.has(withoutPort)) return true;
    } catch {
      // ignore invalid URL
    }
    return false;
  }

  if (snapshot.mode === 'all-sites') {
    return snapshot.broadGrantActive; // Fail-closed if broad grant missing
  }

  return false;
}

export interface CanCollectOptions {
  generation?: number | undefined;
  settings?: SettingsV2 | undefined;
  isIncognito?: boolean | undefined;
  snapshot?: CapturePolicySnapshot | undefined;
}

function evaluateTabCollectionGate(
  tabId: number | undefined,
  url: string,
  options: CanCollectOptions,
  feature: 'leads' | 'media' | 'any',
): boolean {
  if (!url || isRestrictedUrl(url)) return false;

  // 1. Incognito isolation check
  if (options.isIncognito === true) return false;
  if (typeof tabId === 'number' && tabId >= 0) {
    if (incognitoTabIds.has(tabId)) {
      return false;
    }
    // 2. Navigation generation check (late arrival prevention)
    if (options.generation !== undefined && options.generation !== getTabGeneration(tabId)) {
      return false;
    }
  }

  // 3. Settings check
  if (options.settings) {
    if (options.settings.monitoringMode === 'off') return false;
    const leadsOn = options.settings.leadsEnabled === true;
    const mediaOn = options.settings.mediaDetectionEnabled !== false;
    if (feature === 'leads' && !leadsOn) return false;
    if (feature === 'media' && !mediaOn) return false;
    if (feature === 'any' && !leadsOn && !mediaOn) return false;

    // 4. Scope policy check: require explicit `in-scope` whenever an active profile is selected
    const scopeInfo = resolveActiveScopeFromSettings(options.settings);
    if (!isUrlAllowedByActiveScope(url, scopeInfo.profile, scopeInfo.unresolved)) {
      return false;
    }
  } else {
    const snapshot = options.snapshot ?? currentSnapshot;
    if (!isUrlAllowedByActiveScope(url, snapshot.activeScopeProfile, snapshot.activeScopeUnresolved === true)) {
      return false;
    }
  }

  const snapshot = options.snapshot ?? currentSnapshot;
  // 5. If policy snapshot is initialized/ready, enforce boundary capture permissions
  if (snapshot.ready) {
    if (!isCaptureAllowedAtBoundary(url, snapshot)) {
      return false;
    }
  } else if (snapshot.mode === 'off' && !options.settings) {
    return false;
  }

  return true;
}

/**
 * Authoritative shared gate for client-side DOM & S3 sensor injection and message receipt.
 * Ensures that if monitoring is Off, permissions are revoked, tab is incognito,
 * generation is stale, leads are disabled, or target is out-of-scope, sensor collection
 * is immediately rejected without mutating state or persisting leads.
 */
export function canCollectForTab(
  tabId: number | undefined,
  url: string,
  options: CanCollectOptions = {},
): boolean {
  return evaluateTabCollectionGate(tabId, url, options, 'leads');
}

/**
 * Authoritative gate for passive Media & Documents DOM inventory collection.
 * Independently controlled by `mediaDetectionEnabled` while remaining subordinate
 * to Monitoring Off, incognito isolation, stale generations, scope, and permissions.
 */
export function canCollectMediaForTab(
  tabId: number | undefined,
  url: string,
  options: CanCollectOptions = {},
): boolean {
  return evaluateTabCollectionGate(tabId, url, options, 'media');
}

/**
 * Allows DOM collector injection when either Lead Radar OR Media Inventory is permitted.
 */
export function canCollectAnyDomForTab(
  tabId: number | undefined,
  url: string,
  options: CanCollectOptions = {},
): boolean {
  return evaluateTabCollectionGate(tabId, url, options, 'any');
}

/**
 * Hydrates the snapshot from SettingsService + PermissionsService.
 * Uses monotonic revision tracking so older async responses cannot overwrite newer state.
 */
export async function refreshCapturePolicySnapshot(): Promise<CapturePolicySnapshot> {
  const revision = ++currentRevision;
  try {
    const settings = await SettingsService.getSettings();
    const broadActive = await PermissionsService.isBroadGrantPresent();
    const hasAllSites = await PermissionsService.hasCompleteBroadGrant();
    const grantedOriginsList = await PermissionsService.getAllGrantedOrigins();

    if (revision >= latestCompletedRevision) {
      latestCompletedRevision = revision;
      const broadGrantActive =
        settings.monitoringMode === 'all-sites'
          ? hasAllSites
          : settings.monitoringMode === 'per-site'
            ? broadActive
            : false;

      const scopeInfo = resolveActiveScopeFromSettings(settings);
      currentSnapshot = {
        ready: true,
        revision,
        mode: settings.monitoringMode,
        broadGrantActive,
        grantedOrigins: new Set(grantedOriginsList.map(normalizePermissionOrigin)),
        activeScopeProfile: scopeInfo.profile,
        activeScopeUnresolved: scopeInfo.unresolved,
      };
    }
  } catch {
    if (revision >= latestCompletedRevision) {
      latestCompletedRevision = revision;
      currentSnapshot = {
        ready: false,
        revision,
        mode: 'off',
        broadGrantActive: false,
        grantedOrigins: new Set(),
      };
    }
  }
  return currentSnapshot;
}

// Auto-subscribe to settings updates
SettingsService.onSettingsChanged(() => {
  void refreshCapturePolicySnapshot();
});

// Auto-subscribe to browser permission lifecycle events if available
if (typeof chrome !== 'undefined' && typeof chrome.permissions !== 'undefined') {
  try {
    chrome.permissions.onAdded?.addListener?.(() => {
      void refreshCapturePolicySnapshot();
    });
    chrome.permissions.onRemoved?.addListener?.(() => {
      void refreshCapturePolicySnapshot();
    });
  } catch {
    // Non-extension test environments
  }
}

export const CapturePolicy = {
  /**
   * Returns current synchronous snapshot.
   */
  getSnapshot(): CapturePolicySnapshot {
    return currentSnapshot;
  },

  /**
   * Evaluates boundary allowance using current snapshot or passed snapshot.
   */
  isCaptureAllowedAtBoundary(url: string, snapshot?: CapturePolicySnapshot): boolean {
    return isCaptureAllowedAtBoundary(url, snapshot ?? currentSnapshot);
  },

  /**
   * Sets snapshot for testing purposes.
   */
  setSnapshotForTesting(snapshot: CapturePolicySnapshot): void {
    currentSnapshot = snapshot;
  },

  /**
   * Resets snapshot to initial unhydrated state (for tests).
   */
  resetSnapshotForTesting(): void {
    currentSnapshot = {
      ready: false,
      revision: 0,
      mode: 'off',
      broadGrantActive: false,
      grantedOrigins: new Set(),
    };
    currentRevision = 0;
    latestCompletedRevision = 0;
  },

  /**
   * Triggers an idempotent snapshot refresh.
   */
  async refreshSnapshot(): Promise<CapturePolicySnapshot> {
    return refreshCapturePolicySnapshot();
  },

  /**
   * Returns truthful human-readable monitoring state.
   */
  async getMonitoringState(): Promise<string> {
    let settings: SettingsV2;
    try {
      settings = await SettingsService.getSettings();
    } catch {
      return 'Error loading settings';
    }

    if (settings.monitoringMode === 'off') {
      return 'Off';
    }

    if (settings.monitoringMode === 'all-sites') {
      const hasAllSites = await PermissionsService.hasCompleteBroadGrant();
      if (!hasAllSites) {
        return 'Paused — All-sites permission missing';
      }
      return 'Active — All sites';
    }

    if (settings.monitoringMode === 'per-site') {
      const broadActive = await PermissionsService.isBroadGrantPresent();
      if (broadActive) {
        return 'Paused — Broad access conflict';
      }
      return 'Active — Per-site';
    }

    return 'Unknown';
  },

  /**
   * Authoritative fail-closed evaluation of whether capture is permitted for a URL.
   * Awaits settings hydration and evaluates mode, broad grants, and origin permissions.
   */
  async evaluate(url: string): Promise<CapturePolicyResult> {
    if (url.length === 0 || isRestrictedUrl(url)) {
      return { allowed: false, reason: 'restricted-url' };
    }

    const origin = originFromUrl(url);
    if (origin === null || origin.length === 0) {
      return { allowed: false, reason: 'invalid-url' };
    }

    let settings: SettingsV2;
    try {
      settings = await SettingsService.getSettings();
    } catch {
      // Fail closed on any storage read error or unsupported schema
      return { allowed: false, reason: 'settings-error' };
    }

    if (settings.monitoringMode === 'off') {
      return { allowed: false, reason: 'off' };
    }

    const scopeInfo = resolveActiveScopeFromSettings(settings);
    if (!isUrlAllowedByActiveScope(url, scopeInfo.profile, scopeInfo.unresolved)) {
      return { allowed: false, reason: 'out-of-scope' };
    }

    if (settings.monitoringMode === 'all-sites') {
      const hasAllSites = await PermissionsService.hasCompleteBroadGrant();
      if (!hasAllSites) {
        return {
          allowed: false,
          reason: 'all-sites-missing-grant',
          monitoringState: 'Paused — All-sites permission missing',
        };
      }
      return { allowed: true };
    }

    if (settings.monitoringMode === 'per-site') {
      const broadActive = await PermissionsService.isBroadGrantPresent();
      if (broadActive) {
        return { allowed: false, reason: 'broad-access-conflict' };
      }

      const permitted = await PermissionsService.hasPermissionForOrigin(origin);
      if (!permitted) {
        return { allowed: false, reason: 'not-permitted' };
      }

      return { allowed: true };
    }

    return { allowed: false };
  },

  /**
   * Helper returning boolean allowed status.
   */
  async isAllowed(url: string): Promise<boolean> {
    const res = await this.evaluate(url);
    return res.allowed;
  },
};
