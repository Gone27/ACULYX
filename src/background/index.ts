/**
 * index.ts
 *
 * Main service-worker entry point for the Header & Cookie Security Checker
 * extension.  Wires together:
 *
 *   • lifecycle    — keepalive alarms + session-storage hydration
 *   • capture      — WebRequest listeners (two-stage header snapshotting)
 *   • correlate    — Set-Cookie ↔ chrome.cookies reconciliation
 *   • rules engine — scoring, findings, grade computation
 *   • port registry— live push to popup / sidepanel
 *   • badge        — per-tab grade display
 *
 * All side-effects are confined to listener callbacks; no top-level async
 * work is performed so the module is safe to import during SW startup.
 */

import { PrivacyNotices } from './privacy-notices';
import { ALERT_PREFIX, TRUST_PREFIX } from '../shared/privacy-alerts';
import { DomPrivacyGate } from './dom-privacy';
import { tabStates, initLifecycle, hydrateFromSession, originAuthBaselines, sweepPrivateRecords } from './lifecycle';
import { registerCaptureListeners, captureMap, clearInFlightCaptures, inFlightRequests, incognitoTabIds, registerParamHarvester } from './capture';
import {
  CapturePolicy,
  canCollectForTab,
  canCollectAnyDomForTab,
} from './capture-policy';
import { correlateCookies, resetInFlightCorrelationsForTesting } from './correlate';
import { registerPageSignalInjection } from './page-signals';
import {
  handleParamHarvest,
  handleDomLeadsCollected,
  handleMainWorldEvent,
  handleDevToolsLeads,
  handleLeadAction,
  getLeadsState,
  handleHunterProbe,
  handleVerifyLead,
  handleAuthComparison,
  resolveScopeStatus,
  recordMediaResponseHint,
  clearMediaResponseHintsForTab,
  clearAllMediaResponseHints,
  scopeOrClearMediaResponseHintsForRoute,
  handleDetachMediaRelation,
} from './leads-handler';
import { globalMediaStore } from '../leads/store/media-store';
import {
  handlePlanCredentialCheck,
  handleConfirmCredentialCheck,
  onCredentialLivenessDisabled,
} from './credential-flow';
import { detectHeaderLeads } from '../leads/detectors/f6-headers';
import { detectParamLeads } from '../leads/detectors/f5-params';
import { getReconMemory, clearReconMemory, globalLeadStore, getHunterLedger, clearHunterLedger } from '../leads';
import { normalizeLeadFamily } from '../leads/types';
import { planActiveProbe } from '../leads/verify/active';
if (typeof self !== 'undefined') {
  const swSelf = self as unknown as {
    __globalLeadStore?: typeof globalLeadStore;
    __getHunterLedger?: typeof getHunterLedger;
    __clearHunterLedger?: typeof clearHunterLedger;
    __verifyLeadWithCurrentSettings?: (leadId: string, confirmedByUser?: boolean) => ReturnType<typeof handleVerifyLead>;
  };
  swSelf.__globalLeadStore = globalLeadStore;
  swSelf.__getHunterLedger = getHunterLedger;
  swSelf.__clearHunterLedger = clearHunterLedger;
  swSelf.__verifyLeadWithCurrentSettings = (leadId: string, confirmedByUser = false) =>
    handleVerifyLead(leadId, currentSettings, confirmedByUser, (() => { const l = globalLeadStore.getLead(leadId); const p = l ? planActiveProbe(l) : undefined; return p ? { capability: p.capability, targetUrl: p.targetUrl, maxRequests: p.maxRequests, method: p.method, ...(p.testOrigins !== undefined ? { testOrigins: p.testOrigins } : {}), ...(p.probePaths !== undefined ? { probePaths: p.probePaths } : {}), ...(p.requestBody !== undefined && p.requestBody.length > 0 ? { requestBody: p.requestBody } : {}), credentials: p.credentials, redirect: p.redirect } : undefined; })());
}
import { runRules, runApiRules } from '../rules/engine';
import { ScopeEngine } from '../shared/scope/engine';
import type { ScopeProfile } from '../shared/scope/contracts';
import {
  extractSetCookieHeaders,
  originFromUrl,
  sanitizeEvidence,
  sanitizeUrlForStorage,
  sanitizeCspPolicyForStorage,
} from '../rules/utils';
import { checkAuthTransition } from '../rules/auth-diff';
import { discoverNodes, mergeIntoGraph } from '../rules/graph-discovery';
import { registrableDomain } from '../rules/headers/subdomain-trust';
import {
  SessionStorage,
  LocalStorage,
  getStorageResetEpoch,
  incrementStorageResetEpoch,
  setStorageResetEpoch,
  onEpochChange,
} from '../shared/storage';
import { PortRegistry, portSend, type DomLeadsCollectedMessage, type MainWorldLeadsEventMessage, type LeadStateUpdateMessage } from '../shared/messaging';
import { BroadcastCoalescer, WriteBatcher } from '../shared/coalescer';
import { updateDispositions, purgeExpiredDispositionsOnStartup } from '../shared/reporting/disposition';
import { globalEphemeralSnapshotBuffer } from '../shared/reporting/feature-snapshot';
import { TriageStore } from '../shared/reporting/triage-store';
import { maskSecret, maskLocation, sha256Hex } from '../leads/sieve/mask';
import { redactAllSecrets } from '../shared/reporting/report-builder';
import { readExplanation } from '../leads/explanation';
import { devToolsResourceScope } from '../shared/devtools-scope';
import type { DevToolsPolicySnapshot } from '../shared/messaging';
import { hasAllSitesCoverage, isBroadGrant, normalizePermissionOrigin } from './permissions';
import { normalizeScopeTarget } from '../shared/scope/normalize';
import {
  reconcilePermissionsOnRemoved,
  reconcilePermissionsOnStartup,
} from './permissions';
import {
  BADGE_COLORS,
  RESTRICTED_SCHEMES,
  POPUP_PORT_NAME,
  SIDEPANEL_PORT_NAME,
  DEFAULT_SETTINGS,
  REVIEW_DATA_KEY,
  STORAGE_KEYS,
} from '../shared/constants';
import { SettingsService, settingsTransitionPipeline, migrateSettings, withSettingsCommitLock } from '../shared/settings';
import type {
  TabState,
  Grade,
  CoverageInfo,
  CoverageLedgerEntry,
  SettingsV2,
  ApiHop,
  ApiEndpointState,
  Hop,
  AuthBaseline,
} from '../shared/types';
import type {
  ExtensionMessage,
  StateResponseMessage,
  SettingsChangedMessage,
} from '../shared/messaging';

// ---------------------------------------------------------------------------
// Per-tab navigation generation counter
// Incremented on onBeforeNavigate (top-level frameId === 0).
// Tags hops, API hops, cookie changes, and page signals.
// Late arrivals for older generations are discarded immediately.
// ---------------------------------------------------------------------------

export { tabGenerations, getTabGeneration, incrementTabGeneration, setTabGeneration, clearTabGenerations } from './generations';
import { tabGenerations, getTabGeneration, incrementTabGeneration, clearTabGenerations } from './generations';

globalLeadStore.setTabGenerationResolver(getTabGeneration);
globalLeadStore.setSourceResolver((tabId, generation) => {
  const page = tabStates.get(tabId);
  return page?.navigationGeneration === generation && page.isIncognito === false &&
    !incognitoTabIds.has(tabId) ? page.origin : undefined;
});

// ---------------------------------------------------------------------------
// Per-tab ordered reducer action queue
// Serializes state-changing work per tab to eliminate race conditions
// and preserve strict causal ordering.
// ---------------------------------------------------------------------------

export class TabActionQueue {
  private queues = new Map<number, Promise<void>>();

  enqueue<T>(tabId: number, generation: number, action: () => Promise<T>): Promise<T | undefined> {
    const current = this.queues.get(tabId) ?? Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = current.then(() => next, () => next);
    this.queues.set(tabId, tail);

    return current.then(async () => {
      try {
        if (getTabGeneration(tabId) !== generation) {
          return undefined; // Discard late arrival
        }
        return await action();
      } finally {
        release();
        if (this.queues.get(tabId) === tail) {
          this.queues.delete(tabId);
        }
      }
    });
  }

  clearTab(tabId: number): void {
    this.queues.delete(tabId);
  }

  clearAll(): void {
    this.queues.clear();
  }
}

export const tabActionQueue = new TabActionQueue();
export let currentResetEpoch = getStorageResetEpoch();
export const sensorInjectionFailures = {
  s2: 0,
  s3: 0,
};
if (typeof self !== 'undefined') {
  (self as unknown as { __sensorInjectionFailures: typeof sensorInjectionFailures }).__sensorInjectionFailures = sensorInjectionFailures;
}

onEpochChange((newEpoch: number): void => {
  currentResetEpoch = newEpoch;
});

export function setCurrentResetEpoch(epoch: number): void {
  currentResetEpoch = epoch;
  setStorageResetEpoch(epoch);
}

// ---------------------------------------------------------------------------
// Message and event deduplication
// Bounded map of recent event/message IDs with TTL to prevent duplicate rule runs,
// duplicate storage writes, or duplicate port broadcasts.
// ---------------------------------------------------------------------------

const processedEvents = new Map<string, number>();
const MAX_DEDUP_EVENTS = 150;
const DEDUP_EVENT_TTL_MS = 60_000;

export function isDuplicateEvent(eventId: string, now: number = Date.now()): boolean {
  const prev = processedEvents.get(eventId);
  if (prev !== undefined && (now - prev) < DEDUP_EVENT_TTL_MS) {
    return true;
  }

  if (processedEvents.size >= MAX_DEDUP_EVENTS) {
    for (const [id, ts] of processedEvents.entries()) {
      if ((now - ts) >= DEDUP_EVENT_TTL_MS) {
        processedEvents.delete(id);
      }
    }
    if (processedEvents.size >= MAX_DEDUP_EVENTS) {
      const oldestKey = processedEvents.keys().next().value;
      if (oldestKey !== undefined) processedEvents.delete(oldestKey);
    }
  }

  processedEvents.set(eventId, now);
  return false;
}

// ---------------------------------------------------------------------------
// Transient structures maintenance
// Bounds every transient structure: cap 100, TTL 60s, deterministic eviction.
// ---------------------------------------------------------------------------

export function pruneTransientStructures(now: number = Date.now()): void {
  // 1. captureMap (Cap 100, TTL 60s)
  for (const [requestId, partial] of captureMap.entries()) {
    if ((now - partial.timestamp) > 60_000) {
      captureMap.delete(requestId);
    }
  }
  if (captureMap.size > 100) {
    const excess = captureMap.size - 100;
    let count = 0;
    for (const requestId of captureMap.keys()) {
      captureMap.delete(requestId);
      count++;
      if (count >= excess) break;
    }
  }

  // 2. inFlightRequests (Cap 100, TTL 60s)
  for (const [requestId, req] of inFlightRequests.entries()) {
    if ((now - req.timestamp) > 60_000) {
      inFlightRequests.delete(requestId);
    }
  }
  if (inFlightRequests.size > 100) {
    const excess = inFlightRequests.size - 100;
    let count = 0;
    for (const requestId of inFlightRequests.keys()) {
      inFlightRequests.delete(requestId);
      count++;
      if (count >= excess) break;
    }
  }
}

// ---------------------------------------------------------------------------
// Port registry — live connections from popup / sidepanel
// ---------------------------------------------------------------------------

const portRegistry = new PortRegistry();
const broadcastCoalescer = new BroadcastCoalescer<TabState>(
  (tabId, state) => { if (state.isIncognito === false && !incognitoTabIds.has(tabId)) portRegistry.broadcast(tabId, { type: 'TAB_STATE_UPDATE', state }); },
  100,
);
export const writeBatcher = new WriteBatcher(2);
export const badgeTrackedTabs = new Set<number>();
const privacyNotices = new PrivacyNotices(tabId => setBadgeForTab(tabId, tabStates.get(tabId)?.grade ?? '?'));

const pendingServiceWorkerReports = new Map<number, {
  status: 'controlled' | 'not-controlled';
  serviceWorkerUrl: string | null;
  generation: number;
}>();
const pendingMetaCspReports = new Set<number>();

// Fail-closed default settings (mode: 'off') until storage hydration resolves
let currentSettings: SettingsV2 = { ...DEFAULT_SETTINGS, monitoringMode: 'off' };
export const settingsReady = SettingsService.whenReady().then(async (s) => {
  currentSettings = s;
  settingsTransitionPipeline.setLastAppliedSettings(s);
  await CapturePolicy.refreshSnapshot();
  void syncS3ScriptRegistration(s.deepModeEnabled === true && s.leadsEnabled === true && s.monitoringMode !== 'off');
  return s;
});
SettingsService.onSettingsChanged((s) => {
  currentSettings = s;
  if (s.monitoringMode === 'off') privacyNotices.stopAll();
  else privacyNotices.recheck();
  if (s.mediaDetectionEnabled === false || s.monitoringMode === 'off') {
    globalMediaStore.clearAll();
  }
  void syncS3ScriptRegistration(s.deepModeEnabled === true && s.leadsEnabled === true && s.monitoringMode !== 'off');
});
if (typeof self !== 'undefined') {
  (self as unknown as { __SettingsService: typeof SettingsService }).__SettingsService = SettingsService;
}

// Session hydration barrier (MV3 recovery)
let resolveSessionHydration!: () => void;
export const sessionHydrationReady = new Promise<void>((resolve) => {
  resolveSessionHydration = resolve;
});

// Shared startup barrier: both settings and session hydration must resolve.
// Fail-closed while pending. Never uses keepalive alarms.
export const startupReady = Promise.all([settingsReady, sessionHydrationReady, globalLeadStore.init()]).then(async () => {
  try {
    const tabs = await new Promise<chrome.tabs.Tab[]>((resolve) => {
      chrome.tabs.query({}, (res) => resolve(res ?? []));
    });
    for (const tab of tabs) {
      if (tab.id !== undefined && tab.incognito) {
        incognitoTabIds.add(tab.id);
      }
    }
  } catch {
    // Ignore
  }
  for (const [tabId, state] of tabStates.entries()) {
    if (state.isIncognito === true) {
      incognitoTabIds.add(tabId);
    }
  }
  return undefined;
});

// ---------------------------------------------------------------------------
// Authoritative tab privacy resolution
// ---------------------------------------------------------------------------

export const pendingPrivacyLookups = new Map<number, Promise<boolean | undefined>>();

export async function resolveTabPrivacy(tabId: number): Promise<boolean | undefined> {
  if (incognitoTabIds.has(tabId)) {
    return true;
  }
  if (tabId < 0) {
    return false;
  }

  const existing = pendingPrivacyLookups.get(tabId);
  if (existing !== undefined) {
    return existing;
  }

  const lookupPromise = (async (): Promise<boolean | undefined> => {
    try {
      if (typeof chrome !== 'undefined' && chrome.tabs !== undefined && typeof chrome.tabs.get === 'function') {
        const tab = await chrome.tabs.get(tabId);
        if (tab?.incognito === true) {
          incognitoTabIds.add(tabId); clearMediaResponseHintsForTab(tabId); globalEphemeralSnapshotBuffer.clearTab(tabId); globalLeadStore.clearTabAssociations(tabId); globalMediaStore.clearTab(tabId); broadcastCoalescer.clear(tabId);
          return true;
        } else if (tab?.incognito === false) {
          return false;
        }
      }
      return incognitoTabIds.has(tabId) ? true : undefined;
    } catch {
      // If tab lookup fails, never demote if tab was known incognito.
      // For previously unknown tabs, return undefined so callers know it is unresolved.
      return incognitoTabIds.has(tabId) ? true : undefined;
    } finally {
      pendingPrivacyLookups.delete(tabId);
    }
  })();

  pendingPrivacyLookups.set(tabId, lookupPromise);
  return lookupPromise;
}

// ---------------------------------------------------------------------------
// Fail-closed CapturePolicy snapshot updater
// ---------------------------------------------------------------------------

export type CapturePolicyWithUpdate = typeof CapturePolicy & {
  updateSnapshot(settings: SettingsV2, grantedOrigins?: string[]): void;
};

if (typeof (CapturePolicy as CapturePolicyWithUpdate).updateSnapshot !== 'function') {
  (CapturePolicy as CapturePolicyWithUpdate).updateSnapshot = function (
    settings: SettingsV2,
    grantedOrigins: string[] = [],
  ): void {
    CapturePolicy.setSnapshotForTesting({
      ready: true,
      revision: Date.now(),
      mode: settings.monitoringMode,
      broadGrantActive: settings.monitoringMode === 'all-sites',
      grantedOrigins: new Set(grantedOrigins),
    });
  };
}

function isAuthBaselineEquivalent(a?: AuthBaseline, b?: AuthBaseline): boolean {
  if (a === undefined || b === undefined) return a === b;
  if (
    a.score !== b.score ||
    a.grade !== b.grade ||
    a.hasSensitiveCookie !== b.hasSensitiveCookie ||
    a.sensitiveCookieSignature !== b.sensitiveCookieSignature
  ) {
    return false;
  }
  if (a.findings.length !== b.findings.length) return false;
  for (let i = 0; i < a.findings.length; i++) {
    const af = a.findings[i];
    const bf = b.findings[i];
    if (af === undefined || bf === undefined || af.ruleId !== bf.ruleId || af.severity !== bf.severity) {
      return false;
    }
  }
  return true;
}

const graphDebounceTimers = new Map<string, ReturnType<typeof setTimeout>>();

function clearGraphDebounceTimers(): void {
  for (const timer of graphDebounceTimers.values()) {
    clearTimeout(timer);
  }
  graphDebounceTimers.clear();
}

function debounceGraphMerge(apex: string, hostname: string, state: TabState, actionEpoch?: number): void {
  const existing = graphDebounceTimers.get(apex);
  if (existing !== undefined) {
    clearTimeout(existing);
  }
  const timer = setTimeout(() => {
    graphDebounceTimers.delete(apex);
    void (async () => {
      try {
        if (actionEpoch !== undefined && currentResetEpoch !== actionEpoch) return;
        if (CapturePolicy.getSnapshot().mode === 'off') return;
        const discovered = discoverNodes(hostname, state.hops, state.cookies, state.apiEndpoints);
        await LocalStorage.mutateGraph(
          apex,
          (existingGraph) =>
            mergeIntoGraph(
              existingGraph,
              hostname,
              state.score,
              state.grade,
              discovered,
              Boolean(currentSettings.evaluationMode),
            ),
          actionEpoch,
        );
      } catch {
        // Silently ignore graph merge errors
      }
    })();
  }, 500);
  graphDebounceTimers.set(apex, timer);
}

function recomputeTabState(
  tabId: number,
  state: TabState,
  actionEpoch?: number,
  settingsOverride?: SettingsV2,
): void {
  if (actionEpoch !== undefined && currentResetEpoch !== actionEpoch) return;
  if (CapturePolicy.getSnapshot().mode === 'off') return;

  const effectiveSettings = settingsOverride ?? currentSettings;

  let activeProfile: ScopeProfile | undefined;
  if (
    effectiveSettings.activeScopeProfileId !== undefined &&
    effectiveSettings.activeScopeProfileId !== null &&
    effectiveSettings.activeScopeProfileId.length > 0 &&
    effectiveSettings.scopeProfiles !== undefined
  ) {
    activeProfile = effectiveSettings.scopeProfiles.find(
      (p) => p.id === effectiveSettings.activeScopeProfileId
    );
  }

  const result = runRules({
    hops: state.hops,
    cookies: state.cookies,
    origin: state.origin,
    metaCspFound: state.coverage.metaCspFound,
    captureFindings: state.captureFindings ?? [],
    cookieSettings: {
      alwaysSensitive: effectiveSettings.sensitiveCookieNames,
      alwaysIgnore: effectiveSettings.ignoredCookieNames,
    },
    scopeProfile: activeProfile,
  });

  if (actionEpoch !== undefined && currentResetEpoch !== actionEpoch) return;
  if (CapturePolicy.getSnapshot().mode === 'off') return;

  if (activeProfile) {
    const scopeEngine = new ScopeEngine(activeProfile);
    const scopeRes = scopeEngine.evaluate(state.url || state.origin);
    state.scopeStatus = scopeRes.status;
    state.scopeReason = scopeRes.reason;
  } else {
    state.scopeStatus = undefined;
    state.scopeReason = undefined;
  }

  if (state.apiEndpoints) {
    for (const endpoint of state.apiEndpoints.values()) {
      endpoint.findings = runApiRules(endpoint.lastHop, {
        alwaysSensitive: effectiveSettings.sensitiveCookieNames,
        alwaysIgnore: effectiveSettings.ignoredCookieNames,
        scopeProfile: activeProfile,
      });
    }
  }

  state.findings = result.findings;
  state.score = result.score;
  state.grade = result.grade;
  state.qualityScore = result.qualityScore;
  state.qualityGrade = result.qualityGrade;
  state.scoreBreakdown = result.breakdown;
  state.scoreVersion = result.scoreVersion;
  state.subdomainTrust = result.subdomainTrust;
  state.coverage.blindSpots = computeBlindSpots(state.coverage);
  state.navigationGeneration = getTabGeneration(tabId);
  state.updatedAt = Date.now();

  tabStates.set(tabId, state);
  writeBatcher.schedule(tabId, () => {
    if (actionEpoch !== undefined && currentResetEpoch !== actionEpoch) return Promise.resolve();
    if (CapturePolicy.getSnapshot().mode === 'off') return Promise.resolve();
    return (state.isIncognito === false && !incognitoTabIds.has(tabId)) ? SessionStorage.setTabState(state, actionEpoch) : SessionStorage.removeTabState(tabId, actionEpoch).catch(() => undefined);
  });

  const isIncognito = state.isIncognito === true || incognitoTabIds.has(tabId);
  if (isIncognito) {
    state.isIncognito = true;
    incognitoTabIds.add(tabId);
  }

  // Only proceed with persistent storage writes (history, auth diff, graph)
  // after the browser has positively resolved incognito: false (state.isIncognito === false)
  const isPositivelyRegular = state.isIncognito === false && !incognitoTabIds.has(tabId);

  if (state.monitoredByUser && state.origin !== '' && isPositivelyRegular) {
    if (actionEpoch !== undefined && currentResetEpoch !== actionEpoch) return;
    if (CapturePolicy.getSnapshot().mode === 'off') return;

    void LocalStorage.recordOriginHistory(
      state.origin,
      {
        timestamp: state.updatedAt,
        score: state.score,
        grade: state.grade,
      },
      actionEpoch,
    );

    // Pre-login vs. post-login posture diff (isolated per origin + tab)
    const baselineKey = SessionStorage.getAuthBaselineKey(state.origin, tabId);
    const baseline = originAuthBaselines.get(baselineKey);
    const { isAuthEvent, record, newBaseline } = checkAuthTransition(
      state.origin,
      baseline,
      state.cookies,
      state.findings,
      state.score,
      state.grade,
      currentSettings.sensitiveCookieNames,
      currentSettings.ignoredCookieNames,
      {
        tabId,
        url: state.url,
        hasNonGetSetCookie: state.hops.some(
          (h) => h.status !== 0 && h.rawHeaders.some((r) => r.name.toLowerCase() === 'set-cookie'),
        ),
      },
    );
    originAuthBaselines.set(baselineKey, newBaseline);
    if (!isAuthBaselineEquivalent(baseline, newBaseline)) {
      void SessionStorage.setAuthBaseline(state.origin, newBaseline, tabId, actionEpoch);
    }

    if (isAuthEvent && record !== null) {
      if (actionEpoch !== undefined && currentResetEpoch !== actionEpoch) return;
      if (CapturePolicy.getSnapshot().mode === 'off') return;
      void LocalStorage.recordAuthDiff(state.origin, record, actionEpoch);
    }

    // Accumulate attack surface graph atomically (serialized per apex domain, debounced)
    try {
      if (actionEpoch !== undefined && currentResetEpoch !== actionEpoch) return;
      if (CapturePolicy.getSnapshot().mode === 'off') return;
      const u = new URL(state.origin);
      const hostname = u.hostname;
      const apex = registrableDomain(hostname) ?? hostname;
      debounceGraphMerge(apex, hostname, state, actionEpoch);
    } catch {
      // Silently ignore graph merge errors for non-standard origins
    }
  }

  setBadgeForTab(tabId, state.grade);
  if (isPositivelyRegular) { broadcastCoalescer.push(tabId, state); } else { broadcastCoalescer.clear(tabId); }
}

// ---------------------------------------------------------------------------
// Badge helpers
// ---------------------------------------------------------------------------

/**
 * Returns true when the URL belongs to a restricted scheme (chrome://, etc.)
 * that the extension cannot inspect.
 */
function isRestrictedUrl(url: string): boolean {
  return RESTRICTED_SCHEMES.some((scheme) => url.startsWith(scheme));
}

/**
 * Updates the action badge text and background colour for the given tab.
 * Silently swallows errors (e.g. tab already closed).
 */
function setBadgeForTab(tabId: number, grade: Grade | '?'): void {
  if (!Number.isInteger(tabId) || tabId < 0) return;

  badgeTrackedTabs.add(tabId);
  const attention = privacyNotices.attention.has(tabId);
  const color = attention ? '#A54108' : BADGE_COLORS[grade];
  const text = attention ? (grade === '?' ? '!' : grade + '!') : grade;
  chrome.action.setBadgeText({ text, tabId }).catch(() => undefined);
  chrome.action.setBadgeBackgroundColor({ color, tabId }).catch(() => undefined);
}

/**
 * Universal action badge clearing: clears badges across ALL open tabs
 * (including tabs that do not have TabState records, restricted tabs, etc.).
 */
export async function clearBadgesOnAllTabs(): Promise<void> {
  if (typeof chrome !== 'undefined' && typeof chrome.action !== 'undefined') {
    try {
      await chrome.action.setBadgeText({ text: '' });
    } catch {
      // Ignore
    }
  }

  if (
    typeof chrome !== 'undefined' &&
    typeof chrome.tabs !== 'undefined' &&
    typeof chrome.tabs.query === 'function'
  ) {
    try {
      const allTabs = await new Promise<chrome.tabs.Tab[]>((resolve) => {
        chrome.tabs.query({}, (tabs) => resolve(tabs ?? []));
      });
      for (const tab of allTabs) {
        if (tab.id !== undefined && tab.id >= 0) {
          void chrome.action?.setBadgeText?.({ tabId: tab.id, text: '' })?.catch?.(() => undefined);
        }
      }
    } catch {
      for (const tabId of Array.from(tabStates.keys())) {
        void chrome.action?.setBadgeText?.({ tabId, text: '' })?.catch?.(() => undefined);
      }
    }
  } else {
    for (const tabId of Array.from(tabStates.keys())) {
      void chrome.action?.setBadgeText?.({ tabId, text: '' })?.catch?.(() => undefined);
    }
  }
}

// WS1 1C & 1D: Wire atomic settings transition side effects
settingsTransitionPipeline.registerHooks({
  onCredentialLivenessDisabled: () => {
    onCredentialLivenessDisabled();
  },
  onRescoreTabs: (_prev, next) => {
    currentSettings = next;
    const epoch = currentResetEpoch;
    for (const [tabId, state] of Array.from(tabStates.entries())) {
      recomputeTabState(tabId, state, epoch, next);
      if (typeof next.activeScopeProfileId === 'string' && next.activeScopeProfileId.length > 0 && state.scopeStatus !== 'in-scope') { tabStates.delete(tabId); globalLeadStore.clearTabAssociations(tabId); globalMediaStore.clearTab(tabId); clearMediaResponseHintsForTab(tabId); globalEphemeralSnapshotBuffer.clearTab(tabId); void SessionStorage.removeTabState(tabId, epoch).catch(() => undefined); portRegistry.broadcast(tabId, { type: 'STATE_RESPONSE', state: null }); continue; }
      writeBatcher.schedule(tabId, () => ((state.isIncognito === false && !incognitoTabIds.has(tabId)) ? SessionStorage.setTabState(state, epoch) : SessionStorage.removeTabState(tabId, epoch)).catch(() => undefined));
      if (state.isIncognito === false && !incognitoTabIds.has(tabId)) { broadcastCoalescer.push(tabId, state); } else { broadcastCoalescer.clear(tabId); }
    }
  },
  onModeChange: async (_prevMode, newMode) => {
    if (newMode === 'off') {
      clearGraphDebounceTimers();
      onCredentialLivenessDisabled();
      // 1. Immediately clear in-flight WebRequest captures (synchronous gate flip)
      clearInFlightCaptures();
      clearAllMediaResponseHints(); globalEphemeralSnapshotBuffer.clearAll();
      globalMediaStore.clearAll();

      // 2. Clear in-memory tab state and pending reports
      const activeTabIds = Array.from(tabStates.keys());
      tabStates.clear();
      pendingServiceWorkerReports.clear();
      pendingMetaCspReports.clear();

      // 3. Clear session storage entries
      await SessionStorage.clearAllTabStates();

      // 4. Clear badges for ALL open tabs
      await clearBadgesOnAllTabs();

      // 5. Notify open ports for each cleared tab
      for (const tabId of activeTabIds) {
        portRegistry.broadcast(tabId, { type: 'STATE_RESPONSE', state: null });
      }
    }
  },
});

function computeBlindSpots(coverage: CoverageInfo): string[] {
  const spots: string[] = [];
  if (coverage.isRestricted) {
    spots.push('Restricted URL: browser security policy blocks inspection of internal browser pages.');
  }
  if (coverage.hasCache) {
    spots.push('Cached response: headers reflect browser cache; live server headers may have evolved.');
  }
  if (coverage.hasServiceWorker) {
    spots.push('Active Service Worker: responses may be generated or modified client-side without reaching origin server.');
  }
  if (coverage.hopsExpected > coverage.hopsCaptured) {
    spots.push(`${coverage.hopsExpected - coverage.hopsCaptured} intermediate redirect hop(s) were missed during capture.`);
  }
  if (Array.isArray(coverage.ledger) && coverage.ledger.some((entry) => entry.type === 'third-party-blocked')) {
    spots.push('Third-party subresource(s) blocked at boundary pre-filter (third-party-blocked).');
  }
  return spots;
}

function pushLedgerEntry(state: TabState, entry: CoverageLedgerEntry): void {
  const sanitizedEntry: CoverageLedgerEntry = {
    ...entry,
    url: sanitizeUrlForStorage(entry.url),
  };
  const ledger = state.coverage.ledger ?? (state.coverage.ledger = []);
  ledger.push(sanitizedEntry);
  if (ledger.length > 50) {
    state.coverage.ledger = ledger.slice(-50);
  }
}

export function recordThirdPartyBlocked(tabId: number, url: string): void {
  const state = tabStates.get(tabId);
  if (state === undefined || !state.monitoredByUser || state.isIncognito === true || incognitoTabIds.has(tabId)) return;

  const targetOrigin = originFromUrl(url);
  if (targetOrigin === null || targetOrigin === '' || targetOrigin === state.origin) return;

  pushLedgerEntry(state, {
    type: 'third-party-blocked',
    url: sanitizeUrlForStorage(url),
    source: 'boundary-filter',
    timestamp: Date.now(),
    notes: 'third-party-blocked',
  });
  state.coverage.blindSpots = computeBlindSpots(state.coverage);
  state.updatedAt = Date.now();

  if (state.isIncognito === false && !incognitoTabIds.has(tabId)) { writeBatcher.schedule(tabId, () => SessionStorage.setTabState(state, currentResetEpoch)); } else { writeBatcher.schedule(tabId, () => SessionStorage.removeTabState(tabId, currentResetEpoch).catch(() => undefined)); }
  if (state.isIncognito === false && !incognitoTabIds.has(tabId)) portRegistry.broadcast(tabId, {
    type: 'TAB_STATE_UPDATE',
    state,
  });
}

// ---------------------------------------------------------------------------
// Default TabState factory
// ---------------------------------------------------------------------------

function createDefaultTabState(tabId: number, url: string): TabState {
  const origin = originFromUrl(url) ?? url;
  const currentGen = getTabGeneration(tabId);
  const serviceWorkerReport = pendingServiceWorkerReports.get(tabId);
  const isSwCurrent = serviceWorkerReport !== undefined && serviceWorkerReport.generation === currentGen;
  const isMetaCurrent = pendingMetaCspReports.has(tabId);

  const coverage: CoverageInfo = {
    hopsExpected: 1,
    hopsCaptured: 0,
    hasCache: false,
    hasServiceWorker: isSwCurrent && serviceWorkerReport?.status === 'controlled',
    serviceWorkerStatus: isSwCurrent ? (serviceWorkerReport?.status ?? 'unknown') : 'unknown',
    serviceWorkerUrl: isSwCurrent ? (serviceWorkerReport?.serviceWorkerUrl ?? null) : null,
    isRestricted: isRestrictedUrl(url),
    metaCspFound: isMetaCurrent,
    ledger: [],
    blindSpots: [],
  };

  return {
    tabId,
    origin,
    url,
    hops: [],
    cookies: [],
    findings: [],
    captureFindings: [],
    grade: 'F',
    score: 0,
    qualityScore: 100,
    qualityGrade: 'A',
    scoreVersion: '',
    scoreBreakdown: [],
    coverage,
    subdomainTrust: { hasEscalationPath: false, vectors: [] },
    monitoredByUser: false,
    updatedAt: Date.now(),
    navigationGeneration: currentGen,
  };
}

// ---------------------------------------------------------------------------
// onHopComplete — core analysis pipeline
// ---------------------------------------------------------------------------

/**
 * Invoked by capture.ts after both WebRequest stages have completed for a
 * given request.  Runs the full analysis pipeline through the per-tab ordered
 * reducer queue and pushes updates to all connected ports.
 */
export async function onHopComplete(
  tabId: number,
  hop: Hop,
  isIncognito?: boolean,
  gen?: number,
): Promise<void> {
  if (!Number.isInteger(tabId) || tabId < 0) return;

  const currentGen = getTabGeneration(tabId);
  const targetGen = gen ?? hop.generation ?? currentGen;
  if (hop.generation !== undefined && hop.generation !== currentGen && gen === undefined) {
    return; // Discard late arrival for older navigation
  }
  hop.generation = targetGen;

  pruneTransientStructures();

  await resolveTabPrivacy(tabId);

  const actionEpoch = currentResetEpoch;
  await tabActionQueue.enqueue(tabId, targetGen, async () => {
    // 0. Await settings hydration and session hydration barrier (fail-closed if pending)
    await startupReady;

    if (currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;
    if (getTabGeneration(tabId) !== targetGen || !(await CapturePolicy.isAllowed(hop.url)) || currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;

    // 1. Retrieve or initialise tab state.
    const state = tabStates.get(tabId) ?? createDefaultTabState(tabId, hop.url);
    const privacyResult = await resolveTabPrivacy(tabId);
    if (currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;

    if (privacyResult === true || isIncognito === true || state.isIncognito === true) {
      state.isIncognito = true;
      incognitoTabIds.add(tabId);
    } else if (privacyResult === false) {
      state.isIncognito = false;
    } else {
      // Lookup error or timeout for unknown tab — hold as unresolved/undefined
      state.isIncognito = undefined;
    }

    state.navigationGeneration = targetGen;
    state.url = sanitizeUrlForStorage(hop.url);
    state.origin = originFromUrl(hop.url) ?? hop.url;
    hop.url = sanitizeUrlForStorage(hop.url);

    // 2. Guard: authoritative fail-closed capture policy.
    const captureCheck = await CapturePolicy.evaluate(hop.url);
    if (currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;
    if (!captureCheck.allowed) {
      if (captureCheck.reason === 'off') {
        void chrome.action?.setBadgeText({ tabId, text: '' })?.catch?.(() => undefined);
        return;
      }
      if (captureCheck.reason === 'broad-access-conflict') {
        setBadgeForTab(tabId, '?');
        return;
      }
      if (captureCheck.reason === 'restricted-url') {
        state.coverage.isRestricted = true;
        if (state.isIncognito === false && !incognitoTabIds.has(tabId)) tabStates.set(tabId, state);
        setBadgeForTab(tabId, '?');
        return;
      }
      // not-permitted or other unprivileged reason
      state.coverage.isRestricted = false;
      setBadgeForTab(tabId, '?');
      return;
    }

    if (pendingMetaCspReports.has(tabId)) {
      state.coverage.metaCspFound = true;
    }
    state.monitoredByUser = true;

    // 4. Append the new hop.
    state.hops = [...state.hops, hop].sort((left, right) => left.timestamp - right.timestamp);
    const isRedirect = hop.status >= 300 && hop.status < 400;
    const minExpectedHops = isRedirect ? state.hops.length + 1 : state.hops.length;
    state.coverage.hopsExpected = Math.max(
      state.coverage.hopsExpected,
      minExpectedHops,
    );
    state.coverage.hopsCaptured = state.hops.length;
    state.coverage.hasCache = state.coverage.hasCache || hop.fromCache;

    const ledgerSource: 'network' | 'cache' | 'hsts-upgrade' = hop.fromCache
      ? 'cache'
      : (hop.isHstsUpgrade ? 'hsts-upgrade' : 'network');
    pushLedgerEntry(state, {
      type: hop.isHstsUpgrade ? 'redirect' : 'navigation',
      url: hop.url,
      source: ledgerSource,
      status: hop.status,
      timestamp: hop.timestamp,
      notes: hop.headersDiffer ? 'Headers modified by extension' : undefined,
    });

    // 5. Correlate cookies (generation-aware).
    const setCookieValues = extractSetCookieHeaders(hop.rawHeaders);
    const correlation = await correlateCookies(
      tabId,
      hop.url,
      setCookieValues,
      gen,
      (t, g) => getTabGeneration(t) === g,
      hop.requestId,
      hop.url,
    );
    if (currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;
    if (correlation.discarded === true) return;
    state.cookies = correlation.records;
    const captureFindingMap = new Map(
      [...(state.captureFindings ?? []), ...correlation.findings].map((finding) => [
        `${finding.ruleId}:${finding.sourceUrl ?? ''}:${finding.evidence}`,
        finding,
      ]),
    );
    state.captureFindings = [...captureFindingMap.values()];

    // Bind the first response to its page before indexing any rows. A navigation may
    // have replaced the document while cookie correlation was pending.
    if (getTabGeneration(tabId) !== targetGen || !(await CapturePolicy.isAllowed(hop.url)) || currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;
    tabStates.set(tabId, state);

    // 5b. Lead Radar detection for response headers and query parameters
    if (currentSettings.leadsEnabled === true && state.isIncognito === false && !incognitoTabIds.has(tabId)) {
      const scopeStatus = resolveScopeStatus(hop.url, currentSettings);
      const headerLeads = detectHeaderLeads(hop.headers, hop.url, state.origin, scopeStatus);
      for (const lead of headerLeads) {
        globalLeadStore.addLead(lead, tabId, targetGen);
      }
      const paramLeads = detectParamLeads(hop.url, scopeStatus);
      for (const lead of paramLeads) {
        globalLeadStore.addLead(lead, tabId, targetGen);
      }
      const leadState = getLeadsState(tabId, state.origin);
      portRegistry.broadcast(tabId, leadState);
    }

    // 6. Recompute evaluation from the canonical tab state.
    recomputeTabState(tabId, state, actionEpoch);
  });
}

// ---------------------------------------------------------------------------
// Navigation reset
// ---------------------------------------------------------------------------

/**
 * Clears stale analysis state when the user navigates away from a page.
 * Increments per-tab navigation generation counter and invalidates pending tasks.
 */
chrome.webNavigation.onBeforeNavigate.addListener(
  (details: chrome.webNavigation.WebNavigationParentedCallbackDetails): void => {
    // Only reset on top-level frame navigations.
    if (details.frameId !== 0) return;

    const { tabId } = details;

    // Check tab incognito status
    void resolveTabPrivacy(tabId);

    domPrivacy.invalidate(tabId);
    privacyNotices.clear(tabId);
    incrementTabGeneration(tabId);
    // Navigation already advances the affected tab's generation. Other tabs keep their policy.
    for (const port of devToolsPorts) {
      try { port.postMessage({ navigatingTab: tabId }); } catch { devToolsPorts.delete(port); }
    }
    tabActionQueue.clearTab(tabId);
    globalLeadStore.clearTabAssociations(tabId);
    globalMediaStore.clearTab(tabId);
    clearMediaResponseHintsForTab(tabId); globalEphemeralSnapshotBuffer.clearTab(tabId);

    broadcastCoalescer.clear(tabId);
    writeBatcher.clear(tabId);

    pendingServiceWorkerReports.delete(tabId);
    pendingMetaCspReports.delete(tabId);

    // Remove in-memory state.
    tabStates.delete(tabId);

    // Remove persisted state (fire-and-forget).
    SessionStorage.removeTabState(tabId).catch(() => undefined);

    // Clear in-flight capture entries that belong to this tab.
    for (const [requestId, partial] of captureMap.entries()) {
      if (partial.tabId === tabId) {
        captureMap.delete(requestId);
      }
    }

    // Reset the badge to the unknown state.
    setBadgeForTab(tabId, '?');
  },
);

// Recover existing notices after MV3 worker suspension without granting new access.
void startupReady.then(async () => {
  const session = await chrome.storage.session.get(null);
  for (const key of Object.keys(session)) {
    if (!key.startsWith(ALERT_PREFIX)) continue;
    const id = Number(key.slice(ALERT_PREFIX.length));
    if (Number.isSafeInteger(id) && id >= 0) privacyNotices.refresh(id);
  }
}).catch(() => undefined);

registerPageSignalInjection((tabId, url) => {
  if (!incognitoTabIds.has(tabId) && !isRestrictedUrl(url)) privacyNotices.refresh(tabId, true);
  globalEphemeralSnapshotBuffer.clearTab(tabId);
  if (
    (currentSettings.leadsEnabled === true || currentSettings.mediaDetectionEnabled !== false) &&
    !incognitoTabIds.has(tabId) &&
    !isRestrictedUrl(url)
  ) {
    const committedOrigin = originFromUrl(url) ?? '';
    const leadState = getLeadsState(tabId, committedOrigin, currentSettings);
    portRegistry.broadcast(tabId, leadState);
  }
});

// S1: Register parameter harvester for query parameter extraction
registerParamHarvester((url, paramNames, tabId, isIncognito) => {
  if (isIncognito === true || incognitoTabIds.has(tabId)) {
    return;
  }
  if (!canCollectForTab(tabId, url, { settings: currentSettings, isIncognito })) {
    return;
  }
  if (currentSettings.leadsEnabled === true) {
    void handleParamHarvest(url, paramNames, tabId, currentSettings);
  }
});

const S3_SCRIPT_ID = 'aculyx-s3-main-world';

async function syncS3ScriptRegistration(enabled: boolean): Promise<void> {
  const chromeWithScripting = chrome as unknown as { scripting?: typeof chrome.scripting };
  if (typeof chromeWithScripting.scripting?.registerContentScripts !== 'function') return;
  try {
    const existing = await chrome.scripting.getRegisteredContentScripts({ ids: [S3_SCRIPT_ID] });
    if (existing.length > 0) {
      await chrome.scripting.unregisterContentScripts({ ids: [S3_SCRIPT_ID] });
    }
    if (enabled && currentSettings.leadsEnabled === true && currentSettings.monitoringMode !== 'off') {
      await chrome.scripting.registerContentScripts([
        {
          id: S3_SCRIPT_ID,
          matches: ['http://*/*', 'https://*/*'],
          js: ['content/main-world-hooks.js'],
          runAt: 'document_start',
          world: 'MAIN',
          allFrames: true,
        },
      ]);
    }
  } catch {
    // Graceful handling of dynamic content script registration
  }
}

function injectLeadsCollectors(tabId: number, url: string): void {
  if (tabId < 0) return;
  const leadsAllowed = canCollectForTab(tabId, url, { settings: currentSettings });
  const anyDomAllowed = canCollectAnyDomForTab(tabId, url, { settings: currentSettings });
  if (!anyDomAllowed) return;
  if (typeof chrome.scripting === 'undefined') return;

  void chrome.scripting
    .executeScript({
      target: { tabId, allFrames: true },
      files: ['content/dom-collector.js'],
    })
    .catch((err: unknown) => {
      sensorInjectionFailures.s2++;
      // eslint-disable-next-line no-console
      console.warn(`[ACULYX] S2 dom-collector injection failed for tab ${tabId} (total failures: ${sensorInjectionFailures.s2}):`, err);
    });

  if (leadsAllowed && currentSettings.deepModeEnabled === true) {
    void chrome.scripting
      .executeScript({
        target: { tabId, allFrames: true },
        world: 'MAIN',
        files: ['content/main-world-hooks.js'],
      })
      .catch((err: unknown) => {
        sensorInjectionFailures.s3++;
        // eslint-disable-next-line no-console
        console.warn(`[ACULYX] S3 main-world-hooks injection failed for tab ${tabId} (total failures: ${sensorInjectionFailures.s3}):`, err);
      });
  }
}

// S2 & S3: Navigation completion and history-state updates (SPAs) leads collector injection across all frames
if (typeof chrome.webNavigation?.onCompleted?.addListener === 'function') {
  chrome.webNavigation.onCompleted.addListener((details): void => {
    if (canCollectAnyDomForTab(details.tabId, details.url, { settings: currentSettings })) {
      injectLeadsCollectors(details.tabId, details.url);
    }
  });
}

if (typeof chrome.webNavigation?.onHistoryStateUpdated?.addListener === 'function') {
  chrome.webNavigation.onHistoryStateUpdated.addListener((details): void => {
    domPrivacy.invalidate(details.tabId);
    if (details.frameId === 0) globalEphemeralSnapshotBuffer.clearTab(details.tabId);
    if (details.frameId === 0 && !incognitoTabIds.has(details.tabId)) privacyNotices.refresh(details.tabId, true);
    scopeOrClearMediaResponseHintsForRoute(details.tabId, originFromUrl(details.url) ?? '');
    if (canCollectAnyDomForTab(details.tabId, details.url, { settings: currentSettings })) {
      injectLeadsCollectors(details.tabId, details.url);
    }
  });
}

// ---------------------------------------------------------------------------
// Cookie change listener
// ---------------------------------------------------------------------------

/**
 * Handles live cookie mutations (including JS-set cookies).
 * Re-correlates and re-scores every tab whose origin matches the affected
 * cookie domain using the per-tab ordered action queue.
 */
chrome.cookies.onChanged.addListener(
  (changeInfo: chrome.cookies.CookieChangeInfo): void => {
    if (changeInfo.removed) return; // Removals don't affect security posture.

    const actionEpoch = currentResetEpoch;
    if (CapturePolicy.getSnapshot().mode === 'off') return;

    const affectedDomain = changeInfo.cookie.domain.replace(/^\./, '');

    for (const [tabId, state] of tabStates.entries()) {
      // Match tabs whose origin contains the affected cookie domain.
      const tabHostname = (() => {
        try {
          return new URL(state.url).hostname;
        } catch {
          return '';
        }
      })();

      if (!tabHostname.endsWith(affectedDomain)) continue;

      const gen = getTabGeneration(tabId);
      void tabActionQueue.enqueue(tabId, gen, async () => {
        try {
          if (currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;
          const liveState = tabStates.get(tabId);
          if (!liveState || liveState !== state) return;

          const correlation = await correlateCookies(
            tabId,
            liveState.url,
            [],
            gen,
            (t, g) => getTabGeneration(t) === g,
          );
          if (currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;
          if (correlation.discarded === true) return;

          const liveStateAfter = tabStates.get(tabId);
          if (!liveStateAfter || liveStateAfter !== state) return;
          liveStateAfter.cookies = correlation.records;
          const visibleCookieNames = new Set(correlation.records.map((r) => r.name));
          if (liveStateAfter.captureFindings !== undefined) {
            liveStateAfter.captureFindings = liveStateAfter.captureFindings.filter((finding) => {
              if (finding.ruleId !== 'COOKIE-REJECTED') return true;
              const match = /^Cookie name: ([^;]+)/.exec(finding.evidence);
              return match === null || !visibleCookieNames.has(match[1] ?? '');
            });
          }

          recomputeTabState(tabId, liveStateAfter, actionEpoch);
        } catch {
          // Silently ignore errors from background re-scoring.
        }
      });
    }
  },
);

// ---------------------------------------------------------------------------
// Tab cleanup
// ---------------------------------------------------------------------------

chrome.tabs.onCreated?.addListener((tab: chrome.tabs.Tab): void => { if (tab.id !== undefined && tab.incognito) incognitoTabIds.add(tab.id); }); chrome.tabs.onRemoved.addListener((tabId: number): void => {
  broadcastCoalescer.flushNow(tabId);
  writeBatcher.flushNow(tabId);
  domPrivacy.invalidate(tabId);
  privacyNotices.clear(tabId, false, true);
  tabGenerations.delete(tabId);
  tabActionQueue.clearTab(tabId);
  globalLeadStore.clearTabAssociations(tabId);
  globalMediaStore.clearTab(tabId);
  clearMediaResponseHintsForTab(tabId); globalEphemeralSnapshotBuffer.clearTab(tabId);
  const tabOrigin = tabStates.get(tabId)?.origin;
  tabStates.delete(tabId);
  pendingServiceWorkerReports.delete(tabId);
  pendingMetaCspReports.delete(tabId);
  portRegistry.unregisterTab(tabId);
  badgeTrackedTabs.delete(tabId);

  // Clean up tab-specific baseline in memory and session storage
  if (tabOrigin !== undefined && tabOrigin.length > 0) {
    const baselineKey = SessionStorage.getAuthBaselineKey(tabOrigin, tabId);
    originAuthBaselines.delete(baselineKey);
    void SessionStorage.removeAuthBaseline(tabOrigin, tabId).catch(() => undefined);
  }
  for (const [key] of originAuthBaselines) {
    if (key.endsWith(`#tab:${tabId}`)) {
      originAuthBaselines.delete(key);
    }
  }

  for (const [requestId, partial] of captureMap.entries()) {
    if (partial.tabId === tabId) {
      captureMap.delete(requestId);
    }
  }

  SessionStorage.removeTabState(tabId).catch(() => undefined);
  broadcastCoalescer.clear(tabId);
  writeBatcher.clear(tabId);

  const wasIncognito = incognitoTabIds.has(tabId);
  incognitoTabIds.delete(tabId);

  if (wasIncognito) retryPrivateCleanup();
});

function retryPrivateCleanup(): void {
  void sweepPrivateRecords(() => {
    globalMediaStore.clearIncognitoDismissals();
    void TriageStore.clearAll({ isIncognitoOnly: true }).catch(() => undefined);
  });
}

// ---------------------------------------------------------------------------
// Port connections (popup / sidepanel)
// ---------------------------------------------------------------------------

// The worker nonce prevents an old panel from using a snapshot after worker restart.
const domPrivacy = new DomPrivacyGate(() => currentSettings);
chrome.webNavigation.onReferenceFragmentUpdated?.addListener(details => {
  domPrivacy.invalidate(details.tabId);
  if (details.frameId === 0) globalEphemeralSnapshotBuffer.clearTab(details.tabId);
});
const devToolsWorkerId = crypto.randomUUID();
let devToolsRevision = 0;
const devToolsPorts = new Set<chrome.runtime.Port>();
function invalidateDevToolsPolicy(): void {
  domPrivacy.invalidate();
  devToolsRevision++;
  for (const port of devToolsPorts) {
    try { port.postMessage('refresh'); } catch { devToolsPorts.delete(port); }
  }
}
chrome.permissions?.onAdded?.addListener(invalidateDevToolsPolicy);
chrome.permissions?.onRemoved?.addListener(invalidateDevToolsPolicy);
chrome.permissions?.onAdded?.addListener(() => privacyNotices.recheck());
chrome.permissions?.onRemoved?.addListener(() => privacyNotices.recheck());
// Only a successful dataset read/write can grant consent. General settings
// imports must never turn on collection. Replacing the token cancels pending reads.
let featureConsent: symbol | undefined;
function setFeatureConsent(enabled: boolean): void {
  if (enabled) featureConsent ??= Symbol();
  else {
    featureConsent = undefined;
    globalEphemeralSnapshotBuffer.clearAll();
  }
}

chrome.storage?.onChanged?.addListener((changes, area) => {
  if (area === 'session') {
    for (const key of Object.keys(changes)) {
      if (key.startsWith(TRUST_PREFIX)) privacyNotices.recheck(key.slice(TRUST_PREFIX.length));
    }
  }
  if (area === 'local' && REVIEW_DATA_KEY in changes) {
    const value = changes[REVIEW_DATA_KEY]?.newValue as { enabled?: boolean; featuresEnabled?: boolean } | undefined;
    if (value?.enabled !== true || value.featuresEnabled !== true) setFeatureConsent(false);
  }
  if (area === 'local' && 'settings' in changes) invalidateDevToolsPolicy();
});

function isDevToolsPanel(sender?: chrome.runtime.MessageSender): boolean {
  return isExtensionInternalSender(sender) && sender?.tab === undefined &&
    typeof sender?.url === 'string' && sender.url === chrome.runtime.getURL('src/devtools/panel.html') &&
    chrome.extension?.inIncognitoContext !== true;
}

async function currentDevToolsSnapshot(tabId: number): Promise<DevToolsPolicySnapshot | null> {
  if (!Number.isInteger(tabId) || tabId < 0) return null;
  const revision = devToolsRevision;
  const generation = getTabGeneration(tabId);
  const [tab, grants, stored] = await Promise.all([
    chrome.tabs.get(tabId), chrome.permissions.getAll(), chrome.storage.local.get('settings'),
  ]);
  if (tab.id !== tabId || revision !== devToolsRevision || generation !== getTabGeneration(tabId) ||
      typeof tab.url !== 'string' || tab.incognito !== false || incognitoTabIds.has(tabId) || isRestrictedUrl(tab.url)) return null;
  const origin = originFromUrl(tab.url);
  if (origin === null || typeof stored.settings !== 'object' || stored.settings === null) return null;
  const settings = migrateSettings(stored.settings);
  const profileId = settings.activeScopeProfileId;
  const profile = settings.scopeProfiles?.find(item => item.id === profileId);
  const raw = stored.settings as Partial<SettingsV2>;
  if (raw.leadsEnabled !== true || raw.monitoringMode !== settings.monitoringMode ||
      (raw.activeScopeProfileId != null && raw.activeScopeProfileId !== profileId)) return null;
  const original = Array.isArray(raw.scopeProfiles) ? raw.scopeProfiles.find(item => item?.id === profileId) : undefined;
  const rules = profile?.rules ?? [];
  const valid = !!profile && rules.length > 0 && Array.isArray(original?.rules) &&
    rules.length === original.rules.length && rules.every(rule => {
      // ScopeEngine supports host, scheme and port patterns. Reject path rules rather than widening them.
      const hostPattern = rule.pattern.replace(/^https?:\/\//i, '');
      if (/[\s/?#@]/.test(hostPattern) || hostPattern.replace(/^\*\./, '').includes('*')) return false;
      normalizeScopeTarget(rule.pattern);
      return true;
    });
  const patterns = grants.origins ?? [];
  const grantedOrigins = patterns.filter(pattern => !isBroadGrant(pattern) && pattern.endsWith('/*'))
    .map(normalizePermissionOrigin).sort();
  const broadGrantActive = settings.monitoringMode === 'all-sites' ? hasAllSitesCoverage(patterns) : patterns.some(isBroadGrant);
  const snapshot: DevToolsPolicySnapshot = {
    tabId, tabOrigin: origin, navigationGeneration: generation, policyRevision: revision, stamp: '',
    settingsRevision: sha256Hex(JSON.stringify([settings.monitoringMode, settings.leadsEnabled])),
    profileRevision: sha256Hex(JSON.stringify([profileId, rules.map(rule => [rule.type, rule.pattern])])),
    permissionRevision: sha256Hex(JSON.stringify([broadGrantActive, grantedOrigins])),
    monitoringMode: settings.monitoringMode, broadGrantActive, grantedOrigins,
    profileStatus: typeof profileId === 'string' && profileId.length > 0 ? (valid ? 'profile-valid' : 'profile-unresolved') : 'profile-not-configured',
    scopeRules: valid ? rules.map(({ pattern, type }) => ({ pattern, type })) : [],
    isIncognito: false, isRestricted: false, pageCaptureAllowed: settings.leadsEnabled === true,
  };
  snapshot.pageCaptureAllowed = devToolsResourceScope(snapshot, tab.url) !== null;
  snapshot.stamp = sha256Hex(JSON.stringify([devToolsWorkerId, snapshot]));
  return snapshot;
}

chrome.runtime.onConnect.addListener((port: chrome.runtime.Port): void => {
  if (port.name === 'aculyx-devtools-policy') {
    if (!isDevToolsPanel(port.sender)) { port.disconnect(); return; }
    devToolsPorts.add(port);
    port.onDisconnect.addListener(() => devToolsPorts.delete(port));
    port.postMessage('refresh');
    return;
  }
  const isPopup = port.name === POPUP_PORT_NAME;
  const isSidePanel = port.name === SIDEPANEL_PORT_NAME;

  if (!isPopup && !isSidePanel) return;

  // Attempt to derive the tabId from the connecting port's sender tab.
  const senderTabId: number | undefined = port.sender?.tab?.id;

  // Register immediately if we already know the tabId; otherwise we wait for
  // a RequestStateMessage which will include the tabId.
  if (senderTabId !== undefined) {
    portRegistry.register(port, senderTabId);

    // Push current state immediately once startupReady resolves so the UI doesn't wait for the next hop.
    void startupReady.then(() => {
      const current = currentSettings.monitoringMode !== 'off'
        ? tabStates.get(senderTabId)
        : undefined;
      if (current) {
        const response: StateResponseMessage = {
          type: 'STATE_RESPONSE',
          state: current,
        };
        portSend(port, response);
      }
    });
  }

  port.onMessage.addListener((msg: ExtensionMessage): void => {
    if (msg.type === 'REQUEST_STATE') {
      const resolvedTabId = msg.tabId ?? senderTabId;

      if (resolvedTabId === undefined) return;

      // Register with the resolved tabId in case we didn't have it at connect.
      portRegistry.register(port, resolvedTabId);

      void startupReady.then(() => {
        const stateForTab = currentSettings.monitoringMode !== 'off'
          ? (tabStates.get(resolvedTabId) ?? null)
          : null;
        const response: StateResponseMessage = {
          type: 'STATE_RESPONSE',
          state: stateForTab,
        };
        portSend(port, response);

        if (currentSettings.leadsEnabled === true || currentSettings.mediaDetectionEnabled !== false) {
          const tabState = tabStates.get(resolvedTabId);
          const leadsState = getLeadsState(resolvedTabId, tabState?.origin, currentSettings);
          portSend(port, leadsState);
        }
      });
    }
  });
});

// ─── Sender Validation Helpers ───────────────────────────────────────────────

function isExtensionInternalSender(sender?: chrome.runtime.MessageSender): boolean {
  if (sender === undefined || typeof chrome === 'undefined' || chrome.runtime === undefined) return false;
  const runtimeId = chrome.runtime.id;
  if (runtimeId === undefined || sender.id !== runtimeId) return false;
  if (typeof chrome.runtime.getURL !== 'function') return true;
  const extBaseUrl = chrome.runtime.getURL('');
  return typeof sender.url === 'string' && sender.url.startsWith(extBaseUrl);
}

function isContentScriptSender(sender?: chrome.runtime.MessageSender): boolean {
  if (sender === undefined || typeof chrome === 'undefined' || chrome.runtime === undefined) return false;
  const runtimeId = chrome.runtime.id;
  if (runtimeId === undefined || sender.id !== runtimeId) return false;
  if (sender.tab === undefined || typeof sender.tab.id !== 'number') return false;
  if (typeof chrome.runtime.getURL !== 'function') return true;
  const extBaseUrl = chrome.runtime.getURL('');
  return typeof sender.url === 'string' && !sender.url.startsWith(extBaseUrl);
}

// ---------------------------------------------------------------------------
// Reset fail-closed gate
// ---------------------------------------------------------------------------

export async function executeResetAllData(): Promise<void> {
  // Capture synchronous prior resetGeneration and flip every fail-closed gate BEFORE any await.
  const priorResetGen = currentSettings.resetGeneration ?? 0;
  let nextResetGen = priorResetGen + 1;
  // Invalidate any in-flight queued actions immediately:
  domPrivacy.invalidate();
  setFeatureConsent(false);
  currentResetEpoch = incrementStorageResetEpoch();
  // Synchronously switch CapturePolicy snapshot to 'off' FIRST before any async deletion:
  (CapturePolicy as CapturePolicyWithUpdate).updateSnapshot({ ...DEFAULT_SETTINGS, monitoringMode: 'off', resetGeneration: nextResetGen }, []);
  clearGraphDebounceTimers();
  writeBatcher.clearAll();
  broadcastCoalescer.clearAll();
  tabActionQueue.clearAll();

  tabStates.clear();
  originAuthBaselines.clear();
  captureMap.clear();
  inFlightRequests.clear();
  incognitoTabIds.clear();
  resetInFlightCorrelationsForTesting();
  privacyNotices.stopAll();
  clearTabGenerations();

  // Clear Lead Radar in-memory caches and persistent session/local stores
  globalLeadStore.clearAll();
  globalMediaStore.clearAll();

  // Read persisted resetGeneration after synchronous invalidation so restarts stay monotonic.
  try {
    const raw = await chrome.storage.local.get(STORAGE_KEYS.SETTINGS);
    const storedGen = (raw[STORAGE_KEYS.SETTINGS] as { resetGeneration?: unknown } | undefined)?.resetGeneration;
    if (typeof storedGen === 'number' && Number.isSafeInteger(storedGen) && storedGen >= nextResetGen) {
      nextResetGen = storedGen + 1;
      (CapturePolicy as CapturePolicyWithUpdate).updateSnapshot({ ...DEFAULT_SETTINGS, monitoringMode: 'off', resetGeneration: nextResetGen }, []);
    }
  } catch {}
  await Promise.all([globalLeadStore.flushSession(), globalMediaStore.clearAllDismissals()]);
  clearAllMediaResponseHints(); globalEphemeralSnapshotBuffer.clearAll();
  await clearReconMemory();
  clearHunterLedger();
  await updateDispositions({ type: 'REVIEW_DATA', action: 'disable' });
  await TriageStore.clearAll();

  await clearBadgesOnAllTabs();
  await withSettingsCommitLock(async () => {
    await LocalStorage.resetAllData({ skipEpochIncrement: true });
    currentSettings = { ...DEFAULT_SETTINGS, monitoringMode: 'off', resetGeneration: nextResetGen };
    currentResetEpoch = getStorageResetEpoch();
    await SettingsService.updateSettings(currentSettings, currentResetEpoch);
    currentResetEpoch = getStorageResetEpoch();
  });

  portRegistry.broadcastAll({
    type: 'SETTINGS_CHANGED',
    settings: currentSettings,
  });
}

export const handleResetAllData = executeResetAllData;

// ---------------------------------------------------------------------------
// Runtime message handler (one-shot messages, not port-based)
// ---------------------------------------------------------------------------

chrome.runtime.onMessage.addListener(
  (
    message: ExtensionMessage,
    _sender: chrome.runtime.MessageSender,
    sendResponse: (response: ExtensionMessage) => void,
  ): boolean => {
    if (message.type === 'SESSION_HISTORY') {
      const deny = () => sendResponse({ type: 'SESSION_HISTORY_RESULT', ok: false });
      const { tabId, origin } = message;
      if (!isExtensionInternalSender(_sender) ||
          _sender.url?.split(/[?#]/, 1)[0] !== chrome.runtime.getURL('src/sidepanel/sidepanel.html') ||
          _sender.tab?.incognito === true || chrome.extension?.inIncognitoContext === true ||
          !Number.isSafeInteger(tabId) || tabId < 0 || typeof origin !== 'string' ||
          (message.action !== 'summary' && message.action !== 'clear')) {
        deny();
        return false;
      }
      const generation = getTabGeneration(tabId);
      const epoch = currentResetEpoch;
      const current = () => generation === getTabGeneration(tabId) && epoch === currentResetEpoch &&
        !incognitoTabIds.has(tabId);
      void startupReady.then(async () => {
        const tab = await chrome.tabs.get(tabId);
        if (!current() || tab.id !== tabId || tab.incognito !== false || typeof tab.url !== 'string' ||
            isRestrictedUrl(tab.url) || originFromUrl(tab.url) !== origin) return deny();
        if (message.action === 'clear' && !(await globalLeadStore.clearSessionHistory(origin, message.revision))) return deny();
        if (!current()) return deny();
        sendResponse({ type: 'SESSION_HISTORY_RESULT', ok: true, summary: globalLeadStore.sessionHistory(origin) });
      }).catch(deny);
      return true;
    }

    if (message.type === 'REVIEW_DATA') {
      const denied = (): void => sendResponse({ type: 'REVIEW_DATA_RESULT', ok: false, enabled: false, featuresEnabled: false, count: 0 });
      const url = _sender.url?.split(/[?#]/, 1)[0];
      const forLead = message.action === 'record' || message.action === 'remove';
      const allowedUrls = forLead ? [chrome.runtime.getURL('src/sidepanel/sidepanel.html')] : [chrome.runtime.getURL('src/options/options.html'), chrome.runtime.getURL('src/sidepanel/sidepanel.html')];
      if (!isExtensionInternalSender(_sender) || url === undefined || !allowedUrls.includes(url) || _sender.tab?.incognito === true || chrome.extension?.inIncognitoContext === true) {
        denied();
        return false;
      }
      const forget = message.action === 'disable' || message.action === 'clear' || message.action === 'disable_features';
      if (forget) setFeatureConsent(false);
      const resetEpoch = currentResetEpoch;
      // Verified internal extension sender and non-incognito context.
      void updateDispositions(message, async () => {
        if (!forLead) return undefined;
        const gen = getTabGeneration(message.tabId);
        const tab = await chrome.tabs.get(message.tabId);
        if (tab.incognito !== false || typeof tab.url !== 'string' || gen !== getTabGeneration(message.tabId) || incognitoTabIds.has(message.tabId)) return undefined;
        const origin = originFromUrl(tab.url);
        if (origin === null) return undefined;
        const lead = globalLeadStore.getLeadsForTab(message.tabId, origin).find(item => item.id === message.leadId) ??
          globalMediaStore.getTabInventory(message.tabId, origin, currentSettings.mediaDetectionEnabled !== false)
            .mediaLeads.find(item => item.id === message.leadId);
        if (lead?.origin !== origin) return undefined;
        return lead;
      }, () => (message.action === 'record' && featureConsent !== undefined
        ? globalEphemeralSnapshotBuffer.getPreReview(message.tabId, message.leadId) : undefined))
        .then(reply => {
          if (resetEpoch !== currentResetEpoch) return denied();
          if (reply.ok) {
            if (forget) setFeatureConsent(false);
            setFeatureConsent(reply.featuresEnabled);
            if (message.action === 'remove' || message.action === 'record') globalEphemeralSnapshotBuffer.remove(message.tabId, message.leadId);
          }
          sendResponse(reply);
          // Stored changes already trigger storage.onChanged. In-memory study changes
          // only need an invalidation, never a broadcast of private replies or exports.
          if (reply.ok && message.action.startsWith('study_') && message.action !== 'study_status') {
            chrome.runtime?.sendMessage?.({
              type: 'REVIEW_DATA_SYNC', sessionRevision: reply.studyView?.sessionRevision,
            })?.catch?.(() => undefined);
          }
        }).catch(denied);
      return true;
    }
    if (message.type === 'REQUEST_STATE') {
      if (!isExtensionInternalSender(_sender)) {
        sendResponse({ type: 'STATE_RESPONSE', state: null });
        return false;
      }
      void startupReady.then(() => {
        const stateForTab = message.tabId !== undefined && currentSettings.monitoringMode !== 'off'
          ? tabStates.get(message.tabId) ?? null
          : null;

        const response: StateResponseMessage = {
          type: 'STATE_RESPONSE',
          state: stateForTab,
        };
        sendResponse(message.protocol === 1 ? { ...response, protocol: 1 as const } : response);
      }).catch(() => sendResponse({ type: 'STATE_RESPONSE', protocol: 1, unavailable: true, state: null }));
      return true; // Response sent asynchronously after startupReady.
    }

    if (message.type === 'PERMISSIONS_CHANGED') {
      if (!isExtensionInternalSender(_sender)) {
        return false;
      }
      void (async () => {
        try {
          if (!message.granted && message.origins.length > 0) {
            await reconcilePermissionsOnRemoved(message.origins, {
              tabStates,
              pendingServiceWorkerReports,
              pendingMetaCspReports,
              setBadge: (t, text) => {
                if (text === '') {
                  void chrome.action?.setBadgeText({ tabId: t, text: '' })?.catch?.(() => undefined);
                } else {
                  setBadgeForTab(t, text as Grade | '?');
                }
              },
              broadcast: (t, msg) => portRegistry.broadcast(t, msg),
            });
          }
          await CapturePolicy.refreshSnapshot();
          const settings = await LocalStorage.getSettings();

          // Notify all connected ports about the settings change.
          const settingsMsg: SettingsChangedMessage = {
            type: 'SETTINGS_CHANGED',
            settings,
          };
          portRegistry.broadcastAll(settingsMsg);
        } catch {
          // Ignore storage errors during permission change handling.
        }
      })();

      return false;
    }

    if (message.type === 'SETTINGS_CHANGED') {
      if (!isExtensionInternalSender(_sender)) {
        sendResponse({
          type: 'SETTINGS_CHANGED_RESPONSE',
          success: false,
          error: 'Unauthorized sender: SETTINGS_CHANGED only accepted from extension pages',
        });
        return false;
      }

      void (async () => {
        try {
          await settingsTransitionPipeline.transition(message.settings, 'message');
          const storedSettings = await LocalStorage.getSettings();
          const broadcastMsg: SettingsChangedMessage = {
            type: 'SETTINGS_CHANGED',
            settings: storedSettings,
          };
          portRegistry.broadcastAll(broadcastMsg);
          sendResponse({
            type: 'SETTINGS_CHANGED_RESPONSE',
            success: true,
            settings: storedSettings,
          });
        } catch (err) {
          sendResponse({
            type: 'SETTINGS_CHANGED_RESPONSE',
            success: false,
            error: err instanceof Error ? err.message : 'Settings transition failed',
          });
        }
      })();

      return true;
    }

    if (message.type === 'PRIVACY_CHANGED') {
      const id = _sender.tab?.id;
      if (id !== undefined && isContentScriptSender(_sender) && _sender.frameId === 0 &&
          _sender.tab?.incognito === false && !incognitoTabIds.has(id)) privacyNotices.refresh(id);
      return false;
    }

    if (message.type === 'SERVICE_WORKER_STATUS') {
      if (!isContentScriptSender(_sender)) {
        return false;
      }
      const senderTabId = _sender.tab?.id;
      if (senderTabId !== undefined) {
        if (_sender.tab?.incognito === true) {
          incognitoTabIds.add(senderTabId);
        }
        const currentGen = getTabGeneration(senderTabId);
        if (message.generation !== undefined && message.generation !== currentGen) {
          return false;
        }
        const gen = message.generation ?? currentGen;
        const rawSwUrl = message.serviceWorkerUrl;
        const swUrl = (rawSwUrl !== null && rawSwUrl !== undefined && rawSwUrl !== '')
          ? (sanitizeUrlForStorage(rawSwUrl) || null)
          : null;
        const eventId = message.eventId ?? `sw:${senderTabId}:${gen}:${message.status}:${swUrl ?? ''}`;
        if (isDuplicateEvent(eventId)) {
          return false;
        }

        const report = {
          status: message.status,
          serviceWorkerUrl: swUrl,
          generation: gen,
        };
        pendingServiceWorkerReports.set(senderTabId, report);

        const actionEpoch = currentResetEpoch;
        void tabActionQueue.enqueue(senderTabId, gen, async () => {
          await startupReady;
          if (currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;
          if (getTabGeneration(senderTabId) !== gen) return;

          const state = tabStates.get(senderTabId);
          if (state) {
            if (_sender.tab?.incognito === true || incognitoTabIds.has(senderTabId) || state.isIncognito === true) {
              incognitoTabIds.add(senderTabId);
              state.isIncognito = true;
            }
            state.coverage.serviceWorkerStatus = report.status;
            state.coverage.serviceWorkerUrl = report.serviceWorkerUrl;
            state.coverage.hasServiceWorker = report.status === 'controlled';
            if (report.status === 'controlled') {
              pushLedgerEntry(state, {
                type: 'service-worker',
                url: report.serviceWorkerUrl ?? state.url,
                source: 'service-worker',
                timestamp: Date.now(),
                notes: 'Page is controlled by active service worker',
              });
            }
            recomputeTabState(senderTabId, state, actionEpoch);
          }
        });
      }
      return false;
    }

    if (message.type === 'META_CSP_FOUND') {
      if (!isContentScriptSender(_sender)) {
        return false;
      }
      const senderTabId = _sender.tab?.id;
      if (senderTabId !== undefined) {
        if (_sender.tab?.incognito === true) {
          incognitoTabIds.add(senderTabId);
        }
        const currentGen = getTabGeneration(senderTabId);
        if (message.generation !== undefined && message.generation !== currentGen) {
          return false;
        }
        const gen = message.generation ?? currentGen;
        const sanitizedPolicies = (message.policies ?? []).map((p: string) =>
          sanitizeCspPolicyForStorage(p)
        );
        const policiesStr = sanitizedPolicies.join(';');
        const eventId = message.eventId ?? `meta-csp:${senderTabId}:${gen}:${policiesStr}`;
        if (isDuplicateEvent(eventId)) {
          return false;
        }

        pendingMetaCspReports.add(senderTabId);

        const actionEpoch = currentResetEpoch;
        void tabActionQueue.enqueue(senderTabId, gen, async () => {
          await startupReady;
          if (currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;
          if (getTabGeneration(senderTabId) !== gen) return;

          const state = tabStates.get(senderTabId);
          if (state) {
            if (_sender.tab?.incognito === true || incognitoTabIds.has(senderTabId) || state.isIncognito === true) {
              incognitoTabIds.add(senderTabId);
              state.isIncognito = true;
            }
            state.coverage.metaCspFound = true;
            if (sanitizedPolicies.length > 0) {
              state.coverage.metaCspPolicies = sanitizedPolicies.slice(0, 5).map((p: string) => p.slice(0, 2048));
              pushLedgerEntry(state, {
                type: 'subresource',
                url: state.url,
                source: 'dom',
                timestamp: Date.now(),
                notes: `${sanitizedPolicies.length} <meta> CSP tag(s) detected in DOM`,
              });
              // Generate meta-CSP findings if the page has no header CSP
              // (meta-CSP cannot restrict navigation or workers, unlike header CSP).
              const hasHeaderCsp = state.hops.at(-1)?.headers['content-security-policy'] !== undefined;
              if (!hasHeaderCsp) {
                // Record an informational finding that the policy is via meta tag only
                const existing = state.captureFindings ?? [];
                if (!existing.some((f) => f.ruleId === 'CSP-META-001')) {
                  (state.captureFindings ?? (state.captureFindings = [])).push({
                    ruleId: 'CSP-META-001',
                    category: 'header',
                    severity: 'info',
                    title: 'CSP delivered via <meta> tag, not HTTP header',
                    impact: 'Meta-tag CSP cannot restrict navigation, workers, or plugin content. HTTP header CSP provides broader enforcement.',
                    evidence: `${sanitizedPolicies.length} meta-CSP policy/policies found`,
                    recommendation: 'Prefer Content-Security-Policy HTTP response header; keep the meta tag as a fallback only.',
                    reference: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy#meta',
                  });
                }
              }
            }
            recomputeTabState(senderTabId, state, actionEpoch);
          }
        });
      }
      return false;
    }

    if (message.type === 'SRI_SCAN') {
      if (!isContentScriptSender(_sender)) {
        return false;
      }
      const senderTabId = _sender.tab?.id;
      if (senderTabId !== undefined) {
        if (_sender.tab?.incognito === true) {
          incognitoTabIds.add(senderTabId);
        }
        const currentGen = getTabGeneration(senderTabId);
        if (message.generation !== undefined && message.generation !== currentGen) {
          return false;
        }
        const gen = message.generation ?? currentGen;
        const missingScripts = message.missingIntegrity ?? 0;
        const missingStyles = message.missingStyleIntegrity ?? 0;
        const totalMissing = missingScripts + missingStyles;
        const dynamicMissingCount = message.dynamicMissingCount ?? 0;
        const historicalRemoved = message.historicalRemovedMissingCount ?? 0;
        const scriptUrls = (message.missingScriptUrls ?? []).slice(0, 5);
        const styleUrls = (message.missingStyleUrls ?? []).slice(0, 5);
        const eventId = message.eventId ?? `sri:${senderTabId}:${gen}:${missingScripts}:${missingStyles}:${message.externalScripts ?? 0}:${message.externalStylesheets ?? 0}:${dynamicMissingCount}:${historicalRemoved}`;
        if (isDuplicateEvent(eventId)) {
          return false;
        }

        const actionEpoch = currentResetEpoch;
        void tabActionQueue.enqueue(senderTabId, gen, async () => {
          await startupReady;
          if (currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;
          if (getTabGeneration(senderTabId) !== gen) return;

          const state = tabStates.get(senderTabId);
          if (state) {
            if (_sender.tab?.incognito === true || incognitoTabIds.has(senderTabId) || state.isIncognito === true) {
              incognitoTabIds.add(senderTabId);
              state.isIncognito = true;
            }
            state.captureFindings = (state.captureFindings ?? []).filter((finding) => finding.ruleId !== 'SRI-001');

            if (totalMissing > 0 || historicalRemoved > 0) {
              const parts: string[] = [];
              if (missingScripts > 0) parts.push(`${missingScripts}/${message.externalScripts ?? 0} current script(s)`);
              if (missingStyles > 0) parts.push(`${missingStyles}/${message.externalStylesheets ?? 0} current stylesheet(s)`);
              const listedUrls = [...scriptUrls, ...styleUrls].slice(0, 5);
              const urlSummary = listedUrls.length > 0
                ? `; URLs: ${listedUrls.join(', ')}${totalMissing > listedUrls.length ? ` (+${totalMissing - listedUrls.length} more)` : ''}`
                : '';
              const dynamicParts: string[] = [];
              if (dynamicMissingCount > 0) dynamicParts.push(`${dynamicMissingCount} dynamically present`);
              if (historicalRemoved > 0) dynamicParts.push(`${historicalRemoved} previously seen and removed`);
              const dynamicNote = dynamicParts.length > 0 ? ` (${dynamicParts.join(', ')})` : '';

              state.captureFindings.push({
                ruleId: 'SRI-001', category: 'header', severity: 'medium',
                provenance: 'dom-signal',
                title: `${totalMissing} cross-origin external resource(s) lack Subresource Integrity attributes`,
                impact: 'External cross-origin scripts or stylesheets without integrity hashes represent a third-party supply-chain hardening gap; inline scripts, same-origin assets, and dynamic URL hash stability were not flagged as equivalent.',
                evidence: sanitizeEvidence(`Missing integrity attribute on ${parts.length > 0 ? parts.join(', ') : '0 current resource(s)'}${dynamicNote}${urlSummary}`),
                recommendation: 'Add integrity hashes and crossorigin="anonymous" to static cross-origin scripts and stylesheets where feasible, or self-host third-party assets.',
                reference: 'https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity',
                limitations: [
                  'Enumerates eligible cross-origin HTTP(S) <script src> and <link rel="stylesheet"> elements currently in DOM separately from historically removed dynamic elements (inline and same-origin assets excluded).',
                  'Dynamic or cache-busted third-party endpoints may not remain hash-stable across requests.',
                ],
              });
            }
            recomputeTabState(senderTabId, state, actionEpoch);
          }
        });
      }
      return false;
    }

    if (message.type === 'REQUEST_GRAPH') {
      if (!isExtensionInternalSender(_sender)) {
        return false;
      }
      void (async () => {
        try {
          const apex = message.apexDomain;
          const graph = await LocalStorage.getGraph(apex);
          const isEvaluation = Boolean(currentSettings.evaluationMode);

          if (!graph) {
            sendResponse({
              type: 'GRAPH_RESPONSE',
              graph: {
                apexDomain: apex,
                nodes: [{ hostname: apex, isApex: true, lastSeen: Date.now(), discoveredVia: ['navigation'] }],
                edges: [],
                isEvaluation,
                isPro: isEvaluation,
                lastUpdated: Date.now(),
              },
            });
            return;
          }

          if (!isEvaluation) {
            let tabHost = '';
            if (message.tabId !== undefined) {
              const tabState = tabStates.get(message.tabId);
              tabHost = tabState ? (originFromUrl(tabState.url) !== null ? new URL(tabState.origin).hostname : '') : '';
            }
            const filteredNodes = graph.nodes.filter((n) => n.isApex || (tabHost.length > 0 && n.hostname === tabHost));
            const nodeHosts = new Set(filteredNodes.map((n) => n.hostname));
            const filteredEdges = graph.edges.filter((e) => nodeHosts.has(e.source) && nodeHosts.has(e.target));
            sendResponse({
              type: 'GRAPH_RESPONSE',
              graph: {
                ...graph,
                nodes: filteredNodes,
                edges: filteredEdges,
                isEvaluation: false,
                isPro: false,
              },
            });
            return;
          }

          sendResponse({
            type: 'GRAPH_RESPONSE',
            graph: { ...graph, isEvaluation, isPro: isEvaluation },
          });
        } catch {
          // Send fallback on error
        }
      })();
      return true;
    }

    if (message.type === 'GENERATE_POC') {
      if (!isExtensionInternalSender(_sender)) {
        sendResponse({
          type: 'GENERATE_POC_RESPONSE',
          success: false,
          error: 'Unauthorized sender: GENERATE_POC only accepted from extension pages',
        });
        return false;
      }
      const state = tabStates.get(message.tabId);
      if (!state || !state.monitoredByUser) {
        sendResponse({
          type: 'GENERATE_POC_RESPONSE',
          success: false,
          error: 'Site must be monitored before generating verification sandbox.',
        });
        return false;
      }
      if (state.scopeStatus !== 'in-scope') {
        sendResponse({
          type: 'GENERATE_POC_RESPONSE',
          success: false,
          error: 'Active verification sandbox requires target to be explicitly in-scope under an active scope profile.',
        });
        return false;
      }

      const pocUrl = chrome.runtime.getURL('src/sandbox/poc.html') +
        `?target=${encodeURIComponent(state.url)}&type=${encodeURIComponent(message.pocType)}`;

      chrome.tabs.create({ url: pocUrl }).then(() => {
        sendResponse({
          type: 'GENERATE_POC_RESPONSE',
          success: true,
          url: pocUrl,
        });
      }).catch((err: Error) => {
        sendResponse({
          type: 'GENERATE_POC_RESPONSE',
          success: false,
          error: err.message,
        });
      });
      return true;
    }

    if (message.type === 'RESET_ALL_DATA') {
      if (!isExtensionInternalSender(_sender)) {
        sendResponse({
          type: 'RESET_ALL_DATA_RESPONSE',
          success: false,
          error: 'Unauthorized sender: RESET_ALL_DATA only accepted from extension pages',
        });
        return false;
      }

      void executeResetAllData()
        .then(() => {
          sendResponse({ type: 'RESET_ALL_DATA_RESPONSE', success: true });
        })
        .catch((e: unknown) => {
          sendResponse({ type: 'RESET_ALL_DATA_RESPONSE', success: false, error: String(e) });
        });
      return true;
    }

    const emptyDenialLeadsState = (tabId?: number, origin?: string): LeadStateUpdateMessage => ({
      type: 'LEAD_STATE_UPDATE',
      tabId: tabId ?? -1,
      origin: origin ?? '',
      leads: [],
      activeChains: [],
      stats: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    });

    if (message.type === 'GET_DEVTOOLS_POLICY_SNAPSHOT') {
      const deny = (): void => sendResponse({ type: 'GET_DEVTOOLS_POLICY_SNAPSHOT_RESPONSE', denied: true });
      if (!isDevToolsPanel(_sender)) { deny(); return false; }
      void currentDevToolsSnapshot(message.tabId).then(snapshot => {
        if (snapshot === null) deny();
        else sendResponse({ type: 'GET_DEVTOOLS_POLICY_SNAPSHOT_RESPONSE', denied: false, snapshot });
      }).catch(deny);
      return true;
    }

    if (message.type === 'GET_COLLECTOR_GATE') {
      const deny = () => sendResponse({ type: 'GET_COLLECTOR_GATE_RESPONSE', leadsAllowed: false, mediaAllowed: false });
      if (!isContentScriptSender(_sender)) {
        deny();
        return false;
      }
      void domPrivacy.issue(message, _sender).then(sendResponse).catch(deny);
      return true;
    }

    if (message.type === 'RECHECK_COLLECTOR_GATE') {
      const respond = (allowed: boolean) => sendResponse({
        type: 'RECHECK_COLLECTOR_GATE_RESPONSE', allowed, stage: message.stage,
        requestId: message.approval?.requestId ?? '',
      });
      if (!isContentScriptSender(_sender)) {
        respond(false);
        return false;
      }
      void domPrivacy.recheck(message, _sender).then(respond).catch(() => respond(false));
      return true;
    }

    if (message.type === 'GET_DEVTOOLS_CAPTURE_GATE') {
      // Panels predating the revision-bound protocol must reload before capturing.
      sendResponse({ type: 'GET_DEVTOOLS_CAPTURE_GATE_RESPONSE', allowed: false });
      return false;
    }

    if (message.type === 'DOM_LEADS_COLLECTED') {
      const deny = () => sendResponse(emptyDenialLeadsState());
      if (!isContentScriptSender(_sender)) {
        deny();
        return false;
      }
      void domPrivacy.consume(message, _sender).then(async permit => {
        if (!permit || typeof _sender.tab?.url !== 'string') { deny(); return; }
        const { grant, valid, finish } = permit;
        try {
          if (!valid()) { deny(); return; }
          const validatedMessage: DomLeadsCollectedMessage = {
            ...message, tabId: grant.tabId, isIncognito: false, url: _sender.tab.url, origin: grant.origin,
          };
          const state = await handleDomLeadsCollected(validatedMessage, grant.settings, valid);
          if (!valid()) { deny(); return; }
          portRegistry.broadcast(grant.tabId, state);
          // The collector only needs an acknowledgement, never the tab's saved evidence.
          sendResponse({ type: 'COLLECTION_RECEIVED' });
        } finally {
          finish();
        }
      }).catch(deny);
      return true;
    }

    if (message.type === 'MAIN_WORLD_LEADS_EVENT') {
      // 1. Deep mode toggle check
      if (currentSettings.deepModeEnabled !== true) {
        sendResponse(emptyDenialLeadsState(message.tabId, message.origin));
        return false;
      }
      // 2. Sender validation: MUST come from a web page tab content script
      if (!isContentScriptSender(_sender) || _sender.tab === undefined || typeof _sender.tab.id !== 'number') {
        sendResponse(emptyDenialLeadsState());
        return false;
      }
      const tabId = _sender.tab.id;
      const tabUrl = typeof _sender.tab.url === 'string' && _sender.tab.url.length > 0 ? _sender.tab.url : message.url;

      // 3. Authoritative monitoring & capture policy gate: Fail closed if Off, not permitted, out of scope, or stale
      if (!canCollectForTab(tabId, tabUrl, {
        settings: currentSettings,
        generation: message.generation,
        isIncognito: _sender.tab.incognito,
      })) {
        sendResponse(emptyDenialLeadsState(tabId, message.origin));
        return false;
      }

      const safeOrigin = originFromUrl(tabUrl) ?? message.origin;
      const validatedMessage: MainWorldLeadsEventMessage = {
        ...message,
        tabId,
        url: tabUrl,
        origin: safeOrigin,
      };
      const leadState = handleMainWorldEvent(validatedMessage, currentSettings);
      portRegistry.broadcast(tabId, leadState);
      sendResponse({ type: 'COLLECTION_RECEIVED' });
      return false;
    }

    if (message.type === 'DEVTOOLS_LEADS_COLLECTED' || message.type === 'VALIDATE_DEVTOOLS_SUBMISSION') {
      // Only the network panel may submit S4 evidence.
      if (!isDevToolsPanel(_sender)) {
        sendResponse(emptyDenialLeadsState(message.tabId));
        return false;
      }
      // 3. Payload validation
      if (message.type === 'DEVTOOLS_LEADS_COLLECTED' && !Array.isArray(message.leads)) {
        sendResponse(emptyDenialLeadsState(message.tabId));
        return false;
      }
      // 4. Tab ID validation
      if (typeof message.tabId !== 'number' || message.tabId < 0) {
        sendResponse(emptyDenialLeadsState(message.tabId));
        return false;
      }
      const targetTabId: number = message.tabId;
      if (typeof message.requestOrigin !== 'string') {
        sendResponse(emptyDenialLeadsState(targetTabId));
        return false;
      }

      void (async () => {
        try {
          const snapshot = await currentDevToolsSnapshot(targetTabId);
          const scope = snapshot && typeof message.resource === 'string' && message.resource.length <= 8192
            ? devToolsResourceScope(snapshot, message.resource) : null;
          if (!snapshot || !scope || snapshot.stamp !== message.stamp ||
              snapshot.policyRevision !== devToolsRevision || snapshot.navigationGeneration !== getTabGeneration(targetTabId) ||
              originFromUrl(message.resource) !== message.requestOrigin) {
            sendResponse(emptyDenialLeadsState(targetTabId));
            return;
          }

          if (message.type === 'VALIDATE_DEVTOOLS_SUBMISSION') {
            sendResponse({ type: 'DEVTOOLS_SUBMISSION_READY', stamp: snapshot.stamp });
            return;
          }

          const rawLeads = (message.leads as unknown[]).slice(0, 50);
          const validLeads: import('../leads/types').Lead[] = [];
          const validPotentials = new Set(['critical', 'high', 'medium', 'low', 'info']);
          const validTiers = new Set(['observed', 'strong', 'weak', 'whisper']);
          for (const raw of rawLeads) {
            if (typeof raw !== 'object' || raw === null) continue;
            const l = raw as Record<string, unknown>;
            if (
              typeof l.id !== 'string' ||
              typeof l.ruleId !== 'string' ||
              typeof l.title !== 'string' ||
              typeof l.potential !== 'string' ||
              !validPotentials.has(l.potential) ||
              typeof l.tier !== 'string' ||
              !validTiers.has(l.tier) ||
              typeof l.evidence !== 'object' ||
              l.evidence === null
            ) {
              continue;
            }
            const rawEv = l.evidence as Record<string, unknown>;
            const rawLeadUrl = typeof l.url === 'string' && l.url.length > 0 ? l.url : (typeof l.origin === 'string' ? l.origin : '');
            const leadUrl = redactAllSecrets(rawLeadUrl.slice(0, 2048));
            const recomputedScope = devToolsResourceScope(snapshot, leadUrl);
            if (
              recomputedScope !== scope ||
              originFromUrl(leadUrl) !== message.requestOrigin
            ) {
              continue;
            }
            const sanitizedId = redactAllSecrets(l.id.slice(0, 128));
            const sanitizedRuleId = redactAllSecrets(l.ruleId.slice(0, 64));
            const sanitizedTitle = redactAllSecrets(l.title.slice(0, 256));
            const sanitizedPreview = maskSecret(typeof rawEv.preview === 'string' ? rawEv.preview.slice(0, 512) : '');
            const sanitizedLocation = maskLocation(typeof rawEv.location === 'string' ? rawEv.location.slice(0, 2048) : leadUrl);
            const sanitizedContext = typeof rawEv.context === 'string' ? redactAllSecrets(rawEv.context.slice(0, 1024)) : undefined;
            const sanitizedNames = Array.isArray(rawEv.extractedNames)
              ? rawEv.extractedNames.filter((x): x is string => typeof x === 'string').slice(0, 20).map((x) => redactAllSecrets(x.slice(0, 128)))
              : undefined;

            validLeads.push({
              id: sanitizedId,
              explain: readExplanation(l.explain, sanitizedRuleId),
              ruleId: sanitizedRuleId,
              family: normalizeLeadFamily(l.family).family,
              tier: l.tier as import('../leads/types').EvidenceTier,
              potential: l.potential as import('../leads/types').LeadPotential,
              confidence: typeof l.confidence === 'number' && l.confidence >= 0 && l.confidence <= 1 ? l.confidence : 0.8,
              title: sanitizedTitle,
              needs: Array.isArray(l.needs) ? l.needs.filter((x): x is string => typeof x === 'string').slice(0, 10).map((x) => redactAllSecrets(x.slice(0, 256))) : [],
              doesNotProve: Array.isArray(l.doesNotProve) ? l.doesNotProve.filter((x): x is string => typeof x === 'string').slice(0, 10).map((x) => redactAllSecrets(x.slice(0, 256))) : [],
              evidence: {
                preview: sanitizedPreview,
                location: sanitizedLocation,
                ...(sanitizedContext !== undefined ? { context: sanitizedContext } : {}),
                ...(sanitizedNames !== undefined ? { extractedNames: sanitizedNames } : {}),
              },
              tags: Array.isArray(l.tags) ? l.tags.filter((x): x is string => typeof x === 'string').slice(0, 20).map((x) => redactAllSecrets(x.slice(0, 64))) : [],
              scopeStatus: recomputedScope,
              timestamp: typeof l.timestamp === 'number' ? l.timestamp : Date.now(),
              origin: message.requestOrigin,
              url: leadUrl,
              sourceSensor: 'S4',
              ...(Array.isArray(l.chainIds) ? { chainIds: l.chainIds.filter((x): x is string => typeof x === 'string').slice(0, 10).map((x) => redactAllSecrets(x.slice(0, 64))) } : {}),
              ...(typeof l.remediation === 'string' ? { remediation: redactAllSecrets(l.remediation.slice(0, 1024)) } : {}),
            });
          }
          if (validLeads.length > 0) {
            const leadState = handleDevToolsLeads(validLeads, targetTabId);
            portRegistry.broadcast(targetTabId, leadState);
          }
          sendResponse({ type: 'DEVTOOLS_ACCEPTED', stamp: snapshot.stamp, leads: validLeads });
        } catch {
          sendResponse(emptyDenialLeadsState(targetTabId));
        }
      })();
      return true;
    }

    if (message.type === 'GET_LEADS_STATE') {
      if (!isExtensionInternalSender(_sender) || _sender.tab?.incognito === true ||
          chrome.extension?.inIncognitoContext === true || (message.tabId === undefined && (message.origin ?? '').length === 0)) {
        sendResponse(emptyDenialLeadsState());
        return false;
      }

      // Internal sender (popup, devtools, sidepanel, options)
      void (async () => {
        const tabId = message.tabId;
        const generation = tabId === undefined ? undefined : getTabGeneration(tabId);
        await Promise.all([startupReady, globalMediaStore.ensureDismissalsLoaded()]);
        if (tabId !== undefined && (!Number.isSafeInteger(tabId) || tabId < 0 ||
            generation !== getTabGeneration(tabId) || incognitoTabIds.has(tabId))) {
          sendResponse(emptyDenialLeadsState());
          return;
        }
        const consent = featureConsent;
        let canRecord = false;
        if (tabId !== undefined && consent !== undefined &&
            _sender.url?.split(/[?#]/, 1)[0] === chrome.runtime.getURL('src/sidepanel/sidepanel.html')) {
          const liveTab = await chrome.tabs.get(tabId).catch(() => undefined);
          if (liveTab?.id !== tabId || liveTab.incognito !== false || incognitoTabIds.has(tabId) ||
              typeof liveTab.url !== 'string' || generation !== getTabGeneration(tabId) || originFromUrl(liveTab.url) !== message.origin) {
            sendResponse(emptyDenialLeadsState());
            return;
          }
          canRecord = consent === featureConsent && CapturePolicy.getSnapshot().mode !== 'off';
        }
        const leadState = getLeadsState(tabId, message.origin, currentSettings);
        if (tabId !== undefined && canRecord && leadState.origin === message.origin) {
          globalEphemeralSnapshotBuffer.recordDisplay({ tabId, leads: leadState.leads, optedIn: true, isIncognito: false });
        }
        sendResponse(message.protocol === 1 ? { ...leadState, protocol: 1 as const } : leadState);
      })().catch(() => sendResponse({ ...emptyDenialLeadsState(), protocol: 1 as const, unavailable: true as const }));
      return true;
    }

    if (message.type === 'LEAD_ACTION') {
      if (!isExtensionInternalSender(_sender) || _sender.tab !== undefined) {
        sendResponse({ type: 'LEAD_ACTION_RESPONSE', success: false, leadId: message.leadId, error: 'Unauthorized sender' });
        return false;
      }
      const { tabId, leadId } = message;
      const generation = getTabGeneration(tabId);
      const deny = () => sendResponse({ type: 'LEAD_ACTION_RESPONSE', success: false, leadId });
      if (!Number.isInteger(tabId) || tabId < 0) {
        deny();
        return false;
      }
      void chrome.tabs.get(tabId).then(tab => {
        const origin = originFromUrl(tab.url ?? '');
        if (tab.id !== tabId || tab.incognito !== false || incognitoTabIds.has(tabId) ||
            origin === null || origin !== message.origin || generation !== getTabGeneration(tabId) ||
            !globalLeadStore.getLeadsForTab(tabId, origin).some(row => row.id === leadId) ||
            !handleLeadAction(leadId, message.action, message.triageState, message.pinned, message.triageReason, { tabId, generation, origin })) {
          deny();
          return;
        }
        portRegistry.broadcast(tabId, getLeadsState(tabId, origin, currentSettings));
        sendResponse({ type: 'LEAD_ACTION_RESPONSE', success: true, leadId });
      }).catch(deny);
      return true;
    }

    if (message.type === 'MEDIA_DISMISS_ACTION') {
      if (!isExtensionInternalSender(_sender) || _sender.tab !== undefined) {
        sendResponse({ type: 'MEDIA_DISMISS_ACTION_RESPONSE', success: false, error: 'Unauthorized sender' });
        return false;
      }
      void handleMediaDismissActionMessage(message).then((response) => {
        sendResponse(response);
      });
      return true;
    }

    if (message.type === 'TRIGGER_LEADS_SCAN') {
      if (!isExtensionInternalSender(_sender) || _sender.tab !== undefined) {
        sendResponse({ success: false, error: 'Unauthorized sender' });
        return false;
      }
      const targetTabId = message.tabId;
      const targetUrl = message.url;
      if (typeof targetTabId === 'number' && targetTabId >= 0 && typeof targetUrl === 'string' && targetUrl.length > 0) {
        if (!canCollectAnyDomForTab(targetTabId, targetUrl, { settings: currentSettings })) {
          sendResponse({ success: false, error: 'Monitoring is off or capture not allowed for target' });
          return false;
        }
        injectLeadsCollectors(targetTabId, targetUrl);
        if (typeof chrome.tabs?.sendMessage === 'function') {
          void chrome.tabs.sendMessage(targetTabId, { type: 'RESCAN_DOM_LEADS' }).catch(() => undefined);
        }
      }
      sendResponse({ success: true });
      return false;
    }

    if (message.type === 'RECON_GET') {
      if (!isExtensionInternalSender(_sender) || _sender.tab !== undefined) {
        sendResponse({ type: 'RECON_GET_RESPONSE', memory: { hosts: [], params: [], endpoints: [], buckets: [] } });
        return false;
      }
      void getReconMemory().then((memory) => {
        sendResponse({ type: 'RECON_GET_RESPONSE', memory });
      });
      return true;
    }

    if (message.type === 'RECON_RESET') {
      if (!isExtensionInternalSender(_sender) || _sender.tab !== undefined) {
        sendResponse({ type: 'RECON_RESET_RESPONSE', success: false });
        return false;
      }
      void clearReconMemory().then(() => {
        sendResponse({ type: 'RECON_RESET_RESPONSE', success: true });
      });
      return true;
    }

    if (message.type === 'HUNTER_RUN_PROBE') {
      if (!isExtensionInternalSender(_sender) || _sender.tab !== undefined) {
        sendResponse({
          type: 'HUNTER_RUN_PROBE_RESPONSE',
          entry: {
            id: `ledger-unauthorized-${Date.now()}`,
            timestamp: Date.now(),
            request: message.probe ?? { targetUrl: '', method: 'GET', reason: 'unauthorized sender' },
            confirmedByUser: false,
            scopeStatus: 'unknown',
            resultNotes: 'Unauthorized sender: HUNTER_RUN_PROBE is strictly restricted to internal extension pages without tab context',
          },
        });
        return false;
      }
      const probe = message.probe;
      const targetUrl = probe !== undefined ? probe.targetUrl : '';
      const recomputedScope = resolveScopeStatus(targetUrl, currentSettings);
      const confirmedByUser = message.confirmedByUser === true;
      void handleHunterProbe(
        probe,
        recomputedScope,
        currentSettings.hunterConfig,
        confirmedByUser,
        currentSettings.operatingMode ?? 'normal',
      ).then((entry) => {
        sendResponse({ type: 'HUNTER_RUN_PROBE_RESPONSE', entry });
      });
      return true;
    }

    if (message.type === 'HUNTER_VERIFY_LEAD') {
      if (!isExtensionInternalSender(_sender) || _sender.tab !== undefined) {
        sendResponse({ type: 'HUNTER_VERIFY_LEAD_RESPONSE', leadId: String(message.leadId ?? ''), verdict: undefined });
        return false;
      }
      const leadId = typeof message.leadId === 'string' ? message.leadId : '';
      if (message.approvedPlan === undefined || typeof message.approvedPlan !== 'object' || message.approvedPlan === null) { sendResponse({ type: 'HUNTER_VERIFY_LEAD_RESPONSE', leadId, verdict: undefined }); return false; }
      void handleVerifyLead(leadId, currentSettings, message.confirmedByUser === true, message.approvedPlan).then((verdict) => {
        sendResponse({ type: 'HUNTER_VERIFY_LEAD_RESPONSE', leadId, verdict });
      });
      return true;
    }

    if (message.type === 'HUNTER_AUTH_COMPARE') {
      if (!isExtensionInternalSender(_sender) || _sender.tab !== undefined) {
        sendResponse({ type: 'HUNTER_AUTH_COMPARE_RESPONSE', result: { status: 'blocked', note: 'Unauthorized extension message sender.' } });
        return false;
      }
      const input = {
        targetUrl: typeof message.targetUrl === 'string' ? message.targetUrl : '',
        authorizationA: typeof message.authorizationA === 'string' ? message.authorizationA : '',
        authorizationB: typeof message.authorizationB === 'string' ? message.authorizationB : '',
        confirmedByUser: message.confirmedByUser === true,
      };
      void handleAuthComparison(input, currentSettings).then((result) => {
        sendResponse({ type: 'HUNTER_AUTH_COMPARE_RESPONSE', result });
      }).catch(() => {
        sendResponse({ type: 'HUNTER_AUTH_COMPARE_RESPONSE', result: { status: 'inconclusive', note: 'Comparison failed; no response contents or credentials were retained.' } });
      });
      return true;
    }

    if (message.type === 'PLAN_CREDENTIAL_CHECK') {
      const leadId = typeof message.leadId === 'string' ? message.leadId : '';
      void handlePlanCredentialCheck(leadId, _sender, { settings: currentSettings }).then((resp) => {
        sendResponse(resp);
      });
      return true;
    }

    if (message.type === 'CONFIRM_CREDENTIAL_CHECK') {
      void handleConfirmCredentialCheck(message, _sender, { settings: currentSettings }).then((resp) => {
        sendResponse(resp);
      });
      return true;
    }

    return false;
  },
);

export async function resolveMediaTabPrivacy(tabId: number | undefined): Promise<boolean | undefined> {
  if (typeof tabId !== 'number' || !Number.isInteger(tabId) || tabId < 0) {
    return undefined;
  }
  if (incognitoTabIds.has(tabId) || tabStates.get(tabId)?.isIncognito === true) {
    incognitoTabIds.add(tabId);
    return true;
  }
  if (tabStates.get(tabId)?.isIncognito === false) {
    return false;
  }
  const resolved = await resolveTabPrivacy(tabId);
  if (resolved === true || incognitoTabIds.has(tabId)) {
    incognitoTabIds.add(tabId);
    const st = tabStates.get(tabId);
    if (st !== undefined) {
      st.isIncognito = true;
    }
    return true;
  }
  if (resolved === false && !incognitoTabIds.has(tabId)) {
    return false;
  }
  return undefined;
}

export async function handleMediaDismissActionMessage(
  message: {
    action: 'dismiss' | 'restore' | 'clear_all' | 'detach_relation';
    tabId?: number | undefined;
    topOrigin?: string | undefined;
    resourceClass?: string | undefined;
    identity?: string | undefined;
    sanitizedUrl?: string | undefined;
  },
): Promise<{ type: 'MEDIA_DISMISS_ACTION_RESPONSE'; success: boolean; error?: string }> {
  try {
    if (message.action === 'clear_all') {
      await globalMediaStore.clearAllDismissals();
    } else if (
      message.action === 'dismiss' &&
      typeof message.topOrigin === 'string' &&
      message.topOrigin.length > 0 &&
      typeof message.resourceClass === 'string' &&
      message.resourceClass.length > 0 &&
      typeof message.identity === 'string' &&
      message.identity.length > 0 &&
      typeof message.sanitizedUrl === 'string' &&
      message.sanitizedUrl.length > 0
    ) {
      const dismissIncognito = await resolveMediaTabPrivacy(message.tabId);
      const effectiveTabId = typeof message.tabId === 'number' && Number.isInteger(message.tabId) ? message.tabId : -1;
      await globalMediaStore.dismissMedia({
        topOrigin: message.topOrigin,
        resourceClass: message.resourceClass,
        identity: message.identity,
        sanitizedUrl: message.sanitizedUrl,
        tabId: effectiveTabId,
        isIncognito: dismissIncognito,
      });
    } else if (
      message.action === 'restore' &&
      typeof message.topOrigin === 'string' &&
      message.topOrigin.length > 0 &&
      typeof message.resourceClass === 'string' &&
      message.resourceClass.length > 0 &&
      typeof message.identity === 'string' &&
      message.identity.length > 0
    ) {
      const restoreIncognito = await resolveMediaTabPrivacy(message.tabId);
      const effectiveTabId = typeof message.tabId === 'number' && Number.isInteger(message.tabId) ? message.tabId : -1;
      await globalMediaStore.restoreMedia(
        message.topOrigin,
        message.resourceClass,
        message.identity,
        effectiveTabId,
        restoreIncognito,
      );
    }
    if (
      message.action === 'detach_relation' &&
      typeof message.topOrigin === 'string' &&
      message.topOrigin.length > 0 &&
      typeof message.identity === 'string' &&
      message.identity.length > 0
    ) {
      handleDetachMediaRelation(message.tabId, message.topOrigin, message.identity);
    }
    const updated = getLeadsState(message.tabId, message.topOrigin, currentSettings);
    portRegistry.broadcastAll(updated);
    return { type: 'MEDIA_DISMISS_ACTION_RESPONSE', success: true };
  } catch (err) {
    return { type: 'MEDIA_DISMISS_ACTION_RESPONSE', success: false, error: String(err) };
  }
}

// 1. Arm the periodic maintenance alarm immediately on SW startup.
initLifecycle(retryPrivateCleanup);

// 2. Begin capturing WebRequest events synchronously to avoid missing early navigations.
registerCaptureListeners(
  (tabId: number, hop: Hop, isIncognito: boolean | undefined): void => {
    void onHopComplete(tabId, hop, isIncognito);
  },
  (apiHop: ApiHop, isIncognito: boolean | undefined): void => {
    const tabId = apiHop.tabId;
    if (!Number.isInteger(tabId) || tabId < 0) return;

    const currentGen = getTabGeneration(tabId);
    if (apiHop.generation !== undefined && apiHop.generation !== currentGen) {
      return; // Discard late arrival for older navigation
    }
    const gen = apiHop.generation ?? currentGen;
    apiHop.generation = gen;

    pruneTransientStructures();

    const actionEpoch = currentResetEpoch;
    void tabActionQueue.enqueue(tabId, gen, async () => {
      // 0. Await settings hydration and session hydration barrier (fail-closed if pending)
      await startupReady;

      if (currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;
      if (getTabGeneration(tabId) !== gen) return;

      const state = tabStates.get(tabId);
      if (!state) return;
      const privacyResult = await resolveTabPrivacy(tabId);
      if (currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;

      if (privacyResult === true || isIncognito === true || state.isIncognito === true) {
        state.isIncognito = true;
        incognitoTabIds.add(tabId); clearMediaResponseHintsForTab(tabId); globalEphemeralSnapshotBuffer.clearTab(tabId); globalLeadStore.clearTabAssociations(tabId); globalMediaStore.clearTab(tabId); broadcastCoalescer.clear(tabId);
      } else if (privacyResult === false) {
        state.isIncognito = false;
      } else {
        state.isIncognito = undefined;
      }

      const allowed = await CapturePolicy.isAllowed(apiHop.url);
      if (currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;
      if (!allowed) return;
      if (getTabGeneration(tabId) !== gen) return;

      const targetOrigin = originFromUrl(apiHop.url);
      const isFirstParty = state.origin === targetOrigin;
      apiHop.isThirdParty = !isFirstParty;

      let activeProfile: ScopeProfile | undefined;
      if (
        currentSettings.activeScopeProfileId !== undefined &&
        currentSettings.activeScopeProfileId !== null &&
        currentSettings.activeScopeProfileId.length > 0 &&
        currentSettings.scopeProfiles !== undefined
      ) {
        activeProfile = currentSettings.scopeProfiles.find(
          (p) => p.id === currentSettings.activeScopeProfileId
        );
      }

      const findings = runApiRules(apiHop, {
        alwaysSensitive: currentSettings.sensitiveCookieNames,
        alwaysIgnore: currentSettings.ignoredCookieNames,
        scopeProfile: activeProfile,
      });

      if (!state.apiEndpoints) {
        state.apiEndpoints = new Map();
      }

      const endpointState: ApiEndpointState = {
        normalizedPath: apiHop.normalizedPath,
        lastHop: apiHop,
        findings,
        isFirstParty,
      };

      state.apiEndpoints.set(apiHop.normalizedPath, endpointState);

      if (state.apiEndpoints.size > 50) {
        const firstKey = state.apiEndpoints.keys().next().value;
        if (firstKey !== undefined) {
          state.apiEndpoints.delete(firstKey);
        }
      }

      pushLedgerEntry(state, {
        type: 'api',
        url: apiHop.url,
        source: apiHop.fromCache === true ? 'cache' : 'network',
        status: apiHop.status,
        timestamp: apiHop.timestamp ?? Date.now(),
        notes: `${apiHop.method} ${apiHop.isThirdParty === true ? '(third-party)' : '(first-party)'}`,
      });

      if (currentSettings.leadsEnabled === true && state.isIncognito === false && !incognitoTabIds.has(tabId)) {
        const scopeStatus = resolveScopeStatus(apiHop.url, currentSettings);
        const headerLeads = detectHeaderLeads(apiHop.headers, apiHop.url, state.origin, scopeStatus);
        for (const lead of headerLeads) {
          globalLeadStore.addLead(lead, tabId);
        }
        if (headerLeads.length > 0) {
          const leadState = getLeadsState(tabId, state.origin);
          portRegistry.broadcast(tabId, leadState);
        }
      }

      state.updatedAt = Date.now();
      state.navigationGeneration = gen;
      if (currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;
      if (state.isIncognito === false && !incognitoTabIds.has(tabId)) { void SessionStorage.setTabState(state, actionEpoch); } else { void SessionStorage.removeTabState(tabId, actionEpoch).catch(() => undefined); }

      // Accumulate attack surface graph for API host and CORS endpoints atomically
      const isTabIncognito = state.isIncognito === true || incognitoTabIds.has(tabId);
      if (isTabIncognito) {
        state.isIncognito = true;
        incognitoTabIds.add(tabId); clearMediaResponseHintsForTab(tabId); globalEphemeralSnapshotBuffer.clearTab(tabId); globalLeadStore.clearTabAssociations(tabId); globalMediaStore.clearTab(tabId); broadcastCoalescer.clear(tabId);
      }
      const isPositivelyRegular = state.isIncognito === false && !incognitoTabIds.has(tabId);
      if (isPositivelyRegular) {
        if (actionEpoch !== undefined && currentResetEpoch !== actionEpoch) return;
        if (CapturePolicy.getSnapshot().mode === 'off') return;
        void (async () => {
          try {
            if (currentResetEpoch !== actionEpoch || CapturePolicy.getSnapshot().mode === 'off') return;
            const u = new URL(state.origin);
            const hostname = u.hostname;
            const apex = registrableDomain(hostname) ?? hostname;
            const discovered = discoverNodes(hostname, state.hops, state.cookies, state.apiEndpoints);
            await LocalStorage.mutateGraph(
              apex,
              (existingGraph) =>
                mergeIntoGraph(
                  existingGraph,
                  hostname,
                  state.score,
                  state.grade,
                  discovered,
                  Boolean(currentSettings.evaluationMode),
                ),
              actionEpoch,
            );
          } catch {
            // Silently ignore graph merge errors
          }
        })();
      }

      if (isPositivelyRegular) portRegistry.broadcast(apiHop.tabId, {
        type: 'TAB_STATE_UPDATE',
        state,
      });
    });
  },
  (tabId: number, url: string): void => {
    recordThirdPartyBlocked(tabId, url);
  },
  (tabId: number, hint): void => {
    recordMediaResponseHint(tabId, hint, { topOrigin: tabStates.get(tabId)?.origin, documentGeneration: getTabGeneration(tabId) + 1 });
  },
);

// 3. Restore in-memory state from session storage in parallel (survives SW restart).
void hydrateFromSession()
  .then(async () => {
    await reconcilePermissionsOnStartup({
      tabStates,
      pendingServiceWorkerReports,
      pendingMetaCspReports,
      setBadge: (t, text) => {
        if (text === '') {
          void chrome.action?.setBadgeText({ tabId: t, text: '' })?.catch?.(() => undefined);
        } else {
          setBadgeForTab(t, text as Grade | '?');
        }
      },
      broadcast: (t, msg) => portRegistry.broadcast(t, msg),
    });
  })
  .finally(() => {
    resolveSessionHydration();
    retryPrivateCleanup();
    const epoch = currentResetEpoch;
    void purgeExpiredDispositionsOnStartup().then(enabled => {
      if (epoch === currentResetEpoch) setFeatureConsent(enabled);
    });
  });

if (
  typeof chrome !== 'undefined' &&
  typeof chrome.permissions !== 'undefined' &&
  typeof chrome.permissions.onRemoved !== 'undefined'
) {
  chrome.permissions.onRemoved.addListener((removed) => {
    const origins = removed.origins ?? [];
    void reconcilePermissionsOnRemoved(origins, {
      tabStates,
      pendingServiceWorkerReports,
      pendingMetaCspReports,
      setBadge: (t, text) => {
        if (text === '') {
          void chrome.action?.setBadgeText({ tabId: t, text: '' })?.catch?.(() => undefined);
        } else {
          setBadgeForTab(t, text as Grade | '?');
        }
      },
      broadcast: (t, msg) => portRegistry.broadcast(t, msg),
    });
  });
}

// ---------------------------------------------------------------------------
// Chrome Toolbar Action & Dual-Browser Entry (R1)
// ---------------------------------------------------------------------------

interface SidePanelApi {
  open: (options: { tabId?: number; windowId?: number }) => Promise<void>;
}

export function openWorkspaceTabFallback(tab: chrome.tabs.Tab): void {
  let apex = '';
  if (
    tab.url !== undefined &&
    tab.url.length > 0 &&
    !tab.url.startsWith('chrome-extension://') &&
    !tab.url.startsWith('moz-extension://') &&
    !tab.url.startsWith('about:')
  ) {
    try {
      const u = new URL(tab.url);
      apex = registrableDomain(u.hostname) ?? u.hostname;
    } catch {
      // Fall back to empty apex
    }
  }
  const tabParam = tab.id !== undefined ? `&tabId=${tab.id}` : '';
  const url = chrome.runtime.getURL(`src/sidepanel/sidepanel.html?apex=${encodeURIComponent(apex)}${tabParam}`);
  void chrome.tabs.create({ url });
}

if (typeof chrome !== 'undefined' && chrome.action?.onClicked !== undefined) {
  chrome.action.onClicked.addListener((tab: chrome.tabs.Tab) => {
    const sp = (chrome as unknown as { sidePanel?: SidePanelApi }).sidePanel;
    if (sp !== undefined && typeof sp.open === 'function' && tab.windowId !== undefined) {
      // Synchronously call chrome.sidePanel.open within user gesture turn
      sp.open({ windowId: tab.windowId }).catch(() => {
        openWorkspaceTabFallback(tab);
      });
    } else {
      openWorkspaceTabFallback(tab);
    }
  });
}

