/**
 * lifecycle.ts
 *
 * Manages periodic maintenance (via chrome.alarms) and restores
 * in-memory tab state from chrome.storage.session after an SW revival.
 *
 * MV3 service workers are terminated after inactivity. Correctness relies
 * entirely on persistent storage and session hydration—never keepalive alarms.
 */

import { updateDispositions } from '../shared/reporting/disposition';
import { MAINTENANCE_ALARM, MAINTENANCE_PERIOD_MINUTES } from '../shared/constants';
import { SessionStorage, LocalStorage, getStorageResetEpoch, isStorageEpochStale } from '../shared/storage';
import type { TabState, AuthBaseline } from '../shared/types';
import { setTabGeneration } from './generations';


// ---------------------------------------------------------------------------
// In-memory store
// ---------------------------------------------------------------------------

/**
 * Primary in-memory store for per-tab security analysis state.
 * Keyed by Chrome tabId.  Persisted to chrome.storage.session so it
 * survives SW restarts; re-hydrated via hydrateFromSession().
 */
export const tabStates: Map<number, TabState> = new Map();

/**
 * In-memory cache for origin pre/post auth baselines.
 * Persisted to chrome.storage.session so it survives SW restarts.
 */
export const originAuthBaselines: Map<string, AuthBaseline> = new Map();

// ---------------------------------------------------------------------------
// Maintenance alarm
// ---------------------------------------------------------------------------

/**
 * Registers the periodic maintenance alarm and its listener.
 *
 * Runs periodic history pruning sweeps and cleans up expired data.
 * Never uses keepalive alarms.
 */
export function initLifecycle(onMaintenance?: () => void): void {
  if (typeof chrome !== 'undefined' && chrome.alarms !== undefined) {
    if (typeof chrome.alarms.get === 'function') {
      chrome.alarms.get(MAINTENANCE_ALARM, (existingAlarm) => {
        if (existingAlarm === undefined || existingAlarm === null) {
          void chrome.alarms.create(MAINTENANCE_ALARM, {
            periodInMinutes: MAINTENANCE_PERIOD_MINUTES,
          });
        }
      });
    } else {
      void chrome.alarms.create(MAINTENANCE_ALARM, {
        periodInMinutes: MAINTENANCE_PERIOD_MINUTES,
      });
    }

    if (chrome.alarms.onAlarm !== undefined && typeof chrome.alarms.onAlarm.addListener === 'function') {
      chrome.alarms.onAlarm.addListener((alarm: chrome.alarms.Alarm): void => {
        if (alarm.name === MAINTENANCE_ALARM) {
          onMaintenance?.();
          void updateDispositions({ type: 'REVIEW_DATA', action: 'summary' }).catch(() => undefined);
          void LocalStorage.pruneAllHistory();
        }
      });
    }
  }
}

// ---------------------------------------------------------------------------
// Session hydration
// ---------------------------------------------------------------------------

/**
 * Loads all previously persisted TabState records from chrome.storage.session
 * into the in-memory {@link tabStates} map.
 *
 * Must be awaited before registering WebRequest listeners so that any
 * in-flight state from before the SW restart is available immediately.
 */
export async function hydrateFromSession(): Promise<void> {
  const all = await SessionStorage.getAllTabStates();

  for (const state of all) {
    // An orphaned private record must never be restored as an ordinary tab.
    if (state.isIncognito === true) continue;
    const existing = tabStates.get(state.tabId);
    if (!existing || (state.updatedAt > existing.updatedAt)) {
      tabStates.set(state.tabId, state);
    }
    if (state.navigationGeneration !== undefined && state.navigationGeneration > 0) {
      setTabGeneration(state.tabId, state.navigationGeneration);
    }

  }

  const baselines = await SessionStorage.getAllAuthBaselines();
  for (const [key, baseline] of baselines) {
    if (!originAuthBaselines.has(key)) {
      originAuthBaselines.set(key, baseline);
    }
  }

  // Initial maintenance sweep on SW startup/hydration
  void LocalStorage.pruneAllHistory();
}

// Serialize close/startup/alarm events. A failed attempt must not poison later retries.
let cleanupQueue = Promise.resolve();
export function sweepPrivateRecords(clearMemory: () => void): Promise<void> {
  const epoch = getStorageResetEpoch();
  const run = async (): Promise<void> => {
    if (isStorageEpochStale(epoch)) return;
    const area = chrome.storage?.session;
    if (area === undefined || typeof chrome.tabs?.query !== 'function') return;
    try {
      const tabs = await new Promise<chrome.tabs.Tab[]>((resolve, reject) => {
        chrome.tabs.query({}, result => {
          if (chrome.runtime.lastError || !Array.isArray(result)) reject(new Error('Tab state unavailable'));
          else resolve(result);
        });
      });
      if (isStorageEpochStale(epoch) || tabs.some(t => t.incognito !== false)) return;
      clearMemory();
      await LocalStorage.deletePrivateRecords(epoch);
      if (isStorageEpochStale(epoch)) return;
      const marker = await area.get('privateCleanupPending');
      if (marker['privateCleanupPending'] === true && !isStorageEpochStale(epoch)) await area.remove('privateCleanupPending');
    } catch {
      // No identifiers, timestamps, or error strings in the warning. Recovery does
      // not depend on this best-effort write succeeding during an outage.
      if (!isStorageEpochStale(epoch)) {
        try { await area.set({ privateCleanupPending: true }); } catch { /* Retry on the next sweep. */ }
      }
    }
  };
  cleanupQueue = cleanupQueue.then(run, run);
  return cleanupQueue;
}
