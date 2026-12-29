import type { TabState, Settings } from './types';
import { POPUP_PORT_NAME, SIDEPANEL_PORT_NAME } from './constants';

// ─── Message union ────────────────────────────────────────────────────────────

export interface TabStateUpdateMessage {
  type: 'TAB_STATE_UPDATE';
  state: TabState;
}

export interface RequestStateMessage {
  protocol?: 1;
  type: 'REQUEST_STATE';
  tabId: number;
}

export interface StateResponseMessage {
  protocol?: 1;
  unavailable?: true;
  type: 'STATE_RESPONSE';
  state: TabState | null;
}

export interface PermissionsChangedMessage {
  type: 'PERMISSIONS_CHANGED';
  granted: boolean;
  origins: string[];
}

export interface SettingsChangedMessage {
  type: 'SETTINGS_CHANGED';
  settings: Settings;
}

export interface SettingsChangedResponse {
  type: 'SETTINGS_CHANGED_RESPONSE';
  success: boolean;
  settings?: Settings;
  error?: string;
}

export interface ServiceWorkerStatusMessage {
  type: 'SERVICE_WORKER_STATUS';
  status: 'controlled' | 'not-controlled';
  serviceWorkerUrl: string | null;
  generation?: number;
  eventId?: string;
}

export interface MetaCspFoundMessage {
  type: 'META_CSP_FOUND';
  /** Raw CSP policy strings found in <meta http-equiv="Content-Security-Policy"> tags. */
  policies?: string[];
  generation?: number;
  eventId?: string;
}

export interface SriScanMessage {
  type: 'SRI_SCAN';
  externalScripts: number;
  missingIntegrity: number;
  /** External stylesheets (<link rel="stylesheet">) found on the page. */
  externalStylesheets?: number;
  /** Stylesheets missing an integrity attribute. */
  missingStyleIntegrity?: number;
  /** Bounded sanitized cross-origin script URLs (preserving non-sensitive query params) currently in DOM missing integrity. */
  missingScriptUrls?: string[];
  /** Bounded sanitized cross-origin stylesheet URLs currently in DOM missing integrity. */
  missingStyleUrls?: string[];
  /** Number of missing-SRI cross-origin resources currently in DOM that were injected dynamically. */
  dynamicMissingCount?: number;
  /** Count of dynamically observed cross-origin resources missing SRI that were later removed from the DOM. */
  historicalRemovedMissingCount?: number;
  generation?: number;
  eventId?: string;
}

export interface RequestGraphMessage {
  type: 'REQUEST_GRAPH';
  apexDomain: string;
  tabId?: number;
}

export interface GraphResponseMessage {
  type: 'GRAPH_RESPONSE';
  graph: import('./types').AttackSurfaceGraph;
}

export interface GeneratePocMessage {
  type: 'GENERATE_POC';
  tabId: number;
  pocType: 'clickjacking' | 'coop';
}

export interface GeneratePocResponse {
  type: 'GENERATE_POC_RESPONSE';
  success: boolean;
  error?: string;
  url?: string;
}

export interface ResetAllDataMessage {
  type: 'RESET_ALL_DATA';
}

export interface ResetAllDataResponse {
  type: 'RESET_ALL_DATA_RESPONSE';
  success: boolean;
  error?: string;
}

/** Session history exposes aggregate retention data only, never the records or their IDs. */
export interface SessionHistorySummary {
  count: number;
  pinned: number;
  firstSeen: number | null;
  lastSeen: number | null;
  observations: Partial<Record<import('../leads/types').LeadSensor, number>>;
  capped: boolean;
  evicted: number;
  evictedPinned: number;
  notice: string;
  revision: string;
}

export type SessionHistoryMessage =
  | { type: 'SESSION_HISTORY'; action: 'summary'; tabId: number; origin: string }
  | { type: 'SESSION_HISTORY'; action: 'clear'; tabId: number; origin: string; revision: string }
  | { type: 'SESSION_HISTORY_RESULT'; ok: true; summary: SessionHistorySummary }
  | { type: 'SESSION_HISTORY_RESULT'; ok: false };

export interface GetCollectorGateMessage {
  type: 'GET_COLLECTOR_GATE';
  requestId: string;
  routeGeneration: number;
}

export interface GetCollectorGateResponse {
  type: 'GET_COLLECTOR_GATE_RESPONSE';
  approval?: DomApproval;
  leadsAllowed: boolean;
  mediaAllowed: boolean;
  hydrationAllowed?: boolean;
}

export interface DomApproval {
  requestId: string;
  binding: string;
  generation: number;
  routeGeneration: number;
  revision: number;
  expiresAt: number;
}

export interface RecheckCollectorGateMessage {
  type: 'RECHECK_COLLECTOR_GATE';
  stage: 'read' | 'send';
  approval: DomApproval;
  leadsAllowed: boolean;
  mediaAllowed: boolean;
  hydrationAllowed: boolean;
}

export interface RecheckCollectorGateResponse {
  type: 'RECHECK_COLLECTOR_GATE_RESPONSE';
  allowed: boolean;
  stage: 'read' | 'send';
  requestId: string;
}

export interface DomLeadsCollectedMessage {
  approval?: DomApproval;
  type: 'DOM_LEADS_COLLECTED';
  tabId?: number;
  isIncognito?: boolean;
  url: string;
  origin: string;
  generation?: number;
  documentGeneration?: number;
  routeGeneration?: number;
  data: {
    forms: Array<{
      action: string;
      method: string;
      inputNames: string[];
      inputs?: Array<{ name?: string | undefined; type?: string | undefined }> | undefined;
    }>;
    iframes: Array<{ src: string; sandbox: string; allow: string }>;
    scripts: Array<{ src: string; inlineContent?: string | undefined; sourceMappingURL?: string | undefined }>;
    links: Array<{ href: string; rel?: string | undefined }>;
    metaTags: Array<{ name: string; content: string; generator?: string | undefined }>;
    comments: string[];
    hydrationGlobals: {
      nextData?: string | undefined;
      nuxt?: string | undefined;
      initialState?: string | undefined;
      apolloState?: string | undefined;
      env?: string | undefined;
    };
    /** Validated lowercase hostnames extracted from PerformanceResourceTiming entries (never raw URLs, credentials, paths, queries, or fragments). */
    resourceTiming: string[];
    storageKeyNames: {
      localStorage: string[];
      sessionStorage: string[];
    };
    mediaObservations?: import('../leads/media-contracts').DomResourceCollectionPayload | undefined;
  };
}

export const S3_ALLOWED_SINKS = new Set([
  'Element.innerHTML',
  'Element.outerHTML',
  'Element.insertAdjacentHTML',
  'document.write',
  'document.writeln',
  'window.eval',
  'setTimeout(string)',
  'location.assign',
  'location.replace',
]);

export const S3_ALLOWED_SOURCE_CATEGORIES = new Set([
  'location.hash',
  'location.search',
  'document.referrer',
  'window.name',
  'window.postMessage',
  'controlled input',
]);

export const S3_ALLOWED_EVENT_TYPES = new Set([
  'sink',
  'postmessage_call',
  'postmessage_listener',
  'storage_write',
]);

export interface MainWorldLeadsEventMessage {
  type: 'MAIN_WORLD_LEADS_EVENT';
  tabId?: number;
  url: string;
  origin: string;
  generation?: number;
  event: {
    eventType: 'sink' | 'postmessage_call' | 'postmessage_listener' | 'storage_write';
    sinkName?: string | undefined;
    sourceCategory?: string | undefined;
    targetOrigin?: string | undefined;
    hasOriginCheck?: boolean | undefined;
    storageKey?: string | undefined;
    tokenShape?: string | undefined;
    location?: string | undefined;
    details?: string | undefined;
  };
}

export interface GetLeadsStateMessage {
  protocol?: 1;
  type: 'GET_LEADS_STATE';
  tabId?: number | undefined;
  origin?: string | undefined;
}

export interface LeadStateUpdateMessage {
  protocol?: 1;
  unavailable?: true;
  retention?: { total: number; pinned: number; notice: string; issue?: import('./local-status').SessionIssue };
  type: 'LEAD_STATE_UPDATE';
  tabId?: number | undefined;
  origin: string;
  leads: import('../leads/types').Lead[];
  mediaLeads?: import('../leads/types').Lead[] | undefined;
  mediaCoverage?: import('../leads/media-contracts').MediaCoverageSummary | undefined;
  mediaDismissals?: import('../leads/media-contracts').MediaDismissalRecord[] | undefined;
  activeChains?: Array<{ chain: import('../leads/types').ChainRule; matchedLeads: import('../leads/types').Lead[] }> | undefined;
  stats?: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  } | undefined;
}

export interface MediaDismissActionMessage {
  type: 'MEDIA_DISMISS_ACTION';
  action: 'dismiss' | 'restore' | 'clear_all' | 'detach_relation';
  tabId?: number | undefined;
  topOrigin?: string | undefined;
  resourceClass?: string | undefined;
  identity?: string | undefined;
  sanitizedUrl?: string | undefined;
}

export interface MediaDismissActionResponse {
  type: 'MEDIA_DISMISS_ACTION_RESPONSE';
  success: boolean;
  error?: string | undefined;
}

export interface LeadActionMessage {
  type: 'LEAD_ACTION';
  tabId: number;
  leadId: string;
  action: 'pin' | 'unpin' | 'triage';
  triageState?: import('../leads/types').Lead['triageState'] | undefined;
  triageReason?: import('../leads/types').Lead['triageReason'];
  pinned?: boolean | undefined;
  origin?: string | undefined;
}

export interface LeadActionResponse {
  type: 'LEAD_ACTION_RESPONSE';
  success: boolean;
  leadId: string;
  error?: string | undefined;
}

export interface ReconGetMessage {
  type: 'RECON_GET';
  origin?: string | undefined;
}

export interface ReconGetResponse {
  type: 'RECON_GET_RESPONSE';
  memory: import('../leads/types').ReconMemory;
}

export interface ReconResetMessage {
  type: 'RECON_RESET';
  origin?: string | undefined;
}

export interface ReconResetResponse {
  type: 'RECON_RESET_RESPONSE';
  success: boolean;
}

export interface HunterRunProbeMessage {
  type: 'HUNTER_RUN_PROBE';
  probe: import('../leads/types').HunterProbeRequest;
  scopeStatus?: import('../leads/types').Lead['scopeStatus'] | undefined;
  confirmedByUser?: boolean | undefined;
}

export interface HunterRunProbeResponse {
  type: 'HUNTER_RUN_PROBE_RESPONSE';
  entry: import('../leads/types').HunterLedgerEntry;
}

/** Researcher-initiated active self-check of one lead (scope-gated; see leads/verify/active.ts). */
export interface HunterVerifyLeadMessage {
  type: 'HUNTER_VERIFY_LEAD';
  leadId: string;
  confirmedByUser?: boolean | undefined;
  approvedPlan?: import('../leads/verify/active').ApprovedProbePlan | undefined;
}

export interface HunterVerifyLeadResponse {
  type: 'HUNTER_VERIFY_LEAD_RESPONSE';
  leadId: string;
  verdict?: import('../leads/types').LeadVerdict | undefined;
}

/** Two explicit transient Authorization values for read-only, scope-rechecked comparison. */
export interface HunterAuthCompareMessage {
  type: 'HUNTER_AUTH_COMPARE';
  targetUrl: string;
  authorizationA: string;
  authorizationB: string;
  confirmedByUser: boolean;
}

export interface HunterAuthCompareResponse {
  type: 'HUNTER_AUTH_COMPARE_RESPONSE';
  result: import('../leads/verify/auth-comparison').AuthComparisonResult;
}

interface DevToolsSubmission {
  tabId?: number;
  requestOrigin: string;
  resource: string;
  stamp: string;
}

export interface DevToolsLeadsCollectedMessage extends DevToolsSubmission {
  type: 'DEVTOOLS_LEADS_COLLECTED';
  leads: import('../leads/types').Lead[];
}

export interface GetDevToolsCaptureGateMessage {
  type: 'GET_DEVTOOLS_CAPTURE_GATE';
  tabId: number;
  requestOrigin: string;
}

export interface GetDevToolsCaptureGateResponse {
  type: 'GET_DEVTOOLS_CAPTURE_GATE_RESPONSE';
  allowed: boolean;
}

export interface GetDevToolsPolicySnapshotMessage {
  type: 'GET_DEVTOOLS_POLICY_SNAPSHOT';
  tabId: number;
}

export interface DevToolsPolicySnapshot {
  stamp: string;
  tabId: number;
  tabOrigin: string;
  navigationGeneration: number;
  policyRevision: number;
  settingsRevision: string;
  permissionRevision: string;
  profileRevision: string;
  monitoringMode: 'off' | 'per-site' | 'all-sites';
  broadGrantActive: boolean;
  grantedOrigins: string[];
  profileStatus: 'profile-not-configured' | 'profile-valid' | 'profile-unresolved';
  scopeRules: Array<{ pattern: string; type: 'include' | 'exclude' }>;
  isIncognito: boolean;
  isRestricted: boolean;
  pageCaptureAllowed: boolean;
}

export interface GetDevToolsPolicySnapshotResponse {
  type: 'GET_DEVTOOLS_POLICY_SNAPSHOT_RESPONSE';
  snapshot?: DevToolsPolicySnapshot;
  denied: boolean;
}

export interface TriggerLeadsScanMessage {
  type: 'TRIGGER_LEADS_SCAN';
  tabId: number;
  url: string;
}

export interface TriggerLeadsScanResponse {
  type?: 'TRIGGER_LEADS_SCAN_RESPONSE';
  success: boolean;
  error?: string;
}

export interface ProposedCredentialPlan {
  planId: string;
  leadId: string;
  provider: import('../leads/types').CredentialProvider;
  endpointUrl: string;
  method: 'GET' | 'POST';
  maskedIdentity: string;
  tokenFamily: string;
  maxRequests: 1;
  expiresAt: number;
  requiredOrigin: string;
}

export interface PlanCredentialCheckMessage {
  type: 'PLAN_CREDENTIAL_CHECK';
  leadId: string;
}

export interface PlanCredentialCheckResponse {
  type: 'PLAN_CREDENTIAL_CHECK_RESPONSE';
  success: boolean;
  leadId: string;
  plan?: ProposedCredentialPlan | undefined;
  error?: string | undefined;
}

export interface ConfirmCredentialCheckMessage {
  type: 'CONFIRM_CREDENTIAL_CHECK';
  leadId: string;
  planId: string;
  confirmedByUser: boolean;
  affirmAuthorized: boolean;
}

export interface ConfirmCredentialCheckResponse {
  type: 'CONFIRM_CREDENTIAL_CHECK_RESPONSE';
  success: boolean;
  leadId: string;
  result?: import('../leads/types').CredentialCheckResult | undefined;
  error?: string | undefined;
}

/** All messages that cross the service worker ↔ UI boundary. */
export type ExtensionMessage =
  | TabStateUpdateMessage
  | RequestStateMessage
  | StateResponseMessage
  | PermissionsChangedMessage
  | SettingsChangedMessage
  | SettingsChangedResponse
  | { type: 'PRIVACY_CHANGED' }
  | ServiceWorkerStatusMessage
  | MetaCspFoundMessage
  | SriScanMessage
  | RequestGraphMessage
  | GraphResponseMessage
  | GeneratePocMessage
  | GeneratePocResponse
  | ResetAllDataMessage
  | ResetAllDataResponse
  | SessionHistoryMessage
  | GetCollectorGateMessage
  | GetCollectorGateResponse
  | RecheckCollectorGateMessage
  | RecheckCollectorGateResponse
  | DomLeadsCollectedMessage
  | { type: 'COLLECTION_RECEIVED' }
  | MainWorldLeadsEventMessage
  | GetLeadsStateMessage
  | LeadStateUpdateMessage
  | LeadActionMessage
  | LeadActionResponse
  | MediaDismissActionMessage
  | MediaDismissActionResponse
  | ReconGetMessage
  | ReconGetResponse
  | ReconResetMessage
  | ReconResetResponse
  | HunterRunProbeMessage
  | HunterRunProbeResponse
  | HunterVerifyLeadMessage
  | HunterVerifyLeadResponse
  | HunterAuthCompareMessage
  | HunterAuthCompareResponse
  | import('./reporting/disposition').DispositionRequest
  | import('./reporting/disposition').DispositionReply
  | { type: 'REVIEW_DATA_SYNC'; reply: import('./reporting/disposition').DispositionReply }
  | GetDevToolsCaptureGateMessage
  | GetDevToolsCaptureGateResponse
  | GetDevToolsPolicySnapshotMessage
  | { type: 'DEVTOOLS_ACCEPTED'; stamp: string; leads: import('../leads/types').Lead[] }
  | GetDevToolsPolicySnapshotResponse
  | (DevToolsSubmission & { type: 'VALIDATE_DEVTOOLS_SUBMISSION' })
  | { type: 'DEVTOOLS_SUBMISSION_READY'; stamp: string }
  | DevToolsLeadsCollectedMessage
  | TriggerLeadsScanMessage
  | TriggerLeadsScanResponse
  | PlanCredentialCheckMessage
  | PlanCredentialCheckResponse
  | ConfirmCredentialCheckMessage
  | ConfirmCredentialCheckResponse;

// ─── Port registry ────────────────────────────────────────────────────────────

/**
 * Tracks open named ports by (portName, tabId).
 * Stored in the service worker's global scope so it survives within
 * one SW lifetime, but rebuilt from storage after revival.
 */
export class PortRegistry {
  private readonly ports = new Map<string, chrome.runtime.Port>();

  private key(portName: string, tabId: number): string {
    return `${portName}:${tabId}`;
  }

  register(port: chrome.runtime.Port, tabId: number): void {
    const name = port.name === POPUP_PORT_NAME || port.name === SIDEPANEL_PORT_NAME
      ? port.name
      : POPUP_PORT_NAME;
    const k = this.key(name, tabId);
    this.ports.set(k, port);
    port.onDisconnect.addListener(() => {
      this.ports.delete(k);
    });
  }

  /** Remove registered ports for a closed or navigated tab. */
  unregisterTab(tabId: number): void {
    for (const portName of [POPUP_PORT_NAME, SIDEPANEL_PORT_NAME]) {
      this.ports.delete(this.key(portName, tabId));
    }
  }

  /** Send a message to every open port for a given tab. */
  broadcast(tabId: number, msg: ExtensionMessage): void {
    for (const portName of [POPUP_PORT_NAME, SIDEPANEL_PORT_NAME]) {
      const port = this.ports.get(this.key(portName, tabId));
      if (port != null) {
        portSend(port, msg);
      }
    }
  }

  /** Send a message to every open port across all tabs. */
  broadcastAll(msg: ExtensionMessage): void {
    for (const port of this.ports.values()) {
      portSend(port, msg);
    }
  }
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/** Fire-and-forget port send. Silently drops if port is disconnected. */
export function portSend(port: chrome.runtime.Port, msg: ExtensionMessage): void {
  try {
    port.postMessage(msg);
  } catch {
    // Port already disconnected — no action needed.
  }
}

/**
 * Send a one-shot message to the service worker and await its reply.
 * For use from UI scripts (popup, options).
 */
export function sendToBackground(msg: ExtensionMessage): Promise<ExtensionMessage> {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (response: unknown) => {
      if (chrome.runtime.lastError != null) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      resolve(response as ExtensionMessage);
    });
  });
}
