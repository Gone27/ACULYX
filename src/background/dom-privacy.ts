import type { DomApproval, GetCollectorGateMessage, GetCollectorGateResponse, RecheckCollectorGateMessage, DomLeadsCollectedMessage } from '../shared/messaging';
import type { SettingsV2 } from '../shared/types';
import { originFromUrl } from '../rules/utils';
import { getTabGeneration } from './generations';
import { CapturePolicy, canCollectForTab, canCollectMediaForTab } from './capture-policy';
import { hasAllSitesCoverage, isBroadGrant, patternFromOrigin } from './permissions';

const LIFETIME_MS = 3000;
const denied = (): GetCollectorGateResponse => ({
  type: 'GET_COLLECTOR_GATE_RESPONSE', leadsAllowed: false, mediaAllowed: false,
});

interface Grant {
  approval: DomApproval;
  next: 'read' | 'send' | 'deliver' | 'checking';
  tabId: number;
  frameId: number;
  documentId: string | undefined;
  origin: string;
  settings: SettingsV2;
  policyRevision: number;
  leadsAllowed: boolean;
  mediaAllowed: boolean;
  hydrationAllowed: boolean;
}

function sameApproval(issued: DomApproval, proof: DomApproval): boolean {
  return issued.binding === proof.binding && issued.requestId === proof.requestId &&
    issued.generation === proof.generation && issued.routeGeneration === proof.routeGeneration &&
    issued.revision === proof.revision && issued.expiresAt === proof.expiresAt;
}

function payloadAllowed(message: DomLeadsCollectedMessage, grant: Grant): boolean {
  const data = message.data;
  if (data === null || typeof data !== 'object' || Array.isArray(data)) return false;
  const media = data.mediaObservations;
  if (media !== undefined && (!grant.mediaAllowed || media === null ||
      media.documentGeneration !== message.documentGeneration ||
      media.routeGeneration !== message.routeGeneration)) return false;
  // The generic collector uses empty placeholders when that category is off.
  if (!grant.hydrationAllowed && data.hydrationGlobals !== undefined &&
      (data.hydrationGlobals === null || typeof data.hydrationGlobals !== 'object' ||
       Object.keys(data.hydrationGlobals).length !== 0)) return false;
  if (!grant.leadsAllowed) {
    const keys = data.storageKeyNames;
    const lists = [data.forms, data.iframes, data.scripts, data.links, data.metaTags, data.comments,
      data.resourceTiming, keys?.localStorage, keys?.sessionStorage];
    if (lists.some(list => list !== undefined && (!Array.isArray(list) || list.length !== 0))) return false;
  }
  return true;
}

/** A worker restart forgets all grants. No URL paths, query strings or evidence enter this table. */
export class DomPrivacyGate {
  private revision = 0;
  private readonly pending = new Map<string, Grant>();
  private readonly active = new Map<string, Grant>();

  constructor(private readonly settings: () => SettingsV2) {}

  invalidate(tabId?: number): void {
    if (tabId === undefined) this.revision++;
    for (const grants of [this.pending, this.active]) {
      for (const [key, grant] of grants) {
        if (tabId === undefined || grant.tabId === tabId) grants.delete(key);
      }
    }
  }

  private prune(): void {
    for (const grants of [this.pending, this.active]) {
      for (const [key, grant] of grants) if (!this.current(grant)) grants.delete(key);
    }
  }

  private current(grant: Grant): boolean {
    const policy = CapturePolicy.getSnapshot();
    const { approval, tabId, settings } = grant;
    return approval.expiresAt > Date.now() && approval.revision === this.revision && policy.mode === settings.monitoringMode &&
      policy.ready && policy.revision === grant.policyRevision && settings === this.settings() &&
      approval.generation === getTabGeneration(tabId);
  }

  private async matches(grant: Grant, sender: chrome.runtime.MessageSender): Promise<boolean> {
    const { tabId, frameId, documentId, origin, settings } = grant;
    if (!this.current(grant) || sender.tab?.id !== tabId || sender.tab.incognito !== false ||
        sender.frameId !== frameId || sender.documentId !== documentId || typeof sender.tab.url !== 'string' || typeof sender.url !== 'string' ||
        originFromUrl(sender.tab.url) !== origin || originFromUrl(sender.url) !== origin) return false;
    const [tab, frame, permissions] = await Promise.all([
      chrome.tabs.get(tabId), chrome.webNavigation.getFrame({ tabId, frameId }), chrome.permissions.getAll(),
    ]);
    if (!this.current(grant) || tab.id !== tabId || tab.incognito !== false || tab.url !== sender.tab.url ||
        !frame || frame.url !== sender.url || frame.documentId !== documentId ||
        (frame.documentLifecycle !== undefined && frame.documentLifecycle !== 'active')) return false;
    const patterns = permissions.origins ?? [];
    const permitted = settings.monitoringMode === 'all-sites' ? hasAllSitesCoverage(patterns) :
      settings.monitoringMode === 'per-site' && !patterns.some(isBroadGrant) &&
      await chrome.permissions.contains({ origins: [patternFromOrigin(origin)] });
    const options = { settings, generation: grant.approval.generation };
    return permitted && this.current(grant) &&
      (!grant.leadsAllowed || (canCollectForTab(tabId, tab.url, options) && canCollectForTab(tabId, frame.url, options))) &&
      (!grant.mediaAllowed || (canCollectMediaForTab(tabId, tab.url, options) && canCollectMediaForTab(tabId, frame.url, options)));
  }

  async issue(request: GetCollectorGateMessage, sender: chrome.runtime.MessageSender): Promise<GetCollectorGateResponse> {
    const tabId = sender.tab?.id;
    const url = sender.tab?.url;
    const frameId = sender.frameId;
    const origin = originFromUrl(url ?? '');
    const policy = CapturePolicy.getSnapshot();
    if (!policy.ready || tabId === undefined || !Number.isSafeInteger(tabId) || tabId < 0 ||
        frameId === undefined || !Number.isSafeInteger(frameId) || frameId < 0 ||
        origin === null || typeof url !== 'string' || sender.tab?.incognito !== false ||
        typeof request.requestId !== 'string' || !/^[a-f0-9]{32}$/.test(request.requestId) ||
        !Number.isSafeInteger(request.routeGeneration) || request.routeGeneration < 1) return denied();
    const settings = this.settings();
    const generation = getTabGeneration(tabId);
    const options = { settings, generation };
    const leadsAllowed = canCollectForTab(tabId, url, options);
    const mediaAllowed = canCollectMediaForTab(tabId, url, options);
    if (!leadsAllowed && !mediaAllowed) return denied();
    const approval: DomApproval = {
      requestId: request.requestId, binding: crypto.randomUUID(), revision: this.revision,
      generation, routeGeneration: request.routeGeneration, expiresAt: Date.now() + LIFETIME_MS,
    };
    const hydrationAllowed = leadsAllowed && settings.deepModeEnabled === true;
    const grant: Grant = { approval, next: 'checking', hydrationAllowed, tabId, frameId, documentId: sender.documentId, origin,
      settings, policyRevision: policy.revision, leadsAllowed, mediaAllowed };
    const key = tabId + ':' + frameId;
    this.prune();
    if (this.pending.size + this.active.size >= 256 && !this.pending.has(key) && !this.active.has(key)) return denied();
    this.pending.set(key, grant);
    this.active.delete(key);
    try {
      if (await this.matches(grant, sender) && this.pending.get(key) === grant && this.current(grant)) {
        grant.next = 'read';
        return {
          type: 'GET_COLLECTOR_GATE_RESPONSE',
          leadsAllowed,
          mediaAllowed,
          hydrationAllowed,
          approval,
        };
      }
    } catch { /* Missing browser state denies access. */ }
    if (this.pending.get(key) === grant) this.pending.delete(key);
    return denied();
  }

  /** No page content crosses the boundary for these checks. A denied stage burns the grant. */
  async recheck(message: RecheckCollectorGateMessage, sender: chrome.runtime.MessageSender): Promise<boolean> {
    const key = String(sender.tab?.id) + ':' + String(sender.frameId);
    const grant = this.pending.get(key);
    if (!grant || message.approval?.binding !== grant.approval.binding) return false;
    const { stage } = message;
    if ((stage !== 'read' && stage !== 'send') || grant.next !== stage ||
        !sameApproval(grant.approval, message.approval) ||
        message.leadsAllowed !== grant.leadsAllowed || message.mediaAllowed !== grant.mediaAllowed ||
        message.hydrationAllowed !== grant.hydrationAllowed) {
      this.pending.delete(key);
      return false;
    }
    grant.next = 'checking';
    try {
      if (await this.matches(grant, sender) && this.pending.get(key) === grant && this.current(grant)) {
        grant.next = stage === 'read' ? 'send' : 'deliver';
        return true;
      }
    } catch { /* A missing frame or permission always ends this attempt. */ }
    if (this.pending.get(key) === grant) this.pending.delete(key);
    return false;
  }

  async consume(message: DomLeadsCollectedMessage, sender: chrome.runtime.MessageSender) {
    const key = String(sender.tab?.id) + ':' + String(sender.frameId);
    const grant = this.pending.get(key);
    const proof = message.approval;
    if (!grant || !proof || proof.binding !== grant.approval.binding) return;
    this.pending.delete(key);
    if (grant.next !== 'deliver' || !sameApproval(grant.approval, proof) ||
        message.routeGeneration !== proof.routeGeneration ||
        message.generation !== proof.generation || message.documentGeneration !== proof.generation + 1 ||
        message.origin !== grant.origin || !payloadAllowed(message, grant)) return;
    this.active.set(key, grant);
    const valid = () => this.active.get(key) === grant && this.current(grant);
    const finish = () => { if (this.active.get(key) === grant) this.active.delete(key); };
    try {
      if (await this.matches(grant, sender) && valid()) return { grant, valid, finish };
    } catch { /* An unavailable document cannot authorize a payload. */ }
    finish();
    return;
  }
}
