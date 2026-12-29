import type {
  ProposedCredentialPlan,
  PlanCredentialCheckResponse,
  ConfirmCredentialCheckMessage,
  ConfirmCredentialCheckResponse,
} from '../shared/messaging';
import type { CredentialProvider, CredentialCheckResult } from '../leads/types';
import type { SettingsV2 } from '../shared/types';
import { SettingsService } from '../shared/settings';
import { sanitizeCredentialCheck } from '../leads/store/lead-store';
import { globalSecretCandidateStore } from './secret-candidate-store';
import { globalLeadStore, resolveScopeStatus } from './leads-handler';
import {
  getLivenessProbeTarget,
  executeCredentialLivenessCheck,
} from '../leads/verify/credential-liveness';

const PLAN_TTL_MS = 2 * 60 * 1000; // 2 minutes
export const MAX_PROPOSED_PLANS = 50;

const proposedPlans = new Map<string, ProposedCredentialPlan>();
const planScopeFingerprints = new Map<string, string>();

function computeScopeFingerprint(settings: SettingsV2): string {
  const activeId = settings.activeScopeProfileId ?? null;
  const activeProfile = activeId !== null
    ? settings.scopeProfiles?.find((p) => p.id === activeId)
    : undefined;
  return JSON.stringify([activeId, activeProfile?.rules ?? []]);
}

function liveScopeRefused(
  liveScope: 'in-scope' | 'out-of-scope' | 'unknown',
  plannedFingerprint: string | undefined,
  currentSettings: SettingsV2,
): boolean {
  if (liveScope !== 'in-scope') return true;
  if (plannedFingerprint !== undefined && plannedFingerprint !== computeScopeFingerprint(currentSettings)) {
    return true;
  }
  return false;
}

export function clearProposedPlans(): void {
  proposedPlans.clear();
  planScopeFingerprints.clear();
}

export function onCredentialLivenessDisabled(): void {
  globalSecretCandidateStore.clear();
  clearProposedPlans();
}

export function getProposedPlanCount(): number {
  return proposedPlans.size;
}

/**
 * Maps a provider to its required optional host permission pattern.
 */
export function getRequiredProviderOrigin(provider: CredentialProvider): string {
  switch (provider) {
    case 'github':
      return 'https://api.github.com/*';
    case 'stripe':
      return 'https://api.stripe.com/*';
    case 'slack':
      return 'https://slack.com/*';
  }
}

/**
 * Validates that a message originates exclusively from the extension's own UI
 * (e.g., sidepanel, popup, options), never from content scripts or page contexts.
 */
export function isTrustedExtensionSender(sender?: chrome.runtime.MessageSender): boolean {
  if (!sender || typeof sender.url !== 'string') return false;
  const url = sender.url;

  // Prefer an exact match on this extension's own base URL (rejects pages of any other extension).
  if (typeof chrome !== 'undefined' && typeof chrome.runtime?.getURL === 'function') {
    const extBase = chrome.runtime.getURL('');
    if (extBase.length > 0) {
      return url.startsWith(extBase);
    }
  }

  // No runtime available (unit tests): fall back to the extension-page URL schemes.
  return url.startsWith('chrome-extension://') || url.startsWith('moz-extension://');
}

export interface PlanDeps {
  settings?: SettingsV2;
  getSettings?: () => Promise<SettingsV2>;
}

/**
 * Handles PLAN_CREDENTIAL_CHECK.
 * Constructs an opaque, short-lived plan for eligible candidates.
 * Raw tokens and custom endpoints are NEVER accepted or emitted here.
 */
export async function handlePlanCredentialCheck(
  leadId: string,
  sender?: chrome.runtime.MessageSender,
  deps: PlanDeps = {}
): Promise<PlanCredentialCheckResponse> {
  if (!isTrustedExtensionSender(sender)) {
    return {
      type: 'PLAN_CREDENTIAL_CHECK_RESPONSE',
      success: false,
      leadId,
      error: 'Untrusted message sender: only extension UI can initiate credential checks.',
    };
  }

  const settings = deps.settings ?? (deps.getSettings !== undefined ? await deps.getSettings() : await SettingsService.getSettings());
  if (settings.credentialLivenessEnabled !== true) {
    return {
      type: 'PLAN_CREDENTIAL_CHECK_RESPONSE',
      success: false,
      leadId,
      error: 'Credential liveness checking is disabled in settings. Enable it in settings first.',
    };
  }

  const lead = globalLeadStore.getLead(leadId);
  if (!lead) {
    return {
      type: 'PLAN_CREDENTIAL_CHECK_RESPONSE',
      success: false,
      leadId,
      error: `Lead "${leadId}" not found in store.`,
    };
  }

  const livePlanScope = resolveScopeStatus(lead.url || lead.origin, settings);
  if (livePlanScope !== 'in-scope') {
    return {
      type: 'PLAN_CREDENTIAL_CHECK_RESPONSE',
      success: false,
      leadId,
      error:
        'Credential checks require the target to currently match an active in-scope profile; unknown or out-of-scope targets are refused.',
    };
  }

  const candidate = globalSecretCandidateStore.getCandidate(leadId);
  if (!candidate) {
    return {
      type: 'PLAN_CREDENTIAL_CHECK_RESPONSE',
      success: false,
      leadId,
      error: `No active candidate found for lead "${leadId}" (may be expired or already consumed).`,
    };
  }

  const target = getLivenessProbeTarget(candidate.provider, candidate.tokenFamily);
  if (!target) {
    return {
      type: 'PLAN_CREDENTIAL_CHECK_RESPONSE',
      success: false,
      leadId,
      error: `Token family "${candidate.tokenFamily}" is unsupported for automated checks in v1.`,
    };
  }

  // Enforce single live plan per lead: delete any pre-existing plan for this lead
  for (const [id, existing] of proposedPlans.entries()) {
    if (existing.leadId === leadId) {
      proposedPlans.delete(id);
      planScopeFingerprints.delete(id);
    }
  }

  // Purge expired plans
  const now = Date.now();
  for (const [id, plan] of proposedPlans.entries()) {
    if (now > plan.expiresAt) {
      proposedPlans.delete(id);
      planScopeFingerprints.delete(id);
    }
  }

  // Enforce capacity bounds (LRU eviction of oldest proposed plans)
  while (proposedPlans.size >= MAX_PROPOSED_PLANS) {
    const oldestKey = proposedPlans.keys().next().value;
    if (oldestKey === undefined) break;
    proposedPlans.delete(oldestKey);
    planScopeFingerprints.delete(oldestKey);
  }

  const planId =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? `plan-${crypto.randomUUID()}`
      : `plan-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
  const plan: ProposedCredentialPlan = {
    planId,
    leadId,
    provider: candidate.provider,
    endpointUrl: target.url,
    method: target.method,
    maskedIdentity: lead.evidence.preview,
    tokenFamily: candidate.tokenFamily,
    maxRequests: 1,
    expiresAt: now + PLAN_TTL_MS,
    requiredOrigin: getRequiredProviderOrigin(candidate.provider),
  };

  proposedPlans.set(planId, plan);
  planScopeFingerprints.set(planId, computeScopeFingerprint(settings));

  return {
    type: 'PLAN_CREDENTIAL_CHECK_RESPONSE',
    success: true,
    leadId,
    plan,
  };
}

export interface ConfirmDeps {
  fetchFn?: typeof fetch;
  checkPermission?: (origin: string) => Promise<boolean>;
  settings?: SettingsV2;
  getSettings?: () => Promise<SettingsV2>;
}

/**
 * Checks runtime permission for an origin.
 */
async function defaultCheckPermission(origin: string): Promise<boolean> {
  if (typeof chrome === 'undefined' || typeof chrome.permissions?.contains !== 'function') {
    return false; // Fail closed if permissions API is unavailable
  }
  return new Promise<boolean>((resolve) => {
    try {
      chrome.permissions.contains({ origins: [origin] }, (granted) => {
        resolve(granted === true);
      });
    } catch {
      resolve(false);
    }
  });
}

/**
 * Handles CONFIRM_CREDENTIAL_CHECK.
 * Verifies plan binding, single-use consumption, authorization affirmations,
 * and origin host permissions before executing exactly one provider request.
 */
export async function handleConfirmCredentialCheck(
  req: ConfirmCredentialCheckMessage,
  sender?: chrome.runtime.MessageSender,
  deps: ConfirmDeps = {}
): Promise<ConfirmCredentialCheckResponse> {
  if (!isTrustedExtensionSender(sender)) {
    return {
      type: 'CONFIRM_CREDENTIAL_CHECK_RESPONSE',
      success: false,
      leadId: req.leadId,
      error: 'Untrusted message sender.',
    };
  }

  if (req.confirmedByUser !== true) {
    return {
      type: 'CONFIRM_CREDENTIAL_CHECK_RESPONSE',
      success: false,
      leadId: req.leadId,
      error: 'Confirmation by user required.',
    };
  }

  if (req.affirmAuthorized !== true) {
    return {
      type: 'CONFIRM_CREDENTIAL_CHECK_RESPONSE',
      success: false,
      leadId: req.leadId,
      error: 'Authorization affirmation required before sending authenticated provider request.',
    };
  }

  const plan = proposedPlans.get(req.planId);
  if (!plan || plan.leadId !== req.leadId || Date.now() > plan.expiresAt) {
    return {
      type: 'CONFIRM_CREDENTIAL_CHECK_RESPONSE',
      success: false,
      leadId: req.leadId,
      error: 'Invalid or expired plan.',
    };
  }

  // Opt-in gate: refuse execution if credential liveness is disabled in settings.
  // Decide BEFORE consuming the plan or candidate.
  const settings = deps.settings ?? (deps.getSettings !== undefined ? await deps.getSettings() : await SettingsService.getSettings());
  if (settings.credentialLivenessEnabled !== true) {
    return {
      type: 'CONFIRM_CREDENTIAL_CHECK_RESPONSE',
      success: false,
      leadId: req.leadId,
      error: 'Credential liveness checking is disabled in settings. Enable it in settings first.',
    };
  }

  // Authorization gate: resolve exact lead URL against live settings BEFORE consuming plan/candidate.
  const plannedFingerprint = planScopeFingerprints.get(req.planId);
  const scopedLead = globalLeadStore.getLead(req.leadId);
  const initialLiveScope = scopedLead
    ? resolveScopeStatus(scopedLead.url || scopedLead.origin, settings)
    : 'unknown';
  if (
    !scopedLead ||
    liveScopeRefused(initialLiveScope, plannedFingerprint, settings)
  ) {
    return {
      type: 'CONFIRM_CREDENTIAL_CHECK_RESPONSE',
      success: false,
      leadId: req.leadId,
      error:
        'Credential checks require the lead to currently match an active in-scope profile. Re-open the check after updating scope.',
    };
  }

  // Consume plan immediately (strictly one-use)
  proposedPlans.delete(req.planId);
  planScopeFingerprints.delete(req.planId);

  // Check host permission for the exact provider origin (fail closed on denial or error)
  const permissionChecker = deps.checkPermission ?? defaultCheckPermission;
  let hasPermission = false;
  try {
    hasPermission = await permissionChecker(plan.requiredOrigin);
  } catch {
    hasPermission = false;
  }
  if (!hasPermission) {
    return {
      type: 'CONFIRM_CREDENTIAL_CHECK_RESPONSE',
      success: false,
      leadId: req.leadId,
      error: `Host permission for provider "${plan.requiredOrigin}" was denied or not granted.`,
    };
  }

  // Re-verify live settings & target scope AFTER async permission prompt BEFORE consuming the secret candidate
  const latestSettings = deps.settings ?? (deps.getSettings !== undefined ? await deps.getSettings() : await SettingsService.getSettings());
  const latestLead = globalLeadStore.getLead(req.leadId);
  const latestLiveScope = latestLead
    ? resolveScopeStatus(latestLead.url || latestLead.origin, latestSettings)
    : 'unknown';
  if (
    latestSettings.credentialLivenessEnabled !== true ||
    !latestLead ||
    liveScopeRefused(latestLiveScope, plannedFingerprint, latestSettings)
  ) {
    return {
      type: 'CONFIRM_CREDENTIAL_CHECK_RESPONSE',
      success: false,
      leadId: req.leadId,
      error: 'Target scope or credential check setting changed before execution; check aborted.',
    };
  }

  // Consume candidate immediately (one attempt only)
  const candidate = globalSecretCandidateStore.consumeCandidate(req.leadId);
  if (!candidate) {
    return {
      type: 'CONFIRM_CREDENTIAL_CHECK_RESPONSE',
      success: false,
      leadId: req.leadId,
      error: 'Candidate credential expired or already consumed.',
    };
  }

  // Execute the single provider check
  const checkDeps = deps.fetchFn !== undefined ? { fetchFn: deps.fetchFn } : {};
  let rawResult: CredentialCheckResult;
  try {
    rawResult = await executeCredentialLivenessCheck(candidate, checkDeps);
  } catch {
    rawResult = {
      status: 'unknown',
      provider: candidate.provider,
      tokenFamily: candidate.tokenFamily,
      checkedAt: Date.now(),
      details: 'Provider check failed due to a network error.',
    };
  }
  const result = sanitizeCredentialCheck(rawResult) ?? rawResult;

  // Update lead in store
  latestLead.credentialCheck = result;
  // Re-add to persist sanitized update
  globalLeadStore.addLead(latestLead);

  return {
    type: 'CONFIRM_CREDENTIAL_CHECK_RESPONSE',
    success: true,
    leadId: req.leadId,
    result,
  };
}
