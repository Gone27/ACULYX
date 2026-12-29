import { isRestrictedUrl } from './gating';
import type { DevToolsPolicySnapshot } from './messaging';
import { ScopeEngine } from './scope/engine';
import { validateScopeRule } from './scope/validate';

/** Validate the worker response before trusting it to authorize a local body read. */
export function validPanelPolicy(policy: DevToolsPolicySnapshot, tabId: number): boolean {
  const digest = (value: unknown): boolean => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
  if (!Number.isSafeInteger(tabId) || tabId < 0 || policy.tabId !== tabId ||
      !Number.isSafeInteger(policy.navigationGeneration) || policy.navigationGeneration < 0 ||
      !Number.isSafeInteger(policy.policyRevision) || policy.policyRevision < 0 ||
      ![policy.stamp, policy.permissionRevision, policy.settingsRevision, policy.profileRevision].every(digest) ||
      typeof policy.broadGrantActive !== 'boolean' || !Array.isArray(policy.grantedOrigins) ||
      !policy.grantedOrigins.every(origin => typeof origin === 'string') ||
      !Array.isArray(policy.scopeRules) ||
      !policy.scopeRules.every(rule => validateScopeRule(rule).valid &&
        !/[\s/?#@]/.test(rule.pattern.replace(/^https?:\/\//i, ''))) ||
      (policy.profileStatus === 'profile-not-configured' && policy.scopeRules.length !== 0)) return false;
  try {
    return new URL(policy.tabOrigin).origin === policy.tabOrigin && devToolsResourceScope(policy, policy.tabOrigin) !== null;
  } catch { return false; }
}

/** Returns the evidence scope, or null when this resource cannot be read. */
export function devToolsResourceScope(snapshot: DevToolsPolicySnapshot, url: string): 'in-scope' | 'unknown' | null {
  if (snapshot.pageCaptureAllowed !== true || snapshot.isIncognito !== false ||
      snapshot.isRestricted !== false || isRestrictedUrl(url)) return null;
  try {
    const target = new URL(url);
    if (!['https:', 'http:'].includes(target.protocol) || target.username || target.password) return null;
    if (snapshot.monitoringMode === 'per-site') {
      if (snapshot.broadGrantActive || !snapshot.grantedOrigins.some(origin =>
        origin === target.origin || origin === target.protocol + '//' + target.hostname)) return null;
    } else if (snapshot.monitoringMode !== 'all-sites' || !snapshot.broadGrantActive) return null;
    if (snapshot.profileStatus === 'profile-not-configured') {
      return snapshot.monitoringMode === 'all-sites' ? 'unknown' : null;
    }
    if (snapshot.profileStatus !== 'profile-valid') return null;
    return new ScopeEngine(snapshot.scopeRules).classify(url) === 'in-scope' ? 'in-scope' : null;
  } catch {
    return null;
  }
}
