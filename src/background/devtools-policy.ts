import { isRestrictedUrl } from '../shared/gating';
import type { SettingsV2 } from '../shared/types';
import type { Lead } from '../leads/types';

export interface DevToolsCaptureDecisionInput {
  tabId: number;
  tabUrl: string;
  requestOrigin: string;
  settings: SettingsV2;
  isIncognito: boolean;
  tabPermissionAllowed: boolean;
  requestPermissionAllowed: boolean;
  tabScope: Lead['scopeStatus'];
  requestScope: Lead['scopeStatus'];
}

function isCanonicalWebOrigin(value: string): boolean {
  try {
    const parsed = new URL(value);
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      parsed.origin === value &&
      parsed.username.length === 0 &&
      parsed.password.length === 0;
  } catch {
    return false;
  }
}

/** Fail-closed S4 gate. Unknown scope and missing permissions are denied. */
export function isDevToolsCaptureAllowed(input: DevToolsCaptureDecisionInput): boolean {
  return Number.isInteger(input.tabId) && input.tabId >= 0 &&
    input.settings.leadsEnabled === true &&
    input.settings.monitoringMode !== 'off' &&
    input.isIncognito === false &&
    !isRestrictedUrl(input.tabUrl) &&
    isCanonicalWebOrigin(input.requestOrigin) &&
    input.tabPermissionAllowed &&
    input.requestPermissionAllowed &&
    input.tabScope === 'in-scope' &&
    input.requestScope === 'in-scope';
}
