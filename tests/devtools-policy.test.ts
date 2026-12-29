import { describe, expect, it } from 'vitest';
import { isDevToolsCaptureAllowed, type DevToolsCaptureDecisionInput } from '../src/background/devtools-policy';
import { DEFAULT_SETTINGS } from '../src/shared/constants';

function allowedInput(overrides: Partial<DevToolsCaptureDecisionInput> = {}): DevToolsCaptureDecisionInput {
  return {
    tabId: 7,
    tabUrl: 'https://app.example.test/page',
    requestOrigin: 'https://app.example.test',
    settings: { ...DEFAULT_SETTINGS, monitoringMode: 'per-site', leadsEnabled: true },
    isIncognito: false,
    tabPermissionAllowed: true,
    requestPermissionAllowed: true,
    tabScope: 'in-scope',
    requestScope: 'in-scope',
    ...overrides,
  };
}

describe('DevTools S4 capture policy', () => {
  it('allows only an enabled, permitted, regular tab with both page and request in scope', () => {
    expect(isDevToolsCaptureAllowed(allowedInput())).toBe(true);
  });

  it.each<[string, Partial<DevToolsCaptureDecisionInput>]>([
    ['monitoring off', { settings: { ...DEFAULT_SETTINGS, monitoringMode: 'off', leadsEnabled: true } }],
    ['Lead Radar disabled', { settings: { ...DEFAULT_SETTINGS, monitoringMode: 'per-site', leadsEnabled: false } }],
    ['ungranted page', { tabPermissionAllowed: false }],
    ['ungranted response origin', { requestPermissionAllowed: false }],
    ['page out of scope', { tabScope: 'out-of-scope' }],
    ['response out of scope', { requestScope: 'out-of-scope' }],
    ['unknown page scope', { tabScope: 'unknown' }],
    ['unknown response scope', { requestScope: 'unknown' }],
    ['incognito tab', { isIncognito: true }],
    ['restricted page URL', { tabUrl: 'chrome://settings' }],
    ['non-origin request URL', { requestOrigin: 'https://app.example.test/path?token=secret' }],
    ['non-web request origin', { requestOrigin: 'file://' }],
    ['invalid tab ID', { tabId: -1 }],
  ])('denies %s', (_name, overrides) => {
    expect(isDevToolsCaptureAllowed(allowedInput(overrides))).toBe(false);
  });
});
