/**
 * Unified Normal / Hunter operating mode helpers and target-scoped permission planning.
 */
import type { SettingsV2 } from './types';
import { normalizeScopeTarget } from './scope/normalize';
import { validateScopeRule } from './scope/validate';
import { patternFromOrigin } from '../background/permissions';

export type HunterPermissionTargetKind = 'scope' | 'tab' | 'broad' | 'none';

export interface HunterPermissionPlan {
  patterns: string[];
  isBroad: boolean;
  hasTarget: boolean;
  targetKind: HunterPermissionTargetKind;
  description: string;
}

/**
 * Authoritative runtime check: active Hunter features require BOTH
 * explicit `operatingMode === 'hunter'` AND `hunterConfig.enabled === true`.
 */
export function isHunterModeActive(
  settings: Pick<SettingsV2, 'operatingMode' | 'hunterConfig'> | undefined,
): boolean {
  return settings?.operatingMode === 'hunter' && settings?.hunterConfig?.enabled === true;
}

const MAX_SCOPED_PATTERNS = 16;

/**
 * Explicit opt-in plan for broad site access (`<all_urls>`). Never used as an
 * implicit fallback by `deriveHunterPermissionPlan()`.
 */
export function createExplicitBroadHunterPlan(): HunterPermissionPlan {
  return {
    patterns: ['<all_urls>'],
    isBroad: true,
    hasTarget: true,
    targetKind: 'broad',
    description:
      'Grants optional browser permission across all HTTP(S) websites (<all_urls>). Every probe still requires exact scope matching and separate per-probe confirmation.',
  };
}

/**
 * Converts active scope profile `include` rules (or current active HTTP(S) origin)
 * into minimal Chrome/Firefox optional host match patterns. Never implicitly falls
 * back to `<all_urls>`; returns `hasTarget: false` when no safe target is configured.
 */
export function deriveHunterPermissionPlan(
  settings: Pick<SettingsV2, 'activeScopeProfileId' | 'scopeProfiles'>,
  activeTabOrigin?: string | null,
): HunterPermissionPlan {
  const patterns = new Set<string>();
  const activeProfile =
    typeof settings.activeScopeProfileId === 'string' && settings.activeScopeProfileId.length > 0
      ? settings.scopeProfiles?.find((p) => p.id === settings.activeScopeProfileId)
      : undefined;

  if (activeProfile !== undefined) {
    const allRulesValid = activeProfile.rules.every((rule) => validateScopeRule(rule).valid);
    if (!allRulesValid) {
      return {
        patterns: [],
        isBroad: false,
        hasTarget: false,
        targetKind: 'none',
        description:
          'Active scope profile contains an invalid rule. Fix the rule in Scope settings before enabling Hunter mode.',
      };
    }

    for (const rule of activeProfile.rules) {
      if (rule.type !== 'include') continue;
      if (patterns.size >= MAX_SCOPED_PATTERNS) break;
      try {
        const norm = normalizeScopeTarget(rule.pattern);
        const hostToken = norm.isWildcard ? `*.${norm.hostname}` : norm.hostname;
        if (!hostToken) continue;
        if (norm.scheme === 'http' || norm.scheme === 'https') {
          patterns.add(`${norm.scheme}://${hostToken}/*`);
        } else if (norm.scheme === undefined) {
          patterns.add(`https://${hostToken}/*`);
          if (patterns.size < MAX_SCOPED_PATTERNS) {
            patterns.add(`http://${hostToken}/*`);
          }
        }
      } catch {
        // Ignore malformed rule patterns fail-closed
      }
    }

    if (patterns.size > 0) {
      const list = Array.from(patterns).slice(0, MAX_SCOPED_PATTERNS);
      return {
        patterns: list,
        isBroad: false,
        hasTarget: true,
        targetKind: 'scope',
        description: `Requests site access only for your active scope profile targets (${list.slice(0, 4).join(', ')}${list.length > 4 ? ', …' : ''}).`,
      };
    }

    return {
      patterns: [],
      isBroad: false,
      hasTarget: false,
      targetKind: 'none',
      description:
        'Your active scope profile has no included target sites. Add an Include rule in Scope settings before enabling Hunter mode.',
    };
  }

  if (typeof activeTabOrigin === 'string' && /^https?:\/\//i.test(activeTabOrigin)) {
    const pat = patternFromOrigin(activeTabOrigin);
    if (pat.length > 0) {
      return {
        patterns: [pat],
        isBroad: false,
        hasTarget: true,
        targetKind: 'tab',
        description: `No active scope profile is selected; requests access only for the current site (${pat}). Declare targets in a scope profile before running active probes.`,
      };
    }
  }

  return {
    patterns: [],
    isBroad: false,
    hasTarget: false,
    targetKind: 'none',
    description:
      'Choose a scope profile with a valid included site in Scope settings before enabling Hunter mode.',
  };
}
