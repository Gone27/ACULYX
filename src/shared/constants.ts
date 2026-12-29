import type { Grade, SettingsV2, Severity } from './types';

// ─── Versioning ───────────────────────────────────────────────────────────────

export const REVIEW_DATA_KEY = 'aculyx_review_dispositions_v1';

/** Bump when either score model changes so persisted history remains comparable. */
export const SCORE_VERSION = '1.8.0';

// ─── Restricted schemes ───────────────────────────────────────────────────────

/** URL schemes the extension cannot inspect. Show explicit "restricted" state. */
export const RESTRICTED_SCHEMES: readonly string[] = [
  'chrome://',
  'chrome-extension://',
  'devtools://',
  'about:',
  'data:',
  'blob:',
];

// ─── Badge ────────────────────────────────────────────────────────────────────

export const BADGE_COLORS: Record<Grade | '?', string> = {
  A: '#27ae60',
  B: '#2980b9',
  C: '#f39c12',
  D: '#e67e22',
  F: '#c0392b',
  '?': '#7f8c8d',
};

// ─── Severity ─────────────────────────────────────────────────────────────────

export const SEVERITY_ORDER: Severity[] = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
  'pass',
];

// ─── Grade thresholds (inclusive lower bound) ─────────────────────────────────

export const GRADE_THRESHOLDS: Array<{ min: number; grade: Grade }> = [
  { min: 90, grade: 'A' },
  { min: 70, grade: 'B' },
  { min: 50, grade: 'C' },
  { min: 30, grade: 'D' },
  { min: 0,  grade: 'F' },
];

// ─── Evidence safety ─────────────────────────────────────────────────────────

/** Maximum characters in any evidence string before truncation. */
export const MAX_EVIDENCE_LENGTH = 500;

// ─── HSTS ─────────────────────────────────────────────────────────────────────

/** Minimum recommended HSTS max-age in seconds (1 year). */
export const HSTS_MIN_MAX_AGE = 31_536_000;

// ─── Storage keys ─────────────────────────────────────────────────────────────

export const STORAGE_KEYS = {
  SETTINGS: 'settings',
  TAB_PREFIX: 'tab:',
  HISTORY_PREFIX: 'hist:',
  AUTH_DIFF_PREFIX: 'authdiff:',
  AUTH_BASELINE_PREFIX: 'authbase:',
  GRAPH_PREFIX: 'graph:',
  ONBOARDING_DISMISSED: 'onboarding_dismissed',
  HISTORY_INDEX: 'hist_index',
} as const;

// ─── Port / messaging ─────────────────────────────────────────────────────────

/** Runtime port name for popup ↔ service worker connection. */
export const POPUP_PORT_NAME = 'popup';

/**
 * Runtime port name for side panel ↔ service worker connection.
 * Channel is registered now; the panel UI ships in Phase 3.
 */
export const SIDEPANEL_PORT_NAME = 'sidepanel';

// ─── Periodic maintenance alarm ───────────────────────────────────────────────

export const MAINTENANCE_ALARM = 'maintenance';
export const MAINTENANCE_PERIOD_MINUTES = 30.0;

// ─── Default settings ─────────────────────────────────────────────────────────

export const DEFAULT_SETTINGS: SettingsV2 = {
  schemaVersion: 2,
  monitoringMode: 'per-site',
  severityFilter: ['critical', 'high', 'medium', 'low', 'info'],
  retainHistoryDays: 7,
  maxHistoryPerOrigin: 10,
  sensitiveCookieNames: [],
  ignoredCookieNames: [],
  evaluationMode: false,
  scopeProfiles: [],
  activeScopeProfileId: null,
  theme: 'system',
  density: 'comfortable',
  reducedMotion: 'system',
  leadsEnabled: true,
  mediaDetectionEnabled: true,
  mlShadowEnabled: false,
  deepModeEnabled: false,
  operatingMode: 'normal',
  hunterConfig: {
    enabled: false,
    maxRequestsPerSecond: 1,
  },
  credentialLivenessEnabled: false,
};
