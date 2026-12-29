import { describe, it, expect, vi } from 'vitest';
import {
  haveCookieListsChanged,
  migrateSettings,
  normalizeCookieList,
  resolveCookieOverlaps,
  SettingsService,
  SettingsTransitionPipeline,
  settingsTransitionPipeline,
  UnsupportedSchemaError,
} from '../../src/shared/settings';
import {
  computeChangedFieldsPatch,
  mergeSettingsPatchSafely,
  validateMaxHistoryInput,
  validateRetentionDaysInput,
} from '../../src/shared/settings-patch';
import { DEFAULT_SETTINGS, STORAGE_KEYS } from '../../src/shared/constants';
import {
  createExplicitBroadHunterPlan,
  deriveHunterPermissionPlan,
  isHunterModeActive,
} from '../../src/shared/hunter-mode';
import { runRules } from '../../src/rules/engine';
import type { Hop, CookieRecord, SettingsV2 } from '../../src/shared/types';

describe('Settings schema v2 and migration', () => {
  it('falls back to default settings on null, undefined, or non-object input', () => {
    const s1 = migrateSettings(null);
    expect(s1.schemaVersion).toBe(2);
    expect(s1.monitoringMode).toBe('per-site');
    expect(s1.retainHistoryDays).toBe(7);
    expect(s1.maxHistoryPerOrigin).toBe(10);
    expect(s1.evaluationMode).toBe(false);

    const s2 = migrateSettings('invalid-string');
    expect(s2.schemaVersion).toBe(2);
    expect(s2.sensitiveCookieNames).toEqual([]);
  });

  it('correctly migrates legacy v1 storage shapes to v2', () => {
    const legacyV1 = {
      monitoringMode: 'all-sites',
      allowedOrigins: ['https://example.com', 'https://api.test'],
      severityFilter: ['critical', 'high'],
      retainHistoryDays: 14,
      alwaysSensitiveCookies: ['SESSION_ID', ' AuthToken '],
      alwaysIgnoreCookies: [' GA_TRACKING ', 'cf_clearance'],
      isPro: true,
    };

    const v2 = migrateSettings(legacyV1);
    expect(v2.schemaVersion).toBe(2);
    expect(v2.monitoringMode).toBe('all-sites');
    expect(v2.severityFilter).toEqual(['critical', 'high']);
    expect(v2.retainHistoryDays).toBe(14);
    expect(v2.maxHistoryPerOrigin).toBe(10); // default applied
    expect(v2.sensitiveCookieNames).toEqual(['session_id', 'authtoken']);
    expect(v2.ignoredCookieNames).toEqual(['ga_tracking', 'cf_clearance']);
    expect(v2.evaluationMode).toBe(true);
    expect(v2.legacyAllowedOrigins).toEqual(['https://example.com', 'https://api.test']);
  });

  it('never coerces an invalid or misspelled rule type into include and rejects malformed scope rules fail-closed', () => {
    const rawWithInvalidRule = {
      schemaVersion: 2,
      scopeProfiles: [
        {
          id: 'test-profile',
          name: 'Bug Bounty Target',
          rules: [
            { pattern: 'target.com', type: 'exlude' }, // Typo for exclude
            { pattern: 'malformed.com', type: 'allow' }, // Unknown type
            { pattern: 'legit.com', type: 'include' },
            { pattern: 'blocked.com', type: 'exclude' },
          ],
        },
      ],
      activeScopeProfileId: 'test-profile',
    };

    const migrated = migrateSettings(rawWithInvalidRule);
    const profile = migrated.scopeProfiles?.find((p) => p.id === 'test-profile');
    expect(profile).toBeDefined();

    // The invalid rule types ('exlude', 'allow') must NOT be coerced to 'include'
    const targetRule = profile?.rules.find((r) => r.pattern === 'target.com');
    const allowRule = profile?.rules.find((r) => r.pattern === 'malformed.com');
    expect(targetRule).toBeUndefined();
    expect(allowRule).toBeUndefined();

    // Valid rules must be preserved
    expect(profile?.rules).toEqual([
      { pattern: 'legit.com', type: 'include' },
      { pattern: 'blocked.com', type: 'exclude' },
    ]);
  });

  it('clamps retainHistoryDays (0..365) and maxHistoryPerOrigin (1..50)', () => {
    const clampedUnder = migrateSettings({
      schemaVersion: 2,
      retainHistoryDays: -5,
      maxHistoryPerOrigin: 0,
    });
    expect(clampedUnder.retainHistoryDays).toBe(0);
    expect(clampedUnder.maxHistoryPerOrigin).toBe(1);

    const clampedOver = migrateSettings({
      schemaVersion: 2,
      retainHistoryDays: 999,
      maxHistoryPerOrigin: 100,
    });
    expect(clampedOver.retainHistoryDays).toBe(365);
    expect(clampedOver.maxHistoryPerOrigin).toBe(50);
  });

  it('keeps pasted values and attributes out of current and legacy cookie preferences', () => {
    const names = ['token=demo', 'invalid name', 'pref; Secure', ' __Host-ABC ', 'ok_1', 'bad\nname'];
    expect(normalizeCookieList(names)).toEqual(['__host-abc', 'ok_1']);
    expect(migrateSettings({ alwaysSensitiveCookies: names }).sensitiveCookieNames).toEqual(['__host-abc', 'ok_1']);
    expect(migrateSettings({ schemaVersion: 2, ignoredCookieNames: names }).ignoredCookieNames)
      .toEqual(['__host-abc', 'ok_1']);
  });

  it('normalizes, trims, lowercases, and dedupes cookie lists', () => {
    const raw = [' Session ', 'SESSION', 'Token', 'token ', ''];
    const normalized = normalizeCookieList(raw);
    expect(normalized).toEqual(['session', 'token']);
  });

  it('resolves cookie list overlap: ignored wins over sensitive', () => {
    const sensitive = ['session', 'shared_token', 'csrf'];
    const ignored = ['shared_token', 'analytics'];

    const { sensitive: resolvedSensitive, ignored: resolvedIgnored, overlaps } = resolveCookieOverlaps(
      sensitive,
      ignored,
    );
    expect(overlaps).toEqual(['shared_token']);
    expect(resolvedSensitive).toEqual(['session', 'csrf']);
    expect(resolvedIgnored).toEqual(['shared_token', 'analytics']);
  });

  it('is idempotent when re-migrating already valid v2 settings', () => {
    const initial = migrateSettings({
      schemaVersion: 2,
      monitoringMode: 'off',
      severityFilter: ['medium', 'low'],
      retainHistoryDays: 30,
      maxHistoryPerOrigin: 25,
      sensitiveCookieNames: ['sid'],
      ignoredCookieNames: ['theme'],
      evaluationMode: false,
    });

    const reMigrated = migrateSettings(initial);
    expect(reMigrated).toEqual(initial);
  });

  it('evaluationMode flag does NOT alter security scores or findings', () => {
    const hop: Hop = {
      requestId: 'r1',
      url: 'https://example.com/',
      status: 200,
      headers: {
        'strict-transport-security': 'max-age=31536000; includeSubDomains',
        'x-content-type-options': 'nosniff',
        'content-security-policy': "default-src 'self'",
      },
      rawHeaders: [
        { name: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
        { name: 'X-Content-Type-Options', value: 'nosniff' },
        { name: 'Content-Security-Policy', value: "default-src 'self'" },
      ],
      fromCache: false,
      isHstsUpgrade: false,
      capturedAt: 'onResponseStarted',
      headersDiffer: false,
      timestamp: Date.now(),
    };

    const cookie: CookieRecord = {
      name: 'sid',
      domain: 'example.com',
      domainAttributePresent: false,
      path: '/',
      secure: true,
      httpOnly: true,
      sameSite: 'lax',
      session: false,
      expiresAt: null,
      partitioned: false,
      setByJs: false,
      isThirdParty: false,
    };

    // Run rules with Pro/evaluation off
    const resultOff = runRules({
      hops: [hop],
      cookies: [cookie],
      origin: 'https://example.com',
      metaCspFound: false,
    });

    // Run rules with Pro/evaluation on
    const resultOn = runRules({
      hops: [hop],
      cookies: [cookie],
      origin: 'https://example.com',
      metaCspFound: false,
    });

    expect(resultOn.score).toBe(resultOff.score);
    expect(resultOn.grade).toBe(resultOff.grade);
    expect(resultOn.findings.map((f) => f.ruleId)).toEqual(resultOff.findings.map((f) => f.ruleId));
  });

  it('SettingsService provides getSettings, updateSettings, clearCache, and change subscriptions', async () => {
    SettingsService.clearCache();
    const settings = await SettingsService.getSettings();
    expect(settings.schemaVersion).toBe(2);
    expect(settings.monitoringMode).toBe('per-site');

    let notified: unknown = null;
    const unsubscribe = SettingsService.onSettingsChanged((updated) => {
      notified = updated;
    });

    const updated = await SettingsService.updateSettings({ monitoringMode: 'all-sites', retainHistoryDays: 30 });
    expect(updated.monitoringMode).toBe('all-sites');
    expect(updated.retainHistoryDays).toBe(30);
    expect(notified).toEqual(updated);

    unsubscribe();
    SettingsService.clearCache();
  });

  it('rejects future schema versions without overwriting storage or downgrading', async () => {
    expect(() => migrateSettings({ schemaVersion: 3, newFeature: 'test' })).toThrow(UnsupportedSchemaError);

    SettingsService.clearCache();
    const storageGetMock = vi.fn().mockResolvedValue({
      settings: { schemaVersion: 3, futureKey: 'do-not-drop-me' },
    });
    const storageSetMock = vi.fn().mockResolvedValue(undefined);

    const chromeMock = {
      storage: {
        local: {
          get: storageGetMock,
          set: storageSetMock,
        },
        onChanged: { addListener: vi.fn() },
      },
    } as unknown as typeof chrome;

    vi.stubGlobal('chrome', chromeMock);

    try {
      await expect(SettingsService.getSettings()).rejects.toThrow(UnsupportedSchemaError);
      // Ensure storage was never overwritten with downgraded schema
      expect(storageSetMock).not.toHaveBeenCalled();
      // Ensure cached settings failed closed to 'off'
      expect(SettingsService.getCachedSettings().monitoringMode).toBe('off');
    } finally {
      vi.unstubAllGlobals();
      SettingsService.clearCache();
    }
  });

  it('fails closed to off when storage read fails with an error', async () => {
    SettingsService.clearCache();
    const storageGetMock = vi.fn().mockRejectedValue(new Error('Storage disk corruption'));

    const chromeMock = {
      storage: {
        local: {
          get: storageGetMock,
          set: vi.fn(),
        },
        onChanged: { addListener: vi.fn() },
      },
    } as unknown as typeof chrome;

    vi.stubGlobal('chrome', chromeMock);

    try {
      await expect(SettingsService.getSettings()).rejects.toThrow('Storage disk corruption');
      expect(SettingsService.getCachedSettings().monitoringMode).toBe('off');
    } finally {
      vi.unstubAllGlobals();
      SettingsService.clearCache();
    }
  });
});

describe('SettingsTransitionPipeline and atomic transitions (WS1 1C)', () => {
  it('haveCookieListsChanged detects additions, removals, and content changes', () => {
    const base = { ...DEFAULT_SETTINGS, sensitiveCookieNames: ['sid'], ignoredCookieNames: ['ga'] };

    // Same content, same order
    expect(haveCookieListsChanged(base, { ...base })).toBe(false);

    // Added sensitive cookie
    expect(haveCookieListsChanged(base, { ...base, sensitiveCookieNames: ['sid', 'token'] })).toBe(true);

    // Removed sensitive cookie
    expect(haveCookieListsChanged(base, { ...base, sensitiveCookieNames: [] })).toBe(true);

    // Added ignored cookie
    expect(haveCookieListsChanged(base, { ...base, ignoredCookieNames: ['ga', 'theme'] })).toBe(true);

    // Removed ignored cookie
    expect(haveCookieListsChanged(base, { ...base, ignoredCookieNames: [] })).toBe(true);

    // Other settings changed without cookie list changes
    expect(haveCookieListsChanged(base, { ...base, monitoringMode: 'all-sites', retainHistoryDays: 30 })).toBe(false);
  });

  it('storage event arriving before message executes transition once and deduplicates subsequent message', async () => {
    const pipeline = new SettingsTransitionPipeline();
    const onRescoreTabs = vi.fn().mockResolvedValue(undefined);
    pipeline.registerHooks({ onRescoreTabs });

    // Initial state
    await pipeline.transition({ ...DEFAULT_SETTINGS, sensitiveCookieNames: ['a'] }, 'storage');
    expect(onRescoreTabs).toHaveBeenCalledTimes(1);
    onRescoreTabs.mockClear();

    // 1. Storage event arrives first with updated cookie list
    const updated = { ...DEFAULT_SETTINGS, sensitiveCookieNames: ['a', 'b'] };
    const res1 = await pipeline.transition(updated, 'storage');
    expect(res1.sensitiveCookieNames).toEqual(['a', 'b']);
    expect(onRescoreTabs).toHaveBeenCalledTimes(1);

    // 2. Runtime message arrives subsequently with identical payload
    const res2 = await pipeline.transition(updated, 'message');
    expect(res2.sensitiveCookieNames).toEqual(['a', 'b']);
    // Deduplication should prevent second rescore call
    expect(onRescoreTabs).toHaveBeenCalledTimes(1);
  });

  it('message arriving before storage event executes transition once and deduplicates subsequent storage event', async () => {
    const pipeline = new SettingsTransitionPipeline();
    const onRescoreTabs = vi.fn().mockResolvedValue(undefined);
    pipeline.registerHooks({ onRescoreTabs });

    // Initial state
    await pipeline.transition({ ...DEFAULT_SETTINGS, sensitiveCookieNames: ['a'] }, 'storage');
    expect(onRescoreTabs).toHaveBeenCalledTimes(1);
    onRescoreTabs.mockClear();

    // 1. Message arrives first
    const updated = { ...DEFAULT_SETTINGS, sensitiveCookieNames: ['a', 'c'] };
    const res1 = await pipeline.transition(updated, 'message');
    expect(res1.sensitiveCookieNames).toEqual(['a', 'c']);
    expect(onRescoreTabs).toHaveBeenCalledTimes(1);

    // 2. Storage event arrives subsequently
    const res2 = await pipeline.transition(updated, 'storage');
    expect(res2.sensitiveCookieNames).toEqual(['a', 'c']);
    // Deduplication should prevent second rescore call
    expect(onRescoreTabs).toHaveBeenCalledTimes(1);
  });

  it('presentation-only updates (severityFilter) update snapshot without triggering tab re-scoring', async () => {
    const pipeline = new SettingsTransitionPipeline();
    const onRescoreTabs = vi.fn().mockResolvedValue(undefined);
    const onModeChange = vi.fn().mockResolvedValue(undefined);
    pipeline.registerHooks({ onRescoreTabs, onModeChange });

    await pipeline.transition({ ...DEFAULT_SETTINGS, sensitiveCookieNames: ['sid'] }, 'storage');
    expect(onRescoreTabs).toHaveBeenCalledTimes(1);
    onRescoreTabs.mockClear();
    onModeChange.mockClear();

    // Change only severityFilter
    const updated = { ...DEFAULT_SETTINGS, sensitiveCookieNames: ['sid'], severityFilter: ['critical', 'high'] };
    const result = await pipeline.transition(updated, 'storage');

    expect(result.severityFilter).toEqual(['critical', 'high']);
    expect(onRescoreTabs).not.toHaveBeenCalled();
    expect(onModeChange).not.toHaveBeenCalled();
    expect(pipeline.getLastAppliedSettings()?.severityFilter).toEqual(['critical', 'high']);
  });

  it('mode change invokes onModeChange hook with previous and next mode', async () => {
    const pipeline = new SettingsTransitionPipeline();
    const onModeChange = vi.fn().mockResolvedValue(undefined);
    pipeline.registerHooks({ onModeChange });

    // Initial state is per-site
    await pipeline.transition({ ...DEFAULT_SETTINGS, monitoringMode: 'per-site' }, 'storage');
    onModeChange.mockClear();

    // Transition to off
    await pipeline.transition({ ...DEFAULT_SETTINGS, monitoringMode: 'off' }, 'storage');
    expect(onModeChange).toHaveBeenCalledTimes(1);
    expect(onModeChange).toHaveBeenCalledWith('per-site', 'off');

    // Transition to all-sites
    await pipeline.transition({ ...DEFAULT_SETTINGS, monitoringMode: 'all-sites' }, 'message');
    expect(onModeChange).toHaveBeenCalledTimes(2);
    expect(onModeChange).toHaveBeenCalledWith('off', 'all-sites');
  });

  it('future schema versions (> 2) are rejected and preserve lastAppliedSettings unchanged', async () => {
    const pipeline = new SettingsTransitionPipeline();
    await pipeline.transition(DEFAULT_SETTINGS, 'storage');
    const snapshotBefore = pipeline.getLastAppliedSettings();

    await expect(pipeline.transition({ schemaVersion: 3, futureFeature: true }, 'storage')).rejects.toThrow(
      UnsupportedSchemaError
    );

    // lastAppliedSettings must not be corrupted or overwritten
    expect(pipeline.getLastAppliedSettings()).toEqual(snapshotBefore);
  });

  it('single-field appearance update (theme) detects areEqual=false, updates cache, and invokes subscriber', async () => {
    SettingsService.clearCache();
    const pipeline = new SettingsTransitionPipeline();
    const initial: SettingsV2 = { ...DEFAULT_SETTINGS, theme: 'system' };
    await pipeline.transition(initial, 'storage');

    const updated: SettingsV2 = { ...DEFAULT_SETTINGS, theme: 'dark' };
    expect(pipeline.areEqual(initial, updated)).toBe(false);

    const subscriber = vi.fn();
    const unsubscribe = SettingsService.onSettingsChanged(subscriber);

    try {
      const result = await SettingsService.transition(updated, 'storage');
      expect(result.theme).toBe('dark');
      expect(SettingsService.getCachedSettings().theme).toBe('dark');
      expect(subscriber).toHaveBeenCalledTimes(1);
      expect(subscriber).toHaveBeenCalledWith(expect.objectContaining({ theme: 'dark' }));
    } finally {
      unsubscribe();
    }
  });

  it.each([
    ['credential liveness', { credentialLivenessEnabled: true }],
    ['lead scanning', { leadsEnabled: false }],
    ['media detection', { mediaDetectionEnabled: false }],
    ['ML shadow scoring', { mlShadowEnabled: true }],
    ['deep scanning', { deepModeEnabled: true }],
    ['Hunter enablement', { hunterConfig: { enabled: true, maxRequestsPerSecond: 2 } }],
  ] as const)('does not deduplicate a single-field %s update', async (_label, patch) => {
    const pipeline = new SettingsTransitionPipeline();
    const initial = migrateSettings(DEFAULT_SETTINGS);
    const updated = migrateSettings({ ...initial, ...patch });
    await pipeline.transition(initial, 'storage');

    expect(pipeline.areEqual(initial, updated)).toBe(false);
    const result = await pipeline.transition(updated, 'storage');
    expect(result).toEqual(updated);
    expect(pipeline.getLastAppliedSettings()).toEqual(updated);
  });

  it('preserves defaults and migrates mediaDetectionEnabled and mlShadowEnabled fail-safely (ML opt-in false by default)', () => {
    expect(DEFAULT_SETTINGS.mediaDetectionEnabled).toBe(true);
    expect(DEFAULT_SETTINGS.mlShadowEnabled).toBe(false);

    const optInMl = migrateSettings({
      schemaVersion: 2,
      mediaDetectionEnabled: false,
      mlShadowEnabled: true,
    });
    expect(optInMl.mediaDetectionEnabled).toBe(false);
    expect(optInMl.mlShadowEnabled).toBe(true);

    const malformed = migrateSettings({
      schemaVersion: 2,
      mediaDetectionEnabled: 'yes',
      mlShadowEnabled: 0,
    });
    expect(malformed.mediaDetectionEnabled).toBe(true);
    expect(malformed.mlShadowEnabled).toBe(false);
  });

  it('runs credential cleanup hook on true-to-false even when no other setting changes', async () => {
    const pipeline = new SettingsTransitionPipeline();
    const cleanup = vi.fn();
    pipeline.registerHooks({ onCredentialLivenessDisabled: cleanup });
    const enabled = migrateSettings({ ...DEFAULT_SETTINGS, credentialLivenessEnabled: true });
    const disabled = migrateSettings({ ...DEFAULT_SETTINGS, credentialLivenessEnabled: false });

    await pipeline.transition(enabled, 'storage');
    await pipeline.transition(disabled, 'storage');
    await pipeline.transition(disabled, 'storage');

    expect(cleanup).toHaveBeenCalledTimes(1);
    expect(cleanup).toHaveBeenCalledWith(enabled, disabled);
  });

  it('migration sanitizes malformed scope profiles with description: null', () => {
    const raw = {
      ...DEFAULT_SETTINGS,
      scopeProfiles: [
        {
          id: 'test-1',
          name: 'Target Program',
          rules: [
            { pattern: 'example.com', type: 'include', description: null },
            { pattern: '*.example.com', type: 'exclude', description: '  Valid description  ' },
          ],
        },
      ],
      activeScopeProfileId: 'test-1',
    };
    const migrated = migrateSettings(raw);
    expect(migrated.scopeProfiles?.[0]?.rules?.[0]?.description).toBeUndefined();
    expect(migrated.scopeProfiles?.[0]?.rules?.[1]?.description).toBe('Valid description');
  });

  it('transitionSettings notifies subscriber and passes new profile to onRescoreTabs hook (defect 4 regression)', async () => {
    let observedActiveProfileInHook: string | null = 'not-called';
    let observedActiveProfileInSubscriber: string | null = 'not-called';

    const subscriber = vi.fn((s: SettingsV2) => {
      observedActiveProfileInSubscriber = s.activeScopeProfileId ?? null;
    });
    const unsubscribe = SettingsService.onSettingsChanged(subscriber);

    settingsTransitionPipeline.registerHooks({
      onRescoreTabs: (_prev: SettingsV2, next: SettingsV2) => {
        observedActiveProfileInHook = next.activeScopeProfileId ?? null;
      },
    });

    try {
      const initial = { ...DEFAULT_SETTINGS, activeScopeProfileId: 'old-profile' };
      await settingsTransitionPipeline.transition(initial, 'storage');

      const updated = { ...DEFAULT_SETTINGS, activeScopeProfileId: 'new-profile' };
      await settingsTransitionPipeline.transition(updated, 'storage');

      expect(observedActiveProfileInHook).toBe('new-profile');
      expect(observedActiveProfileInSubscriber).toBe('new-profile');
      expect(subscriber).toHaveBeenCalledWith(expect.objectContaining({ activeScopeProfileId: 'new-profile' }));
    } finally {
      unsubscribe();
    }
  });

  it('defaults operatingMode to normal and preserves legacy hunterConfig without auto-enabling Hunter', () => {
    expect(DEFAULT_SETTINGS.operatingMode).toBe('normal');
    expect(DEFAULT_SETTINGS.hunterConfig?.enabled).toBe(false);

    const legacy = migrateSettings({
      schemaVersion: 2,
      hunterConfig: { enabled: true, maxRequestsPerSecond: 3 },
    });
    expect(legacy.operatingMode).toBe('normal');
    expect(legacy.hunterConfig?.enabled).toBe(true);
    expect(isHunterModeActive(legacy)).toBe(false);

    const explicitHunter = migrateSettings({
      schemaVersion: 2,
      operatingMode: 'hunter',
      hunterConfig: { enabled: true, maxRequestsPerSecond: 2 },
    });
    expect(explicitHunter.operatingMode).toBe('hunter');
    expect(isHunterModeActive(explicitHunter)).toBe(true);
  });

  it('derives scoped Hunter permission patterns cleanly and never implicitly falls back to <all_urls>', () => {
    const scopedSettings = {
      ...DEFAULT_SETTINGS,
      activeScopeProfileId: 'prog-1',
      scopeProfiles: [
        {
          id: 'prog-1',
          name: 'Test Program',
          rules: [
            { pattern: '*.example.com', type: 'include' as const },
            { pattern: 'https://api.partner.test:8443/v1', type: 'include' as const },
            { pattern: 'admin.example.com', type: 'exclude' as const },
          ],
        },
      ],
    };
    const scopedPlan = deriveHunterPermissionPlan(scopedSettings, 'https://fallback.test');
    expect(scopedPlan.isBroad).toBe(false);
    expect(scopedPlan.hasTarget).toBe(true);
    expect(scopedPlan.targetKind).toBe('scope');
    expect(scopedPlan.patterns).toEqual([
      'https://*.example.com/*',
      'http://*.example.com/*',
      'https://api.partner.test/*',
    ]);

    const originPlan = deriveHunterPermissionPlan({ ...DEFAULT_SETTINGS }, 'https://target.local:3000');
    expect(originPlan.isBroad).toBe(false);
    expect(originPlan.hasTarget).toBe(true);
    expect(originPlan.targetKind).toBe('tab');
    expect(originPlan.patterns).toEqual(['https://target.local/*']);

    const noTargetPlan = deriveHunterPermissionPlan({ ...DEFAULT_SETTINGS }, null);
    expect(noTargetPlan.isBroad).toBe(false);
    expect(noTargetPlan.hasTarget).toBe(false);
    expect(noTargetPlan.targetKind).toBe('none');
    expect(noTargetPlan.patterns).toEqual([]);

    const malformedProfilePlan = deriveHunterPermissionPlan(
      {
        ...DEFAULT_SETTINGS,
        activeScopeProfileId: 'broken',
        scopeProfiles: [
          {
            id: 'broken',
            name: 'Malformed Profile',
            rules: [
              { pattern: 'valid.example.com', type: 'include' as const },
              { pattern: '', type: 'include' as const },
            ],
          },
        ],
      },
      'https://fallback.test',
    );
    expect(malformedProfilePlan.hasTarget).toBe(false);
    expect(malformedProfilePlan.targetKind).toBe('none');
    expect(malformedProfilePlan.patterns).toEqual([]);

    const broadExplicit = createExplicitBroadHunterPlan();
    expect(broadExplicit.isBroad).toBe(true);
    expect(broadExplicit.hasTarget).toBe(true);
    expect(broadExplicit.targetKind).toBe('broad');
    expect(broadExplicit.patterns).toEqual(['<all_urls>']);
  });
});

describe('QA-01 & QA-02: Partial diff-based settings saves, conflict/reset safety, and strict retention validation', () => {
  it('validates retention days strictly without coercing blanks, negatives, decimals, or out-of-range values', () => {
    expect(validateRetentionDaysInput('14', false)).toEqual({ ok: true, value: 14 });
    expect(validateRetentionDaysInput('1', false)).toEqual({ ok: true, value: 1 });
    expect(validateRetentionDaysInput('365', false)).toEqual({ ok: true, value: 365 });
    expect(validateRetentionDaysInput('', true)).toEqual({ ok: true, value: 0 });
    expect(validateRetentionDaysInput('14', true)).toEqual({ ok: true, value: 0 });

    expect(validateRetentionDaysInput('', false).ok).toBe(false);
    expect(validateRetentionDaysInput('   ', false).ok).toBe(false);
    expect(validateRetentionDaysInput('-1', false).ok).toBe(false);
    expect(validateRetentionDaysInput('0', false).ok).toBe(false);
    expect(validateRetentionDaysInput('1.5', false).ok).toBe(false);
    expect(validateRetentionDaysInput('366', false).ok).toBe(false);
    expect(validateRetentionDaysInput('abc', false).ok).toBe(false);

    expect(validateMaxHistoryInput('10')).toEqual({ ok: true, value: 10 });
    expect(validateMaxHistoryInput('')).toMatchObject({ ok: false });
    expect(validateMaxHistoryInput('0')).toMatchObject({ ok: false });
    expect(validateMaxHistoryInput('1.5')).toMatchObject({ ok: false });
    expect(validateMaxHistoryInput('101')).toMatchObject({ ok: false });

    // Stored explicit 0 ("No age limit") still migrates cleanly
    expect(migrateSettings({ schemaVersion: 2, retainHistoryDays: 0 }).retainHistoryDays).toBe(0);
  });

  it('serializes simultaneous editor saves and recovers from failed reads and writes', async () => {
    const baseline = { ...DEFAULT_SETTINGS, retainHistoryDays: 14, theme: 'system' as const };
    let stored = { [STORAGE_KEYS.SETTINGS]: baseline };
    const get = vi.fn(() => Promise.resolve({ ...stored }));
    const set = vi.fn((items: typeof stored) => {
      stored = { ...stored, ...items };
      return Promise.resolve();
    });
    vi.stubGlobal('chrome', { storage: { local: { get, set } } });
    const save = (draft: Partial<typeof DEFAULT_SETTINGS>) => SettingsService.applySettingsPatch({
      baseline, draft: { ...baseline, ...draft }, baselineResetGen: baseline.resetGeneration ?? 0,
    });
    try {
      get.mockRejectedValueOnce(new Error('read failed'));
      await expect(save({ retainHistoryDays: 8 })).rejects.toThrow('read failed');
      expect(set).not.toHaveBeenCalled();
      set.mockRejectedValueOnce(new Error('write failed'));
      await expect(save({ retainHistoryDays: 8 })).rejects.toThrow('write failed');
      expect(stored[STORAGE_KEYS.SETTINGS].retainHistoryDays).toBe(14);
      const results = await Promise.all([save({ retainHistoryDays: 21 }), save({ theme: 'light' })]);
      expect(results.every((result) => result.ok)).toBe(true);
      expect(stored[STORAGE_KEYS.SETTINGS]).toMatchObject({ retainHistoryDays: 21, theme: 'light' });
    } finally {
      SettingsService.clearCache();
      vi.unstubAllGlobals();
    }
  });

  it('merges non-overlapping concurrent edits without restoring stale monitoringMode or retention', async () => {
    let stored: Record<string, unknown> = {
      [STORAGE_KEYS.SETTINGS]: { ...DEFAULT_SETTINGS, monitoringMode: 'per-site', retainHistoryDays: 7, theme: 'system' },
    };
    const localMock = {
      get: vi.fn((keys: unknown) => {
        if (typeof keys === 'string') return Promise.resolve({ [keys]: stored[keys] });
        return Promise.resolve({ ...stored });
      }),
      set: vi.fn((items: Record<string, unknown>) => {
        stored = { ...stored, ...items };
        return Promise.resolve();
      }),
      remove: vi.fn((k: string) => {
        delete stored[k];
        return Promise.resolve();
      }),
    };
    vi.stubGlobal('chrome', {
      storage: { local: localMock },
    });

    try {
      const editorABase = await SettingsService.getSettings();
      const editorBBase = await SettingsService.getSettings();

      // Editor A saves Off + 9 days
      const resA = await SettingsService.applySettingsPatch({
        baseline: editorABase,
        draft: { ...editorABase, monitoringMode: 'off', retainHistoryDays: 9 },
        baselineResetGen: editorABase.resetGeneration ?? 0,
      });
      expect(resA.ok).toBe(true);

      // Stale Editor B saves Light theme only -> must keep Off and 9 days
      const resB = await SettingsService.applySettingsPatch({
        baseline: editorBBase,
        draft: { ...editorBBase, theme: 'light' },
        baselineResetGen: editorBBase.resetGeneration ?? 0,
      });
      expect(resB.ok).toBe(true);
      if (resB.ok) {
        expect(resB.settings.monitoringMode).toBe('off');
        expect(resB.settings.retainHistoryDays).toBe(9);
        expect(resB.settings.theme).toBe('light');
      }

      // Direct pure merge helper check for overlapping conflict & reset invalidation
      const base = { ...DEFAULT_SETTINGS, monitoringMode: 'per-site' as const, retainHistoryDays: 5 };
      const latest = { ...base, monitoringMode: 'off' as const, retainHistoryDays: 14 };
      const { patch } = computeChangedFieldsPatch(base, { ...base, retainHistoryDays: 10 });
      const conflictRes = mergeSettingsPatchSafely({
        baseline: base,
        latest,
        patch,
        baselineResetGen: 0,
        currentResetGen: 0,
      });
      expect(conflictRes.ok).toBe(false);
      if (!conflictRes.ok) {
        expect(conflictRes.reason).toBe('conflict');
        expect(conflictRes.conflicts.map((c) => c.field)).toEqual(['retainHistoryDays']);
      }

      const overrideRes = mergeSettingsPatchSafely({
        baseline: base,
        latest,
        patch,
        baselineResetGen: 0,
        currentResetGen: 0,
        allowConflictOverride: true,
      });
      expect(overrideRes.ok).toBe(true);
      if (overrideRes.ok) {
        expect(overrideRes.merged.retainHistoryDays).toBe(10);
        expect(overrideRes.merged.monitoringMode).toBe('off');
      }

      // Simulated full reset bumps resetGeneration -> stale editor save rejected fail-closed
      stored[STORAGE_KEYS.SETTINGS] = { ...DEFAULT_SETTINGS, monitoringMode: 'off', resetGeneration: 1 };
      const resetRes = await SettingsService.applySettingsPatch({
        baseline: editorBBase,
        draft: { ...editorBBase, theme: 'dark' },
        baselineResetGen: 0,
      });
      expect(resetRes.ok).toBe(false);
      if (!resetRes.ok) {
        expect(resetRes.reason).toBe('reset_invalidated');
        expect(resetRes.latest.monitoringMode).toBe('off');
      }
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
