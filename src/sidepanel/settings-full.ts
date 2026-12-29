/**
 * Unified in-panel Full Settings & Normal/Hunter Mode workflow for ACULYX Sidepanel.
 * Enforces zero innerHTML, strict permission-on-user-gesture rules, beginner glossary
 * popovers, and reduced-motion-safe ninja transition on Hunter activation.
 */
import type { ScopeProfile, SettingsV2, Severity } from '../shared/types';
import { DEFAULT_SETTINGS, SEVERITY_ORDER, STORAGE_KEYS } from '../shared/constants';
import { SettingsService, migrateSettings, normalizeCookieList, resolveCookieOverlaps } from '../shared/settings';
import { cookieListHasValues, parseDeletionOrigin } from '../shared/settings-inputs';
import {
  reconcileEditor,
  describeSettingsConflict,
  validateMaxHistoryInput,
  validateRetentionDaysInput,
} from '../shared/settings-patch';
import { PermissionsService } from '../background/permissions';
import { LocalStorage } from '../shared/storage';
import { bindReviewControls } from '../shared/reporting/review-controls';
import { sendToBackground } from '../shared/messaging';
import { applyAppearance } from '../shared/appearance';
import { TriageStore } from '../shared/reporting';
import { validateScopeRule } from '../shared/scope/validate';
import {
  createExplicitBroadHunterPlan,
  deriveHunterPermissionPlan,
  isHunterModeActive,
} from '../shared/hunter-mode';
import { mountGlossaryButtons, closeActiveGlossaryPopover } from '../shared/glossary-ui';

export interface UnsavedSettingsPromptResult {
  choice: 'save' | 'discard' | 'stay';
}

export interface SidepanelSettingsCallbacks {
  getCurrentSettings: () => SettingsV2;
  setCurrentSettings: (s: SettingsV2) => void;
  getActiveTabOrigin: () => string | null;
  onSettingsSaved: (s: SettingsV2) => void;
  onCaptureControlsRefresh: () => void;
  onClosed: () => void;
  promptUnsaved: () => Promise<'save' | 'discard' | 'stay'>;
  promptConfirm: (title: string, msg: string) => Promise<boolean>;
}

const ALL_SEVERITIES: Severity[] = [...SEVERITY_ORDER];

function getEl<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

function isReducedMotionActive(): boolean {
  if (document.documentElement.getAttribute('data-motion') === 'reduce') {
    return true;
  }
  return typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

export interface FullSettingsController {
  open: (targetSection?: string) => Promise<void>;
  closeIfCleanOrPrompt: () => Promise<void>;
  isDirty: () => boolean;
  syncModeVisuals: (settings: SettingsV2) => void;
  openHunterActivationFlow: () => void;
  switchToNormalMode: () => Promise<void>;
  closeActiveGlossary: (restoreFocus?: boolean) => boolean;
}

export function initFullSidepanelSettings(callbacks: SidepanelSettingsCallbacks): FullSettingsController {
  const viewSettings = getEl<HTMLDivElement>('view-settings');
  const settingsBody = getEl<HTMLDivElement>('sp-settings-body');
  const settingsCloseBtn = getEl<HTMLButtonElement>('settings-close-btn');
  const settingsCancelBtn = getEl<HTMLButtonElement>('sp-settings-cancel-btn');
  const spSettingsSaveBtn = getEl<HTMLButtonElement>('sp-settings-save-btn');
  const spSettingsDiscardBtn = getEl<HTMLButtonElement>('sp-settings-discard-btn');
  const spSettingsStatus = getEl<HTMLSpanElement>('sp-settings-status');
  const spActiveCatLabel = getEl<HTMLSpanElement>('sp-settings-active-category');
  const spSettingsModePill = getEl<HTMLSpanElement>('sp-settings-mode-pill');
  const spOpenFullOptionsBtn = getEl<HTMLButtonElement>('sp-open-full-options-btn');

  // Header & Overview mode elements
  const tierBadge = getEl<HTMLSpanElement>('tier-badge');
  const overviewModeVal = getEl<HTMLSpanElement>('sp-overview-mode-val');
  const overviewModeDesc = getEl<HTMLSpanElement>('sp-overview-mode-desc');
  const overviewModeBtn = getEl<HTMLButtonElement>('sp-overview-mode-btn');
  const settingsSwitchModeBtn = getEl<HTMLButtonElement>('sp-settings-switch-mode-btn');
  const hunterRevokeNotice = getEl<HTMLDivElement>('sp-hunter-revoke-notice');
  const revokeOptionalPermsBtn = getEl<HTMLButtonElement>('sp-revoke-optional-perms-btn');
  const ninjaOverlay = getEl<HTMLDivElement>('sp-ninja-transition');

  // Overview summary cards inside Settings
  const ovMode = getEl<HTMLSpanElement>('sp-ov-mode');
  const ovPerms = getEl<HTMLSpanElement>('sp-ov-perms');
  const ovLeads = getEl<HTMLSpanElement>('sp-ov-leads');
  const ovDeep = getEl<HTMLSpanElement>('sp-ov-deep');
  const ovHunter = getEl<HTMLSpanElement>('sp-ov-hunter');
  const ovCreds = getEl<HTMLSpanElement>('sp-ov-creds');

  // Monitoring & Allowlist
  const spModePerSite = getEl<HTMLInputElement>('sp-mode-per-site');
  const spModeAllSites = getEl<HTMLInputElement>('sp-mode-all-sites');
  const spModeOff = getEl<HTMLInputElement>('sp-mode-off');
  const spModeConflictBanner = getEl<HTMLDivElement>('sp-mode-conflict-banner');
  const spBtnRemoveBroad = getEl<HTMLButtonElement>('sp-btn-remove-broad-access');
  const spBtnSwitchAllSites = getEl<HTMLButtonElement>('sp-btn-switch-to-all-sites');
  const spBtnGrantAllSites = getEl<HTMLButtonElement>('sp-btn-grant-all-sites');
  const spSectionAllowlist = getEl<HTMLDivElement>('sp-section-allowlist');
  const spAllowlistEl = getEl<HTMLUListElement>('sp-allowlist');
  const spAllowlistEmpty = getEl<HTMLParagraphElement>('sp-allowlist-empty');

  // Findings & Triage
  const sevCheckboxes = document.querySelectorAll<HTMLInputElement>('input[name="sp-severity"]');
  const spTriageCount = getEl<HTMLSpanElement>('sp-triage-count-badge');
  const spBtnClearTriage = getEl<HTMLButtonElement>('sp-btn-clear-triage');

  // Cookies
  const spAlwaysSensitive = getEl<HTMLTextAreaElement>('sp-always-sensitive');
  const spAlwaysIgnore = getEl<HTMLTextAreaElement>('sp-always-ignore');

  // History & Data
  const spRetainDays = getEl<HTMLInputElement>('sp-retain-history-days');
  const spRetainNoLimit = getEl<HTMLInputElement>('sp-retain-no-limit');
  const spMaxHistory = getEl<HTMLInputElement>('sp-max-history-per-origin');
  const spDeleteOriginInput = getEl<HTMLInputElement>('sp-delete-origin-input');
  const spBtnDeleteOrigin = getEl<HTMLButtonElement>('sp-btn-delete-origin');
  const spBtnClearHistory = getEl<HTMLButtonElement>('sp-btn-clear-history');
  const spBtnClearPrivate = getEl<HTMLButtonElement>('sp-btn-clear-private');
  const spBtnClearAll = getEl<HTMLButtonElement>('sp-btn-clear-all');
  const spDataMgmtStatus = getEl<HTMLDivElement>('sp-data-mgmt-status');

  // Scope Profiles
  const spActiveScopeSelect = getEl<HTMLSelectElement>('sp-active-scope-profile-select');
  const spBtnAddScopeProfile = getEl<HTMLButtonElement>('sp-btn-add-scope-profile');
  const spScopeProfilesContainer = getEl<HTMLDivElement>('sp-scope-profiles-container');

  // Leads, Recon & Hunter
  const spSettingLeads = getEl<HTMLInputElement>('sp-setting-leads');
  const spSettingDeep = getEl<HTMLInputElement>('sp-setting-deep');
  const spSettingCred = getEl<HTMLInputElement>('sp-setting-cred');
  const spSettingHunter = getEl<HTMLInputElement>('sp-setting-hunter');
  const spSettingMedia = getEl<HTMLInputElement>('sp-setting-media');
  const spSettingMlShadow = getEl<HTMLInputElement>('sp-setting-ml-shadow');
  const spHunterUa = getEl<HTMLInputElement>('sp-hunter-user-agent');
  const spHunterMaxRps = getEl<HTMLInputElement>('sp-hunter-max-rps');
  const spHunterCustomHeaders = getEl<HTMLTextAreaElement>('sp-hunter-custom-headers');
  const spReconHostsCount = getEl<HTMLElement>('sp-recon-hosts-count');
  const spReconEndpointsCount = getEl<HTMLElement>('sp-recon-endpoints-count');
  const spReconParamsCount = getEl<HTMLElement>('sp-recon-params-count');
  const spBtnResetRecon = getEl<HTMLButtonElement>('sp-btn-reset-recon-memory');
  const spReconResetStatus = getEl<HTMLSpanElement>('sp-recon-reset-status');
  const spBtnClearMediaDismissals = getEl<HTMLButtonElement>('sp-btn-clear-media-dismissals');
  const spMediaDismissalsStatus = getEl<HTMLSpanElement>('sp-media-dismissals-status');

  // Appearance & Advanced & About
  const spSettingTheme = getEl<HTMLSelectElement>('sp-setting-theme');
  const spSettingDensity = getEl<HTMLSelectElement>('sp-setting-density');
  const spSettingMotion = getEl<HTMLSelectElement>('sp-setting-motion');
  const spSettingEvalMode = getEl<HTMLInputElement>('sp-setting-eval-mode');
  const spAboutVersion = getEl<HTMLElement>('sp-about-version');

  // Hunter Activation Modal
  const hunterActivateDialog = getEl<HTMLDialogElement>('hunter-activate-dialog');
  const hunterActivateCloseBtn = getEl<HTMLButtonElement>('hunter-activate-close-btn');
  const hunterActivateCancelBtn = getEl<HTMLButtonElement>('hunter-activate-cancel-btn');
  const hunterActivateConfirmBtn = getEl<HTMLButtonElement>('hunter-activate-confirm-btn');
  const hunterActivateScopeDesc = getEl<HTMLElement>('hunter-activate-scope-desc');
  const hunterActivatePatternsEl = getEl<HTMLElement>('hunter-activate-patterns');
  const hunterActivateBroadBox = getEl<HTMLDivElement>('hunter-activate-broad-box');
  const hunterActivateBroadConsent = getEl<HTMLInputElement>('hunter-activate-broad-consent');
  const hunterActivateErrorEl = getEl<HTMLElement>('hunter-activate-error');

  // Category pills
  const categoryButtons = document.querySelectorAll<HTMLButtonElement>('.sp-cat-btn');

  let workingOrigins: string[] = [];
  let workingScopeProfiles: ScopeProfile[] = [];
  let workingActiveScopeProfileId: string | null = null;
  let loadedBaseline: SettingsV2 = migrateSettings(callbacks.getCurrentSettings());
  let loadedResetGen = loadedBaseline.resetGeneration ?? 0;
  let initialSnapshot = '';
  let initialAppearance = { theme: 'system', density: 'comfortable', reducedMotion: 'system' };
  let workingOperatingMode: SettingsV2['operatingMode'] = 'normal';
  let ninjaAnimTimer: ReturnType<typeof setTimeout> | null = null;
  let hunterActivateOpener: HTMLElement | null = null;

  mountGlossaryButtons(viewSettings);

  try {
    if (typeof chrome !== 'undefined' && typeof chrome.runtime?.getManifest === 'function') {
      spAboutVersion.textContent = chrome.runtime.getManifest().version;
    }
  } catch {
    spAboutVersion.textContent = '2.0.6';
  }

  function showSettingsStatus(msg: string, opts: { isError?: boolean; isDirty?: boolean } = {}): void {
    spSettingsStatus.textContent = msg;
    spSettingsStatus.className = 'settings-status-text';
    if (opts.isError === true) spSettingsStatus.classList.add('is-error');
    else if (opts.isDirty === true) spSettingsStatus.classList.add('is-dirty');
    spSettingsStatus.hidden = msg.length === 0;
  }

  function syncModeVisuals(settings: SettingsV2): void {
    const active = isHunterModeActive(settings);
    workingOperatingMode = active ? 'hunter' : 'normal';
    document.body.classList.toggle('hunter-mode', active);

    tierBadge.textContent = active ? 'Hunter' : 'Normal';
    tierBadge.classList.toggle('hunter', active);
    tierBadge.classList.toggle('standard', !active);
    tierBadge.classList.toggle('evaluation', !active && settings.evaluationMode === true);

    spSettingsModePill.textContent = active ? 'Hunter Mode' : 'Normal Mode';
    spSettingsModePill.classList.toggle('hunter', active);

    overviewModeVal.textContent = active ? 'Hunter' : 'Normal';
    overviewModeDesc.textContent = active ? 'Active checks require confirmation.' : 'Passive analysis';
    overviewModeBtn.textContent = 'Mode settings';
    settingsSwitchModeBtn.textContent = active ? 'Switch to Normal Mode' : 'Switch to Hunter Mode';
    ovHunter.textContent = active ? 'Hunter Active' : 'Normal (Off)';
    spSettingHunter.checked = active;
  }

  function playNinjaTransition(): void {
    if (ninjaAnimTimer !== null) {
      clearTimeout(ninjaAnimTimer);
      ninjaAnimTimer = null;
    }
    if (isReducedMotionActive()) {
      ninjaOverlay.classList.remove('is-active');
      ninjaOverlay.hidden = true;
      return;
    }
    ninjaOverlay.hidden = false;
    ninjaOverlay.classList.remove('is-active');
    void ninjaOverlay.offsetWidth;
    ninjaOverlay.classList.add('is-active');
    ninjaAnimTimer = setTimeout(() => {
      ninjaOverlay.classList.remove('is-active');
      ninjaOverlay.hidden = true;
      ninjaAnimTimer = null;
    }, 780);
  }

  function readFormValues(): SettingsV2 {
    const base = callbacks.getCurrentSettings();
    let monitoringMode: SettingsV2['monitoringMode'] = 'per-site';
    if (spModeAllSites.checked) monitoringMode = 'all-sites';
    else if (spModeOff.checked) monitoringMode = 'off';

    const severityFilter: Severity[] = [];
    sevCheckboxes.forEach((cb) => {
      const val = cb.value as Severity;
      if (cb.checked && ALL_SEVERITIES.includes(val)) severityFilter.push(val);
    });

    const retainCheck = validateRetentionDaysInput(spRetainDays.value, spRetainNoLimit.checked);
    const maxHistCheck = validateMaxHistoryInput(spMaxHistory.value);
    const retainHistoryDays = retainCheck.ok && retainCheck.value !== undefined
      ? retainCheck.value
      : loadedBaseline.retainHistoryDays;
    const maxHistoryPerOrigin = maxHistCheck.ok && maxHistCheck.value !== undefined
      ? maxHistCheck.value
      : loadedBaseline.maxHistoryPerOrigin;

    const rawSensitive = spAlwaysSensitive.value.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
    const rawIgnored = spAlwaysIgnore.value.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
    const { sensitive, ignored } = resolveCookieOverlaps(
      normalizeCookieList(rawSensitive),
      normalizeCookieList(rawIgnored),
    );

    const customHeaders: Record<string, string> = {};
    for (const line of spHunterCustomHeaders.value.split('\n')) {
      const idx = line.indexOf(':');
      if (idx > 0) {
        const k = line.slice(0, idx).trim();
        const v = line.slice(idx + 1).trim();
        if (k.length > 0) customHeaders[k] = v;
      }
    }

    const hunterActive = workingOperatingMode === 'hunter' && spSettingHunter.checked;
    const theme =
      spSettingTheme.value === 'dark' || spSettingTheme.value === 'light' ? spSettingTheme.value : 'system';
    const density = spSettingDensity.value === 'compact' ? 'compact' : 'comfortable';
    const reducedMotion =
      spSettingMotion.value === 'always' || spSettingMotion.value === 'never' ? spSettingMotion.value : 'system';

    return {
      ...base,
      schemaVersion: 2,
      monitoringMode,
      allowedOrigins: [...workingOrigins],
      severityFilter,
      retainHistoryDays,
      maxHistoryPerOrigin,
      sensitiveCookieNames: sensitive,
      ignoredCookieNames: ignored,
      evaluationMode: spSettingEvalMode.checked,
      scopeProfiles: workingScopeProfiles.map((p) => ({ ...p, rules: p.rules.map((r) => ({ ...r })) })),
      activeScopeProfileId: workingActiveScopeProfileId,
      leadsEnabled: spSettingLeads.checked,
      deepModeEnabled: spSettingDeep.checked,
      credentialLivenessEnabled: spSettingCred.checked,
      mediaDetectionEnabled: spSettingMedia.checked,
      mlShadowEnabled: spSettingMlShadow.checked,
      operatingMode: hunterActive ? 'hunter' : 'normal',
      hunterConfig: {
        enabled: hunterActive,
        maxRequestsPerSecond: Math.max(0.1, Math.min(5, parseFloat(spHunterMaxRps.value) || 1)),
        ...(spHunterUa.value.trim().length > 0 ? { customUserAgent: spHunterUa.value.trim() } : {}),
        ...(Object.keys(customHeaders).length > 0 ? { customHeaders } : {}),
      },
      theme,
      density,
      reducedMotion,
    };
  }

  function snapshotString(s: SettingsV2): string {
    return JSON.stringify({
      monitoringMode: s.monitoringMode,
      severityFilter: [...s.severityFilter].sort(),
      retainHistoryDays: s.retainHistoryDays,
      maxHistoryPerOrigin: s.maxHistoryPerOrigin,
      sensitiveCookieNames: [...s.sensitiveCookieNames].sort(),
      ignoredCookieNames: [...s.ignoredCookieNames].sort(),
      evaluationMode: Boolean(s.evaluationMode),
      scopeProfiles: s.scopeProfiles ?? [],
      activeScopeProfileId: s.activeScopeProfileId ?? null,
      leadsEnabled: Boolean(s.leadsEnabled),
      deepModeEnabled: Boolean(s.deepModeEnabled),
      credentialLivenessEnabled: Boolean(s.credentialLivenessEnabled),
      mediaDetectionEnabled: s.mediaDetectionEnabled !== false,
      mlShadowEnabled: s.mlShadowEnabled === true,
      operatingMode: s.operatingMode === 'hunter' ? 'hunter' : 'normal',
      hunterConfig: s.hunterConfig,
      theme: s.theme ?? 'system',
      density: s.density ?? 'comfortable',
      reducedMotion: s.reducedMotion ?? 'system',
    });
  }

  function isDirty(): boolean {
    if (!initialSnapshot) return false;
    const retainInvalid = !validateRetentionDaysInput(spRetainDays.value, spRetainNoLimit.checked).ok;
    const maxInvalid = !validateMaxHistoryInput(spMaxHistory.value).ok;
    return retainInvalid || maxInvalid || cookieListHasValues(spAlwaysSensitive.value) ||
      cookieListHasValues(spAlwaysIgnore.value) || snapshotString(readFormValues()) !== initialSnapshot;
  }

  function updateDirtyUI(): void {
    const dirty = isDirty();
    spSettingsDiscardBtn.hidden = !dirty;
    if (dirty) {
      const current = readFormValues();
      const previewDirty =
        (current.theme ?? 'system') !== initialAppearance.theme ||
        (current.density ?? 'comfortable') !== initialAppearance.density ||
        (current.reducedMotion ?? 'system') !== initialAppearance.reducedMotion;
      showSettingsStatus(previewDirty ? 'Preview — unsaved' : 'Unsaved changes', { isDirty: true });
    } else if (spSettingsStatus.classList.contains('is-dirty')) {
      showSettingsStatus('');
    }
  }

  function navigateToSection(sectionKey: string, focusTab = false): void {
    categoryButtons.forEach((btn) => {
      const cat = btn.getAttribute('data-sp-cat') ?? '';
      const active = cat === sectionKey;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
      btn.setAttribute('tabindex', active ? '0' : '-1');
      if (cat.length > 0 && !btn.hasAttribute('aria-controls')) {
        btn.setAttribute('aria-controls', `sp-sec-${cat}`);
      }
      if (active) {
        spActiveCatLabel.textContent = btn.textContent?.trim() ?? 'Settings';
        if (focusTab) btn.focus();
      }
    });
    const sectionEl = document.getElementById(`sp-sec-${sectionKey}`);
    if (sectionEl !== null) {
      if (sectionEl instanceof HTMLDetailsElement) {
        sectionEl.open = true;
      }
      if (typeof sectionEl.scrollIntoView === 'function') {
        sectionEl.scrollIntoView({ behavior: isReducedMotionActive() ? 'auto' : 'smooth', block: 'start' });
      }
    }
  }

  function renderAllowlist(): void {
    while (spAllowlistEl.firstChild) spAllowlistEl.removeChild(spAllowlistEl.firstChild);
    if (workingOrigins.length === 0) {
      spAllowlistEmpty.hidden = false;
      return;
    }
    spAllowlistEmpty.hidden = true;
    for (const origin of workingOrigins) {
      const li = document.createElement('li');
      li.className = 'allowlist-item';

      const span = document.createElement('span');
      span.className = 'allowlist-origin';
      span.textContent = origin;

      const actions = document.createElement('div');
      actions.className = 'allowlist-actions';

      const purgeBtn = document.createElement('button');
      purgeBtn.type = 'button';
      purgeBtn.className = 'lead-btn';
      purgeBtn.textContent = 'Delete data';
      purgeBtn.addEventListener('click', () => {
        void LocalStorage.purgeOriginData(origin)
          .then(() => showSettingsStatus(`Deleted data for ${origin}`))
          .catch(() => showSettingsStatus(`Failed to delete data for ${origin}`, { isError: true }));
      });

      const removeBtn = document.createElement('button');
      removeBtn.type = 'button';
      removeBtn.className = 'lead-btn lead-btn-danger';
      removeBtn.textContent = 'Remove';
      removeBtn.addEventListener('click', () => {
        void PermissionsService.removeOriginPermission(origin).then((removed) => {
          if (removed) {
            workingOrigins = workingOrigins.filter((o) => o !== origin);
            renderAllowlist();
            void refreshPermissionReadouts();
            showSettingsStatus(`Revoked access for ${origin}`);
          } else {
            showSettingsStatus(`Could not revoke access for ${origin}`, { isError: true });
          }
        });
      });

      actions.appendChild(purgeBtn);
      actions.appendChild(removeBtn);
      li.appendChild(span);
      li.appendChild(actions);
      spAllowlistEl.appendChild(li);
    }
  }

  function renderScopeProfiles(): void {
    while (spActiveScopeSelect.firstChild) spActiveScopeSelect.removeChild(spActiveScopeSelect.firstChild);
    const noneOpt = document.createElement('option');
    noneOpt.value = '';
    noneOpt.textContent = '(None — Global Unscoped Monitoring)';
    spActiveScopeSelect.appendChild(noneOpt);

    for (const prof of workingScopeProfiles) {
      const opt = document.createElement('option');
      opt.value = prof.id;
      opt.textContent = prof.name;
      if (prof.id === workingActiveScopeProfileId) opt.selected = true;
      spActiveScopeSelect.appendChild(opt);
    }
    if (workingActiveScopeProfileId === null || workingActiveScopeProfileId.length === 0) noneOpt.selected = true;

    while (spScopeProfilesContainer.firstChild) {
      spScopeProfilesContainer.removeChild(spScopeProfilesContainer.firstChild);
    }

    if (workingScopeProfiles.length === 0) {
      const emptyP = document.createElement('p');
      emptyP.className = 'settings-field-desc';
      emptyP.textContent = 'No scope profiles defined yet. Click "+ New Profile" to configure authorized targets.';
      spScopeProfilesContainer.appendChild(emptyP);
      return;
    }

    workingScopeProfiles.forEach((profile, profIdx) => {
      const card = document.createElement('div');
      card.className = 'sp-scope-profile-card';

      const header = document.createElement('div');
      header.className = 'sp-scope-profile-header';

      const nameInput = document.createElement('input');
      nameInput.type = 'text';
      nameInput.className = 'panel-input';
      nameInput.value = profile.name;
      nameInput.placeholder = 'Program / Profile Name';
      nameInput.setAttribute('aria-label', 'Scope profile name');
      nameInput.addEventListener('input', () => {
        profile.name = nameInput.value.trim() || `Program ${profIdx + 1}`;
        const opt = spActiveScopeSelect.querySelector(`option[value="${profile.id}"]`);
        if (opt) opt.textContent = profile.name;
        updateDirtyUI();
      });

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'lead-btn lead-btn-danger';
      delBtn.textContent = 'Delete';
      delBtn.addEventListener('click', () => {
        workingScopeProfiles.splice(profIdx, 1);
        if (workingActiveScopeProfileId === profile.id) {
          workingActiveScopeProfileId = workingScopeProfiles[0]?.id ?? null;
        }
        renderScopeProfiles();
        updateDirtyUI();
      });

      header.appendChild(nameInput);
      header.appendChild(delBtn);
      card.appendChild(header);

      const rulesList = document.createElement('div');
      rulesList.className = 'sp-scope-rules-list';
      profile.rules.forEach((rule, ruleIdx) => {
        const row = document.createElement('div');
        row.className = 'sp-scope-rule-row';

        const badge = document.createElement('span');
        badge.className = `sp-rule-badge ${rule.type === 'include' ? 'is-include' : 'is-exclude'}`;
        badge.textContent = rule.type.toUpperCase();

        const code = document.createElement('code');
        code.className = 'sp-rule-pattern';
        code.textContent = rule.pattern;

        const rmRuleBtn = document.createElement('button');
        rmRuleBtn.type = 'button';
        rmRuleBtn.className = 'lead-btn';
        rmRuleBtn.textContent = '×';
        rmRuleBtn.setAttribute('aria-label', `Remove rule ${rule.pattern}`);
        rmRuleBtn.addEventListener('click', () => {
          profile.rules.splice(ruleIdx, 1);
          renderScopeProfiles();
          updateDirtyUI();
        });

        row.appendChild(badge);
        row.appendChild(code);
        row.appendChild(rmRuleBtn);
        rulesList.appendChild(row);
      });
      card.appendChild(rulesList);

      const addRow = document.createElement('div');
      addRow.className = 'sp-scope-add-row';

      const patInput = document.createElement('input');
      patInput.type = 'text';
      patInput.className = 'panel-input';
      patInput.placeholder = '*.domain.com or host:port';

      const typeSelect = document.createElement('select');
      typeSelect.className = 'panel-select';
      const incOpt = document.createElement('option');
      incOpt.value = 'include';
      incOpt.textContent = 'Include';
      const excOpt = document.createElement('option');
      excOpt.value = 'exclude';
      excOpt.textContent = 'Exclude';
      typeSelect.appendChild(incOpt);
      typeSelect.appendChild(excOpt);

      const addRuleBtn = document.createElement('button');
      addRuleBtn.type = 'button';
      addRuleBtn.className = 'lead-btn';
      addRuleBtn.textContent = 'Add Rule';

      const errEl = document.createElement('span');
      errEl.className = 'sp-inline-error';

      addRuleBtn.addEventListener('click', () => {
        errEl.textContent = '';
        const pattern = patInput.value.trim();
        const type = typeSelect.value === 'exclude' ? 'exclude' : 'include';
        const valid = validateScopeRule({ pattern, type });
        if (!valid.valid) {
          errEl.textContent = valid.error ?? 'Invalid rule pattern';
          return;
        }
        profile.rules.push({ pattern, type });
        patInput.value = '';
        renderScopeProfiles();
        updateDirtyUI();
      });

      addRow.appendChild(patInput);
      addRow.appendChild(typeSelect);
      addRow.appendChild(addRuleBtn);
      card.appendChild(addRow);
      card.appendChild(errEl);
      spScopeProfilesContainer.appendChild(card);
    });
  }

  async function refreshPermissionReadouts(): Promise<void> {
    const mode = spModeAllSites.checked ? 'all-sites' : spModeOff.checked ? 'off' : 'per-site';
    spSectionAllowlist.hidden = mode !== 'per-site';

    let hasBroad = false;
    let hasComplete = false;
    let granted: string[] = [];
    try {
      hasBroad = await PermissionsService.isBroadGrantPresent();
      hasComplete = await PermissionsService.hasCompleteBroadGrant();
      granted = await PermissionsService.getAllGrantedOrigins();
    } catch {
      granted = [];
    }
    workingOrigins = granted;
    renderAllowlist();

    if (mode === 'per-site' && hasBroad) {
      spModeConflictBanner.hidden = false;
      spBtnGrantAllSites.hidden = true;
      ovPerms.textContent = 'Conflict (broad active)';
    } else if (mode === 'all-sites' && !hasComplete) {
      spModeConflictBanner.hidden = true;
      spBtnGrantAllSites.hidden = false;
      ovPerms.textContent = 'Needs broad access';
    } else {
      spModeConflictBanner.hidden = true;
      spBtnGrantAllSites.hidden = true;
      ovPerms.textContent = hasBroad ? 'All-sites granted' : `${granted.length} origin${granted.length === 1 ? '' : 's'}`;
    }

    if (workingOperatingMode === 'normal' && (hasBroad || granted.length > 0)) {
      revokeOptionalPermsBtn.disabled = false;
    }
  }

  async function refreshDynamicReadouts(): Promise<void> {
    try {
      const annotations = await TriageStore.getAnnotations(undefined, { isIncognito: false });
      const count = Object.keys(annotations).length;
      spTriageCount.textContent = `${count} triaged finding${count === 1 ? '' : 's'}`;
    } catch {
      spTriageCount.textContent = '0 triaged findings';
    }

    try {
      const res = (await sendToBackground({ type: 'RECON_GET' })) as {
        type: string;
        memory?: { hosts?: unknown[]; endpoints?: unknown[]; params?: unknown[] };
      };
      if (res.type === 'RECON_GET_RESPONSE' && res.memory !== undefined) {
        spReconHostsCount.textContent = String(res.memory.hosts?.length ?? 0);
        spReconEndpointsCount.textContent = String(res.memory.endpoints?.length ?? 0);
        spReconParamsCount.textContent = String(res.memory.params?.length ?? 0);
      }
    } catch {
      // Ignore if background unavailable
    }
  }

  function populateFromSettings(s: SettingsV2): void {
    const mode = s.monitoringMode ?? 'per-site';
    spModePerSite.checked = mode === 'per-site';
    spModeAllSites.checked = mode === 'all-sites';
    spModeOff.checked = mode === 'off';

    const sevSet = new Set<string>(s.severityFilter ?? DEFAULT_SETTINGS.severityFilter);
    sevCheckboxes.forEach((cb) => {
      cb.checked = sevSet.has(cb.value);
    });

    spAlwaysSensitive.value = (s.sensitiveCookieNames ?? []).join(', ');
    spAlwaysIgnore.value = (s.ignoredCookieNames ?? []).join(', ');
    const retainDays = s.retainHistoryDays ?? DEFAULT_SETTINGS.retainHistoryDays;
    spRetainNoLimit.checked = retainDays === 0;
    spRetainDays.disabled = retainDays === 0;
    spRetainDays.value = retainDays === 0 ? '' : String(retainDays);
    spMaxHistory.value = String(s.maxHistoryPerOrigin ?? DEFAULT_SETTINGS.maxHistoryPerOrigin);

    workingScopeProfiles = (s.scopeProfiles ?? []).map((p) => ({ ...p, rules: p.rules.map((r) => ({ ...r })) }));
    workingActiveScopeProfileId = s.activeScopeProfileId ?? null;
    renderScopeProfiles();

    spSettingLeads.checked = s.leadsEnabled !== false;
    spSettingDeep.checked = s.deepModeEnabled === true;
    spSettingCred.checked = s.credentialLivenessEnabled === true;
    spSettingMedia.checked = s.mediaDetectionEnabled !== false;
    spSettingMlShadow.checked = s.mlShadowEnabled === true;
    spSettingEvalMode.checked = s.evaluationMode === true;

    const hunterActive = isHunterModeActive(s);
    workingOperatingMode = hunterActive ? 'hunter' : 'normal';
    spSettingHunter.checked = hunterActive;
    spHunterUa.value = s.hunterConfig?.customUserAgent ?? '';
    spHunterMaxRps.value = String(s.hunterConfig?.maxRequestsPerSecond ?? 1);
    if (s.hunterConfig?.customHeaders) {
      spHunterCustomHeaders.value = Object.entries(s.hunterConfig.customHeaders)
        .map(([k, v]) => `${k}: ${v}`)
        .join('\n');
    } else {
      spHunterCustomHeaders.value = '';
    }

    const theme = s.theme ?? 'system';
    const density = s.density ?? 'comfortable';
    const motion = s.reducedMotion ?? 'system';
    spSettingTheme.value = theme;
    spSettingDensity.value = density;
    spSettingMotion.value = motion;
    initialAppearance = { theme, density, reducedMotion: motion };

    // Overview cards
    ovMode.textContent = mode === 'all-sites' ? 'All sites' : mode === 'off' ? 'Off' : 'Per-site';
    ovLeads.textContent = spSettingLeads.checked ? 'On' : 'Off';
    ovDeep.textContent = spSettingDeep.checked ? 'On' : 'Off';
    ovCreds.textContent = spSettingCred.checked ? 'On' : 'Off';
    syncModeVisuals(s);

    loadedBaseline = migrateSettings(s);
    loadedResetGen = typeof s.resetGeneration === 'number' ? s.resetGeneration : 0;
    initialSnapshot = snapshotString(readFormValues());
    spSettingsDiscardBtn.hidden = true;
    showSettingsStatus('');
  }

  function validateFormBeforeSave(): boolean {
    if (!Array.from(sevCheckboxes).some(box => box.checked)) {
      navigateToSection('findings');
      showSettingsStatus('Select at least one severity.', { isError: true });
      sevCheckboxes[0]?.focus();
      return false;
    }
    const invalid = [spAlwaysSensitive, spAlwaysIgnore].find(field => cookieListHasValues(field.value));
    if (invalid) {
      navigateToSection('cookies');
      showSettingsStatus('Enter comma-separated cookie names only. Remove values and attributes.', { isError: true });
      invalid.focus();
      return false;
    }
    const retCheck = validateRetentionDaysInput(spRetainDays.value, spRetainNoLimit.checked);
    if (!retCheck.ok) {
      showSettingsStatus(retCheck.error ?? 'Invalid history retention days.', { isError: true });
      spRetainDays.focus();
      return false;
    }
    const maxCheck = validateMaxHistoryInput(spMaxHistory.value);
    if (!maxCheck.ok) {
      showSettingsStatus(maxCheck.error ?? 'Invalid max history count.', { isError: true });
      spMaxHistory.focus();
      return false;
    }
    return true;
  }

  function applyPartialRemoteUpdate(nextRaw: SettingsV2, acknowledge = false): void {
    const fresh = migrateSettings(nextRaw);
    const nextResetGen = typeof fresh.resetGeneration === 'number' ? fresh.resetGeneration : 0;
    if (nextResetGen !== loadedResetGen) {
      callbacks.setCurrentSettings(fresh);
      populateFromSettings(fresh);
      applyAppearance(fresh.theme ?? 'system', fresh.density ?? 'comfortable', fresh.reducedMotion ?? 'system');
      if (!viewSettings.hidden) {
        showSettingsStatus('Settings were reset in another view; reloaded current defaults.', { isError: true });
      }
      return;
    }
    const draft = readFormValues();
    const { baseline, touched } = reconcileEditor(loadedBaseline, draft, fresh, acknowledge);
    loadedBaseline = baseline;
    if (cookieListHasValues(spAlwaysSensitive.value)) touched.add('sensitiveCookieNames');
    if (cookieListHasValues(spAlwaysIgnore.value)) touched.add('ignoredCookieNames');
    if (!validateRetentionDaysInput(spRetainDays.value, spRetainNoLimit.checked).ok) touched.add('retainHistoryDays');
    if (!validateMaxHistoryInput(spMaxHistory.value).ok) touched.add('maxHistoryPerOrigin');
    if (!touched.has('severityFilter')) {
      const selected = new Set<string>(fresh.severityFilter);
      for (const box of sevCheckboxes) box.checked = selected.has(box.value);
    }
    if (!touched.has('sensitiveCookieNames')) spAlwaysSensitive.value = fresh.sensitiveCookieNames.join(', ');
    if (!touched.has('ignoredCookieNames')) spAlwaysIgnore.value = fresh.ignoredCookieNames.join(', ');
    if (!touched.has('scopeProfiles')) workingScopeProfiles = structuredClone(fresh.scopeProfiles ?? []);
    if (!touched.has('activeScopeProfileId')) workingActiveScopeProfileId = fresh.activeScopeProfileId ?? null;
    if (!touched.has('scopeProfiles') || !touched.has('activeScopeProfileId')) {
      renderScopeProfiles();
    }
    callbacks.setCurrentSettings(fresh);

    // Refresh ONLY fields not locally modified by the user in this panel editor.
    if (!touched.has('monitoringMode')) {
      spModePerSite.checked = fresh.monitoringMode === 'per-site';
      spModeAllSites.checked = fresh.monitoringMode === 'all-sites';
      spModeOff.checked = fresh.monitoringMode === 'off';
    }
    if (!touched.has('retainHistoryDays')) {
      spRetainNoLimit.checked = fresh.retainHistoryDays === 0;
      spRetainDays.disabled = fresh.retainHistoryDays === 0;
      spRetainDays.value = fresh.retainHistoryDays === 0 ? '' : String(fresh.retainHistoryDays);
    }
    if (!touched.has('maxHistoryPerOrigin')) spMaxHistory.value = String(fresh.maxHistoryPerOrigin);
    if (!touched.has('theme')) {
      const nextTheme = fresh.theme ?? 'system';
      spSettingTheme.value = nextTheme;
      initialAppearance = { ...initialAppearance, theme: nextTheme };
    }
    if (!touched.has('density')) {
      const nextDensity = fresh.density ?? 'comfortable';
      spSettingDensity.value = nextDensity;
      initialAppearance = { ...initialAppearance, density: nextDensity };
    }
    if (!touched.has('reducedMotion')) {
      const nextMotion = fresh.reducedMotion ?? 'system';
      spSettingMotion.value = nextMotion;
      initialAppearance = { ...initialAppearance, reducedMotion: nextMotion };
    }
    if (!touched.has('theme') || !touched.has('density') || !touched.has('reducedMotion')) {
      applyAppearance(
        (spSettingTheme.value as 'system' | 'dark' | 'light') || 'system',
        (spSettingDensity.value as 'comfortable' | 'compact') || 'comfortable',
        (spSettingMotion.value as 'system' | 'always' | 'never') || 'system',
      );
    }
    if (!touched.has('leadsEnabled')) spSettingLeads.checked = fresh.leadsEnabled !== false;
    if (!touched.has('mediaDetectionEnabled')) spSettingMedia.checked = fresh.mediaDetectionEnabled !== false;
    if (!touched.has('mlShadowEnabled')) spSettingMlShadow.checked = fresh.mlShadowEnabled === true;
    if (!touched.has('deepModeEnabled')) spSettingDeep.checked = fresh.deepModeEnabled === true;
    if (!touched.has('credentialLivenessEnabled')) spSettingCred.checked = fresh.credentialLivenessEnabled === true;
    if (!touched.has('evaluationMode')) spSettingEvalMode.checked = fresh.evaluationMode === true;

    initialSnapshot = snapshotString(fresh);
    updateDirtyUI();
    syncModeVisuals(fresh);
  }


  async function saveSettingsObject(nextSettings: SettingsV2, closeAfter: boolean): Promise<boolean> {
    if (!validateFormBeforeSave()) {
      return false;
    }
    spSettingsSaveBtn.disabled = true;
    try {
      const outcome = await SettingsService.applySettingsPatch({
        baseline: loadedBaseline,
        draft: nextSettings,
        baselineResetGen: loadedResetGen,
      });

      if (!outcome.ok) {
        if (outcome.reason === 'reset_invalidated' || outcome.reason === 'stale_epoch') {
          callbacks.setCurrentSettings(outcome.latest);
          populateFromSettings(outcome.latest);
          applyAppearance(
            outcome.latest.theme ?? 'system',
            outcome.latest.density ?? 'comfortable',
            outcome.latest.reducedMotion ?? 'system',
          );
          showSettingsStatus('Settings were reset in another view. Stale draft expired and current defaults were loaded.', { isError: true });
          return false;
        }
        // Per-field conflict: keep user edits intact while updating untouched baseline fields so they can review or save again.
        const msg = outcome.conflicts
          .map(describeSettingsConflict)
          .join('; ');
        applyPartialRemoteUpdate(outcome.latest, true);
        showSettingsStatus(`Conflict detected: ${msg}. Untouched settings refreshed; click Save again to overwrite.`, { isError: true });
        return false;
      }

      const committed = outcome.settings;
      loadedBaseline = migrateSettings(committed);
      loadedResetGen = outcome.resetGeneration;
      await sendToBackground({ type: 'SETTINGS_CHANGED', settings: committed });
      callbacks.setCurrentSettings(committed);
      applyAppearance(
        committed.theme ?? 'system',
        committed.density ?? 'comfortable',
        committed.reducedMotion ?? 'system',
      );
      initialAppearance = {
        theme: committed.theme ?? 'system',
        density: committed.density ?? 'comfortable',
        reducedMotion: committed.reducedMotion ?? 'system',
      };
      syncModeVisuals(committed);
      initialSnapshot = snapshotString(committed);
      spSettingsDiscardBtn.hidden = true;
      callbacks.onSettingsSaved(committed);
      callbacks.onCaptureControlsRefresh();

      showSettingsStatus('Saved');
      if (closeAfter) {
        setTimeout(() => {
          spSettingsStatus.hidden = true;
          closeView();
        }, 350);
      }
      return true;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Save failed';
      showSettingsStatus(`Save failed: ${msg}`, { isError: true });
      return false;
    } finally {
      spSettingsSaveBtn.disabled = false;
    }
  }

  function closeView(): void {
    closeActiveGlossaryPopover(false);
    viewSettings.hidden = true;
    callbacks.onClosed();
  }

  function discardEdits(): void {
    applyAppearance(
      initialAppearance.theme as 'system' | 'dark' | 'light',
      initialAppearance.density as 'comfortable' | 'compact',
      initialAppearance.reducedMotion as 'system' | 'always' | 'never',
    );
    populateFromSettings(callbacks.getCurrentSettings());
    closeView();
  }

  async function closeIfCleanOrPrompt(): Promise<void> {
    if (!isDirty()) {
      closeView();
      return;
    }
    const choice = await callbacks.promptUnsaved();
    if (choice === 'save') {
      if (await saveSettingsObject(readFormValues(), false)) closeView();
    } else if (choice === 'discard') {
      discardEdits();
    }
  }

  function openHunterActivationFlow(): void {
    hunterActivateOpener = document.activeElement instanceof HTMLElement ? document.activeElement : settingsSwitchModeBtn;
    const formSettings = readFormValues();
    const narrowPlan = deriveHunterPermissionPlan(formSettings, callbacks.getActiveTabOrigin());
    let activePlan = narrowPlan;

    hunterActivateBroadConsent.checked = false;
    hunterActivateBroadBox.hidden = narrowPlan.hasTarget;

    const syncActivationPlanUI = (): void => {
      activePlan = !narrowPlan.hasTarget && hunterActivateBroadConsent.checked
        ? createExplicitBroadHunterPlan()
        : narrowPlan;
      hunterActivateConfirmBtn.disabled = !activePlan.hasTarget;
      hunterActivateScopeDesc.textContent = activePlan.description;
      hunterActivatePatternsEl.textContent = activePlan.hasTarget
        ? activePlan.patterns.join(', ')
        : 'No site access requested';
    };

    hunterActivateBroadConsent.onchange = syncActivationPlanUI;
    syncActivationPlanUI();
    hunterActivateErrorEl.hidden = true;
    hunterActivateErrorEl.textContent = '';

    const finishSuccess = async (): Promise<void> => {
      const formSnap = readFormValues();
      const nextSettings: SettingsV2 = {
        ...formSnap,
        operatingMode: 'hunter',
        hunterConfig: {
          maxRequestsPerSecond: formSnap.hunterConfig?.maxRequestsPerSecond ?? 1,
          ...formSnap.hunterConfig,
          enabled: true,
        },
      };
      const saved = await saveSettingsObject(nextSettings, false);
      if (!saved) {
        workingOperatingMode = 'normal';
        syncModeVisuals(callbacks.getCurrentSettings());
        hunterActivateErrorEl.textContent = 'Permission granted, but saving Hunter mode failed. Staying in Normal mode.';
        hunterActivateErrorEl.hidden = false;
        return;
      }
      hunterRevokeNotice.hidden = true;
      if (hunterActivateDialog.open) hunterActivateDialog.close();
      playNinjaTransition();
    };

    const failDenied = (reason: string): void => {
      workingOperatingMode = 'normal';
      spSettingHunter.checked = false;
      syncModeVisuals(callbacks.getCurrentSettings());
      hunterActivateErrorEl.textContent = reason;
      hunterActivateErrorEl.hidden = false;
    };

    // IMPORTANT: Call chrome.permissions.request synchronously in the direct user click stack
    hunterActivateConfirmBtn.onclick = () => {
      if (!activePlan.hasTarget || activePlan.patterns.length === 0) return;
      hunterActivateErrorEl.hidden = true;
      if (typeof chrome !== 'undefined' && chrome.permissions !== undefined && typeof chrome.permissions.request === 'function') {
        try {
          chrome.permissions.request({ origins: activePlan.patterns }, (granted) => {
            if (chrome.runtime?.lastError || !granted) {
              failDenied(
                'Browser site permission was denied or unavailable. ACULYX remains in Normal mode; click Enable Hunter Mode to retry.',
              );
              return;
            }
            void finishSuccess().then(() => refreshPermissionReadouts());
          });
        } catch {
          failDenied('Browser permission prompt failed. ACULYX remains in Normal mode.');
        }
      } else {
        failDenied('Browser Permissions API is unavailable; cannot activate Hunter mode.');
      }
    };

    const resetAndCloseHunterDialog = () => {
      hunterActivateBroadConsent.checked = false;
      spSettingHunter.checked = workingOperatingMode === 'hunter';
      if (hunterActivateDialog.open) hunterActivateDialog.close();
      const target = hunterActivateOpener;
      hunterActivateOpener = null;
      if (target && target.isConnected) target.focus();
    };
    hunterActivateCloseBtn.onclick = resetAndCloseHunterDialog;
    hunterActivateCancelBtn.onclick = resetAndCloseHunterDialog;
    hunterActivateDialog.addEventListener('close', () => {
      hunterActivateBroadConsent.checked = false;
      spSettingHunter.checked = workingOperatingMode === 'hunter';
      const target = hunterActivateOpener;
      hunterActivateOpener = null;
      if (target && target.isConnected) target.focus();
    }, { once: true });
    hunterActivateDialog.showModal();
  }

  async function switchToNormalMode(): Promise<void> {
    const formSnap = readFormValues();
    const nextSettings: SettingsV2 = {
      ...formSnap,
      operatingMode: 'normal',
      hunterConfig: {
        maxRequestsPerSecond: formSnap.hunterConfig?.maxRequestsPerSecond ?? 1,
        ...formSnap.hunterConfig,
        enabled: false,
      },
    };
    const saved = await saveSettingsObject(nextSettings, false);
    if (saved) {
      let hasAnyGrants = false;
      try {
        hasAnyGrants =
          (await PermissionsService.isBroadGrantPresent()) ||
          (await PermissionsService.getAllGrantedOrigins()).length > 0;
      } catch {
        hasAnyGrants = false;
      }
      hunterRevokeNotice.hidden = !hasAnyGrants;
    }
  }

  // Category nav clicks + full WAI-ARIA tablist keyboard support (ArrowLeft/Right, Home/End)
  const catList = Array.from(categoryButtons);
  catList.forEach((btn, idx) => {
    const cat = btn.getAttribute('data-sp-cat');
    if (cat !== null) btn.setAttribute('aria-controls', `sp-sec-${cat}`);
    btn.setAttribute('tabindex', btn.classList.contains('active') ? '0' : '-1');
    btn.addEventListener('click', () => {
      if (cat !== null) navigateToSection(cat);
    });
    const summary = cat === null ? null :
      document.getElementById('sp-sec-' + cat)?.querySelector<HTMLElement>(':scope > summary');
    summary?.addEventListener('keydown', e => {
      if (e.key === 'Tab' && e.shiftKey && e.target === summary && btn.tabIndex === 0) {
        e.preventDefault();
        btn.focus();
      }
    });
    btn.addEventListener('keydown', (e) => {
      if (e.altKey || e.metaKey || e.ctrlKey) return;
      if (e.key === 'Tab' && !e.shiftKey && summary) {
        e.preventDefault();
        summary.focus();
        return;
      }
      let nextIdx = -1;
      if (e.key === 'ArrowRight') nextIdx = (idx + 1) % catList.length;
      else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + catList.length) % catList.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = catList.length - 1;
      if (nextIdx >= 0) {
        e.preventDefault();
        const targetBtn = catList[nextIdx];
        const targetCat = targetBtn?.getAttribute('data-sp-cat');
        if (targetCat !== null && targetCat !== undefined) {
          navigateToSection(targetCat, true);
        }
      }
    });
  });

  // Stay strictly inside the sidepanel: jump directly to Scope section
  spOpenFullOptionsBtn.addEventListener('click', () => {
    navigateToSection('scope');
    spActiveScopeSelect.focus();
  });

  settingsCloseBtn.addEventListener('click', () => {
    void closeIfCleanOrPrompt();
  });
  settingsCancelBtn.addEventListener('click', () => {
    void closeIfCleanOrPrompt();
  });
  spSettingsDiscardBtn.addEventListener('click', () => {
    discardEdits();
  });
  spSettingsSaveBtn.addEventListener('click', () => {
    void saveSettingsObject(readFormValues(), true);
  });

  settingsSwitchModeBtn.addEventListener('click', () => {
    if (workingOperatingMode === 'hunter') {
      void switchToNormalMode();
    } else {
      openHunterActivationFlow();
    }
  });

  spSettingHunter.addEventListener('change', () => {
    if (spSettingHunter.checked && workingOperatingMode !== 'hunter') {
      spSettingHunter.checked = false;
      openHunterActivationFlow();
      return;
    }
    if (!spSettingHunter.checked && workingOperatingMode === 'hunter') {
      void switchToNormalMode();
    }
  });

  revokeOptionalPermsBtn.addEventListener('click', () => {
    void (async () => {
      const broadRemoved = await PermissionsService.removeAllBroadGrants();
      const origins = await PermissionsService.getAllGrantedOrigins();
      for (const origin of origins) {
        await PermissionsService.removeOriginPermission(origin);
      }
      await refreshPermissionReadouts();
      hunterRevokeNotice.hidden = true;
      showSettingsStatus(broadRemoved || origins.length > 0 ? 'Optional site permissions revoked' : 'No optional permissions remained');
    })();
  });

  spBtnRemoveBroad.addEventListener('click', () => {
    void PermissionsService.removeAllBroadGrants().then((ok) => {
      void refreshPermissionReadouts();
      showSettingsStatus(ok ? 'Broad access removed' : 'Could not remove broad access', { isError: !ok });
    });
  });
  spBtnSwitchAllSites.addEventListener('click', () => {
    spModeAllSites.checked = true;
    void saveSettingsObject(readFormValues(), false).then(() => refreshPermissionReadouts());
  });
  spBtnGrantAllSites.addEventListener('click', () => {
    if (typeof chrome !== 'undefined' && chrome.permissions !== undefined && typeof chrome.permissions.request === 'function') {
      chrome.permissions.request({ origins: ['<all_urls>'] }, (granted) => {
        if (!granted) {
          showSettingsStatus('Broad permission denied.', { isError: true });
        } else {
          void refreshPermissionReadouts();
          showSettingsStatus('All-sites permission granted');
        }
      });
    }
  });

  // Live appearance preview
  const previewAppearance = () => {
    const theme = spSettingTheme.value === 'dark' || spSettingTheme.value === 'light' ? spSettingTheme.value : 'system';
    const density = spSettingDensity.value === 'compact' ? 'compact' : 'comfortable';
    const motion = spSettingMotion.value === 'always' || spSettingMotion.value === 'never' ? spSettingMotion.value : 'system';
    applyAppearance(theme, density, motion);
    updateDirtyUI();
  };
  spSettingTheme.addEventListener('change', previewAppearance);
  spSettingDensity.addEventListener('change', previewAppearance);
  spSettingMotion.addEventListener('change', previewAppearance);

  // Dirty tracking on all form inputs
  spRetainNoLimit.addEventListener('change', () => {
    spRetainDays.disabled = spRetainNoLimit.checked;
    updateDirtyUI();
  });

  const dirtyInputs: HTMLElement[] = [
    spModePerSite, spModeAllSites, spModeOff,
    spAlwaysSensitive, spAlwaysIgnore,
    spRetainDays, spRetainNoLimit, spMaxHistory,
    spSettingLeads, spSettingDeep, spSettingCred, spSettingMedia, spSettingMlShadow,
    spHunterUa, spHunterMaxRps, spHunterCustomHeaders, spSettingEvalMode,
    ...Array.from(sevCheckboxes),
  ];
  for (const el of dirtyInputs) {
    el.addEventListener('change', () => {
      if (el === spModePerSite || el === spModeAllSites || el === spModeOff) {
        void refreshPermissionReadouts();
      }
      updateDirtyUI();
    });
    if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
      if (el.type === 'text' || el.type === 'number' || el.tagName === 'TEXTAREA') {
        el.addEventListener('input', updateDirtyUI);
      }
    }
  }

  // Scope management events
  spActiveScopeSelect.addEventListener('change', () => {
    workingActiveScopeProfileId = spActiveScopeSelect.value.length > 0 ? spActiveScopeSelect.value : null;
    updateDirtyUI();
  });
  spBtnAddScopeProfile.addEventListener('click', () => {
    const newId = `profile-${Date.now()}`;
    workingScopeProfiles.push({
      id: newId,
      name: `Program ${workingScopeProfiles.length + 1}`,
      rules: [{ pattern: '*.example.com', type: 'include' }],
      lastReviewed: Date.now(),
    });
    if (workingActiveScopeProfileId === null || workingActiveScopeProfileId.length === 0) workingActiveScopeProfileId = newId;
    renderScopeProfiles();
    updateDirtyUI();
  });

  // Triage & Data Management actions
  spBtnClearTriage.addEventListener('click', () => {
    void callbacks.promptConfirm(
      'Reset Triage Data?',
      'Reset all persistent researcher triage annotations and notes? Private windows are unaffected.',
    ).then((ok) => {
      if (!ok) return;
      void TriageStore.clearAll({ isIncognito: false }).then(() => refreshDynamicReadouts());
    });
  });

  const showDataMsg = (msg: string, isError = false) => {
    spDataMgmtStatus.textContent = msg;
    spDataMgmtStatus.className = `status-message ${isError ? 'status-error' : 'status-success'}`;
  };

  spBtnDeleteOrigin.addEventListener('click', () => {
    const origin = parseDeletionOrigin(spDeleteOriginInput.value);
    if (origin === null) {
      showDataMsg('Enter only an HTTP or HTTPS origin, such as https://example.com.', true);
      spDeleteOriginInput.focus();
      return;
    }
    void LocalStorage.deleteOriginData(origin)
      .then(() => {
        spDeleteOriginInput.value = '';
        showDataMsg(`Deleted stored data for ${origin}.`);
      })
      .catch((err: unknown) => showDataMsg(`Failed: ${String(err)}`, true));
  });

  spBtnClearHistory.addEventListener('click', () => {
    void callbacks.promptConfirm('Clear audit history?', 'This removes saved audits and sign-in comparisons for every site. Earlier page records in this session stay separate.').then((ok) => {
      if (!ok) return;
      void LocalStorage.deleteAllHistory()
        .then(() => showDataMsg('Audit history cleared.'))
        .catch((err: unknown) => showDataMsg(`Failed: ${String(err)}`, true));
    });
  });

  spBtnClearPrivate.addEventListener('click', () => {
    void LocalStorage.deletePrivateRecords()
      .then(() => showDataMsg('Private records cleared.'))
      .catch((err: unknown) => showDataMsg(`Failed: ${String(err)}`, true));
  });

  spBtnClearAll.addEventListener('click', () => {
    void callbacks.promptConfirm('Reset ALL Local Data?', 'Permanently delete ALL settings, history, graphs, and recon data?').then((ok) => {
      if (!ok) return;
      void sendToBackground({ type: 'RESET_ALL_DATA' })
        .then(reply => {
          if (reply?.type !== 'RESET_ALL_DATA_RESPONSE' || reply.success !== true) {
            showDataMsg('Reset could not be confirmed. Check local data before retrying.', true);
            return;
          }
          showDataMsg('All local data reset.');
          void open();
        })
        .catch((err: unknown) => showDataMsg(`Failed: ${String(err)}`, true));
    });
  });

  spBtnResetRecon.addEventListener('click', () => {
    void callbacks.promptConfirm('Reset Recon Memory?', 'Clear all accumulated reconnaissance hosts, endpoints, and parameter names?').then((ok) => {
      if (!ok) return;
      spBtnResetRecon.disabled = true;
      void sendToBackground({ type: 'RECON_RESET' })
        .then(() => {
          spReconHostsCount.textContent = '0';
          spReconEndpointsCount.textContent = '0';
          spReconParamsCount.textContent = '0';
          spReconResetStatus.textContent = 'Recon memory cleared';
        })
        .catch(() => {
          spReconResetStatus.textContent = 'Failed to clear recon memory';
        })
        .finally(() => {
          spBtnResetRecon.disabled = false;
        });
    });
  });

  spBtnClearMediaDismissals.addEventListener('click', () => {
    spBtnClearMediaDismissals.disabled = true;
    void sendToBackground({ type: 'MEDIA_DISMISS_ACTION', action: 'clear_all' })
      .then(() => { spMediaDismissalsStatus.textContent = 'Media dismissals cleared'; })
      .catch(() => { spMediaDismissalsStatus.textContent = 'Failed to clear'; })
      .finally(() => { spBtnClearMediaDismissals.disabled = false; });
  });

  const refreshReviews = bindReviewControls('sp-', callbacks.promptConfirm);

  if (typeof chrome !== 'undefined' && chrome.storage?.onChanged !== undefined) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== 'local' || !(STORAGE_KEYS.SETTINGS in changes)) return;
      const newVal: unknown = changes[STORAGE_KEYS.SETTINGS]?.newValue;
      if (newVal !== undefined && typeof newVal === 'object' && newVal !== null) {
        applyPartialRemoteUpdate(migrateSettings(newVal));
      }
    });
  }

  async function open(targetSection?: string): Promise<void> {
    try {
      const fresh = await SettingsService.getSettings();
      callbacks.setCurrentSettings(fresh);
    } catch {
      // keep existing currentSettings fallback
    }
    populateFromSettings(callbacks.getCurrentSettings());
    viewSettings.hidden = false;
    settingsBody.scrollTop = 0;
    navigateToSection(targetSection ?? 'mode');
    void refreshPermissionReadouts();
    void refreshDynamicReadouts();
    void refreshReviews();
  }

  return {
    open,
    closeIfCleanOrPrompt,
    isDirty,
    syncModeVisuals,
    openHunterActivationFlow,
    switchToNormalMode,
    closeActiveGlossary: closeActiveGlossaryPopover,
  };
}
