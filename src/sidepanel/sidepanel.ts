/**
 * sidepanel.ts — Investigation Workspace & Attack Surface controller.
 *
 * Architecture:
 *  - 4-tab investigation model: Overview, Findings, Surface, Activity
 *  - Full functional parity: Graph, Radar, Leads, Chains, Recon, Timeline
 *  - ZERO innerHTML / outerHTML / insertAdjacentHTML (pure DOM & SVG text APIs)
 *  - d3-force simulation layout for Attack Surface Graph
 *  - Accessible table alternative (#node-list-table) via #toggle-node-table-btn
 *  - Security confirmation gates: Hunter 2-step gate, Credential liveness 4-step gate
 *  - Safe in-scope cURL export
 *  - Keyboard shortcuts (Ctrl+K palette, j/k navigation, p pin, v triage)
 */

import {
  forceSimulation,
  forceLink,
  forceManyBody,
  forceCenter,
  forceCollide,
  type Simulation,
  type SimulationNodeDatum,
  type SimulationLinkDatum,
} from 'd3-force';
import type {
  GraphNode,
  GraphEdge,
  AttackSurfaceGraph,
  TabState,
  SettingsV2,
  ApiEndpointState,
} from '../shared/types';
import type {
  Lead,
  ChainRule,
  ReconMemory,
  MediaCoverageSummary,
  MediaDismissalRecord,
} from '../leads/types';
import { createPrivacyView } from '../shared/privacy-notice-view';
import { sendToBackground } from '../shared/messaging';
import type {
  LeadStateUpdateMessage,
  PlanCredentialCheckResponse,
  ConfirmCredentialCheckResponse,
} from '../shared/messaging';
import { SIDEPANEL_PORT_NAME, DEFAULT_SETTINGS } from '../shared/constants';
import { SettingsService } from '../shared/settings';
import { dispositionReasons, falsePositiveReasons, isFalsePositiveReason, isReason, type FalsePositiveReason } from '../shared/reporting/disposition';
import type { ReviewUsefulnessRating } from '../shared/reporting/feature-snapshot';
import { TriageStore } from '../shared/reporting/triage-store';
import type { ResearcherReviewState } from '../shared/reporting/types';
import { PermissionsService, patternFromOrigin } from '../background/permissions';
import { isModeCaptureAllowed, isRestrictedUrl } from '../shared/gating';
import { formatScoreBreakdownSummary } from '../shared/filters';
import { registrableDomain } from '../rules/headers/subdomain-trust';
import { bootstrapAppearance, applyAppearance } from '../shared/appearance';
import {
  MAX_SMOKE_ENTRANCES,
  MAX_RADAR_PINGS_PER_UPDATE,
  recordBoundedSeenId,
  attachOneShotMotionClass,
  attachSvgPingCleanup,
  leadsSignature,
  setGradeClass,
  shouldTriggerGradeReveal,
} from '../shared/motion';
import {
  generateObservedPathWordlist,
  generateObservedParameterWordlist,
  formatLeadsReportMarkdown,
  formatLeadsReportJson,
  formatSanitizedCaseMarkdown,
  formatSanitizedCaseJson,
  formatLeadsReportCsv,
  mediaCoverageReport,
  mediaCoverageText,
  formatLeadsReportSarif,
} from '../leads/export/export';
import { getExplanationForRule } from '../leads/explanation';
import { generateCorsProofHarness, generateGraphqlIntrospectionCurl, generateObservedPostmanCollection } from '../leads/export/handoff';
import { exportNavigationHar } from '../leads/export/har';
import { isCleanClipboardLocation } from '../shared/reporting/clipboard';
import { CHAINS, buildChainLinkSummary, MAX_CHAIN_NEIGHBORS } from '../leads/chains/chains';
import { explainLeadPriority } from '../leads/ranking/ranking';
import {
  buildNoveltyCheckpointPayload,
  classifyLeadNovelty,
  filterAndSortLeads,
  parseNoveltyCheckpointPayload,
  resolveFocusedLeadId,
  stepFocusedLeadId,
  summarizeLeadStatuses,
  type LeadSortMode,
  type LeadStatusFilter,
} from '../leads/ranking/queue-view';
import { activeCapabilityOf, planActiveProbe } from '../leads/verify/active';
import {
  buildEvidenceDetailsContainerId,
  buildEvidenceDetailsViewModel,
  EVIDENCE_DETAILS_SHOW_LABEL,
  EVIDENCE_DETAILS_HIDE_LABEL,
  type EvidenceDetailsViewModel,
} from '../leads/sieve/evidence-details';
import {
  DEFAULT_SIDEPANEL_ZOOM,
  MIN_SIDEPANEL_ZOOM,
  MAX_SIDEPANEL_ZOOM,
  SIDEPANEL_ZOOM_STORAGE_KEY,
  clampSidepanelZoom,
  computeWheelZoom,
  computePinchZoom,
  stepSidepanelZoom,
  formatZoomPercent,
  applyRootZoomStyles,
} from '../shared/zoom';
import { initFullSidepanelSettings, type FullSettingsController } from './settings-full';
import { isHunterModeActive } from '../shared/hunter-mode';

import { sanitizeUrlForStorage } from '../rules/utils';
import { safeSessionIssue, sessionMessages, supportPreview, type RefreshIssue, type SessionIssue } from '../shared/local-status';
import { dashboardSnapshot, type DashboardAccess, type PreviewRow } from './dashboard';
import { mountGlossaryButtons } from '../shared/glossary-ui';

const SVG_NS = 'http://www.w3.org/2000/svg';
const WIDTH = 600;
const HEIGHT = 450;

interface SimNode extends SimulationNodeDatum, GraphNode {
  id: string;
}

interface SimLink extends SimulationLinkDatum<SimNode> {
  source: SimNode | string;
  target: SimNode | string;
  type: GraphEdge['type'];
  severity: GraphEdge['severity'];
}

function getEl<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el as T;
}

function getSvgEl<T extends SVGElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing SVG element #${id}`);
  return el as unknown as T;
}

let activeSimulation: Simulation<SimNode, undefined> | null = null;
const nodePositions = new Map<string, { x: number; y: number }>();
let lastGraphKey = '';
let currentSettings: SettingsV2 = { ...DEFAULT_SETTINGS };

function graphTopologyKey(nodes: GraphNode[], edges: GraphEdge[]): string {
  const nodeIds = nodes.map((n) => n.hostname).sort().join(',');
  const edgeIds = edges.map((e) => `${e.source}>${e.target}`).sort().join(',');
  return `${nodeIds}|${edgeIds}`;
}

const FAMILIES: Array<{ id: string; name: string }> = [
  { id: 'F1', name: 'Secrets' },
  { id: 'F2', name: 'Endpoints' },
  { id: 'F3', name: 'Source Maps' },
  { id: 'F4', name: 'Auth' },
  { id: 'F5', name: 'Params' },
  { id: 'F6', name: 'CORS/Headers' },
  { id: 'F7', name: 'Response Body' },
  { id: 'F8', name: 'Cloud/Recon' },
];

document.addEventListener('DOMContentLoaded', () => {
  // ── Primary Navigation Tabs ──────────────────────────────────
  const tabOverview = getEl<HTMLButtonElement>('tab-overview');
  const tabFindings = getEl<HTMLButtonElement>('tab-findings');
  const tabSurface = getEl<HTMLButtonElement>('tab-surface');
  const tabActivity = getEl<HTMLButtonElement>('tab-activity');

  // Tab badges
  const tabLeadsBadge = getEl<HTMLSpanElement>('tab-leads-badge');
  const tabChainsBadge = getEl<HTMLSpanElement>('tab-chains-badge');
  const tabActivityBadge = getEl<HTMLSpanElement>('tab-activity-badge');

  // Views
  const viewOverview = getEl<HTMLDivElement>('view-overview');
  const viewFindings = getEl<HTMLDivElement>('view-findings');
  const viewSurface = getEl<HTMLDivElement>('view-surface');
  const viewActivity = getEl<HTMLDivElement>('view-activity');

  // Header controls
  const zoomOutBtn = getEl<HTMLButtonElement>('zoom-out-btn');
  const zoomResetBtn = getEl<HTMLButtonElement>('zoom-reset-btn');
  const zoomInBtn = getEl<HTMLButtonElement>('zoom-in-btn');
  const refreshBtn = getEl<HTMLButtonElement>('refresh-btn');
  const optionsLink = getEl<HTMLAnchorElement>('options-link');
  const paletteOpenBtn = getEl<HTMLButtonElement>('palette-open-btn');

  // ── Lossless Sidepanel Pinch & Mouse Zoom ─────────────────────
  let currentZoom = DEFAULT_SIDEPANEL_ZOOM;
  let zoomSaveTimer: ReturnType<typeof setTimeout> | null = null;
  let activePinchStartDist: number | null = null;
  let activePinchStartZoom = DEFAULT_SIDEPANEL_ZOOM;

  function persistZoomSoon(zoomVal: number): void {
    if (zoomSaveTimer !== null) {
      clearTimeout(zoomSaveTimer);
    }
    zoomSaveTimer = setTimeout(() => {
      zoomSaveTimer = null;
      try {
        chrome.storage?.local?.set({ [SIDEPANEL_ZOOM_STORAGE_KEY]: zoomVal }, () => {
          void chrome.runtime?.lastError;
        });
      } catch {
        // Safe fallback when storage API is restricted
      }
      try {
        localStorage.setItem(SIDEPANEL_ZOOM_STORAGE_KEY, String(zoomVal));
      } catch {
        // Ignore storage errors
      }
    }, 150);
  }

  function applySidepanelZoom(nextZoom: number, persist = true): number {
    const normalized = applyRootZoomStyles(document.documentElement, nextZoom);
    currentZoom = normalized;

    const pct = formatZoomPercent(normalized);
    zoomResetBtn.textContent = pct;
    zoomResetBtn.setAttribute('aria-label', `Reset zoom, current ${pct}`);
    zoomOutBtn.disabled = normalized <= MIN_SIDEPANEL_ZOOM;
    zoomInBtn.disabled = normalized >= MAX_SIDEPANEL_ZOOM;

    if (normalized > DEFAULT_SIDEPANEL_ZOOM) {
      document.documentElement.setAttribute('data-zoom-state', 'in');
    } else if (normalized < DEFAULT_SIDEPANEL_ZOOM) {
      document.documentElement.setAttribute('data-zoom-state', 'out');
    } else {
      document.documentElement.removeAttribute('data-zoom-state');
    }

    if (persist) {
      persistZoomSoon(normalized);
    }
    return normalized;
  }

  function getTouchDistance(touches: TouchList): number | null {
    if (touches.length !== 2) return null;
    const t0 = touches[0];
    const t1 = touches[1];
    if (t0 === undefined || t1 === undefined) return null;
    return Math.hypot(t1.clientX - t0.clientX, t1.clientY - t0.clientY);
  }

  applySidepanelZoom(DEFAULT_SIDEPANEL_ZOOM, false);

  try {
    const lsRaw = localStorage.getItem(SIDEPANEL_ZOOM_STORAGE_KEY);
    if (lsRaw !== null && lsRaw.length > 0) {
      const parsed = Number(lsRaw);
      if (Number.isFinite(parsed)) {
        applySidepanelZoom(clampSidepanelZoom(parsed), false);
      }
    }
  } catch {
    // Ignore localStorage failures
  }

  try {
    chrome.storage?.local?.get(SIDEPANEL_ZOOM_STORAGE_KEY, (items) => {
      if (chrome.runtime?.lastError) return;
      const record = items as Record<string, unknown> | undefined;
      const saved = record?.[SIDEPANEL_ZOOM_STORAGE_KEY];
      if (typeof saved === 'number' && Number.isFinite(saved)) {
        applySidepanelZoom(saved, false);
      }
    });
  } catch {
    // Ignore storage API unavailability
  }

  zoomOutBtn.addEventListener('click', () => {
    applySidepanelZoom(stepSidepanelZoom(currentZoom, -1));
  });

  zoomInBtn.addEventListener('click', () => {
    applySidepanelZoom(stepSidepanelZoom(currentZoom, 1));
  });

  zoomResetBtn.addEventListener('click', () => {
    applySidepanelZoom(DEFAULT_SIDEPANEL_ZOOM);
  });

  window.addEventListener(
    'wheel',
    (e: WheelEvent) => {
      if (!e.ctrlKey) return;
      e.preventDefault();
      applySidepanelZoom(computeWheelZoom(currentZoom, e.deltaY, e.deltaMode));
    },
    { passive: false },
  );

  window.addEventListener(
    'touchstart',
    (e: TouchEvent) => {
      const dist = getTouchDistance(e.touches);
      if (dist !== null) {
        activePinchStartDist = dist;
        activePinchStartZoom = currentZoom;
      }
    },
    { passive: true },
  );

  window.addEventListener(
    'touchmove',
    (e: TouchEvent) => {
      if (e.touches.length !== 2 || activePinchStartDist === null) return;
      const dist = getTouchDistance(e.touches);
      if (dist === null) return;
      e.preventDefault();
      applySidepanelZoom(computePinchZoom(activePinchStartZoom, activePinchStartDist, dist));
    },
    { passive: false },
  );

  const resetActivePinch = (e: TouchEvent) => {
    if (e.touches.length < 2) {
      activePinchStartDist = null;
    }
  };
  window.addEventListener('touchend', resetActivePinch, { passive: true });
  window.addEventListener('touchcancel', resetActivePinch, { passive: true });

  // Overview elements
  const overviewOriginVal = getEl<HTMLSpanElement>('overview-origin-val');
  const overviewModePill = getEl<HTMLSpanElement>('overview-mode-pill');
  const overviewApexVal = getEl<HTMLSpanElement>('overview-apex-val');
  const overviewGradeBadge = getEl<HTMLDivElement>('overview-grade-badge');
  const overviewScoreVal = getEl<HTMLSpanElement>('overview-score-val');
  const overviewQualityVal = getEl<HTMLSpanElement>('overview-quality-val');
  const spCaptureBar = getEl<HTMLDivElement>('sp-capture-bar');
  const spScanShuriken = document.getElementById('sp-scan-shuriken') as unknown as SVGSVGElement;
  const spCaptureStatus = getEl<HTMLSpanElement>('sp-capture-status');
  const spCaptureBtn = getEl<HTMLButtonElement>('sp-capture-btn');
  const spReloadCaptureBtn = getEl<HTMLButtonElement>('sp-reload-capture-btn');

  mountGlossaryButtons(viewOverview);
  const overviewWhy = getEl<HTMLParagraphElement>('overview-action-why');
  const overviewUpdated = getEl<HTMLTimeElement>('overview-updated');
  const gradeReason = getEl<HTMLParagraphElement>('overview-grade-reason');
  const viewAll = getEl<HTMLButtonElement>('overview-view-all');
  const coverageDetails = getEl<HTMLDetailsElement>('coverage-details');
  const overviewActionText = getEl<HTMLParagraphElement>('overview-action-text');
  const overviewActionCta = getEl<HTMLButtonElement>('overview-action-cta');

  const overviewCoverageStatus = getEl<HTMLSpanElement>('overview-coverage-status');
  const overviewHopsVal = getEl<HTMLSpanElement>('overview-hops-val');
  const overviewCacheVal = getEl<HTMLSpanElement>('overview-cache-val');
  const overviewSwVal = getEl<HTMLSpanElement>('overview-sw-val');
  const overviewScopeVal = getEl<HTMLSpanElement>('overview-scope-val');
  const overviewBlindspotsContainer = getEl<HTMLDivElement>('overview-blindspots-container');
  const overviewBlindspotsList = getEl<HTMLUListElement>('overview-blindspots-list');

  const overviewHygieneCount = getEl<HTMLSpanElement>('overview-hygiene-count');
  const overviewHygieneList = getEl<HTMLDivElement>('overview-hygiene-list');
  const siteIssues = getEl<HTMLElement>('site-issues');

  const radarSeverityFilter = getEl<HTMLSelectElement>('radar-severity-filter');
  const spRadarRings = getSvgEl<SVGGElement>('sp-radar-rings');
  const spRadarAxes = getSvgEl<SVGGElement>('sp-radar-axes');
  const spRadarBlips = getSvgEl<SVGGElement>('sp-radar-blips');
  const statCountCritical = getEl<HTMLSpanElement>('stat-count-critical');
  const statCountHigh = getEl<HTMLSpanElement>('stat-count-high');
  const statCountMedium = getEl<HTMLSpanElement>('stat-count-medium');
  const statCountLow = getEl<HTMLSpanElement>('stat-count-low');
  const statCountInfo = getEl<HTMLSpanElement>('stat-count-info');

  // Surface Subnav & Lenses
  const surfaceSubtabGraph = getEl<HTMLButtonElement>('surface-subtab-graph');
  const surfaceSubtabChains = getEl<HTMLButtonElement>('surface-subtab-chains');
  const surfaceSubtabRecon = getEl<HTMLButtonElement>('surface-subtab-recon');
  const surfaceSubtabSubdomains = getEl<HTMLButtonElement>('surface-subtab-subdomains');
  const surfaceChainsCount = getEl<HTMLSpanElement>('surface-chains-count');

  const viewGraph = getEl<HTMLDivElement>('view-graph');
  const viewChains = getEl<HTMLDivElement>('view-chains');
  const viewRecon = getEl<HTMLDivElement>('view-recon');
  const viewSubdomains = getEl<HTMLDivElement>('view-subdomains');

  // Graph elements
  const toggleNodeTableBtn = (document.getElementById('toggle-node-table-btn') ??
    document.getElementById('view-toggle-btn')) as HTMLButtonElement;
  const evalBanner = getEl<HTMLDivElement>('eval-banner');
  const apexDomainVal = getEl<HTMLSpanElement>('apex-domain-val');
  const nodesCountVal = getEl<HTMLSpanElement>('nodes-count-val');
  const edgesCountVal = getEl<HTMLSpanElement>('edges-count-val');
  const graphLoading = getEl<HTMLDivElement>('graph-loading');
  const graphEmpty = getEl<HTMLDivElement>('graph-empty');
  const edgesGroup = getSvgEl<SVGGElement>('edges-group');
  const nodesGroup = getSvgEl<SVGGElement>('nodes-group');

  // Node details drawer
  const nodeDetails = getEl<HTMLElement>('node-details');
  const nodeHostname = getEl<HTMLHeadingElement>('node-hostname');
  const closeDetailsBtn = getEl<HTMLButtonElement>('close-details-btn');
  const nodeRole = getEl<HTMLSpanElement>('node-role');
  const nodeDiscoveredVia = getEl<HTMLSpanElement>('node-discovered-via');
  const nodeGrade = getEl<HTMLSpanElement>('node-grade');
  const nodeScope = getEl<HTMLSpanElement>('node-scope');
  const nodeLastSeen = getEl<HTMLSpanElement>('node-last-seen');

  // Findings elements
  const leadsSearchInput = getEl<HTMLInputElement>('leads-search-input');
  const leadsFilterFamily = getEl<HTMLSelectElement>('leads-filter-family');
  const leadsFilterTier = getEl<HTMLSelectElement>('leads-filter-tier');
  const leadsFilterScope = getEl<HTMLSelectElement>('leads-filter-scope');
  const leadsFilterStatus = getEl<HTMLSelectElement>('leads-filter-status');
  const leadsSortMode = getEl<HTMLSelectElement>('leads-sort-mode');
  const leadsStatusCounts = getEl<HTMLSpanElement>('leads-status-counts');
  const leadsFilterNewOnly = getEl<HTMLInputElement>('leads-filter-new-only');
  const leadsFilterChainOnly = getEl<HTMLInputElement>('leads-filter-chain-only');
  const leadsA11yStatus = getEl<HTMLSpanElement>('leads-a11y-status');
  const noveltyCheckpointBtn = getEl<HTMLButtonElement>('leads-set-checkpoint');
  const noveltyCheckpointStatus = getEl<HTMLSpanElement>('leads-checkpoint-status');
  const exportLeadsMdBtn = getEl<HTMLButtonElement>('export-leads-md-btn');
  const exportLeadsJsonBtn = getEl<HTMLButtonElement>('export-leads-json-btn');
  const exportLeadsSarifBtn = getEl<HTMLButtonElement>('export-leads-sarif-btn');
  const exportLeadsCsvBtn = getEl<HTMLButtonElement>('export-leads-csv-btn');
  const exportPostmanBtn = getEl<HTMLButtonElement>('export-postman-btn');
  const spLeadsEmpty = getEl<HTMLDivElement>('sp-leads-empty');
  const spLeadsList = getEl<HTMLDivElement>('sp-leads-list');
  const reviewSummaryCounts = getEl<HTMLSpanElement>('review-summary-counts');
  const reviewSummaryFamilies = getEl<HTMLSpanElement>('review-summary-families');
  const mediaSection = getEl<HTMLElement>('sp-media-section');
  const mediaCountBadge = getEl<HTMLSpanElement>('media-count-badge');
  const mediaFilterClass = getEl<HTMLSelectElement>('media-filter-class');
  const mediaShowAllToggle = getEl<HTMLInputElement>('media-show-all-toggle');
  const mediaShowDismissedToggle = getEl<HTMLInputElement>('media-show-dismissed-toggle');
  const mediaCoverageBanner = getEl<HTMLDivElement>('sp-media-coverage-banner');
  const mediaEmpty = getEl<HTMLDivElement>('sp-media-empty');
  const mediaList = getEl<HTMLDivElement>('sp-media-list');

  // Chains elements
  const chainsActiveBadge = getEl<HTMLSpanElement>('chains-active-badge');
  const chainsListContainer = getEl<HTMLDivElement>('chains-list-container');

  // Recon elements
  const downloadPathWordlistBtn = getEl<HTMLButtonElement>('download-path-wordlist-btn');
  const downloadParamWordlistBtn = getEl<HTMLButtonElement>('download-param-wordlist-btn');
  const resetReconBtn = getEl<HTMLButtonElement>('reset-recon-btn');
  const reconHostsCount = getEl<HTMLSpanElement>('recon-hosts-count');
  const reconEndpointsCount = getEl<HTMLSpanElement>('recon-endpoints-count');
  const reconParamsCount = getEl<HTMLSpanElement>('recon-params-count');
  const reconBucketsCount = getEl<HTMLSpanElement>('recon-buckets-count');
  const reconSubtabEndpoints = getEl<HTMLButtonElement>('recon-subtab-endpoints');
  const reconSubtabParams = getEl<HTMLButtonElement>('recon-subtab-params');
  const reconSubtabHosts = getEl<HTMLButtonElement>('recon-subtab-hosts');
  const reconSubtabBuckets = getEl<HTMLButtonElement>('recon-subtab-buckets');
  const reconSectionEndpoints = getEl<HTMLDivElement>('recon-section-endpoints');
  const reconSectionParams = getEl<HTMLDivElement>('recon-section-params');
  const reconSectionHosts = getEl<HTMLDivElement>('recon-section-hosts');
  const reconSectionBuckets = getEl<HTMLDivElement>('recon-section-buckets');
  const reconEndpointsList = getEl<HTMLDivElement>('recon-endpoints-list');
  const reconParamsList = getEl<HTMLDivElement>('recon-params-list');
  const reconHostsList = getEl<HTMLDivElement>('recon-hosts-list');
  const reconBucketsList = getEl<HTMLDivElement>('recon-buckets-list');

  // Subdomain & API elements
  const subdomainEscalationPill = getEl<HTMLSpanElement>('subdomain-escalation-pill');
  const subdomainVectorsList = getEl<HTMLDivElement>('subdomain-vectors-list');
  const subdomainVectorsEmpty = getEl<HTMLDivElement>('subdomain-vectors-empty');
  const apiEndpointsCount = getEl<HTMLSpanElement>('api-endpoints-count');
  const apiEndpointsList = getEl<HTMLDivElement>('api-endpoints-list');
  const apiEndpointsEmpty = getEl<HTMLDivElement>('api-endpoints-empty');

  // Activity subnav & streams
  const activitySubtabTimeline = getEl<HTMLButtonElement>('activity-subtab-timeline');
  const activitySubtabLedger = getEl<HTMLButtonElement>('activity-subtab-ledger');
  const viewTimeline = getEl<HTMLDivElement>('view-timeline');
  const viewLedger = getEl<HTMLDivElement>('view-ledger');
  const timelineCountBadge = getEl<HTMLSpanElement>('timeline-count-badge');
  const ledgerCountBadge = getEl<HTMLSpanElement>('ledger-count-badge');
  const timelineEmpty = getEl<HTMLDivElement>('timeline-empty');
  const timelineStream = getEl<HTMLDivElement>('timeline-stream');
  const ledgerEmpty = getEl<HTMLDivElement>('ledger-empty');
  const ledgerStream = getEl<HTMLDivElement>('ledger-stream');

  // Command palette elements
  const cmdPaletteDialog = getEl<HTMLDialogElement>('command-palette-dialog');
  const cmdPaletteCloseBtn = getEl<HTMLButtonElement>('cmd-palette-close-btn');
  const cmdPaletteInput = getEl<HTMLInputElement>('cmd-palette-input');
  const cmdPaletteResults = getEl<HTMLUListElement>('cmd-palette-results');

  // In-Panel Full Settings overlay container & navigation memory
  const viewSettings = getEl<HTMLDivElement>('view-settings');
  let lastActiveTabBeforeSettings: string = 'tab-overview';
  let lastFocusedElementBeforeSettings: HTMLElement | null = null;

  // State
  let activeTabId: number | null = null;
  let activeTabUrl: string = '';
  let activeApexDomain: string = '';
  let activeOrigin: string = '';
  let isListView = false;
  let currentTabState: TabState | null = null;
  let tabStateResolved = false;
  let captureControlsSeq = 0;
  let access: DashboardAccess = 'checking';
  let settingsReady = false;
  let lastSuccess = 0;
  let refreshIssue: RefreshIssue | null = null;
  let accessIssue: RefreshIssue | null = null;
  let sessionIssue: SessionIssue | null = null;
  let listIssue: RefreshIssue | null = null;
  const cleanupNote = getEl<HTMLElement>('private-cleanup-status');
  let cleanupRevision = 0;
  function showCleanupStatus(pending: boolean): void {
    cleanupNote.hidden = !pending;
    cleanupNote.textContent = pending
      ? 'Private tab cleanup could not be confirmed. Temporary records may remain. Close private windows and check browser storage access. ACULYX retries on startup and during maintenance.'
      : '';
  }
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'session' || !('privateCleanupPending' in changes)) return;
    cleanupRevision++;
    showCleanupStatus(changes['privateCleanupPending']?.newValue === true);
  });
  void chrome.storage.session?.get('privateCleanupPending').then(result => {
    if (cleanupRevision === 0) showCleanupStatus(result['privateCleanupPending'] === true);
  }).catch(() => { if (cleanupRevision === 0) showCleanupStatus(true); });
  const supportDetails = getEl<HTMLDetailsElement>('support-details');
  const diagnosticPreview = getEl<HTMLElement>('local-diagnostics');
  getEl('save-diagnostics').addEventListener('click', () => {
    if (supportDetails.hidden || !supportDetails.open || !canExportPage()) return;
    const json = supportPreview(access === 'error' ? accessIssue : refreshIssue ?? listIssue, sessionIssue);
    if (json !== diagnosticPreview.textContent) return;
    const url = URL.createObjectURL(new Blob([json], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'aculyx-status.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  let pageEpoch = 0;
  let requestId = 0;
  let leadRequest = 0;
  let privateTab = false;

  function canExportPage(): boolean {
    return !privateTab && chrome.extension?.inIncognitoContext !== true && currentTabState?.isIncognito !== true;
  }

  function canExportItem(item: Lead | null): boolean {
    return canExportPage() && item !== null && (currentLeads.includes(item) || currentMediaLeads.includes(item));
  }
  let waitingForLeads = true;
  let retentionNote = '';

  let radarLeads: Lead[] = [];
  const deniedCaptureOrigins = new Set<string>();
  const seenLeadCardIds = new Set<string>();
  let lastHygieneSig = '';
  let lastRecentSig = '';
  const INITIAL_FINDINGS_SMOKE_CAP = 5;
  let lastOverviewGradeKey = '';
  let cancelOverviewGradeReveal: (() => void) | null = null;
  const seenRadarLeadIds = new Set<string>();
  let seenMotionOrigin = '';
  let lastLeadsSig = '';
  let initialFindingsRevealDone = false;
  let refreshSpinUntil = 0;
  let refreshSpinTimer: ReturnType<typeof setTimeout> | null = null;

  function resetOneShotMotionReplay(): void {
    lastOverviewGradeKey = '';
    lastHygieneSig = '';
    lastRecentSig = '';
    lastLeadsSig = '';
    initialFindingsRevealDone = false;
    seenLeadCardIds.clear();
    seenRadarLeadIds.clear();
    expandedEvidenceLeadIds.clear();
  }

  let currentLeads: Lead[] = [];
  let noveltyCheckpointMap: Map<string, string> | null = null;
  let noveltyCheckpointScope = '';
  let currentMediaLeads: Lead[] = [];
  let currentMediaCoverage: MediaCoverageSummary | null = null;
  let currentMediaDismissals: MediaDismissalRecord[] = [];
  let activeChains: Array<{ chain: ChainRule; matchedLeads: Lead[] }> = [];
  let currentRecon: ReconMemory = { hosts: [], params: [], endpoints: [], buckets: [] };
  let focusedLeadId: string | null = null;
  let lastReturnFocusEl: HTMLElement | null = null;
  const expandedEvidenceLeadIds = new Set<string>();
  const reviewAnnotationById = new Map<string, ResearcherReviewState>();
  let reviewSummaryRequest = 0;

  function currentNoveltyScope(): string {
    return `${activeTabId ?? 'no-tab'}|${activeOrigin || 'no-origin'}`;
  }

  function loadNoveltyCheckpoint(): Map<string, string> | null {
    const scope = currentNoveltyScope();
    if (scope !== noveltyCheckpointScope) {
      noveltyCheckpointScope = scope;
      noveltyCheckpointMap = null;
      try {
        const raw = sessionStorage.getItem(`aculyx-novelty-checkpoint:${scope}`);
        const parsed: unknown = raw === null ? null : JSON.parse(raw);
        noveltyCheckpointMap = parseNoveltyCheckpointPayload(parsed);
      } catch {
        noveltyCheckpointMap = null;
      }
    }
    return noveltyCheckpointMap;
  }

  function renderNoveltyCheckpointStatus(): void {
    const checkpoint = loadNoveltyCheckpoint();
    noveltyCheckpointStatus.textContent = checkpoint === null
      ? 'No checkpoint set in this session.'
      : `Checkpoint set (${checkpoint.size} findings); later IDs or material changes are highlighted.`;
    noveltyCheckpointBtn.disabled = activeTabId === null || currentLeads.length === 0;
  }

  noveltyCheckpointBtn.addEventListener('click', () => {
    const scope = currentNoveltyScope();
    const { map, serialized } = buildNoveltyCheckpointPayload(currentLeads);
    noveltyCheckpointScope = scope;
    noveltyCheckpointMap = map;
    try {
      sessionStorage.setItem(`aculyx-novelty-checkpoint:${scope}`, JSON.stringify(serialized));
    } catch {
      // Keep the checkpoint in this sidepanel session if storage is unavailable.
    }
    renderNoveltyCheckpointStatus();
    renderLeadsList();
  });

  // ── Navigation Tab Switching ─────────────────────────────────
  const primaryTabs = [
    { id: 'tab-overview', btn: tabOverview, view: viewOverview, bodyClass: 'view-overview' },
    { id: 'tab-findings', btn: tabFindings, view: viewFindings, bodyClass: 'view-findings' },
    { id: 'tab-surface', btn: tabSurface, view: viewSurface, bodyClass: 'view-surface' },
    { id: 'tab-activity', btn: tabActivity, view: viewActivity, bodyClass: 'view-activity' },
  ];

  function switchTab(tabId: string): void {
    let resolvedId = tabId;
    if (tabId === 'tab-leads') resolvedId = 'tab-findings';
    if (tabId === 'tab-graph') resolvedId = 'tab-surface';
    if (tabId === 'tab-radar') resolvedId = 'tab-overview';
    if (tabId === 'tab-chains') {
      resolvedId = 'tab-surface';
      switchSurfaceSubtab('surface-subtab-chains');
    }
    if (tabId === 'tab-recon') {
      resolvedId = 'tab-surface';
      switchSurfaceSubtab('surface-subtab-recon');
    }
    if (tabId === 'tab-timeline') {
      resolvedId = 'tab-activity';
      switchActivitySubtab('activity-subtab-timeline');
    }

    for (const t of primaryTabs) {
      const isSelected = t.id === resolvedId;
      t.btn.classList.toggle('active', isSelected);
      t.btn.setAttribute('aria-selected', isSelected ? 'true' : 'false');
      t.btn.tabIndex = isSelected ? 0 : -1;
      t.view.hidden = !isSelected;
      t.view.classList.toggle('active', isSelected);
      document.body.classList.toggle(t.bodyClass, isSelected);
    }

    viewSettings.hidden = true;
    optionsLink.classList.remove('active');
    updateRadarSweepState();

    // Trigger rendering for activated view
    if (resolvedId === 'tab-overview') {
      renderOverviewView();
    } else if (resolvedId === 'tab-findings') {
      renderLeadsList();
    } else if (resolvedId === 'tab-surface') {
      const activeSurfaceLens = document.querySelector('.surface-subtab.active')?.id ?? 'surface-subtab-graph';
      switchSurfaceSubtab(activeSurfaceLens);
    } else if (resolvedId === 'tab-activity') {
      renderTimeline();
      renderCoverageLedger();
    }
  }

  let pendingTabFocus: number | undefined;
  primaryTabs.forEach(({ btn, id }, index) => {
    btn.tabIndex = btn.getAttribute('aria-selected') === 'true' ? 0 : -1;
    btn.addEventListener('click', () => {
      if (viewSettings.hidden) switchTab(id);
      else void fullSettings.closeIfCleanOrPrompt().then(() => {
        if (viewSettings.hidden) { switchTab(id); btn.focus(); }
      });
    });
    btn.addEventListener('keydown', event => {
      if (event.altKey || event.metaKey || event.ctrlKey) return;
      const count = primaryTabs.length;
      const selected = primaryTabs.findIndex(tab => tab.btn.getAttribute('aria-selected') === 'true');
      const from = selected < 0 ? index : selected;
      const next = event.key === 'Home' ? 0 : event.key === 'End' ? count - 1 :
        event.key === 'ArrowRight' ? (from + 1) % count :
        event.key === 'ArrowLeft' ? (from + count - 1) % count : -1;
      const target = primaryTabs[next];
      if (!target) return;
      event.preventDefault();
      if (!viewSettings.hidden) {
        target.btn.click();
        return;
      }
      switchTab(target.id);
      // NVDA can announce the same tab twice when selection and focus change
      // together. Coalesce rapid arrows and never pull focus back into the bar.
      window.clearTimeout(pendingTabFocus);
      pendingTabFocus = window.setTimeout(() => {
        if (document.activeElement === btn && target.btn.getAttribute('aria-selected') === 'true') {
          target.btn.focus({ preventScroll: true });
        }
      }, 50);
    });
  });

  // ── Surface Subtabs ──────────────────────────────────────────
  function bindSubtabs(buttons: HTMLButtonElement[], select: (id: string) => void): void {
    buttons.forEach((button, index) => {
      button.tabIndex = button.getAttribute('aria-selected') === 'true' ? 0 : -1;
      const target = button.dataset.target;
      if (target !== undefined) button.setAttribute('aria-controls', target);
      button.addEventListener('click', () => select(button.id));
      button.addEventListener('keydown', event => {
        if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
        const count = buttons.length;
        const next = event.key === 'Home' ? 0 : event.key === 'End' ? count - 1 :
          event.key === 'ArrowRight' ? (index + 1) % count :
          event.key === 'ArrowLeft' ? (index + count - 1) % count : -1;
        const destination = buttons[next];
        if (!destination) return;
        event.preventDefault();
        select(destination.id);
        destination.focus();
      });
    });
  }

  function switchSurfaceSubtab(subtabId: string): void {
    const subtabs = [
      { id: 'surface-subtab-graph', btn: surfaceSubtabGraph, panel: viewGraph },
      { id: 'surface-subtab-chains', btn: surfaceSubtabChains, panel: viewChains },
      { id: 'surface-subtab-recon', btn: surfaceSubtabRecon, panel: viewRecon },
      { id: 'surface-subtab-subdomains', btn: surfaceSubtabSubdomains, panel: viewSubdomains },
    ];

    for (const st of subtabs) {
      const isActive = st.id === subtabId;
      st.btn.classList.toggle('active', isActive);
      st.btn.tabIndex = isActive ? 0 : -1;
      st.btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
      st.panel.hidden = !isActive;
      st.panel.classList.toggle('active', isActive);
    }

    if (subtabId === 'surface-subtab-graph') {
      if (activeApexDomain.length > 0) {
        void fetchAndRenderGraph(activeApexDomain, activeTabId);
      }
    } else if (subtabId === 'surface-subtab-chains') {
      renderChainsView();
    } else if (subtabId === 'surface-subtab-recon') {
      void fetchAndRenderRecon();
    } else if (subtabId === 'surface-subtab-subdomains') {
      renderSubdomainTrustAndApis();
    }
  }

  bindSubtabs([surfaceSubtabGraph, surfaceSubtabChains, surfaceSubtabRecon, surfaceSubtabSubdomains], switchSurfaceSubtab);

  // ── Activity Subtabs ─────────────────────────────────────────
  function switchActivitySubtab(subtabId: string): void {
    const isTimeline = subtabId === 'activity-subtab-timeline';
    activitySubtabTimeline.tabIndex = isTimeline ? 0 : -1;
    activitySubtabLedger.tabIndex = isTimeline ? -1 : 0;
    activitySubtabTimeline.classList.toggle('active', isTimeline);
    activitySubtabTimeline.setAttribute('aria-selected', isTimeline ? 'true' : 'false');
    viewTimeline.hidden = !isTimeline;
    viewTimeline.classList.toggle('active', isTimeline);

    activitySubtabLedger.classList.toggle('active', !isTimeline);
    activitySubtabLedger.setAttribute('aria-selected', !isTimeline ? 'true' : 'false');
    viewLedger.hidden = isTimeline;
    viewLedger.classList.toggle('active', !isTimeline);

    if (isTimeline) {
      renderTimeline();
    } else {
      renderCoverageLedger();
    }
  }

  bindSubtabs([activitySubtabTimeline, activitySubtabLedger], switchActivitySubtab);

  // ── View Toggle (Graph vs List for graph view) ───────────────
  toggleNodeTableBtn.addEventListener('click', () => {
    isListView = !isListView;
    document.body.classList.toggle('view-graph', !isListView);
    document.body.classList.toggle('view-list', isListView);
    toggleNodeTableBtn.textContent = isListView ? 'Graph view' : 'List view';
    toggleNodeTableBtn.setAttribute('aria-pressed', isListView ? 'true' : 'false');
  });

  const fullSettings: FullSettingsController = initFullSidepanelSettings({
    getCurrentSettings: () => currentSettings,
    setCurrentSettings: (s) => {
      const prevReduced = currentSettings.reducedMotion;
      currentSettings = s;
      if (s.reducedMotion !== 'always' && prevReduced !== s.reducedMotion) {
        resetOneShotMotionReplay();
      }
    },
    getActiveTabOrigin: () => (activeOrigin.length > 0 ? activeOrigin : null),
    onSettingsSaved: (s) => {
      currentSettings = s;
      updateRadarSweepState();
      renderOverviewView();
      renderLeadsList();
      void updateSidepanelCaptureControls();
    },
    onCaptureControlsRefresh: () => {
      void updateSidepanelCaptureControls();
    },
    onClosed: () => {
      resetHistoryView();
      optionsLink.classList.remove('active');
      switchTab(lastActiveTabBeforeSettings);
      updateRadarSweepState();
      if (lastFocusedElementBeforeSettings && typeof lastFocusedElementBeforeSettings.focus === 'function') {
        lastFocusedElementBeforeSettings.focus();
      }
    },
    promptUnsaved: () => promptUnsavedSettings(),
    promptConfirm: (title, msg) => promptGeneralConfirm(title, msg),
  });

  const historyStatus = getEl('session-history-status');
  const historySite = getEl('session-history-site');
  const historyMetrics = getEl('session-history-metrics');
  const historyLoad = getEl<HTMLButtonElement>('session-history-load');
  const historyClear = getEl<HTMLButtonElement>('session-history-clear');
  let historyRequest = 0;
  let historyConfirmation: AbortController | undefined;

  function resetHistoryView(): void {
    historyRequest++;
    historyConfirmation?.abort();
    historyConfirmation = undefined;
    historyStatus.textContent = historySite.textContent = '';
    historyMetrics.replaceChildren();
    historyClear.hidden = true;
    historyClear.onclick = null;
    historyLoad.disabled = false;
    historyLoad.textContent = 'Show site history';
  }

  async function loadSessionHistory(revision?: string): Promise<void> {
    resetHistoryView();
    const request = historyRequest;
    const tabId = activeTabId;
    const origin = activeOrigin;
    if (tabId === null || privateTab || !/^https?:\/\//i.test(origin) || isRestrictedUrl(activeTabUrl)) {
      historyStatus.textContent = 'Open a regular website to view its session history.';
      return;
    }
    const current = () => request === historyRequest && !viewSettings.hidden &&
      activeTabId === tabId && activeOrigin === origin && !privateTab;
    historySite.textContent = origin;
    historyStatus.textContent = revision === undefined ? 'Reading local records…' : 'Clearing earlier records…';
    historyLoad.disabled = true;
    const reply = await sendToBackground(revision === undefined ?
      { type: 'SESSION_HISTORY', action: 'summary', tabId, origin } :
      { type: 'SESSION_HISTORY', action: 'clear', tabId, origin, revision }).catch(() => undefined);
    if (!current()) return;
    historyLoad.disabled = false;
    historyLoad.textContent = 'Refresh history';
    if (reply?.type !== 'SESSION_HISTORY_RESULT' || !reply.ok) {
      historyStatus.textContent = 'Could not confirm the current history. Refresh to check the records again.';
      return;
    }
    const summary = reply.summary;
    const count = summary.count;
    const label = count === 1 ? '1 record' : count + ' records';
    historyStatus.textContent = [revision === undefined ? '' : 'Earlier records cleared.',
      count ? label + ' from earlier pages.' : 'No earlier page records for this site.',
      summary.notice].filter(Boolean).join(' ');
    const metric = (name: string, value: string) => {
      const row = document.createElement('div');
      const term = document.createElement('dt');
      const description = document.createElement('dd');
      term.textContent = name;
      description.textContent = value;
      row.append(term, description);
      historyMetrics.append(row);
    };
    if (summary.evicted) metric('Removed at site limit', summary.evicted + ' (' + summary.evictedPinned + ' pinned)');
    if (!count) return;
    if (summary.firstSeen !== null) metric('First seen', new Date(summary.firstSeen).toLocaleString());
    if (summary.lastSeen !== null) metric('Last seen', new Date(summary.lastSeen).toLocaleString());
    metric('Pinned records', String(summary.pinned));
    const sources = { S1: 'Browser requests', S2: 'Page content', S3: 'Page events', S4: 'Developer tools', S5: 'Worker and cache' };
    for (const sensor of Object.keys(sources) as Array<keyof typeof sources>) {
      const total = summary.observations[sensor];
      if (total !== undefined) metric(sources[sensor] + ' observations', String(total));
    }
    if (summary.capped) historyStatus.textContent += ' Counts have reached the recording limit.';
    historyClear.hidden = false;
    historyClear.onclick = () => {
      if (!current() || historyConfirmation) return;
      const controller = new AbortController();
      historyConfirmation = controller;
      void promptGeneralConfirm('Clear earlier records?', 'Remove ' + label + ' for ' + origin +
        ', including ' + summary.pinned + ' pinned. This cannot be undone. Open pages, saved audits and separate review data stay unchanged.',
      'Clear earlier records', controller.signal).then(confirmed => {
        if (historyConfirmation === controller) historyConfirmation = undefined;
        if (confirmed && current()) void loadSessionHistory(summary.revision);
      });
    };
  }

  historyLoad.addEventListener('click', () => void loadSessionHistory());

  async function openFullSettings(targetSection?: string): Promise<void> {
    lastFocusedElementBeforeSettings = document.activeElement as HTMLElement | null;
    const currentActiveTabEl = document.querySelector('.nav-tab.active');
    lastActiveTabBeforeSettings = currentActiveTabEl?.id ?? 'tab-overview';

    viewOverview.hidden = true;
    viewFindings.hidden = true;
    viewSurface.hidden = true;
    viewActivity.hidden = true;
    optionsLink.classList.add('active');
    await fullSettings.open(targetSection);
    document.getElementById('settings-close-btn')?.focus();
  }

  optionsLink.addEventListener('click', (e) => {
    e.preventDefault();
    if (viewSettings.hidden) {
      void openFullSettings();
    } else {
      void fullSettings.closeIfCleanOrPrompt();
    }
  });

  refreshBtn.addEventListener('click', () => {
    resetOneShotMotionReplay();
    refreshSpinUntil = Date.now() + 1100;
    if (refreshSpinTimer !== null) clearTimeout(refreshSpinTimer);
    refreshSpinTimer = setTimeout(() => {
      refreshSpinTimer = null;
      renderOverviewView();
    }, 1120);
    if (activeTabId === null || !settingsReady) {
      void initialiseDashboard();
      return;
    }
    if (privateTab) return;
    void requestSnapshot(true);
    void updateSidepanelCaptureControls();
    if (activeApexDomain.length > 0) void fetchAndRenderGraph(activeApexDomain, activeTabId);
    void fetchAndRenderRecon();
  });

  closeDetailsBtn.addEventListener('click', () => {
    nodeDetails.hidden = true;
  });

  // ── Port Connection for Live Updates ────────────────────────
  const port = chrome.runtime.connect({ name: SIDEPANEL_PORT_NAME });
  const subscribedTabs = new Set<number>();
  port.onDisconnect?.addListener(() => {
    void chrome.runtime.lastError;
    subscribedTabs.clear();
    if (privateTab || !activeOrigin) return;
    ++requestId;
    ++leadRequest;
    refreshIssue = 'background_unavailable';
    renderOverviewView();
  });
  port.onMessage.addListener((msg: unknown) => {
    if (typeof msg === 'object' && msg !== null && (msg as { type?: string }).type === 'SETTINGS_CHANGED') {
      const newSettings = (msg as { settings?: SettingsV2 }).settings;
      if (newSettings !== undefined) {
        settingsReady = true;
        access = 'checking';
        const prevReduced = currentSettings.reducedMotion;
        currentSettings = newSettings;
        if (viewSettings.hidden || !fullSettings.isDirty()) {
          applyAppearance(newSettings.theme, newSettings.density, newSettings.reducedMotion);
        }
        fullSettings.syncModeVisuals(newSettings);
        if (newSettings.reducedMotion !== 'always' && prevReduced !== newSettings.reducedMotion) {
          resetOneShotMotionReplay();
        }
        renderOverviewView();
        renderLeadsList();
        updateRadarSweepState();
        void updateSidepanelCaptureControls();
      }
      return;
    }

    if (typeof msg === 'object' && msg !== null && (msg as { type?: string }).type === 'LEAD_STATE_UPDATE') {
      const leadMsg = msg as LeadStateUpdateMessage;
      handleLeadStateUpdate(leadMsg);
      return;
    }

    const message = msg as { type?: string; state?: TabState };
    if (message.type === 'TAB_STATE_UPDATE' && message.state !== undefined) {
      handleTabState(message.state);
    }
  });

  chrome.runtime.onMessage.addListener((msg: unknown, _sender, sendResponse) => {
    if (typeof msg === 'object' && msg !== null && (msg as { type?: string }).type === 'LEAD_STATE_UPDATE') {
      handleLeadStateUpdate(msg as LeadStateUpdateMessage);
      sendResponse({ received: true });
    }
  });

  async function initialiseDashboard(): Promise<void> {
    refreshIssue = null;
    access = 'checking';
    renderOverviewView();
    accessIssue = 'settings_read';
    try {
      const s = await SettingsService.getSettings();
      accessIssue = 'tab_unavailable';
      currentSettings = s;
      settingsReady = true;
      applyAppearance(s.theme, s.density, s.reducedMotion);
      fullSettings.syncModeVisuals(s);
      updateRadarSweepState();
      await resolveInitialTab();
    } catch {
      settingsReady = false;
      access = 'error';
      renderOverviewView();
    }
  }

  function shortcutFailure(): void {
    const notice = getEl<HTMLElement>('settings-shortcut-notice');
    notice.textContent = 'The settings shortcut could not finish. Use the Settings button in this panel.';
    notice.hidden = false;
  }

  async function listenForSettings(): Promise<void> {
    if (new URLSearchParams(location.search).get('settings') === '1') {
      document.body.classList.add('popup-settings');
      await openFullSettings();
      return;
    }
    if (chrome.storage.session === undefined || typeof chrome.windows?.getCurrent !== 'function') return;
    const win = await chrome.windows.getCurrent();
    const key = 'aculyx.openSettings.' + win.id;
    let consumed = 0;
    const consume = (stamp: unknown) => {
      if (typeof stamp !== 'number' || stamp <= consumed) return;
      consumed = stamp;
      void chrome.storage.session.remove(key).catch(shortcutFailure);
      if (Date.now() - stamp < 10000 && viewSettings.hidden) void openFullSettings().catch(shortcutFailure);
    };
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === 'session') consume(changes[key]?.newValue);
    });
    consume((await chrome.storage.session.get(key))[key]);
  }

  void bootstrapAppearance();

  async function updateSidepanelCaptureControls(): Promise<void> {
    const seq = ++captureControlsSeq;
    if (!settingsReady) return;
    const url = activeTabUrl;
    const origin = activeOrigin;
    const settings = currentSettings;
    if (!origin || privateTab || isRestrictedUrl(url) || !/^https?:\/\//i.test(url)) {
      access = 'unsupported';
    } else if (settings.monitoringMode === 'off') {
      access = 'off';
    } else {
      try {
        const [broad, complete, permitted] = await Promise.all([
          PermissionsService.isBroadGrantPresent(), PermissionsService.hasCompleteBroadGrant(),
          PermissionsService.hasPermissionForOrigin(origin, true),
        ]);
        if (seq !== captureControlsSeq || origin !== activeOrigin || settings !== currentSettings) return;
        const gate = isModeCaptureAllowed(url, settings, broad, undefined, complete);
        if (!gate.allowed) access = gate.reason === 'broad-access-conflict' ? 'conflict'
          : gate.reason === 'all-sites-missing-grant' ? 'broad-missing' : 'unsupported';
        else if (settings.monitoringMode === 'per-site' && !permitted) {
          access = deniedCaptureOrigins.has(origin) ? 'denied' : 'permission';
        } else {
          access = 'allowed';
          deniedCaptureOrigins.delete(origin);
        }
      } catch {
        if (seq !== captureControlsSeq) return;
        accessIssue = 'permission_error';
        access = 'error';
      }
    }
    renderOverviewView();
  }

  function recheckPermissions(): void {
    access = 'checking';
    renderOverviewView();
    void updateSidepanelCaptureControls();
  }
  chrome.permissions.onAdded.addListener(recheckPermissions);
  chrome.permissions.onRemoved.addListener(recheckPermissions);

  spCaptureBtn.addEventListener('click', () => {
    const origin = activeOrigin;
    const pattern = patternFromOrigin(origin);
    const epoch = pageEpoch;
    if (!pattern || (access !== 'permission' && access !== 'denied')) return;
    void promptGeneralConfirm('Grant access to this site?',
      'Allow ACULYX to read response headers and cookie details for ' + pattern +
      ' across all ports. This does not change mode. Your browser may ask you to approve access.').then(ok => {
      if (!ok || epoch !== pageEpoch || origin !== activeOrigin || currentSettings.monitoringMode !== 'per-site' ||
          (access !== 'permission' && access !== 'denied')) return;
      spCaptureBtn.disabled = true;
      chrome.permissions.request({ origins: [pattern] }, (granted) => {
        const error = chrome.runtime.lastError;
        spCaptureBtn.disabled = false;
        if (epoch !== pageEpoch || activeOrigin !== origin) return;
        if (error != null || !granted) deniedCaptureOrigins.add(origin);
        else {
          deniedCaptureOrigins.delete(origin);
          void sendToBackground({ type: 'PERMISSIONS_CHANGED', granted: true, origins: [pattern] }).catch(() => undefined);
          void requestSnapshot(false);
        }
        void updateSidepanelCaptureControls();
      });
    }).catch(() => { spCaptureBtn.disabled = false; accessIssue = 'permission_error'; access = 'error'; renderOverviewView(); });
  });

  spReloadCaptureBtn.addEventListener('click', () => {
    if (activeTabId === null || access !== 'allowed') return;
    const epoch = pageEpoch;
    chrome.tabs.reload(activeTabId, {}, () => {
      if (chrome.runtime.lastError != null && epoch === pageEpoch) {
        refreshIssue = 'reload_failed';
        renderOverviewView();
      }
    });
  });

  const findingDialog = getEl<HTMLDialogElement>('finding-preview');
  const findingText = getEl<HTMLElement>('finding-preview-text');
  const findingPreviewMode = getEl<HTMLSelectElement>('finding-preview-mode');
  const copyStatus = getEl<HTMLElement>('finding-copy-status');
  const splitChainLeadIds = new Set<string>();
  let previewedLead: Lead | null = null;

  function renderPreviewContent(): void {
    if (!previewedLead) return;
    const mode = findingPreviewMode.value;
    copyStatus.textContent = '';
    getEl('finding-save').textContent = mode === 'envelope-json' ? 'Save JSON' : 'Save Markdown';
    getEl('finding-privacy').textContent = mode === 'detailed-md'
      ? 'Contains site and evidence data. Check names, locations, excerpts and dates before sharing.'
      : 'Minimized cases can still identify people and services. Check every field before sharing.';
    if (mode === 'envelope-json') {
      findingText.textContent = formatSanitizedCaseJson(previewedLead);
    } else if (mode === 'envelope-md') {
      findingText.textContent = formatSanitizedCaseMarkdown(previewedLead);
    } else {
      findingText.textContent = formatLeadsReportMarkdown([previewedLead], previewedLead.mediaObservation ? currentMediaCoverage : null);
    }
    findingText.scrollTop = 0;
  }

  findingPreviewMode.addEventListener('change', () => {
    renderPreviewContent();
  });

  function closeFindingReport(): void {
    if (findingDialog.open) findingDialog.close();
    previewedLead = null;
    findingText.textContent = '';
    copyStatus.textContent = '';
    const restore = lastReturnFocusEl;
    lastReturnFocusEl = null;
    if (restore && restore.isConnected) {
      restore.focus();
    } else if (focusedLeadId !== null && focusedLeadId.length > 0) {
      document.getElementById(`sp-lead-card-${focusedLeadId}`)?.focus();
    }
  }

  function openFindingReportPreview(lead: Lead, returnFocusTo: HTMLElement | null = null): void {
    if (!canExportItem(lead)) return;
    lastReturnFocusEl = returnFocusTo;
    previewedLead = lead;
    findingPreviewMode.value = 'envelope-md';
    copyStatus.textContent = '';
    renderPreviewContent();
    findingDialog.showModal();
  }

  findingDialog.addEventListener('close', () => {
    if (!findingDialog.open) closeFindingReport();
  });
  getEl<HTMLButtonElement>('finding-copy').addEventListener('click', () => {
    const text = findingText.textContent;
    if (!findingDialog.open || !text || !canExportItem(previewedLead)) return;
    void navigator.clipboard.writeText(text).then(() => {
      if (findingText.textContent === text) copyStatus.textContent = 'Previewed report copied.';
    }).catch(() => {
      if (findingText.textContent === text) copyStatus.textContent = 'Clipboard unavailable. Select the report text to copy it.';
    });
  });
  getEl<HTMLButtonElement>('finding-save').addEventListener('click', () => {
    if (!findingDialog.open || !findingText.textContent || !canExportItem(previewedLead)) return;
    const isJson = findingPreviewMode.value === 'envelope-json';
    savePreviewedFile(
      findingText.textContent,
      isJson ? 'aculyx-finding.json' : 'aculyx-finding.md',
      isJson ? 'application/json' : 'text/markdown',
    );
    closeFindingReport();
  });

  function datasetReviewSelect(lead: Lead): HTMLElement {
    const container = document.createElement('div');
    container.className = 'lead-dataset-review';
    container.dataset.leadId = lead.id;

    const row = document.createElement('div');
    row.className = 'lead-dataset-row';

    const adjudicate = document.createElement('select');
    adjudicate.className = 'lead-btn';
    adjudicate.setAttribute('aria-label', 'Record a review for the optional local dataset');
    const promptOption = new Option('Record dataset review…', '');
    adjudicate.add(promptOption);
    for (const [code, label] of Object.entries(dispositionReasons)) adjudicate.add(new Option(label, code));
    adjudicate.add(new Option('Delete saved review', 'remove'));

    const saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.className = 'lead-btn lead-save-review-btn';
    saveBtn.textContent = 'Save review';

    row.append(adjudicate, saveBtn);

    const fieldset = document.createElement('fieldset');
    fieldset.className = 'lead-usefulness-group';
    fieldset.setAttribute('role', 'radiogroup');
    const legend = document.createElement('legend');
    legend.textContent = 'Did this explanation help you complete the task?';
    fieldset.appendChild(legend);

    const radioName = `usefulness-${lead.id}-${Math.random().toString(36).slice(2, 8)}`;
    const ratings: ReadonlyArray<readonly [ReviewUsefulnessRating, string]> = [
      ['useful', 'Useful'],
      ['not-useful', 'Not useful'],
      ['unrated', 'Not rated'],
    ];

    let selectedRating: ReviewUsefulnessRating = 'unrated';
    let ratingDirty = false;
    let priorSaved = false;
    let saving = false;
    const radioInputs: HTMLInputElement[] = [];

    for (const [val, labelText] of ratings) {
      const optLabel = document.createElement('label');
      optLabel.className = 'lead-usefulness-option';
      const radio = document.createElement('input');
      radio.type = 'radio';
      radio.name = radioName;
      radio.value = val;
      radio.checked = val === 'unrated';
      radio.addEventListener('change', () => {
        if (radio.checked) {
          selectedRating = val;
          ratingDirty = true;
        }
      });
      const textSpan = document.createElement('span');
      textSpan.textContent = labelText;
      optLabel.append(radio, textSpan);
      fieldset.appendChild(optLabel);
      radioInputs.push(radio);
    }

    const reviewStatus = document.createElement('span');
    reviewStatus.className = 'lead-review-status';
    reviewStatus.setAttribute('role', 'status');
    reviewStatus.setAttribute('aria-live', 'polite');

    const resetForm = () => {
      adjudicate.value = '';
      selectedRating = 'unrated';
      ratingDirty = false;
      for (const radio of radioInputs) radio.checked = radio.value === 'unrated';
      reviewStatus.textContent = '';
    };
    container.addEventListener('aculyx-reset-review-form', resetForm);

    const reviewTab = activeTabId;
    const reviewOrigin = activeOrigin;
    const reviewGen = currentTabState?.navigationGeneration;

    container.addEventListener('click', event => event.stopPropagation());
    adjudicate.addEventListener('change', () => {
      // Single "Save review" action requirement: selecting a reason must NOT save prematurely.
      if (reviewStatus.textContent.startsWith('Could not save') || reviewStatus.textContent.startsWith('Conflict')) {
        reviewStatus.textContent = '';
      }
    });

    saveBtn.addEventListener('click', () => {
      if (saving) return;
      const reason = adjudicate.value;
      if (reviewTab === null || reviewTab !== activeTabId || reviewOrigin !== activeOrigin ||
          reviewGen !== currentTabState?.navigationGeneration) {
        reviewStatus.textContent = 'Item context changed. Reload item before saving.';
        return;
      }
      if (reason !== 'remove' && !isReason(reason)) {
        reviewStatus.textContent = 'Select a review reason or Delete saved review first.';
        return;
      }

      saving = true;
      adjudicate.disabled = true;
      saveBtn.disabled = true;
      for (const radio of radioInputs) radio.disabled = true;

      const target = { type: 'REVIEW_DATA', tabId: reviewTab, leadId: lead.id } as const;
      // Preserve prior rating on correction unless the user explicitly changed it (including explicit 'unrated' clear).
      const payloadUsefulness: ReviewUsefulnessRating | undefined =
        ratingDirty ? selectedRating : (priorSaved ? undefined : selectedRating);

      const message = reason === 'remove'
        ? { ...target, action: 'remove' as const }
        : { ...target, action: 'record' as const, reason, usefulness: payloadUsefulness };

      void sendToBackground(message)
        .then(reply => {
          if (reviewTab !== activeTabId || reviewOrigin !== activeOrigin ||
              reviewGen !== currentTabState?.navigationGeneration) return;
          if (reply.type === 'REVIEW_DATA_RESULT' && reply.ok) {
            priorSaved = reason !== 'remove';
            ratingDirty = false;
            reviewStatus.textContent = reason === 'remove' ? 'Review deleted' : 'Local review saved';
            promptOption.text = reviewStatus.textContent;
          } else {
            // Retain unsaved choices in the form on error so the user can retry.
            reviewStatus.textContent =
              reply.type === 'REVIEW_DATA_RESULT' && reply.error === 'conflict'
                ? 'Conflict: newer review exists. Retry after refreshing.'
                : 'Unavailable · check dataset in Options and retry';
          }
        })
        .catch(() => {
          // Retain unsaved choices on failed storage/IPC write.
          if (reviewTab === activeTabId) {
            reviewStatus.textContent = 'Could not save review. Choices retained; retry when ready.';
          }
        })
        .finally(() => {
          saving = false;
          adjudicate.disabled = false;
          saveBtn.disabled = false;
          for (const radio of radioInputs) radio.disabled = false;
        });
    });

    container.append(row, fieldset, reviewStatus);
    return container;
  }

  const reasonDialog = getEl<HTMLDialogElement>('triage-reason');
  const reasonSelect = getEl<HTMLSelectElement>('triage-reason-select');
  for (const code of falsePositiveReasons) reasonSelect.add(new Option(dispositionReasons[code], code));

  async function chooseReviewReason(allowResolved: boolean): Promise<FalsePositiveReason | 'resolved' | null> {
    if (reasonDialog.open) return null;
    const tab = activeTabId;
    const origin = activeOrigin;
    const generation = currentTabState?.navigationGeneration;
    getEl<HTMLButtonElement>('triage-resolve').hidden = !allowResolved;
    reasonDialog.returnValue = '';
    reasonSelect.value = '';
    reasonDialog.showModal();
    await new Promise<void>(resolve => reasonDialog.addEventListener('close', () => resolve(), { once: true }));
    if (tab !== activeTabId || origin !== activeOrigin || generation !== currentTabState?.navigationGeneration) return null;
    if (allowResolved && reasonDialog.returnValue === 'resolved') return 'resolved';
    return reasonDialog.returnValue === 'save' && isFalsePositiveReason(reasonSelect.value) ? reasonSelect.value : null;
  }

  function reportPreviewButton(lead: Lead): HTMLButtonElement {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'lead-btn';
    button.textContent = 'Preview report';
    button.addEventListener('click', event => {
      event.stopPropagation();
      openFindingReportPreview(lead, button);
    });
    return button;
  }

  function clearPageExports(): void {
    cancelOutput();
    closeFindingReport();
    harSource = null;
    saveHar.disabled = true;
    harPreview.textContent = '';
    if (harDialog.open) harDialog.close('');
    currentRecon = { hosts: [], params: [], endpoints: [], buckets: [] };
    currentLeads = [];
    currentMediaLeads = [];
    currentMediaCoverage = null;
    lastLeadsSig = '';
    spLeadsList.replaceChildren();
    mediaList.replaceChildren();
  }

  const showPrivacy = createPrivacyView();
  function syncActiveBrowserTab(tab: chrome.tabs.Tab | undefined): void {
    showPrivacy(chrome.extension?.inIncognitoContext === true ? undefined : tab);
    resetHistoryView();
    const targetId = tab?.id ?? null;
    ++pageEpoch;
    ++requestId;
    ++leadRequest;
    privateTab = chrome.extension?.inIncognitoContext === true || tab?.incognito === true;
    if (privateTab || targetId !== activeTabId || tab?.url !== activeTabUrl || tab?.status === 'loading') {
      clearPageExports();
      currentTabState = null;
      activeChains = [];
      lastSuccess = 0;
      retentionNote = '';
      supportDetails.open = false;
      sessionIssue = null;
      lastLeadsFetchGen = -1;
      lastLeadsFetchOrigin = '';
      tabLeadsBadge.hidden = tabActivityBadge.hidden = tabChainsBadge.hidden = true;
      spCaptureBtn.disabled = false;
      coverageDetails.open = false;
    }
    refreshIssue = null;
    listIssue = null;
    waitingForLeads = true;
    tabStateResolved = false;
    access = 'checking';

    if (!privateTab && tab !== undefined && tab.id !== undefined && tab.url !== undefined && tab.url.length > 0 &&
        !tab.url.startsWith('chrome-extension://') && !tab.url.startsWith('moz-extension://')) {
      const switchedTabId = tab.id;
      activeTabId = switchedTabId;
      activeTabUrl = tab.url;
      try {
        const origin = new URL(tab.url).origin;
        activeOrigin = origin;
        const hostname = new URL(origin).hostname;
        activeApexDomain = registrableDomain(hostname) ?? hostname;
      } catch {
        activeOrigin = '';
        activeApexDomain = '';
      }
      // A one-shot refresh does not subscribe this panel to later page updates.
      if (activeOrigin && !privateTab && !isRestrictedUrl(tab.url) && !subscribedTabs.has(switchedTabId)) {
        try {
          port.postMessage({ type: 'REQUEST_STATE', tabId: switchedTabId });
          subscribedTabs.add(switchedTabId);
        } catch { /* A one-shot refresh can still retrieve the current snapshot. */ }
      }
      void requestSnapshot(false);
      if (activeApexDomain.length > 0) {
        void fetchAndRenderGraph(activeApexDomain, switchedTabId);
      }
      void fetchAndRenderRecon();
      renderOverviewView();
      void updateSidepanelCaptureControls();
    } else {
      activeTabId = targetId;
      activeTabUrl = privateTab ? '' : tab?.url ?? '';
      activeOrigin = '';
      activeApexDomain = '';
      tabStateResolved = true;
      if (privateTab) {
        apexDomainVal.textContent = '';
        currentRecon = { hosts: [], params: [], endpoints: [], buckets: [] };
        renderReconView();
        overviewUpdated.removeAttribute('datetime');
        overviewUpdated.textContent = '';
        overviewUpdated.title = '';
      }
      graphLoading.hidden = true;
      graphEmpty.textContent = 'No inspectable tab active. Open a website to view its attack surface graph.';
      graphEmpty.hidden = false;
      renderOverviewView();
      void updateSidepanelCaptureControls();
    }
  }

  if (typeof chrome.tabs?.onActivated?.addListener === 'function') {
    let activation = 0;
    chrome.tabs.onActivated.addListener((activeInfo) => {
      const attempt = ++activation;
      chrome.tabs.get(activeInfo.tabId, (tab) => {
        if (chrome.runtime.lastError != null || attempt !== activation) return;
        syncActiveBrowserTab(tab);
      });
    });
  }

  // A separately opened panel can outlive its source tab without an activation event.
  chrome.tabs?.onRemoved?.addListener((tabId) => {
    subscribedTabs.delete(tabId);
    if (tabId === activeTabId) syncActiveBrowserTab(undefined);
  });

  if (typeof chrome.tabs?.onUpdated?.addListener === 'function') {
    chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
      if (tabId === activeTabId && changeInfo.status === 'loading') {
        showPrivacy();
        resetHistoryView();
        // Invalidate a previous success immediately, including a reload of the same URL.
        clearPageExports();
        ++pageEpoch;
        ++requestId;
        ++leadRequest;
        refreshIssue = listIssue = sessionIssue = null;
        retentionNote = '';
        currentTabState = null;
        tabStateResolved = false;
        waitingForLeads = true;
        lastSuccess = 0;
        renderOverviewView();
      }
      if (tabId === activeTabId && (changeInfo.url !== undefined || changeInfo.status === 'complete')) {
        syncActiveBrowserTab(tab);
      }
    });
  }

  async function resolveInitialTab(): Promise<void> {
    const epoch = pageEpoch;
    const params = new URLSearchParams(location.search);
    const requested = params.get('tabId');
    if (requested !== null && /^\d+$/.test(requested)) {
      try {
        const tab = await chrome.tabs.get(Number(requested));
        if (epoch === pageEpoch) syncActiveBrowserTab(tab);
        return;
      } catch { /* Target closed. Resolve the active tab instead. */ }
    }
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    if (epoch === pageEpoch) syncActiveBrowserTab(tabs[0]);
  }

  function isCurrentPage(state: TabState): boolean {
    return state.tabId === activeTabId && state.origin === activeOrigin &&
      sanitizeUrlForStorage(state.url) === sanitizeUrlForStorage(activeTabUrl);
  }

  async function requestSnapshot(manual: boolean): Promise<void> {
    const tabId = activeTabId;
    if (tabId === null || !activeOrigin || privateTab || isRestrictedUrl(activeTabUrl)) return;
    const sequence = ++requestId;
    const epoch = pageEpoch;
    const before = currentTabState;
    waitingForLeads = true;
    listIssue = null;
    refreshIssue = null;
    tabStateResolved = false;
    renderOverviewView();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let failure: RefreshIssue = 'background_unavailable';
    try {
      const [reply] = await Promise.race([
        Promise.all([sendToBackground({ type: 'REQUEST_STATE', protocol: 1, tabId }), fetchLeads()]),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => { failure = 'timeout'; reject(new Error('Timeout')); }, 8000);
        }),
      ]);
      if (epoch !== pageEpoch || sequence !== requestId) return;
      if (reply == null) { refreshIssue = 'missing_response'; return; }
      if (reply.type !== 'STATE_RESPONSE' || (reply.protocol !== undefined && reply.protocol !== 1) ||
          reply.state === undefined) { refreshIssue = 'invalid_response'; return; }
      if (reply.unavailable) { refreshIssue = 'background_unavailable'; return; }
      failure = 'invalid_response';
      if (reply.state && !isCurrentPage(reply.state)) { refreshIssue = 'stale_state'; return; }
      tabStateResolved = true;
      if (reply.state) {
        if (before && before === currentTabState && reply.state.updatedAt < before.updatedAt) {
          refreshIssue = 'stale_state';
          return;
        }
        handleTabState(reply.state);
      } else if (before === currentTabState) {
        currentTabState = null;
      }
      if (!waitingForLeads && listIssue === null && manual) lastSuccess = Date.now();
    } catch {
      if (epoch !== pageEpoch || sequence !== requestId) return;
      ++leadRequest;
      refreshIssue = failure;
    } finally {
      clearTimeout(timer);
      if (epoch === pageEpoch && sequence === requestId) renderOverviewView();
    }
  }

  let lastLeadsFetchOrigin = '';
  let lastLeadsFetchGen = -1;

  function handleTabState(state: TabState): void {
    try {
      if (!isCurrentPage(state) ||
          (currentTabState && state.updatedAt < currentTabState.updatedAt)) return;
      const prevOrigin = lastLeadsFetchOrigin;
      const prevGen = lastLeadsFetchGen;
      tabStateResolved = true;
      currentTabState = state;
      refreshIssue = null;
      if (!waitingForLeads && !listIssue && state.updatedAt > lastSuccess && Number.isFinite(new Date(state.updatedAt).getTime())) lastSuccess = state.updatedAt;
      const host = new URL(state.origin).hostname;
      const apex = registrableDomain(host) ?? host;
      if (apex !== activeApexDomain) {
        activeApexDomain = apex;
        void fetchAndRenderGraph(apex, state.tabId);
        void fetchAndRenderRecon();
      }
      const nextGen = state.navigationGeneration ?? -1;
      if (state.origin !== prevOrigin || nextGen !== prevGen) {
        closeFindingReport();
        lastLeadsFetchOrigin = state.origin;
        lastLeadsFetchGen = nextGen;
        if (prevGen !== -1 && prevGen !== nextGen) {
          currentLeads = [];
          currentMediaLeads = [];
          currentMediaCoverage = null;
          waitingForLeads = true;
          void fetchLeads();
        }
        // Rows can arrive before the first state carrying a navigation generation.
        if (tabFindings.classList.contains('active')) renderLeadsList();
      }
      renderOverviewView();
      renderSubdomainTrustAndApis();
      renderCoverageLedger();
      void updateSidepanelCaptureControls();
    } catch {
      // Ignore URL parsing errors
    }
  }

  function handleLeadStateUpdate(msg: LeadStateUpdateMessage): void {
    if (privateTab) return;
    if ((msg.tabId !== undefined && msg.tabId !== activeTabId) ||
        (activeOrigin && (msg.tabId !== activeTabId || msg.origin !== activeOrigin))) return;
    waitingForLeads = false;
    listIssue = null;
    const retention = msg.retention;
    sessionIssue = safeSessionIssue(retention?.issue);
    retentionNote = retention ? [sessionIssue ? sessionMessages[sessionIssue] : '', retention.total > 0 ?
      retention.total + ' older records removed at the site limit, including ' + retention.pinned + ' pinned.' : ''].filter(Boolean).join(' ') : '';
    currentLeads = msg.leads ?? [];
    currentMediaLeads = msg.mediaLeads ?? [];
    currentMediaCoverage = msg.mediaCoverage ?? null;
    currentMediaDismissals = msg.mediaDismissals ?? [];
    activeChains = msg.activeChains ?? [];

    if (currentLeads.length > 0) {
      tabActivityBadge.textContent = currentLeads.length.toString();
      tabActivityBadge.hidden = false;
      timelineCountBadge.textContent = currentLeads.length.toString();
    } else {
      tabActivityBadge.hidden = true;
      timelineCountBadge.textContent = '0';
    }

    if (activeChains.length > 0) {
      tabChainsBadge.textContent = activeChains.length.toString();
      tabChainsBadge.hidden = false;
      surfaceChainsCount.textContent = activeChains.length.toString();
    } else {
      tabChainsBadge.hidden = true;
      surfaceChainsCount.textContent = '0';
    }

    // Update active views
    renderOverviewView();

    const activeTabEl = document.querySelector('.nav-tab.active');
    if (activeTabEl?.id === 'tab-findings') {
      renderLeadsList();
    } else if (activeTabEl?.id === 'tab-surface') {
      const activeSurfaceSubtab = document.querySelector('.surface-subtab.active')?.id;
      if (activeSurfaceSubtab === 'surface-subtab-chains') {
        renderChainsView();
      }
    } else if (activeTabEl?.id === 'tab-activity') {
      renderTimeline();
    }
  }

  async function fetchLeads(): Promise<void> {
    if (privateTab) return;
    const seq = ++leadRequest;
    let failure: RefreshIssue = 'background_unavailable';
    try {
      const res = await sendToBackground({ type: 'GET_LEADS_STATE', protocol: 1, tabId: activeTabId ?? undefined,
        origin: activeOrigin || undefined });
      if (seq !== leadRequest) return;
      if (res == null) failure = 'missing_response';
      else if (res.type !== 'LEAD_STATE_UPDATE' || !Array.isArray(res.leads) ||
          (res.protocol !== undefined && res.protocol !== 1)) failure = 'invalid_response';
      else if (res.unavailable) failure = 'background_unavailable';
      else if (activeOrigin && (res.tabId !== activeTabId || res.origin !== activeOrigin)) failure = 'stale_state';
      else {
        failure = 'invalid_response';
        handleLeadStateUpdate(res);
        return;
      }
    } catch {
      if (seq !== leadRequest) return;
    }
    listIssue = failure;
    renderOverviewView();
  }

  function showFindings(row?: PreviewRow): void {
    leadsSearchInput.value = '';
    leadsFilterFamily.value = leadsFilterTier.value = leadsFilterScope.value = mediaFilterClass.value = 'all';
    leadsFilterNewOnly.checked = leadsFilterChainOnly.checked = false;
    switchTab('tab-findings');
    viewFindings.scrollTop = 0;
    viewFindings.querySelector('.sidepanel-leads-container')?.scrollTo(0, 0);
    const target = !row ? tabFindings : document.getElementById(
      (row.source === 'site' ? 'site-issue-' : row.source === 'media' ? 'media-issue-' : 'sp-lead-card-') + row.id);
    if (target) {
      target.tabIndex = row ? -1 : 0;
      target.focus({ preventScroll: true });
      target.scrollIntoView({ block: 'nearest' });
    }
  }

  getEl('start-monitoring-settings').addEventListener('click', () => void openFullSettings('monitoring'));
  getEl('start-history-settings').addEventListener('click', () => void openFullSettings('history'));
  getEl('sp-overview-mode-btn').addEventListener('click', () => void openFullSettings('mode'));
  viewAll.addEventListener('click', () => showFindings());

  function renderOverviewView(): void {
    const hostname = activeApexDomain && activeOrigin !== 'null' ? new URL(activeOrigin).hostname : '';
    const model = dashboardSnapshot({
      access, resolved: tabStateResolved && !waitingForLeads, failed: Boolean(refreshIssue || listIssue),
      issue: access === 'error' ? accessIssue : refreshIssue ?? listIssue,
      page: currentTabState, hostname, leads: currentLeads,
      media: currentMediaCoverage?.enabled === false ? [] : currentMediaLeads.filter(lead => !isMediaLeadDismissed(lead)),
      mediaIncomplete: currentMediaCoverage?.overflow?.incomplete === true,
    });
    const { kind, coverage } = model;
    tabLeadsBadge.hidden = !model.rows.length;
    tabLeadsBadge.textContent = String(model.rows.length);
    viewOverview.dataset.state = kind;
    overviewOriginVal.textContent = hostname || (kind === 'loading' ? 'Checking…' : 'Browser page');
    overviewOriginVal.closest('.posture-top-row')?.classList.toggle('long-host', hostname.length > 30);
    overviewApexVal.textContent = activeApexDomain || 'Unavailable';
    overviewModePill.textContent = currentSettings.monitoringMode === 'off' ? 'Off' :
      currentSettings.monitoringMode === 'per-site' ? 'Selected sites' : 'All sites';
    if (spCaptureStatus.textContent !== model.status) spCaptureStatus.textContent = model.status;
    const spinning = kind === 'loading' || (access === 'allowed' && kind !== 'stale' && Date.now() < refreshSpinUntil);
    spScanShuriken.toggleAttribute('hidden', !spinning);
    spScanShuriken.setAttribute('data-scanning', String(spinning));
    spCaptureBar.dataset.captureState = spinning ? 'scanning' : kind === 'permission' ? (access === 'denied' ? 'denied' : 'permission-needed') :
      kind === 'unsupported' ? 'restricted' : kind === 'collecting' ? 'access-granted-reload' :
      kind === 'paused' || kind === 'stale' ? 'warning' : 'capturing';
    overviewUpdated.hidden = !lastSuccess || !['stale', 'findings', 'partial', 'reviewed', 'collecting'].includes(kind);
    if (lastSuccess) {
      const time = new Date(lastSuccess);
      const today = time.toDateString() === new Date().toDateString();
      overviewUpdated.dateTime = time.toISOString();
      overviewUpdated.textContent = 'Last updated ' + (today ? time.toLocaleTimeString() : time.toLocaleString());
      overviewUpdated.title = time.toLocaleString();
    }
    const diagnostic = kind === 'stale' ? (access === 'error' ? accessIssue : refreshIssue ?? listIssue) : null;
    const showSupport = !privateTab && (diagnostic !== null || (access === 'allowed' && sessionIssue !== null));
    const focused = document.activeElement;
    supportDetails.hidden = !showSupport;
    if (!showSupport) supportDetails.open = false;
    diagnosticPreview.textContent = showSupport ? supportPreview(diagnostic, sessionIssue) : '';
    if (overviewActionText.textContent !== model.message) overviewActionText.textContent = model.message;
    const reason = [model.why, access === 'allowed' && !waitingForLeads ? retentionNote : ''].filter(Boolean).join(' ');
    if (overviewWhy.textContent !== reason) overviewWhy.textContent = reason;
    overviewWhy.hidden = !reason;
    spCaptureBtn.hidden = model.action !== 'permission';
    spReloadCaptureBtn.hidden = model.action !== 'reload';
    overviewActionCta.hidden = !['retry', 'findings', 'coverage', 'settings'].includes(model.action);
    if ((focused === overviewActionCta && overviewActionCta.hidden) ||
        (focused === spCaptureBtn && spCaptureBtn.hidden) ||
        (focused === spReloadCaptureBtn && spReloadCaptureBtn.hidden) ||
        (supportDetails.hidden && supportDetails.contains(focused))) {
      refreshBtn.focus({ preventScroll: true });
    }
    if (overviewActionCta.textContent !== model.label) overviewActionCta.textContent = model.label;
    overviewActionCta.onclick = () => {
      if (model.action === 'settings') void openFullSettings('monitoring');
      if (model.action === 'retry') refreshBtn.click();
      if (model.action === 'findings') showFindings(model.rows[0]);
      if (model.action === 'coverage') {
        coverageDetails.open = true;
        coverageDetails.querySelector('summary')?.focus();
        coverageDetails.scrollIntoView({ block: 'nearest' });
      }
    };

    // 2. Grade and Scores
    const overviewVisibleNow = !viewOverview.hidden && viewSettings.hidden;
    const grade = model.assessed ? currentTabState?.grade ?? '?' : '?';
    overviewGradeBadge.textContent = grade;
    // Swap only the grade-* class: assigning className wiped the running reveal animation on every render.
    setGradeClass(overviewGradeBadge, grade === '?' ? 'unknown' : grade.toLowerCase(), 'grade-badge-circle');
    if (overviewVisibleNow) {
      const reveal = shouldTriggerGradeReveal(lastOverviewGradeKey, activeOrigin, grade === '?' ? null : grade);
      if (reveal.trigger) {
        lastOverviewGradeKey = reveal.nextKey;
        cancelOverviewGradeReveal?.();
        overviewGradeBadge.classList.remove('motion-grade-reveal');
        void overviewGradeBadge.offsetWidth;
        cancelOverviewGradeReveal = attachOneShotMotionClass(
          overviewGradeBadge,
          'motion-grade-reveal',
          'katanaSlashSweep',
          1050,
        );
      }
    }

    const assessed = model.assessed ? currentTabState : null;
    overviewScoreVal.textContent = assessed ? assessed.score + '/100' :
      kind === 'loading' || kind === 'collecting' ? 'Pending' : 'Unavailable';
    overviewScoreVal.title = assessed ? formatScoreBreakdownSummary(assessed.scoreBreakdown ?? [], coverage?.hasCache === true) : '';
    overviewQualityVal.textContent = assessed?.qualityScore !== undefined ? assessed.qualityScore + '/100' : 'Unavailable';
    gradeReason.hidden = !assessed;
    gradeReason.textContent = !assessed ? '' : (model.complete ? '' : 'Partial grade. ') +
      (model.high ? model.high + ' high-priority ' + (model.high === 1 ? 'finding' : 'findings') + ' to review.' :
        model.site.length ? model.site.length + ' site ' + (model.site.length === 1 ? 'issue' : 'issues') + ' to review.' :
          'Grade based on observed page protections.');

    overviewCoverageStatus.textContent = model.complete ? 'Reviewed' : model.captured ? 'Partial' :
      kind === 'loading' ? 'Checking' : kind === 'collecting' ? 'Waiting' : 'Unavailable';
    overviewHopsVal.textContent = coverage && model.captured && coverage.hopsExpected >= coverage.hopsCaptured
      ? coverage.hopsCaptured + ' of ' + coverage.hopsExpected + ' navigation ' +
        (coverage.hopsExpected === 1 ? 'step' : 'steps') + ' observed.'
      : 'Navigation data unavailable.';
    const observed = (value?: boolean) => !model.captured || value === undefined ? 'Unknown' : value ? 'Observed' : 'Not observed';
    overviewCacheVal.textContent = observed(coverage?.hasCache);
    overviewSwVal.textContent = observed(coverage?.hasServiceWorker);
    overviewScopeVal.textContent = assessed?.scopeStatus?.replaceAll('-', ' ') ?? 'Unknown';
    const notes = [...(coverage?.blindSpots ?? [])];
    if (coverage?.hasCache === true) notes.push('A saved copy can hide changes to the live response.');
    if (coverage?.hasServiceWorker === true) notes.push('A service worker may have supplied part of the response.');
    if (coverage && currentMediaCoverage?.overflow?.incomplete === true) notes.push('Some file observations could not be recorded.');
    if (model.captured && !model.complete && !notes.length) notes.push('Some page responses or checks are incomplete.');
    overviewBlindspotsContainer.hidden = !notes.length;
    overviewBlindspotsList.replaceChildren(...notes.map(note => {
      const li = document.createElement('li');
      li.textContent = note;
      return li;
    }));

    siteIssues.hidden = !model.site.length;
    overviewHygieneCount.textContent = String(model.site.length);
    const signature = JSON.stringify(model.site);
    if (signature !== lastHygieneSig) {
      lastHygieneSig = signature;
      overviewHygieneList.replaceChildren(...model.site.map((finding, index) => {
        const item = document.createElement('article');
        item.id = 'site-issue-' + index;
        item.className = 'hygiene-item';
        const head = document.createElement('div');
        head.className = 'hygiene-item-head';
        head.append(dashboardText('hygiene-sev-pill sev-' + finding.severity, finding.severity),
          dashboardText('hygiene-rule-id', finding.ruleId));
        item.append(head, dashboardText('hygiene-item-title', finding.title),
          dashboardText('hygiene-item-rec', finding.impact ?? ''), dashboardText('hygiene-item-rec', finding.recommendation || ''));
        return item;
      }));
    }

    renderRecentFindings(model.rows, kind === 'reviewed' ? 'No matches in the reviewed data.' :
      kind === 'collecting' ? 'Waiting for the first page response.' :
      kind === 'partial' ? 'Review incomplete. See coverage below.' :
      kind === 'loading' ? 'Waiting for results…' : 'Findings unavailable. ' + model.status + '.');

    const ids = new Set(model.rows.filter(row => row.source === 'lead').map(row => row.id));
    radarLeads = currentLeads.filter(lead => ids.has(lead.id));
    getEl('radar-stats-grid').hidden = !radarLeads.length;
    const count = (level: string) => String(radarLeads.filter(lead => lead.potential === level).length);
    statCountCritical.textContent = count('critical');
    statCountHigh.textContent = count('high');
    statCountMedium.textContent = count('medium');
    statCountLow.textContent = count('low');
    statCountInfo.textContent = count('info');
    renderSidepanelRadar();
  }

  function dashboardText(className: string, value: string): HTMLSpanElement {
    const span = document.createElement('span');
    span.className = className;
    span.textContent = value;
    return span;
  }

  function renderRecentFindings(rows: PreviewRow[], emptyMessage: string): void {
    const container = getEl('overview-recent-list');
    const badge = getEl('overview-recent-count');
    badge.hidden = viewAll.hidden = !rows.length;
    badge.textContent = String(rows.length);
    const top = rows.slice(0, 3);
    const signature = JSON.stringify([top, emptyMessage]);
    if (signature === lastRecentSig) return;
    lastRecentSig = signature;
    if (!top.length) {
      const empty = dashboardText('empty-hint', emptyMessage);
      empty.id = 'overview-recent-empty';
      container.replaceChildren(empty);
      return;
    }
    container.replaceChildren(...top.map(row => {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'recent-finding-item';
      button.append(dashboardText('hygiene-sev-pill sev-' + row.severity, row.severity),
        dashboardText('finding-host', row.host), dashboardText('recent-finding-title', row.title),
        dashboardText('finding-reason', row.reason));
      button.addEventListener('click', () => showFindings(row));
      return button;
    }));
  }

  // ── Attack Surface Graph Implementation ──────────────────────
  async function fetchAndRenderGraph(apexDomain: string, tabId: number | null): Promise<void> {
    if (privateTab) return;
    const epoch = pageEpoch;
    graphLoading.hidden = false;
    graphEmpty.hidden = true;
    apexDomainVal.textContent = apexDomain;

    try {
      const msg: import('../shared/messaging').RequestGraphMessage =
        tabId !== null
          ? { type: 'REQUEST_GRAPH', apexDomain, tabId }
          : { type: 'REQUEST_GRAPH', apexDomain };
      const response = await sendToBackground(msg);

      if (privateTab || epoch !== pageEpoch) return;
      if (response.type === 'GRAPH_RESPONSE' && response.graph !== undefined) {
        renderGraph(response.graph);
      } else {
        graphLoading.hidden = true;
        graphEmpty.hidden = false;
      }
    } catch {
      if (privateTab || epoch !== pageEpoch) return;
      graphLoading.hidden = true;
      graphEmpty.textContent = 'This view is unavailable. Reopen the panel and retry.';
      graphEmpty.hidden = false;
    }
  }

  function renderGraph(graph: AttackSurfaceGraph): void {
    graphLoading.hidden = true;

    const isEvaluation = Boolean(graph.isEvaluation ?? graph.isPro);
    evalBanner.hidden = isEvaluation;
    fullSettings.syncModeVisuals(currentSettings);

    nodesCountVal.textContent = graph.nodes.length.toString();
    edgesCountVal.textContent = graph.edges.length.toString();

    while (edgesGroup.firstChild) {
      edgesGroup.removeChild(edgesGroup.firstChild);
    }
    while (nodesGroup.firstChild) {
      nodesGroup.removeChild(nodesGroup.firstChild);
    }

    if (graph.nodes.length === 0) {
      graphEmpty.hidden = false;
      return;
    }
    graphEmpty.hidden = true;

    const centerX = WIDTH / 2;
    const centerY = HEIGHT / 2;

    const simNodes: SimNode[] = graph.nodes.map((n) => {
      const isApex = n.isApex;
      return {
        ...n,
        id: n.hostname,
        x: isApex ? centerX : centerX + (Math.random() - 0.5) * 200,
        y: isApex ? centerY : centerY + (Math.random() - 0.5) * 200,
      };
    });

    const nodeMap = new Map<string, SimNode>(simNodes.map((n) => [n.hostname, n]));
    const simLinks: SimLink[] = graph.edges
      .filter((e) => nodeMap.has(e.source) && nodeMap.has(e.target))
      .map((e) => ({
        source: e.source,
        target: e.target,
        type: e.type,
        severity: e.severity,
      }));

    const lineElements: SVGLineElement[] = simLinks.map((link) => {
      const line = document.createElementNS(SVG_NS, 'line');
      line.setAttribute('class', `edge-line edge-${link.type}`);
      line.setAttribute('stroke-width', '1.5');
      const title = document.createElementNS(SVG_NS, 'title');
      const sHost = typeof link.source === 'string' ? link.source : link.source.hostname;
      const tHost = typeof link.target === 'string' ? link.target : link.target.hostname;
      title.textContent = `Vector: ${link.type.toUpperCase()} from ${sHost} to ${tHost}`;
      line.appendChild(title);
      edgesGroup.appendChild(line);
      return line;
    });

    const nodeGroups: SVGGElement[] = simNodes.map((node) => {
      const g = document.createElementNS(SVG_NS, 'g');
      g.setAttribute('class', 'node-group');

      const circle = document.createElementNS(SVG_NS, 'circle');
      circle.setAttribute('class', 'node-circle');
      circle.setAttribute('r', node.isApex ? '14' : '9');

      let fillColor = '#64748b';
      if (node.isApex) {
        fillColor = '#f59e0b';
      } else if (node.grade === 'A') {
        fillColor = '#10b981';
      } else if (node.grade === 'B') {
        fillColor = '#3b82f6';
      } else if (node.grade === 'C') {
        fillColor = '#f59e0b';
      } else if (node.grade === 'D') {
        fillColor = '#f97316';
      } else if (node.grade === 'F') {
        fillColor = '#ef4444';
      }
      circle.setAttribute('fill', fillColor);
      circle.setAttribute('stroke', node.isApex ? '#fbbf24' : '#1e293b');
      circle.setAttribute('stroke-width', node.isApex ? '2.5' : '1.5');

      const text = document.createElementNS(SVG_NS, 'text');
      text.setAttribute('class', `node-label ${node.isApex ? 'apex' : ''}`);
      text.setAttribute('y', node.isApex ? '24' : '18');
      text.setAttribute('text-anchor', 'middle');
      text.textContent = formatNodeLabel(node.hostname, node.isApex);

      g.appendChild(circle);
      g.appendChild(text);

      g.addEventListener('click', () => {
        showNodeDetails(node);
      });

      nodesGroup.appendChild(g);
      return g;
    });

    const topoKey = graphTopologyKey(graph.nodes, graph.edges);
    const topologyUnchanged = topoKey === lastGraphKey;
    lastGraphKey = topoKey;

    if (activeSimulation !== null) {
      activeSimulation.stop();
      activeSimulation = null;
    }

    const applyPositions = () => {
      for (let i = 0; i < simLinks.length; i++) {
        const link = simLinks[i];
        const line = lineElements[i];
        if (link !== undefined && line !== undefined) {
          const sId = typeof link.source === 'string' ? link.source : link.source.id;
          const tId = typeof link.target === 'string' ? link.target : link.target.id;
          const sPos = nodePositions.get(sId) ?? { x: centerX, y: centerY };
          const tPos = nodePositions.get(tId) ?? { x: centerX, y: centerY };
          line.setAttribute('x1', clamp(sPos.x, 15, WIDTH - 15).toString());
          line.setAttribute('y1', clamp(sPos.y, 15, HEIGHT - 15).toString());
          line.setAttribute('x2', clamp(tPos.x, 15, WIDTH - 15).toString());
          line.setAttribute('y2', clamp(tPos.y, 15, HEIGHT - 15).toString());
        }
      }
      for (let i = 0; i < simNodes.length; i++) {
        const node = simNodes[i];
        const g = nodeGroups[i];
        if (node !== undefined && g !== undefined) {
          const pos = nodePositions.get(node.id) ?? { x: centerX, y: centerY };
          const cx = clamp(pos.x, 20, WIDTH - 20);
          const cy = clamp(pos.y, 20, HEIGHT - 20);
          g.setAttribute('transform', `translate(${cx}, ${cy})`);
        }
      }
    };

    if (topologyUnchanged) {
      applyPositions();
    } else {
      for (const node of simNodes) {
        const saved = nodePositions.get(node.id);
        if (saved) {
          node.x = saved.x;
          node.y = saved.y;
        }
      }

      activeSimulation = forceSimulation<SimNode>(simNodes)
        .force('link', forceLink<SimNode, SimLink>(simLinks).id((d) => d.id).distance(85))
        .force('charge', forceManyBody().strength(-220))
        .force('center', forceCenter(centerX, centerY))
        .force('collide', forceCollide().radius(26));

      const sim = activeSimulation;

      sim.on('tick', () => {
        for (const node of simNodes) {
          if (node.x !== undefined && node.y !== undefined) {
            nodePositions.set(node.id, { x: node.x, y: node.y });
          }
        }
        applyPositions();
      });

      sim.on('end', () => {
        for (const node of simNodes) {
          if (node.x !== undefined && node.y !== undefined) {
            nodePositions.set(node.id, { x: node.x, y: node.y });
          }
        }
      });

      const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      if (prefersReducedMotion) {
        sim.tick(50);
        sim.stop();
      }
    }

    renderNodeList(graph.nodes);

    const apexNode = simNodes.find((n) => n.isApex);
    if (apexNode !== undefined) {
      showNodeDetails(apexNode);
    }
  }

  function formatNodeLabel(hostname: string, isApex: boolean): string {
    if (isApex) return hostname;
    const parts = hostname.split('.');
    if (parts.length > 2) {
      return parts[0] ?? hostname;
    }
    return hostname;
  }

  function showNodeDetails(node: GraphNode): void {
    nodeHostname.textContent = node.hostname;
    nodeRole.textContent = node.isApex ? '👑 Apex Domain (Central Authority)' : 'Subdomain';
    nodeDiscoveredVia.textContent = node.discoveredVia.join(', ');
    nodeGrade.textContent =
      node.grade !== undefined && node.score !== undefined
        ? `${node.grade} (${node.score}/100)`
        : 'Passive discovery (no direct visit yet)';
    nodeScope.textContent = node.scopeStatus !== undefined ? node.scopeStatus : '—';
    nodeLastSeen.textContent = new Date(node.lastSeen).toLocaleTimeString();
    nodeDetails.hidden = false;
  }

  function clamp(val: number, min: number, max: number): number {
    return Math.max(min, Math.min(max, val));
  }

  function renderNodeList(nodes: GraphNode[]): void {
    const tbody = getEl<HTMLTableSectionElement>('node-list-body');
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);

    for (const node of nodes) {
      const tr = document.createElement('tr');
      tr.setAttribute('role', 'row');
      tr.setAttribute('tabindex', '0');
      tr.setAttribute('aria-selected', 'false');

      const tdHost = document.createElement('td');
      tdHost.textContent = node.hostname;

      const tdRole = document.createElement('td');
      tdRole.textContent = node.isApex ? 'Apex' : 'Subdomain';

      const tdGrade = document.createElement('td');
      tdGrade.className = 'grade-cell';
      tdGrade.textContent =
        node.grade !== undefined && node.score !== undefined ? `${node.grade} (${node.score})` : '—';

      const tdSeen = document.createElement('td');
      tdSeen.textContent = new Date(node.lastSeen).toLocaleTimeString();

      tr.appendChild(tdHost);
      tr.appendChild(tdRole);
      tr.appendChild(tdGrade);
      tr.appendChild(tdSeen);

      tr.addEventListener('click', () => {
        for (const r of Array.from(tbody.rows)) {
          r.setAttribute('aria-selected', 'false');
        }
        tr.setAttribute('aria-selected', 'true');
        showNodeDetails(node);
      });

      tr.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          tr.click();
        }
      });

      tbody.appendChild(tr);
    }
  }

  // ── Polar Radar Implementation ───────────────────────────────
  function renderSidepanelRadar(): void {
    while (spRadarRings.firstChild) spRadarRings.removeChild(spRadarRings.firstChild);
    while (spRadarAxes.firstChild) spRadarAxes.removeChild(spRadarAxes.firstChild);
    while (spRadarBlips.firstChild) spRadarBlips.removeChild(spRadarBlips.firstChild);

    const radii = [25, 50, 75, 100];
    for (const r of radii) {
      const circle = document.createElementNS(SVG_NS, 'circle');
      circle.setAttribute('cx', '0');
      circle.setAttribute('cy', '0');
      circle.setAttribute('r', r.toString());
      circle.setAttribute('class', 'radar-ring');
      // Defensive SVG paint — complement CSS in case stylesheets fail to load
      circle.setAttribute('fill', 'none');
      circle.setAttribute('stroke', '#232038');
      circle.setAttribute('stroke-width', r === 100 ? '1.2' : '1');
      spRadarRings.appendChild(circle);
    }

    for (let i = 0; i < 8; i++) {
      const angle = (i * 45 * Math.PI) / 180;
      const x2 = 100 * Math.cos(angle);
      const y2 = 100 * Math.sin(angle);

      const line = document.createElementNS(SVG_NS, 'line');
      line.setAttribute('x1', '0');
      line.setAttribute('y1', '0');
      line.setAttribute('x2', x2.toString());
      line.setAttribute('y2', y2.toString());
      line.setAttribute('class', 'radar-axis');
      // Defensive SVG paint
      line.setAttribute('stroke', '#232038');
      line.setAttribute('stroke-width', '0.5');
      line.setAttribute('stroke-opacity', '0.5');
      spRadarAxes.appendChild(line);

      const fam = FAMILIES[i];
      if (fam) {
        const lx = 112 * Math.cos(angle);
        const ly = 112 * Math.sin(angle);
        const text = document.createElementNS(SVG_NS, 'text');
        text.setAttribute('x', lx.toString());
        text.setAttribute('y', (ly + 3).toString());
        text.setAttribute('text-anchor', 'middle');
        text.setAttribute('class', 'radar-axis-label');
        // Defensive SVG fill for labels
        text.setAttribute('fill', '#7e9ab0');
        text.setAttribute('font-size', '8');
        text.textContent = fam.id;
        spRadarAxes.appendChild(text);
      }
    }

    const sevFilter = radarSeverityFilter.value;
    const leadsToPlot = radarLeads.filter((l) => {
      if (sevFilter === 'all') return true;
      return l.potential === sevFilter;
    });

    radarSvgEl?.toggleAttribute('hidden', !leadsToPlot.length);
    viewOverview.querySelector('.radar-legend')?.toggleAttribute('hidden', !leadsToPlot.length);
    radarSeverityFilter.closest('.radar-filter-controls')?.toggleAttribute('hidden', !radarLeads.length);
    const summary = getEl('radar-summary');
    summary.hidden = !radarLeads.length;
    summary.textContent = 'Showing ' + leadsToPlot.length + ' of ' + radarLeads.length +
      (sevFilter === 'all' ? ' leads across all severities.' : ' leads filtered by ' + sevFilter + ' severity.');
    updateRadarSweepState();

    const angleMap: Record<string, number> = {
      F1: 0,
      F2: 45,
      F3: 90,
      F4: 135,
      F5: 180,
      F6: 225,
      F7: 270,
      F8: 315,
    };

    const radiusMap: Record<string, number> = {
      critical: 28,
      high: 48,
      medium: 68,
      low: 84,
      info: 96,
    };

    if (activeOrigin !== seenMotionOrigin) {
      seenMotionOrigin = activeOrigin;
      seenLeadCardIds.clear();
      seenRadarLeadIds.clear();
    }

    let pingCountThisPass = 0;
    for (const lead of leadsToPlot) {
      const baseAngleDeg = angleMap[lead.family] ?? 0;
      const baseRadius = radiusMap[lead.potential] ?? 70;

      let hash = 0;
      for (let j = 0; j < lead.id.length; j++) {
        hash = (hash * 31 + lead.id.charCodeAt(j)) & 0xffffffff;
      }
      const angleJitter = ((hash % 100) / 100 - 0.5) * 20;
      const radiusJitter = (((hash >> 8) % 100) / 100 - 0.5) * 12;

      const angleRad = ((baseAngleDeg + angleJitter) * Math.PI) / 180;
      const radius = clamp(baseRadius + radiusJitter, 15, 100);

      const bx = radius * Math.cos(angleRad);
      const by = radius * Math.sin(angleRad);

      const blip = document.createElementNS(SVG_NS, 'circle');
      blip.setAttribute('cx', bx.toFixed(1));
      blip.setAttribute('cy', by.toFixed(1));
      blip.setAttribute('r', '4');
      blip.setAttribute('class', `radar-blip blip-${lead.potential}`);
      // Keyboard-focusable blips with accessible names
      blip.setAttribute('tabindex', '0');
      blip.setAttribute('role', 'button');
      blip.setAttribute('aria-label', `${lead.potential} ${lead.family}: ${lead.title}`);

      const title = document.createElementNS(SVG_NS, 'title');
      title.textContent = `[${lead.family}] ${lead.title} (${lead.potential})`;
      blip.appendChild(title);

      blip.addEventListener('click', () => {
        switchTab('tab-findings');
        focusLeadCardInSidepanel(lead.id);
      });
      blip.addEventListener('keydown', (e: KeyboardEvent) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          switchTab('tab-findings');
          focusLeadCardInSidepanel(lead.id);
        }
      });

      spRadarBlips.appendChild(blip);

      // One-shot radar ping ring for genuinely newly appeared lead IDs (capped per update)
      if (recordBoundedSeenId(seenRadarLeadIds, lead.id) && pingCountThisPass < MAX_RADAR_PINGS_PER_UPDATE) {
        pingCountThisPass++;
        const ping = document.createElementNS(SVG_NS, 'circle');
        ping.setAttribute('cx', bx.toFixed(1));
        ping.setAttribute('cy', by.toFixed(1));
        ping.setAttribute('r', '5');
        ping.setAttribute('class', 'radar-blip-ping');
        attachSvgPingCleanup(ping, 800);
        spRadarBlips.appendChild(ping);
      }
    }

    // Show empty-state when no blips match filter
    const radarContainer = document.querySelector('.radar-panel-container');
    if (radarContainer !== null) {
      let emptyEl = radarContainer.querySelector<HTMLElement>('.radar-empty-state');
      if (leadsToPlot.length === 0) {
        if (emptyEl === null) {
          emptyEl = document.createElement('div');
          emptyEl.className = 'radar-empty-state';
          const icon = document.createElement('span');
          icon.className = 'radar-empty-icon';
          icon.textContent = '📡';
          emptyEl.appendChild(icon);
          const text = document.createElement('span');
          text.className = 'radar-empty-text';
          emptyEl.appendChild(text);
          radarContainer.appendChild(emptyEl);
        }
        const textEl = emptyEl.querySelector<HTMLElement>('.radar-empty-text');
        if (textEl !== null) {
          textEl.textContent =
            radarLeads.length > 0 && sevFilter !== 'all'
              ? `No ${sevFilter} leads to display. Try adjusting the severity filter.`
              : 'No leads to plot for this site.';
        }
        emptyEl.hidden = false;
      } else if (emptyEl !== null) {
        emptyEl.hidden = true;
      }
    }
  }

  radarSeverityFilter.addEventListener('change', renderSidepanelRadar);

  // ── Radar sweep: run only when its SVG is visible and motion is allowed ──
  const radarSweepEl = document.getElementById('sp-radar-sweep');
  const radarSvgEl = document.getElementById('sidepanel-radar-svg');
  const systemReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  let radarInView = radarSvgEl === null || typeof IntersectionObserver === 'undefined';

  function isReducedMotionActive(): boolean {
    const root = document.documentElement;
    const preference = root.getAttribute('data-motion');
    return root.classList.contains('reduced-motion') ||
      preference === 'reduce' ||
      (preference !== 'no-reduce' && systemReducedMotion.matches);
  }

  function updateRadarSweepState(): void {
    if (!radarSweepEl) return;
    const overviewVisible =
      !viewOverview.hidden &&
      viewSettings.hidden &&
      document.visibilityState === 'visible';
    const shouldRun = overviewVisible && radarSvgEl?.hasAttribute('hidden') === false && radarInView && !isReducedMotionActive();
    radarSweepEl.style.animationPlayState = shouldRun ? 'running' : 'paused';
    radarSweepEl.classList.toggle('sweep-active', shouldRun);
  }

  if (radarSvgEl && typeof IntersectionObserver !== 'undefined') {
    const radarIntersectionObserver = new IntersectionObserver((entries) => {
      const entry = entries.find((candidate) => candidate.target === radarSvgEl);
      radarInView = entry?.isIntersecting === true && entry.intersectionRatio >= 0.12;
      updateRadarSweepState();
    }, { threshold: [0, 0.12] });
    radarIntersectionObserver.observe(radarSvgEl);
  }
  document.addEventListener('visibilitychange', updateRadarSweepState);
  window.addEventListener('focus', updateRadarSweepState);
  window.addEventListener('pageshow', updateRadarSweepState);
  systemReducedMotion.addEventListener('change', updateRadarSweepState);
  // Monitor Overview, Settings, and ACULYX reduced-motion preference changes.
  const radarViewObserver = new MutationObserver(updateRadarSweepState);
  radarViewObserver.observe(viewOverview, { attributes: true, attributeFilter: ['hidden'] });
  radarViewObserver.observe(viewSettings, { attributes: true, attributeFilter: ['hidden'] });
  radarViewObserver.observe(document.documentElement, { attributes: true, attributeFilter: ['class', 'data-motion'] });
  updateRadarSweepState();

  // ── Leads View Filtering & Rendering ─────────────────────────
  function renderLeadStatusCounts(): void {
    const counts = summarizeLeadStatuses(currentLeads);
    leadsStatusCounts.textContent = `Active: ${counts.active} · Resolved: ${counts.resolved} · FP: ${counts.falsePositive}`;
  }

  function getFilteredLeads(): Lead[] {
    const requestedSortMode = (leadsSortMode.value || 'worker_priority') as LeadSortMode;
    const sortMode = requestedSortMode === 'ml_advisory' && currentSettings.mlShadowEnabled !== true
      ? 'worker_priority'
      : requestedSortMode;
    const statusFilter = (leadsFilterStatus.value || 'all') as LeadStatusFilter;
    return filterAndSortLeads(currentLeads, {
      query: leadsSearchInput.value,
      family: leadsFilterFamily.value,
      tier: leadsFilterTier.value,
      scope: leadsFilterScope.value,
      status: statusFilter,
      newOnly: leadsFilterNewOnly.checked,
      checkpoint: loadNoveltyCheckpoint(),
      chainOnly: leadsFilterChainOnly.checked,
      sortMode,
    });
  }

  async function refreshLocalReviewSummary(): Promise<void> {
    const requestId = ++reviewSummaryRequest;
    const leadIds = currentLeads.map((lead) => lead.id);
    const isIncognito = currentTabState?.isIncognito !== false;
    const annotations = leadIds.length ? await TriageStore.getAnnotations(leadIds, { isIncognito }) : {};
    if (requestId !== reviewSummaryRequest) return;

    reviewAnnotationById.clear();
    const totals: Record<ResearcherReviewState, number> = {
      unreviewed: 0,
      'needs-manual-verification': 0,
      'verified-by-researcher': 0,
      'not-reproducible': 0,
      'not-a-finding': 0,
    };
    const byRule = new Map<string, number>();
    for (const lead of currentLeads) {
      const state = annotations[lead.id]?.state ?? 'unreviewed';
      totals[state]++;
      if (state !== 'unreviewed') {
        reviewAnnotationById.set(lead.id, state);
        byRule.set(lead.ruleId, (byRule.get(lead.ruleId) ?? 0) + 1);
      }
    }

    const reviewed = currentLeads.length - totals.unreviewed;
    reviewSummaryCounts.textContent =
      `${reviewed} reviewed · ${totals['verified-by-researcher']} verified · ${totals['not-a-finding']} not a finding · ${totals['needs-manual-verification'] + totals['not-reproducible'] + totals.unreviewed} unresolved`;
    const ruleSummary = [...byRule.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 6)
      .map(([ruleId, count]) => `${ruleId}: ${count}`);
    reviewSummaryFamilies.textContent = ruleSummary.length > 0 ? `By rule: ${ruleSummary.join(' · ')}` : '';

    spLeadsList.querySelectorAll<HTMLSelectElement>('.review-label-select').forEach((select) => {
      const leadId = select.dataset.leadId;
      if (leadId !== undefined) select.value = annotations[leadId]?.state ?? 'unreviewed';
    });
  }

  function renderLeadsList(): void {
    renderNoveltyCheckpointStatus();
    renderLeadStatusCounts();
    renderMediaSection();
    void refreshLocalReviewSummary();
    const mlSortOption = leadsSortMode.querySelector<HTMLOptionElement>('option[value="ml_advisory"]');
    if (mlSortOption !== null) mlSortOption.disabled = currentSettings.mlShadowEnabled !== true;
    if (currentSettings.mlShadowEnabled !== true && leadsSortMode.value === 'ml_advisory') {
      leadsSortMode.value = 'worker_priority';
    }
    const filtered = getFilteredLeads();
    focusedLeadId = resolveFocusedLeadId(filtered, focusedLeadId);
    const checkpoint = loadNoveltyCheckpoint();
    const noveltySig = checkpoint === null ? 'none' : `${checkpoint.size}:${filtered.map((l) => classifyLeadNovelty(l, checkpoint)).join(',')}`;
    // Review controls capture the page identity. Identical rows from another
    // navigation must never reuse a draft or its old save handler.
    const reviewContext = JSON.stringify([activeTabId, activeOrigin, currentTabState?.navigationGeneration]);
    const sig = `${reviewContext}|${leadsSortMode.value}|${leadsFilterStatus.value}|${noveltySig}|${leadsSignature(filtered)}`;

    const animateUnseenVisibleCards = (): void => {
      if (viewFindings.hidden || !viewSettings.hidden || isReducedMotionActive()) return;
      const cards = spLeadsList.querySelectorAll<HTMLElement>('.lead-card');
      const batchCap = initialFindingsRevealDone
        ? MAX_SMOKE_ENTRANCES
        : Math.min(INITIAL_FINDINGS_SMOKE_CAP, MAX_SMOKE_ENTRANCES);
      let animatedCount = 0;
      filtered.forEach((lead, index) => {
        const card = cards[index];
        if (card === undefined || !recordBoundedSeenId(seenLeadCardIds, lead.id)) return;
        if (animatedCount >= batchCap) return;
        card.style.setProperty('--smoke-delay', `${animatedCount * 75}ms`);
        animatedCount++;
        const expectedAnim = lead.potential === 'critical' ? 'criticalSmokePoof' : 'smokeCardReveal';
        attachOneShotMotionClass(card, 'motion-smoke-enter', expectedAnim, animatedCount * 75 + 900);
      });
      if (filtered.length > 0) {
        initialFindingsRevealDone = true;
      }
    };

    if (sig === lastLeadsSig && (spLeadsList.childElementCount > 0 || (filtered.length === 0 && !spLeadsEmpty.hidden))) {
      // A list can be built during settings bootstrap while its tab is hidden.
      // Animate pending, unseen IDs when the user first reveals that same list.
      animateUnseenVisibleCards();
      return;
    }
    lastLeadsSig = sig;

    while (spLeadsList.firstChild) {
      spLeadsList.removeChild(spLeadsList.firstChild);
    }

    if (filtered.length === 0) {
      spLeadsEmpty.hidden = false;
      return;
    }
    spLeadsEmpty.hidden = true;

    filtered.forEach((lead, index) => {
      const card = renderLeadCard(lead, index);
      spLeadsList.appendChild(card);
    });
    // Do not start the one-shot timeout or mark IDs seen while this panel is hidden.
    animateUnseenVisibleCards();
  }

  function isMediaLeadDismissed(lead: Lead): boolean {
    const obs = lead.mediaObservation;
    if (obs === undefined || typeof obs.identity !== 'string' || obs.identity.length === 0) return false;
    const now = Date.now();
    return currentMediaDismissals.some(
      (d) =>
        d.identity === obs.identity &&
        d.resourceClass === obs.resourceClass &&
        d.topOrigin === lead.origin &&
        d.expiresAt > now,
    );
  }

  function getFilteredMediaLeads(excludeDismissedForExport = false): Lead[] {
    const q = leadsSearchInput.value.toLowerCase().trim();
    const cls = mediaFilterClass.value;
    const scope = leadsFilterScope.value;
    const showAllResources = mediaShowAllToggle.checked;
    const showDismissed = !excludeDismissedForExport && mediaShowDismissedToggle.checked;

    return currentMediaLeads.filter((lead) => {
      const obs = lead.mediaObservation;
      if (!obs) return false;
      const dismissed = isMediaLeadDismissed(lead);
      if (dismissed && !showDismissed) return false;

      if (!showAllResources && obs.isBareImage === true && obs.hasSensitiveContextClue !== true && obs.relationType === undefined) {
        return false;
      }
      if (cls !== 'all' && String(obs.resourceClass) !== cls) return false;
      if (scope !== 'all' && lead.scopeStatus !== scope) return false;
      if (q.length > 0) {
        const hay = `${lead.title} ${obs.sanitizedUrl} ${obs.resourceClass} ${obs.observedVia} ${lead.tags.join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function formatEvidenceStateLabel(state: string): string {
    if (state === 'observed-in-page') return 'observed in page';
    if (state === 'declared-reference') return 'declared reference';
    if (state === 'browser-resource-entry') return 'browser resource entry observed';
    if (state === 'response-metadata-observed') return 'response metadata observed';
    if (state === 'relationship-inferred') return 'relationship inferred';
    if (state === 'access-not-checked') return 'access not checked';
    return state;
  }

  const saveCoverage = getEl<HTMLButtonElement>('media-save-coverage');
  saveCoverage.addEventListener('click', () => {
    if (currentMediaCoverage?.enabled !== true) return;
    downloadBlob(JSON.stringify(mediaCoverageReport(currentMediaCoverage), null, 2), 'aculyx-media-coverage.json', 'application/json');
  });

  function renderMediaSection(): void {
    const cov = currentMediaCoverage;
    saveCoverage.disabled = cov?.enabled !== true;
    if (cov !== null && cov.enabled === false) {
      mediaSection.hidden = true;
      return;
    }
    mediaSection.hidden = false;

    const visible = getFilteredMediaLeads(false);
    mediaCountBadge.textContent = String(visible.length);

    // Coverage / Overflow / V1 Blind-Spot disclosure banner
    while (mediaCoverageBanner.firstChild) {
      mediaCoverageBanner.removeChild(mediaCoverageBanner.firstChild);
    }
    if (cov !== null) {
      const bareNote = cov.bareImageCount > 0 && !mediaShowAllToggle.checked
        ? ` · ${cov.bareImageCount} bare image reference(s) hidden under actionable view (enable "All observed resources" to inspect)`
        : '';
      const conflictNote = (cov.conflictingImageCount ?? 0) > 0
        ? ` · ${cov.conflictingImageCount} conflicting image/document classification(s) flagged for separate review`
        : '';
      mediaCoverageBanner.textContent = mediaCoverageText(cov) + bareNote + conflictNote;
      mediaCoverageBanner.hidden = false;
    } else {
      mediaCoverageBanner.hidden = true;
    }

    while (mediaList.firstChild) {
      mediaList.removeChild(mediaList.firstChild);
    }

    if (visible.length === 0) {
      mediaEmpty.hidden = false;
      return;
    }
    mediaEmpty.hidden = true;

    for (let mediaIdx = 0; mediaIdx < visible.length; mediaIdx++) {
      const lead = visible[mediaIdx];
      if (!lead) continue;
      const obs = lead.mediaObservation;
      if (!obs) continue;
      const dismissed = isMediaLeadDismissed(lead);

      const card = document.createElement('div');
      card.className = `lead-card lead-card-${lead.potential}`;
      card.id = 'media-issue-' + lead.id;
      if (dismissed) card.style.opacity = '0.68';

      const header = document.createElement('div');
      header.className = 'lead-card-header';

      const badges = document.createElement('div');
      badges.className = 'lead-badges-left';

      const clsBadge = document.createElement('span');
      clsBadge.className = 'lead-family-icon';
      clsBadge.textContent = String(obs.resourceClass).toUpperCase();
      badges.appendChild(clsBadge);

      const viaBadge = document.createElement('span');
      viaBadge.className = 'lead-tier-badge tier-observed';
      viaBadge.textContent = obs.observedVia;
      badges.appendChild(viaBadge);

      const scopeBadge = document.createElement('span');
      scopeBadge.className = `lead-scope-badge scope-${lead.scopeStatus}`;
      scopeBadge.textContent = lead.scopeStatus;
      badges.appendChild(scopeBadge);

      header.appendChild(badges);

      const statusBadge = document.createElement('span');
      statusBadge.className = `lead-verdict-badge verdict-${lead.verdict?.status ?? 'informational'}`;
      statusBadge.textContent = lead.verdict?.status === 'uncertain' ? '? Uncertain' : 'Info only';
      header.appendChild(statusBadge);
      card.appendChild(header);

      const title = document.createElement('h4');
      title.className = 'lead-title';
      title.textContent = lead.title;
      card.appendChild(title);

      const priorityInfo = explainLeadPriority(lead, (lead.chainIds?.length ?? 0) > 0);
      const prioEl = document.createElement('div');
      prioEl.className = 'lead-priority-breakdown';
      prioEl.textContent = priorityInfo.summary;
      card.appendChild(prioEl);

      const urlBox = document.createElement('pre');
      urlBox.className = 'lead-evidence-preview';
      urlBox.textContent = obs.sanitizedUrl;
      card.appendChild(urlBox);

      const provRow = document.createElement('div');
      provRow.className = 'media-provenance-row';
      for (const st of obs.evidenceStates) {
        const chip = document.createElement('span');
        chip.className = 'media-chip';
        chip.textContent = formatEvidenceStateLabel(st);
        provRow.appendChild(chip);
      }
      const hasConflict = obs.classificationConflict === true;
      const mimeChip = document.createElement('span');
      mimeChip.className = `media-chip${hasConflict ? ' media-chip-conflict' : ''}`;
      mimeChip.textContent = typeof obs.mimeType === 'string' && obs.mimeType.length > 0
        ? `MIME: ${obs.mimeType}${hasConflict ? ' (CONFLICT)' : ''}`
        : 'MIME: unknown';
      provRow.appendChild(mimeChip);
      if (obs.declaredReferenceObserved === true && obs.resourceTimingEntryObserved === false && obs.responseMetadataObserved !== true) {
        const noTimingChip = document.createElement('span');
        noTimingChip.className = 'media-chip';
        noTimingChip.textContent = 'no timing entry observed';
        provRow.appendChild(noTimingChip);
      }
      if (Array.isArray(obs.matchedRules) && obs.matchedRules.length > 0) {
        const rulesChip = document.createElement('span');
        rulesChip.className = 'media-chip';
        rulesChip.textContent = `rules: ${obs.matchedRules.map((m) => m.ruleId).join(', ')}`;
        provRow.appendChild(rulesChip);
      }
      if (typeof obs.initiatorType === 'string' && obs.initiatorType.length > 0) {
        const initChip = document.createElement('span');
        initChip.className = 'media-chip';
        initChip.textContent = `initiator: ${obs.initiatorType}`;
        provRow.appendChild(initChip);
      }
      card.appendChild(provRow);

      if (obs.relationType !== undefined && typeof obs.relatedSanitizedUrl === 'string' && obs.relatedSanitizedUrl.length > 0) {
        const relLine = document.createElement('div');
        relLine.className = 'lead-detail-line';
        relLine.textContent = `Sidecar relation: ${obs.relationType} (${obs.relationStrength ?? 'unknown'}) -> ${obs.relatedSanitizedUrl}`;
        card.appendChild(relLine);
      }

      const noteLine = document.createElement('div');
      noteLine.className = 'lead-detail-line';
      noteLine.textContent = obs.sensitiveQueryKeyPresent
        ? 'This URL may contain an access token (redacted); copying or sharing raw tokenized URLs is disabled in V1. Confirm intended audience and access policy.'
        : 'Reference observed passively. ACULYX has not determined whether it is confidential or improperly exposed; confirm intended audience and access policy.';
      card.appendChild(noteLine);

      const actions = document.createElement('div');
      actions.className = 'lead-actions-row';
      const mediaDetailsEl = createEvidenceDetailsDisclosure(actions, lead, mediaIdx, 'media');
      if (!dismissed) {
        actions.appendChild(reportPreviewButton(lead));
        actions.appendChild(datasetReviewSelect(lead));
      }
      if (typeof obs.identity === 'string' && obs.identity.length > 0) {
        const dismissIdentity = obs.identity;
        const dismissBtn = document.createElement('button');
        dismissBtn.className = 'lead-btn';
        dismissBtn.textContent = dismissed ? 'Restore' : 'Dismiss (7d)';
        dismissBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          void sendToBackground({
            type: 'MEDIA_DISMISS_ACTION',
            action: dismissed ? 'restore' : 'dismiss',
            tabId: activeTabId ?? undefined,
            topOrigin: lead.origin,
            resourceClass: String(obs.resourceClass),
            identity: dismissIdentity,
            sanitizedUrl: obs.sanitizedUrl,
          });
        });
        actions.appendChild(dismissBtn);
        if (obs.relationType !== undefined && obs.relationStrength !== 'none') {
          const unlinkBtn = document.createElement('button');
          unlinkBtn.type = 'button';
          unlinkBtn.className = 'lead-btn';
          unlinkBtn.textContent = 'Unlink relation';
          unlinkBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            void sendToBackground({
              type: 'MEDIA_DISMISS_ACTION',
              action: 'detach_relation',
              tabId: activeTabId ?? undefined,
              topOrigin: lead.origin,
              identity: dismissIdentity,
            });
          });
          actions.appendChild(unlinkBtn);
        }
      }
      card.appendChild(actions);
      if (mediaDetailsEl !== null) {
        card.appendChild(mediaDetailsEl);
      }

      mediaList.appendChild(card);
    }
  }

  leadsSearchInput.addEventListener('input', renderLeadsList);
  leadsFilterFamily.addEventListener('change', renderLeadsList);
  leadsFilterTier.addEventListener('change', renderLeadsList);
  leadsFilterScope.addEventListener('change', renderLeadsList);
  leadsFilterStatus.addEventListener('change', renderLeadsList);
  leadsSortMode.addEventListener('change', renderLeadsList);
  leadsFilterNewOnly.addEventListener('change', renderLeadsList);
  leadsFilterChainOnly.addEventListener('change', renderLeadsList);
  mediaFilterClass.addEventListener('change', renderMediaSection);
  mediaShowAllToggle.addEventListener('change', renderMediaSection);
  mediaShowDismissedToggle.addEventListener('change', renderMediaSection);

  function renderLeadCard(lead: Lead, index: number): HTMLElement {
    const card = document.createElement('div');
    card.className = `lead-card lead-card-${lead.potential}`;
    card.id = `sp-lead-card-${lead.id}`;
    card.tabIndex = 0;
    if (lead.pinned === true) card.classList.add('lead-pinned');
    if (focusedLeadId === lead.id) card.classList.add('focused-card');

    const mistVeil = document.createElement('span');
    mistVeil.className = 'lead-mist-veil';
    mistVeil.setAttribute('aria-hidden', 'true');
    card.appendChild(mistVeil);

    // Header line
    const header = document.createElement('div');
    header.className = 'lead-card-header';

    const badgesLeft = document.createElement('div');
    badgesLeft.className = 'lead-badges-left';

    const famBadge = document.createElement('span');
    famBadge.className = 'lead-family-icon';
    famBadge.textContent = lead.family;
    badgesLeft.appendChild(famBadge);

    const tierBadgeEl = document.createElement('span');
    tierBadgeEl.className = `lead-tier-badge tier-${lead.tier}`;
    tierBadgeEl.textContent = lead.tier;
    badgesLeft.appendChild(tierBadgeEl);

    if (lead.scopeStatus) {
      const scopeBadge = document.createElement('span');
      scopeBadge.className = `lead-scope-badge scope-${lead.scopeStatus}`;
      scopeBadge.textContent = lead.scopeStatus;
      badgesLeft.appendChild(scopeBadge);
    }

    // Verdict Badge
    if (lead.verdict !== undefined) {
      const vBadge = document.createElement('span');
      vBadge.className = `lead-verdict-badge verdict-${lead.verdict.status}`;
      if (lead.verdict.status === 'uncertain') {
        vBadge.textContent = '? Uncertain';
      } else if (lead.verdict.status === 'likely') {
        vBadge.textContent = 'Likely bug';
      } else if (lead.verdict.status === 'confirmed') {
        vBadge.textContent = '✔ Confirmed bug';
      } else if (lead.verdict.status === 'informational') {
        vBadge.textContent = 'Info only';
      } else if (lead.verdict.status === 'false_positive') {
        vBadge.textContent = '✘ False positive';
      }
      badgesLeft.appendChild(vBadge);
    }

    const noveltyState = classifyLeadNovelty(lead, loadNoveltyCheckpoint());
    if (noveltyState === 'new' || noveltyState === 'changed') {
      const novBadge = document.createElement('span');
      novBadge.className = `lead-scope-badge lead-novelty-${noveltyState}`;
      novBadge.textContent = noveltyState === 'new' ? 'NEW' : 'CHANGED';
      badgesLeft.appendChild(novBadge);
    }

    header.appendChild(badgesLeft);

    const potDot = document.createElement('span');
    potDot.className = `lead-tier-badge dot-${lead.potential}`;
    potDot.textContent = lead.potential.toUpperCase();
    header.appendChild(potDot);

    card.appendChild(header);

    // Title
    const title = document.createElement('h3');
    title.className = 'lead-title';
    title.textContent = lead.title;
    card.appendChild(title);

    const priorityInfo = explainLeadPriority(lead, (lead.chainIds?.length ?? 0) > 0);
    const prioEl = document.createElement('div');
    prioEl.className = 'lead-priority-breakdown';
    prioEl.textContent = priorityInfo.summary;
    card.appendChild(prioEl);

    const mlAssessment = lead.mlShadowAssessment;
    if (currentSettings.mlShadowEnabled === true && mlAssessment?.status === 'scored') {
      const mlAdvisory = document.createElement('div');
      mlAdvisory.className = 'lead-priority-breakdown';
      const band = mlAssessment.reviewPriority === 'elevated'
        ? 'Elevated review order'
        : mlAssessment.reviewPriority === 'standard'
          ? 'Standard review order'
          : 'Uncertain · standard ordering within the unscored group';
      mlAdvisory.textContent = `Experimental ML advisory: ${band} · model ${mlAssessment.modelVersion}. Not a verdict or proof.`;
      card.appendChild(mlAdvisory);
    }

    // Evidence Preview
    if (lead.evidence !== undefined && typeof lead.evidence.preview === 'string' && lead.evidence.preview.length > 0) {
      const prev = document.createElement('pre');
      prev.className = 'lead-evidence-preview';
      prev.textContent = lead.evidence.preview;
      card.appendChild(prev);
    }

    // Location
    if (lead.evidence !== undefined && typeof lead.evidence.location === 'string' && lead.evidence.location.length > 0) {
      const locLine = document.createElement('div');
      locLine.className = 'lead-detail-line';
      const locLabel = document.createElement('span');
      locLabel.className = 'lead-detail-label';
      locLabel.textContent = 'Location: ';
      locLine.appendChild(locLabel);
      const locVal = document.createTextNode(lead.evidence.location);
      locLine.appendChild(locVal);
      card.appendChild(locLine);
    }

    // Correlated Chain (bounded neighbor summary + reversible local group split)
    if (lead.chainIds !== undefined && lead.chainIds.length > 0) {
      const chainLine = document.createElement('div');
      chainLine.className = 'lead-detail-line';
      const isSplit = splitChainLeadIds.has(lead.id);
      const chainLabel = document.createElement('span');
      chainLabel.className = 'lead-detail-label';
      chainLabel.textContent = isSplit ? '⛓ Chain grouping detached (local): ' : '⛓ Correlated Chain: ';
      chainLine.appendChild(chainLabel);

      if (!isSplit) {
        const summaries = buildChainLinkSummary(activeChains);
        const linkSummary = summaries[lead.id];
        const neighborText =
          linkSummary !== undefined && linkSummary.neighborIds.length > 0
            ? ` · ${linkSummary.neighborIds.slice(0, MAX_CHAIN_NEIGHBORS).length} peer(s)${linkSummary.omittedNeighborsCount > 0 ? ` (+${linkSummary.omittedNeighborsCount} omitted)` : ''}`
            : '';
        chainLine.appendChild(document.createTextNode(`${lead.chainIds.join(', ')}${neighborText} `));
      } else {
        chainLine.appendChild(document.createTextNode(`(${lead.chainIds.join(', ')}) `));
      }

      const splitBtn = document.createElement('button');
      splitBtn.type = 'button';
      splitBtn.className = 'lead-btn';
      splitBtn.textContent = isSplit ? 'Undo split' : 'Split from group';
      splitBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        if (splitChainLeadIds.has(lead.id)) {
          splitChainLeadIds.delete(lead.id);
        } else {
          splitChainLeadIds.add(lead.id);
        }
        lastLeadsSig = '';
        renderLeadsList();
      });
      chainLine.appendChild(splitBtn);
      card.appendChild(chainLine);
    }

    // Verdict details & dimensions line
    if (lead.verdict !== undefined) {
      const vLine = document.createElement('div');
      vLine.className = 'lead-detail-line lead-verdict-line';
      const vLabel = document.createElement('span');
      vLabel.className = 'lead-detail-label';
      vLabel.textContent = `Self-check (${lead.verdict.method}): `;
      vLine.appendChild(vLabel);
      vLine.appendChild(document.createTextNode(lead.verdict.summary));
      card.appendChild(vLine);

      const dimLine = document.createElement('div');
      dimLine.className = 'lead-detail-line lead-dimensions-line';

      const assessLabel = document.createElement('span');
      assessLabel.className = 'lead-detail-label';
      assessLabel.textContent = 'Assessment: ';
      dimLine.appendChild(assessLabel);

      const assessVal = document.createElement('span');
      assessVal.className = `lead-dim-val dim-assessment-${lead.verdict.securityAssessment}`;
      assessVal.textContent = lead.verdict.securityAssessment;
      dimLine.appendChild(assessVal);

      dimLine.appendChild(document.createTextNode(' · '));

      const evidLabel = document.createElement('span');
      evidLabel.className = 'lead-detail-label';
      evidLabel.textContent = 'Evidence: ';
      dimLine.appendChild(evidLabel);

      const evidVal = document.createElement('span');
      evidVal.className = `lead-dim-val dim-evidence-${lead.verdict.evidenceStatus}`;
      evidVal.textContent = lead.verdict.evidenceStatus;
      dimLine.appendChild(evidVal);

      dimLine.appendChild(document.createTextNode(' · '));

      const scopeLabel = document.createElement('span');
      scopeLabel.className = 'lead-detail-label';
      scopeLabel.textContent = 'Scope: ';
      dimLine.appendChild(scopeLabel);

      const scopeVal = document.createElement('span');
      scopeVal.className = `lead-dim-val dim-scope-${lead.verdict.scopeStatus}`;
      scopeVal.textContent = lead.verdict.scopeStatus;
      dimLine.appendChild(scopeVal);

      card.appendChild(dimLine);

      const failed = lead.verdict.checks.filter((c) => c.outcome !== 'pass');
      if (failed.length > 0) {
        const det = document.createElement('details');
        det.className = 'lead-verdict-checks';
        const sum = document.createElement('summary');
        sum.textContent = `Why? ${lead.verdict.checks.length} checks`;
        det.appendChild(sum);
        for (const c of lead.verdict.checks) {
          const li = document.createElement('div');
          li.className = `verdict-check check-${c.outcome}`;
          li.textContent = `${c.outcome === 'pass' ? '✔' : c.outcome === 'fail' ? '✘' : '?'} ${c.detail}`;
          det.appendChild(li);
        }
        card.appendChild(det);
      }
      if (lead.verdict.missing.length > 0) {
        const mLine = document.createElement('div');
        mLine.className = 'lead-detail-line';
        const mLabel = document.createElement('span');
        mLabel.className = 'lead-detail-label';
        mLabel.textContent = 'Still needed: ';
        mLine.appendChild(mLabel);
        mLine.appendChild(document.createTextNode(lead.verdict.missing.join('; ')));
        card.appendChild(mLine);
      }
    } else if (lead.needs !== undefined && lead.needs.length > 0) {
      const needsLine = document.createElement('div');
      needsLine.className = 'lead-detail-line';
      const needsLabel = document.createElement('span');
      needsLabel.className = 'lead-detail-label';
      needsLabel.textContent = 'Verification Needed: ';
      needsLine.appendChild(needsLabel);
      const needsVal = document.createTextNode(lead.needs.join('; '));
      needsLine.appendChild(needsVal);
      card.appendChild(needsLine);
    }

    if (lead.credentialCheck !== undefined) {
      const credLine = document.createElement('div');
      credLine.className = 'lead-detail-line lead-credential-check-line';

      const credLabel = document.createElement('span');
      credLabel.className = 'lead-detail-label';
      credLabel.textContent = 'Credential Liveness: ';
      credLine.appendChild(credLabel);

      const statusBadge = document.createElement('span');
      statusBadge.className = `cred-status-badge cred-${lead.credentialCheck.status}`;
      statusBadge.textContent = lead.credentialCheck.status;
      credLine.appendChild(statusBadge);

      const detailsSpan = document.createElement('span');
      detailsSpan.className = 'cred-details-text';
      detailsSpan.textContent = ` — ${lead.credentialCheck.details} (${new Date(
        lead.credentialCheck.checkedAt
      ).toLocaleTimeString()})`;
      credLine.appendChild(detailsSpan);

      const disclaimerDiv = document.createElement('div');
      disclaimerDiv.className = 'cred-disclaimer-text';
      disclaimerDiv.textContent =
        "Notice: This reports only what the provider accepted at the time of the check. It does not establish the credential's full permissions, exploitability, or authorization to use it.";
      credLine.appendChild(disclaimerDiv);

      card.appendChild(credLine);
    }

    const actions = document.createElement('div');
    actions.className = 'lead-card-actions';

    const evidenceDetailsEl = createEvidenceDetailsDisclosure(actions, lead, index);

    // Credential Liveness Check action for F1 secrets (opt-in)
    if (
      lead.family === 'F1' &&
      currentSettings.credentialLivenessEnabled === true &&
      lead.scopeStatus === 'in-scope' &&
      lead.credentialCheck === undefined
    ) {
      const checkBtn = document.createElement('button');
      checkBtn.className = 'lead-btn';
      checkBtn.textContent = '🔑 Check Liveness';
      checkBtn.title =
        'Send a 1-request authenticated check to the provider (GitHub, Stripe, Slack). Never runs automatically.';
      checkBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        void performCredentialCheckFlow(lead, checkBtn);
      });
      actions.appendChild(checkBtn);
    }

    if (lead.ruleId === 'COR-001' && lead.verdict?.method === 'active') {
      const harnessBtn = document.createElement('button');
      harnessBtn.className = 'lead-btn';
      harnessBtn.textContent = 'Generate CORS proof page';
      harnessBtn.title = 'Download a local page that performs one credentialed request only after a manual click; response body is never read.';
      harnessBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        if (!canExportItem(lead)) return;
        const html = generateCorsProofHarness(lead.url);
        if (html !== undefined) requestOutput(html, { name: 'aculyx-cors-proof.html', mime: 'text/html' }, () => canExportItem(lead));
      });
      actions.appendChild(harnessBtn);
    }

    if (lead.ruleId === 'END-003' && lead.tags.includes('graphql')) {
      const graphqlBtn = document.createElement('button');
      graphqlBtn.className = 'lead-btn';
      graphqlBtn.textContent = 'Copy introspection cURL draft';
      graphqlBtn.title = 'Copy fixed read-only introspection query draft; it is not sent by ACULYX and contains no credentials.';
      graphqlBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        if (!canExportItem(lead)) return;
        const command = generateGraphqlIntrospectionCurl(new URL('/graphql', lead.origin).toString());
        if (command !== undefined) requestOutput(command, null, () => canExportItem(lead));
      });
      actions.appendChild(graphqlBtn);
    }

    // Active self-check (only for leads that have a safe, read-only test)
    if (activeCapabilityOf(lead) !== 'none' && lead.verdict?.method !== 'active') {
      const verifyBtn = document.createElement('button');
      verifyBtn.className = 'lead-btn';
      verifyBtn.textContent = '🔍 Verify';
      verifyBtn.title =
        'Send safe read-only requests (no cookies) to test this lead. Requires in-scope target and Hunter enabled.';
      verifyBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        void verifyLeadActively(lead, verifyBtn);
      });
      actions.appendChild(verifyBtn);
    }

    const compareBtn = document.createElement('button');
    compareBtn.className = 'lead-btn';
    compareBtn.textContent = 'A/B compare';
    compareBtn.title = 'Manually compare two researcher-supplied Authorization contexts with sequential, read-only GET requests; exact target scope is rechecked.';
    compareBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      void compareLeadAccounts(lead);
    });
    actions.appendChild(compareBtn);

    // Pin
    const pinBtn = document.createElement('button');
    pinBtn.className = 'lead-btn';
    pinBtn.textContent = lead.pinned === true ? '📌 Pinned' : '📍 Pin';
    if (lead.pinned === true) pinBtn.classList.add('btn-active');
    pinBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      void togglePinLead(lead);
    });
    actions.appendChild(pinBtn);

    // Triage
    const triageBtn = document.createElement('button');
    triageBtn.className = 'lead-btn';
    const triageText =
      typeof lead.triageState === 'string' && lead.triageState.length > 0 ? lead.triageState : 'Triage';
    triageBtn.textContent = `🎯 ${triageText}`;
    if (isFalsePositiveReason(lead.triageReason)) triageBtn.title = dispositionReasons[lead.triageReason];
    triageBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      void cycleTriageLead(lead);
    });
    actions.appendChild(triageBtn);

    const reviewSelect = document.createElement('select');
    reviewSelect.className = 'lead-btn review-label-select';
    reviewSelect.dataset.leadId = lead.id;
    reviewSelect.setAttribute('aria-label', `Researcher review label for ${lead.ruleId}`);
    reviewSelect.title = 'Local researcher label. It is separate from the automated finding verdict.';
    const reviewOptions: Array<[ResearcherReviewState, string]> = [
      ['unreviewed', 'Review label…'],
      ['needs-manual-verification', 'Needs verification'],
      ['verified-by-researcher', 'Verified by me'],
      ['not-reproducible', 'Not reproducible'],
      ['not-a-finding', 'Not a finding'],
    ];
    for (const [state, label] of reviewOptions) {
      const option = document.createElement('option');
      option.value = state;
      option.textContent = label;
      reviewSelect.appendChild(option);
    }
    reviewSelect.value = reviewAnnotationById.get(lead.id) ?? 'unreviewed';
    reviewSelect.addEventListener('click', (event) => event.stopPropagation());
    reviewSelect.addEventListener('change', () => {
      const state = reviewSelect.value as ResearcherReviewState;
      const isIncognito = currentTabState?.isIncognito !== false;
      void (async () => {
        if (state === 'unreviewed') {
          await TriageStore.deleteAnnotation(lead.id, { isIncognito });
          reviewAnnotationById.delete(lead.id);
        } else {
          const reason = state === 'not-a-finding' ? await chooseReviewReason(false) : null;
          if (state === 'not-a-finding' && !isFalsePositiveReason(reason)) {
            reviewSelect.value = reviewAnnotationById.get(lead.id) ?? 'unreviewed';
            return;
          }
          const notes = isFalsePositiveReason(reason) ? dispositionReasons[reason] : undefined;
          await TriageStore.setAnnotation(lead.id, state, notes, { isIncognito });
          reviewAnnotationById.set(lead.id, state);
        }
        await refreshLocalReviewSummary();
      })().catch(() => {
        reviewSelect.value = reviewAnnotationById.get(lead.id) ?? 'unreviewed';
      });
    });
    actions.appendChild(reviewSelect);
    actions.appendChild(datasetReviewSelect(lead));

    actions.appendChild(reportPreviewButton(lead));

    // Copy cURL (Strictly in-scope GET requests without cookies)
    const curlBtn = document.createElement('button');
    curlBtn.className = 'lead-btn';
    curlBtn.textContent = '💻 Copy cURL';
    if (isSafeCurlLead(lead)) {
      curlBtn.title = 'Copy safe in-scope GET cURL command without cookies';
      curlBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        copySafeCurl(lead);
      });
    } else {
      curlBtn.disabled = true;
      curlBtn.style.opacity = '0.5';
      curlBtn.style.cursor = 'not-allowed';
      curlBtn.title = 'Copy requires a current, in-scope GET with a clean URL. Use the redacted report for private locations.';
    }
    actions.appendChild(curlBtn);

    card.appendChild(actions);

    if (evidenceDetailsEl !== null) {
      card.appendChild(evidenceDetailsEl);
    }

    card.addEventListener('click', () => {
      focusedLeadId = lead.id;
      document.querySelectorAll('#sp-leads-list .lead-card').forEach((c) => c.classList.remove('focused-card'));
      card.classList.add('focused-card');
    });

    return card;
  }

  function createEvidenceDetailsDisclosure(
    actionsContainer: HTMLElement,
    lead: Lead,
    cardIndex: number,
    scopePrefix = '',
  ): HTMLDivElement | null {
    const evidenceModel = buildEvidenceDetailsViewModel(lead);
    if (!evidenceModel.hasDetails) {
      return null;
    }

    const detailsId = buildEvidenceDetailsContainerId(lead.id, cardIndex, scopePrefix);
    const isExpanded = expandedEvidenceLeadIds.has(lead.id);

    const detailsBtn = document.createElement('button');
    detailsBtn.type = 'button';
    detailsBtn.className = 'lead-btn lead-evidence-toggle';
    detailsBtn.textContent = isExpanded ? EVIDENCE_DETAILS_HIDE_LABEL : EVIDENCE_DETAILS_SHOW_LABEL;
    detailsBtn.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');
    detailsBtn.setAttribute('aria-controls', detailsId);
    if (isExpanded) {
      detailsBtn.classList.add('btn-active');
    }

    const detailsPanel = buildEvidenceDetailsElement(detailsId, evidenceModel, isExpanded, lead);

    detailsBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      const nextExpanded = detailsPanel.hidden;
      detailsPanel.hidden = !nextExpanded;
      detailsBtn.setAttribute('aria-expanded', nextExpanded ? 'true' : 'false');
      detailsBtn.textContent = nextExpanded ? EVIDENCE_DETAILS_HIDE_LABEL : EVIDENCE_DETAILS_SHOW_LABEL;
      detailsBtn.classList.toggle('btn-active', nextExpanded);
      if (nextExpanded) {
        expandedEvidenceLeadIds.add(lead.id);
      } else {
        expandedEvidenceLeadIds.delete(lead.id);
      }
    });

    actionsContainer.appendChild(detailsBtn);
    return detailsPanel;
  }

  function buildEvidenceDetailsElement(
    detailsId: string,
    model: EvidenceDetailsViewModel,
    isExpanded: boolean,
    lead?: Lead,
  ): HTMLDivElement {
    const panel = document.createElement('div');
    panel.id = detailsId;
    panel.className = 'lead-evidence-details';
    panel.setAttribute('role', 'region');
    panel.setAttribute('aria-label', 'Evidence details');
    panel.hidden = !isExpanded;

    if (lead !== undefined) {
      const explain = lead.explain ?? getExplanationForRule(lead.ruleId);
      const explainBox = document.createElement('div');
      explainBox.className = 'lead-evidence-explain-box';
      const facts: Array<[string, string]> = [
        ['Observed', explain.observed],
        ['Unverified', explain.notVerified],
        ['Does not prove', lead.doesNotProve.length > 0 ? lead.doesNotProve.join('; ') : 'Exploitability or unauthorized access'],
      ];
      for (const [k, v] of facts) {
        const line = document.createElement('div');
        line.className = 'lead-evidence-detail-row';
        const lbl = document.createElement('div');
        lbl.className = 'lead-evidence-detail-label';
        lbl.textContent = k;
        const val = document.createElement('div');
        val.className = 'lead-evidence-detail-value';
        val.textContent = v;
        line.appendChild(lbl);
        line.appendChild(val);
        explainBox.appendChild(line);
      }

      if (lead.mediaObservation?.classificationConflict === true || (lead.verdict?.missing.length ?? 0) > 0) {
        const conflictNote = document.createElement('div');
        conflictNote.className = 'lead-evidence-notice';
        conflictNote.textContent =
          lead.mediaObservation?.classificationConflict === true
            ? 'Contradictory signal: observed MIME type disagrees with URL suffix; kept conservative.'
            : `Missing confirmation: ${lead.verdict?.missing.join('; ') ?? ''}`;
        explainBox.appendChild(conflictNote);
      }

      // Collapsible benign-first hypothesis challenge checklist
      const challenge = document.createElement('details');
      challenge.className = 'lead-challenge-box';
      const challengeSummary = document.createElement('summary');
      challengeSummary.textContent = 'Challenge hypothesis (rule out benign causes first)';
      challenge.appendChild(challengeSummary);
      const challengeBody = document.createElement('ul');
      challengeBody.className = 'lead-challenge-list';
      for (const checkText of [
        `Common benign overlap: ${explain.likelyConfusions}`,
        `Suggested safe check: ${explain.howToVerify}`,
        `Scope boundary: ${lead.scopeStatus} (treat out-of-scope / unconfirmed items conservatively)`,
      ]) {
        const li = document.createElement('li');
        li.textContent = checkText;
        challengeBody.appendChild(li);
      }
      challenge.appendChild(challengeBody);
      explainBox.appendChild(challenge);
      panel.appendChild(explainBox);
    }

    if (model.secretNotice !== undefined) {
      const notice = document.createElement('div');
      notice.className = 'lead-evidence-notice lead-evidence-secret-notice';
      notice.textContent = model.secretNotice;
      panel.appendChild(notice);
    }
    if (model.maskedFormatNote !== undefined) {
      const formatNote = document.createElement('div');
      formatNote.className = 'lead-evidence-subnote';
      formatNote.textContent = model.maskedFormatNote;
      panel.appendChild(formatNote);
    }

    for (const item of model.items) {
      const row = document.createElement('div');
      row.className = 'lead-evidence-detail-row';

      const label = document.createElement('div');
      label.className = 'lead-evidence-detail-label';
      label.textContent = item.label;
      row.appendChild(label);

      if (item.multiline) {
        const pre = document.createElement('pre');
        pre.className = 'lead-evidence-detail-pre';
        pre.textContent = item.value;
        row.appendChild(pre);
      } else {
        const val = document.createElement('div');
        val.className = 'lead-evidence-detail-value';
        val.textContent = item.value;
        row.appendChild(val);
      }

      panel.appendChild(row);
    }

    if (model.truncationNotice !== undefined) {
      const truncNotice = document.createElement('div');
      truncNotice.className = 'lead-evidence-notice lead-evidence-truncation-notice';
      truncNotice.textContent = model.truncationNotice;
      panel.appendChild(truncNotice);
    }

    if (model.noExcerptNotice !== undefined) {
      const noExNotice = document.createElement('div');
      noExNotice.className = 'lead-evidence-subnote';
      noExNotice.textContent = model.noExcerptNotice;
      panel.appendChild(noExNotice);
    }

    if (model.provenance.length > 0) {
      const prov = document.createElement('div');
      prov.className = 'lead-evidence-provenance';
      prov.textContent = model.provenance;
      panel.appendChild(prov);
    }

    if (lead !== undefined) {
      const caseEvents = currentLeads
        .filter((other) => other.ruleId === lead.ruleId && other.origin === lead.origin)
        .sort((a, b) => b.timestamp - a.timestamp);
      const bounded = caseEvents.slice(0, 20);
      if (bounded.length > 0) {
        const tl = document.createElement('details');
        tl.className = 'lead-case-timeline';
        const tlSum = document.createElement('summary');
        tlSum.textContent = `Evidence timeline (${bounded.length}${caseEvents.length > 20 ? ` of ${caseEvents.length}` : ''} events)`;
        tl.appendChild(tlSum);
        const tlList = document.createElement('ul');
        tlList.className = 'lead-challenge-list';
        for (const ev of bounded) {
          const li = document.createElement('li');
          li.textContent = `${new Date(ev.timestamp).toLocaleTimeString()} · ${ev.sourceSensor} · ${ev.tier}`;
          tlList.appendChild(li);
        }
        tl.appendChild(tlList);
        panel.appendChild(tl);
      }
    }

    return panel;
  }

  function isSafeCurlLead(lead: Lead): boolean {
    if (currentTabState?.tabId !== activeTabId || currentTabState?.isIncognito !== false ||
        lead.scopeStatus !== 'in-scope' || !currentLeads.includes(lead) || !isCleanClipboardLocation(lead.url)) return false;
    const leadMethod = (lead as unknown as { method?: string }).method;
    if (leadMethod !== undefined && (typeof leadMethod !== 'string' || leadMethod.toUpperCase() !== 'GET')) {
      return false;
    }
    return true;
  }

  function copySafeCurl(lead: Lead): void {
    if (!canExportItem(lead) || !isSafeCurlLead(lead)) return;
    const safeUrl = lead.url.replace(/'/g, "'\\''");
    const curlCmd = "curl -s -i '" + safeUrl + "'";
    requestOutput(curlCmd, null, () => canExportItem(lead) && isSafeCurlLead(lead));
  }

  function promptHunterConfirmation(
    plan: NonNullable<ReturnType<typeof planActiveProbe>>
  ): Promise<boolean> {
    const dialog = getEl<HTMLDialogElement>('hunter-confirm-dialog');
    const descEl = getEl<HTMLElement>('hunter-plan-desc');
    const urlEl = getEl<HTMLElement>('hunter-plan-url');
    const methodEl = getEl<HTMLElement>('hunter-plan-method');
    const requestsEl = getEl<HTMLElement>('hunter-plan-requests');
    const originsRow = getEl<HTMLElement>('hunter-plan-origins-row');
    const originsEl = getEl<HTMLElement>('hunter-plan-origins');
    const check = getEl<HTMLInputElement>('hunter-confirm-check');
    const submitBtn = getEl<HTMLButtonElement>('hunter-submit-btn');
    const cancelBtn = getEl<HTMLButtonElement>('hunter-cancel-btn');
    const closeBtn = document.getElementById('hunter-close-btn');

    descEl.textContent = plan.description;
    urlEl.textContent = plan.targetUrl;
    methodEl.textContent = `${plan.method} (credentials: ${plan.credentials}, redirect: ${plan.redirect})`;
    requestsEl.textContent = String(plan.maxRequests);

    if (plan.testOrigins && plan.testOrigins.length > 0) {
      originsRow.hidden = false;
      originsEl.textContent = plan.testOrigins.join(', ');
    } else {
      originsRow.hidden = true;
      originsEl.textContent = '';
    }

    check.checked = false;
    submitBtn.disabled = true;

    return new Promise<boolean>((resolve) => {
      let resolved = false;

      const onCheckChange = () => {
        submitBtn.disabled = !check.checked;
      };

      const cleanup = () => {
        check.removeEventListener('change', onCheckChange);
        submitBtn.removeEventListener('click', onSubmit);
        cancelBtn.removeEventListener('click', onCancel);
        closeBtn?.removeEventListener('click', onCancel);
        dialog.removeEventListener('close', onClose);
        if (dialog.open) {
          dialog.close();
        }
      };

      const onSubmit = () => {
        if (!check.checked) return;
        if (resolved) return;
        resolved = true;
        cleanup();
        resolve(true);
      };

      const onCancel = () => {
        if (resolved) return;
        resolved = true;
        cleanup();
        resolve(false);
      };

      const onClose = () => {
        if (resolved) return;
        resolved = true;
        cleanup();
        resolve(false);
      };

      check.addEventListener('change', onCheckChange);
      submitBtn.addEventListener('click', onSubmit);
      cancelBtn.addEventListener('click', onCancel);
      closeBtn?.addEventListener('click', onCancel);
      dialog.addEventListener('close', onClose);

      dialog.showModal();
    });
  }

  function promptCredentialLivenessWizard(
    plan: NonNullable<PlanCredentialCheckResponse['plan']>
  ): Promise<boolean> {
    const dialog = getEl<HTMLDialogElement>('credential-liveness-dialog');
    const closeBtn = document.getElementById('cred-close-btn');

    // Steps
    const step1 = getEl<HTMLDivElement>('cred-wizard-step-1');
    const step2 = getEl<HTMLDivElement>('cred-wizard-step-2');
    const step3 = getEl<HTMLDivElement>('cred-wizard-step-3');
    const step4 = getEl<HTMLDivElement>('cred-wizard-step-4');

    // Stepper indicators
    const stepper1 = getEl<HTMLDivElement>('cred-stepper-1');
    const stepper2 = getEl<HTMLDivElement>('cred-stepper-2');
    const stepper3 = getEl<HTMLDivElement>('cred-stepper-3');
    const stepper4 = getEl<HTMLDivElement>('cred-stepper-4');

    // Step 1 fields
    const providerVal = getEl<HTMLElement>('cred-provider-val');
    const endpointVal = getEl<HTMLElement>('cred-endpoint-val');
    const secretVal = getEl<HTMLElement>('cred-secret-val');
    const tokenVal = getEl<HTMLElement>('cred-token-val');
    const originVal = getEl<HTMLElement>('cred-origin-val');
    const step1CancelBtn = getEl<HTMLButtonElement>('cred-step1-cancel-btn');
    const step1NextBtn = getEl<HTMLButtonElement>('cred-step1-next-btn');

    // Step 2 fields
    const stripeBanner = getEl<HTMLElement>('cred-stripe-warning-banner');
    const step2BackBtn = getEl<HTMLButtonElement>('cred-step2-back-btn');
    const step2NextBtn = getEl<HTMLButtonElement>('cred-step2-next-btn');

    // Step 3 fields
    const authInput = getEl<HTMLInputElement>('cred-auth-phrase-input');
    const step3BackBtn = getEl<HTMLButtonElement>('cred-step3-back-btn');
    const step3NextBtn = getEl<HTMLButtonElement>('cred-step3-next-btn');

    // Step 4 fields
    const summaryTarget = getEl<HTMLElement>('cred-summary-target');
    const summaryProvider = getEl<HTMLElement>('cred-summary-provider');
    const step4BackBtn = getEl<HTMLButtonElement>('cred-step4-back-btn');
    const submitBtn = getEl<HTMLButtonElement>('cred-submit-btn');

    // Populate data
    providerVal.textContent = plan.provider.toUpperCase();
    endpointVal.textContent = `${plan.method} ${plan.endpointUrl}`;
    secretVal.textContent = plan.maskedIdentity;
    tokenVal.textContent = plan.tokenFamily;
    originVal.textContent = plan.requiredOrigin;

    if (plan.provider === 'stripe') {
      stripeBanner.hidden = false;
    } else {
      stripeBanner.hidden = true;
    }

    summaryTarget.textContent = `${plan.method} ${plan.endpointUrl}`;
    summaryProvider.textContent = `${plan.provider.toUpperCase()} (${plan.tokenFamily})`;

    authInput.value = '';
    step3NextBtn.disabled = true;

    const setStep = (stepNumber: 1 | 2 | 3 | 4) => {
      step1.hidden = stepNumber !== 1;
      step2.hidden = stepNumber !== 2;
      step3.hidden = stepNumber !== 3;
      step4.hidden = stepNumber !== 4;

      stepper1.classList.toggle('active', stepNumber === 1);
      stepper2.classList.toggle('active', stepNumber === 2);
      stepper3.classList.toggle('active', stepNumber === 3);
      stepper4.classList.toggle('active', stepNumber === 4);
    };

    setStep(1);

    return new Promise<boolean>((resolve) => {
      let resolved = false;

      const onAuthInput = () => {
        step3NextBtn.disabled = authInput.value !== 'I AM AUTHORIZED';
      };

      const cleanup = () => {
        authInput.removeEventListener('input', onAuthInput);
        step1CancelBtn.removeEventListener('click', onCancel);
        step1NextBtn.removeEventListener('click', toStep2);
        step2BackBtn.removeEventListener('click', toStep1);
        step2NextBtn.removeEventListener('click', toStep3);
        step3BackBtn.removeEventListener('click', toStep2);
        step3NextBtn.removeEventListener('click', toStep4);
        step4BackBtn.removeEventListener('click', toStep3);
        submitBtn.removeEventListener('click', onSubmit);
        closeBtn?.removeEventListener('click', onCancel);
        dialog.removeEventListener('close', onClose);
        if (dialog.open) {
          dialog.close();
        }
      };

      const toStep1 = () => setStep(1);
      const toStep2 = () => setStep(2);
      const toStep3 = () => {
        setStep(3);
        setTimeout(() => authInput.focus(), 50);
      };
      const toStep4 = () => {
        if (authInput.value !== 'I AM AUTHORIZED') return;
        setStep(4);
      };

      const onSubmit = () => {
        if (authInput.value !== 'I AM AUTHORIZED') return;
        if (resolved) return;
        resolved = true;
        cleanup();
        resolve(true);
      };

      const onCancel = () => {
        if (resolved) return;
        resolved = true;
        cleanup();
        resolve(false);
      };

      const onClose = () => {
        if (resolved) return;
        resolved = true;
        cleanup();
        resolve(false);
      };

      authInput.addEventListener('input', onAuthInput);
      step1CancelBtn.addEventListener('click', onCancel);
      step1NextBtn.addEventListener('click', toStep2);
      step2BackBtn.addEventListener('click', toStep1);
      step2NextBtn.addEventListener('click', toStep3);
      step3BackBtn.addEventListener('click', toStep2);
      step3NextBtn.addEventListener('click', toStep4);
      step4BackBtn.addEventListener('click', toStep3);
      submitBtn.addEventListener('click', onSubmit);
      closeBtn?.addEventListener('click', onCancel);
      dialog.addEventListener('close', onClose);

      dialog.showModal();
    });
  }

  function compareLeadAccounts(lead: Lead): void {
    if (!isHunterModeActive(currentSettings)) {
      fullSettings.openHunterActivationFlow();
      return;
    }
    const dialog = getEl<HTMLDialogElement>('auth-compare-dialog');
    const target = getEl<HTMLInputElement>('auth-compare-url');
    const authA = getEl<HTMLInputElement>('auth-compare-a');
    const authB = getEl<HTMLInputElement>('auth-compare-b');
    const confirm = getEl<HTMLInputElement>('auth-compare-confirm');
    const run = getEl<HTMLButtonElement>('auth-compare-run');
    const result = getEl<HTMLElement>('auth-compare-result');
    const clear = () => { target.value = ''; authA.value = ''; authB.value = ''; confirm.checked = false; run.disabled = true; };
    target.value = lead.url;
    result.hidden = true;
    result.textContent = '';
    const sync = () => { run.disabled = !confirm.checked || !target.value.trim() || !authA.value.trim() || !authB.value.trim(); };
    const close = () => { clear(); if (dialog.open) dialog.close(); };
    const onClose = () => { clear(); dialog.removeEventListener('close', onClose); };
    const onRun = async () => {
      if (run.disabled) return;
      run.disabled = true;
      result.hidden = false;
      result.textContent = 'Sending two sequential GET requests with explicit Authorization headers…';
      const targetUrl = target.value.trim();
      const authorizationA = authA.value;
      const authorizationB = authB.value;
      try {
        const pending = sendToBackground({ type: 'HUNTER_AUTH_COMPARE', targetUrl, authorizationA, authorizationB, confirmedByUser: true }) as Promise<import('../shared/messaging').HunterAuthCompareResponse | undefined>;
        authA.value = '';
        authB.value = '';
        const response = await pending;
        result.textContent = JSON.stringify(response?.result ?? { status: 'inconclusive', note: 'No comparison result returned.' }, null, 2);
      } catch {
        result.textContent = 'Comparison failed. No response contents or credentials were retained.';
      } finally {
        authA.value = '';
        authB.value = '';
        run.textContent = 'Send two GET requests';
        run.disabled = true;
      }
    };
    getEl<HTMLButtonElement>('auth-compare-close').onclick = close;
    getEl<HTMLButtonElement>('auth-compare-cancel').onclick = close;
    target.oninput = sync;
    authA.oninput = sync;
    authB.oninput = sync;
    confirm.onchange = sync;
    run.onclick = () => { void onRun(); };
    dialog.addEventListener('close', onClose);
    dialog.showModal();
    target.focus();
  }

  async function verifyLeadActively(lead: Lead, btn: HTMLButtonElement): Promise<void> {
    if (!isHunterModeActive(currentSettings)) {
      fullSettings.openHunterActivationFlow();
      return;
    }
    const plan = planActiveProbe(lead);
    if (!plan) return;
    const ok = await promptHunterConfirmation(plan);
    if (!ok) return;
    btn.disabled = true;
    btn.textContent = '… verifying';
    try {
      const res = (await sendToBackground({
        type: 'HUNTER_VERIFY_LEAD',
        leadId: lead.id,
        confirmedByUser: true,
        approvedPlan: {
          capability: plan.capability,
          targetUrl: plan.targetUrl,
          maxRequests: plan.maxRequests,
          method: plan.method,
          testOrigins: plan.testOrigins ? [...plan.testOrigins] : undefined,
          probePaths: plan.probePaths ? [...plan.probePaths] : undefined,
          requestBody: plan.requestBody,
          credentials: plan.credentials,
          redirect: plan.redirect,
        },
      })) as { verdict?: Lead['verdict'] } | undefined;
      if (res?.verdict !== undefined) lead.verdict = res.verdict;
    } finally {
      void fetchLeads();
      renderLeadsList();
    }
  }

  async function performCredentialCheckFlow(lead: Lead, btn: HTMLButtonElement): Promise<void> {
    btn.disabled = true;
    btn.textContent = '… planning';

    try {
      // Step 1: Request an opaque proposed plan from background
      const planRes = (await sendToBackground({
        type: 'PLAN_CREDENTIAL_CHECK',
        leadId: lead.id,
      })) as PlanCredentialCheckResponse | undefined;

      if (!planRes || !planRes.success || !planRes.plan) {
        alert(`Cannot check credential: ${planRes?.error ?? 'No plan available'}`);
        return;
      }

      const plan = planRes.plan;

      // Step 2: Show confirmation wizard with exact request parameters, safety warnings, and authorization affirmation
      const affirmed = await promptCredentialLivenessWizard(plan);
      if (!affirmed) return;

      // Step 3: Request runtime host permission if not already granted (fail closed if unavailable)
      if (typeof chrome === 'undefined' || typeof chrome.permissions?.request !== 'function') {
        alert('Browser permissions API is unavailable. Cannot request host permission.');
        return;
      }
      const granted = await new Promise<boolean>((resolve) => {
        try {
          chrome.permissions.request({ origins: [plan.requiredOrigin] }, (ok) => {
            resolve(ok === true);
          });
        } catch {
          resolve(false);
        }
      });
      if (!granted) {
        alert(`Host permission for "${plan.requiredOrigin}" was denied. Cannot contact provider.`);
        return;
      }

      btn.textContent = '… checking';

      // Step 4: Confirm and execute single check
      const confirmRes = (await sendToBackground({
        type: 'CONFIRM_CREDENTIAL_CHECK',
        leadId: lead.id,
        planId: plan.planId,
        confirmedByUser: true,
        affirmAuthorized: true,
      })) as ConfirmCredentialCheckResponse | undefined;

      if (!confirmRes || !confirmRes.success || !confirmRes.result) {
        alert(`Credential check failed: ${confirmRes?.error ?? 'Unknown error'}`);
        return;
      }

      lead.credentialCheck = confirmRes.result;
    } finally {
      btn.disabled = false;
      btn.textContent = '🔑 Check Liveness';
      void fetchLeads();
      renderLeadsList();
    }
  }

  async function togglePinLead(lead: Lead): Promise<void> {
    const newPinned = lead.pinned !== true;
    if (activeTabId === null || !currentLeads.includes(lead)) return;
    const epoch = pageEpoch;
    const reply = await sendToBackground({
      type: 'LEAD_ACTION', tabId: activeTabId,
      leadId: lead.id,
      action: newPinned ? 'pin' : 'unpin',
      pinned: newPinned,
      origin: activeOrigin,
    }).catch(() => undefined);
    if (epoch !== pageEpoch) return;
    if (reply?.type !== 'LEAD_ACTION_RESPONSE' || !reply.success) {
      await fetchLeads();
      return;
    }
    lead.pinned = newPinned;
    renderLeadsList();
  }

  async function cycleTriageLead(lead: Lead): Promise<void> {
    const states: Array<NonNullable<Lead['triageState']>> = ['open', 'triaged', 'false_positive', 'resolved'];
    const currentIdx = states.indexOf(lead.triageState ?? 'open');
    const nextIdx = (currentIdx + 1) % states.length;
    let nextState = states[nextIdx] ?? 'open';
    let triageReason: FalsePositiveReason | undefined;
    if (nextState === 'false_positive') {
      const choice = await chooseReviewReason(true);
      if (choice === null) return;
      if (choice === 'resolved') nextState = choice;
      else triageReason = choice;
    }
    if (activeTabId === null || !currentLeads.includes(lead)) return;
    const epoch = pageEpoch;
    const reply = await sendToBackground({
      type: 'LEAD_ACTION', tabId: activeTabId, leadId: lead.id, action: 'triage', triageState: nextState, triageReason, origin: activeOrigin,
    }).catch(() => undefined);
    if (reply?.type !== 'LEAD_ACTION_RESPONSE' || !reply.success) {
      await fetchLeads();
      return;
    }
    if (epoch !== pageEpoch) return;
    lead.triageState = nextState;
    lead.triageReason = triageReason;
    renderLeadsList();
  }

  function focusLeadCardInSidepanel(leadId: string): void {
    const card = document.getElementById(`sp-lead-card-${leadId}`);
    if (card) {
      document.querySelectorAll('#sp-leads-list .lead-card').forEach((c) => c.classList.remove('focused-card'));
      card.classList.add('focused-card');
      card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      card.classList.add('highlight-pulse');
      setTimeout(() => card.classList.remove('highlight-pulse'), 2000);
    }
  }

  // ── Leads Exports ────────────────────────────────────────────
  exportLeadsMdBtn.addEventListener('click', () => {
    const combined = [...getFilteredLeads(), ...getFilteredMediaLeads(true)];
    const md = formatLeadsReportMarkdown(combined, currentMediaCoverage);
    downloadBlob(md, `aculyx-leads-${Date.now()}.md`, 'text/markdown');
  });

  exportLeadsJsonBtn.addEventListener('click', () => {
    const combined = [...getFilteredLeads(), ...getFilteredMediaLeads(true)];
    const json = formatLeadsReportJson(combined);
    downloadBlob(json, `aculyx-leads-${Date.now()}.json`, 'application/json');
  });

  exportLeadsSarifBtn.addEventListener('click', () => {
    const combined = [...getFilteredLeads(), ...getFilteredMediaLeads(true)];
    const sarif = formatLeadsReportSarif(combined, currentMediaCoverage);
    downloadBlob(sarif, `aculyx-leads-${Date.now()}.sarif`, 'application/sarif+json');
  });

  exportLeadsCsvBtn.addEventListener('click', () => {
    const combined = [...getFilteredLeads(), ...getFilteredMediaLeads(true)];
    const csv = formatLeadsReportCsv(combined);
    downloadBlob(csv, `aculyx-leads-${Date.now()}.csv`, 'text/csv;charset=utf-8');
  });

  exportPostmanBtn.addEventListener('click', () => {
    const collection = generateObservedPostmanCollection(currentLeads);
    downloadBlob(collection, `aculyx-observed-endpoints-${Date.now()}.postman_collection.json`, 'application/json');
  });

  const harDialog = getEl<HTMLDialogElement>('har-preview');
  const harPreview = getEl<HTMLElement>('har-preview-text');
  const saveHar = getEl<HTMLButtonElement>('save-har');
  let harSource: TabState | null = null;
  getEl<HTMLButtonElement>('preview-har').addEventListener('click', () => {
    harSource = currentTabState;
    harDialog.returnValue = '';
    const allowed = canExportPage() && harSource !== null && harSource.tabId === activeTabId && harSource.isIncognito === false;
    const har = allowed && harSource !== null ? exportNavigationHar(harSource.hops, chrome.runtime.getManifest().version, harSource.scoreVersion) : null;
    saveHar.disabled = har === null || har.log.entries.length === 0;
    harPreview.textContent = har !== null && har.log.entries.length > 0 ? JSON.stringify(har, null, 2) : 'No eligible navigation hops for this tab.';
    harDialog.showModal();
  });
  harDialog.addEventListener('close', () => {
    if (harDialog.returnValue === 'save' && !saveHar.disabled && harSource === currentTabState &&
        harSource?.tabId === activeTabId && harSource?.isIncognito === false) {
      savePreviewedFile(harPreview.textContent ?? '', 'aculyx-navigation.har', 'application/json');
    }
    harPreview.textContent = '';
    harSource = null;
  });

  const outputDialog = getEl<HTMLDialogElement>('output-review');
  const outputText = getEl<HTMLElement>('output-content');
  const outputConfirm = getEl<HTMLButtonElement>('output-confirm');
  const outputStatus = getEl<HTMLElement>('output-status');
  let pendingOutput: (() => void) | null = null;
  function cancelOutput(): void {
    pendingOutput = null;
    outputText.textContent = '';
    outputStatus.textContent = '';
    if (outputDialog.open) outputDialog.close();
  }
  outputDialog.addEventListener('close', () => { if (!outputDialog.open) cancelOutput(); });
  outputConfirm.addEventListener('click', () => { if (outputDialog.open) pendingOutput?.(); });

  function requestOutput(content: string, file: { name: string; mime: string } | null, valid: () => boolean): void {
    if (!canExportPage() || outputDialog.open || !valid()) return;
    const epoch = pageEpoch;
    const tab = activeTabId;
    const origin = activeOrigin;
    const isCoverage = file?.name === 'aculyx-media-coverage.json';
    getEl('output-title').textContent = file ? 'Review ' + file.name : 'Review clipboard text';
    getEl('output-warning').textContent = isCoverage
      ? 'This file includes project counts and coverage limits. Check them before sharing.'
      : 'Contains site and evidence data. Check identifiers, paths, names and free text. For less detail, preview a single minimized case instead.';
    outputText.textContent = content;
    outputText.scrollTop = 0;
    outputConfirm.textContent = file ? 'Save file' : 'Copy text';
    outputConfirm.disabled = false;
    outputStatus.textContent = '';
    const confirm = (): void => {
      if (epoch !== pageEpoch || tab !== activeTabId || origin !== activeOrigin || !canExportPage() ||
          !valid() || outputText.textContent !== content) {
        outputText.textContent = '';
        outputConfirm.disabled = true;
        outputStatus.textContent = 'The page or its results changed. Close this preview and review the current output.';
        return;
      }
      if (file) {
        savePreviewedFile(content, file.name, file.mime);
        cancelOutput();
        return;
      }
      outputConfirm.disabled = true;
      void navigator.clipboard.writeText(content).then(() => {
        if (pendingOutput === confirm) cancelOutput();
      }).catch(() => {
        if (pendingOutput !== confirm) return;
        outputConfirm.disabled = false;
        outputStatus.textContent = 'Clipboard unavailable. Select the preview text to copy it.';
      });
    };
    pendingOutput = confirm;
    outputDialog.showModal();
  }

  function downloadBlob(content: string, filename: string, mimeType: string): void {
    const leads = currentLeads;
    const media = currentMediaLeads;
    const coverage = currentMediaCoverage;
    const recon = currentRecon;
    requestOutput(content, { name: filename, mime: mimeType }, () =>
      leads === currentLeads && media === currentMediaLeads && coverage === currentMediaCoverage && recon === currentRecon);
  }

  function savePreviewedFile(content: string, filename: string, mimeType: string): void {
    if (!canExportPage()) return;
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  // ── Chains View Implementation ───────────────────────────────
  function renderChainsView(): void {
    while (chainsListContainer.firstChild) {
      chainsListContainer.removeChild(chainsListContainer.firstChild);
    }

    const activeMap = new Map<string, Lead[]>();
    for (const item of activeChains) {
      activeMap.set(item.chain.id, item.matchedLeads);
    }

    chainsActiveBadge.textContent = `${activeChains.length} Active`;

    for (const chain of CHAINS) {
      const isChainActive = activeMap.has(chain.id);
      const matchedLeads = activeMap.get(chain.id) ?? [];

      const card = document.createElement('div');
      card.className = `chain-card ${isChainActive ? 'chain-active' : 'chain-dormant'}`;

      const header = document.createElement('div');
      header.className = 'chain-card-header';

      const idGroup = document.createElement('div');
      idGroup.className = 'chain-id-group';

      const idBadge = document.createElement('span');
      idBadge.className = 'chain-id-badge';
      idBadge.textContent = chain.id;
      idGroup.appendChild(idBadge);

      const statusPill = document.createElement('span');
      statusPill.className = `chain-status-pill ${isChainActive ? 'chain-status-active' : 'chain-status-dormant'}`;
      statusPill.textContent = isChainActive ? 'Active Chain' : 'Dormant Template';
      idGroup.appendChild(statusPill);

      header.appendChild(idGroup);

      const potBadge = document.createElement('span');
      potBadge.className = `lead-tier-badge dot-${chain.potential}`;
      potBadge.textContent = chain.potential.toUpperCase();
      header.appendChild(potBadge);

      card.appendChild(header);

      // Needs checklist
      const needsTitle = document.createElement('div');
      needsTitle.className = 'chain-step-title';
      needsTitle.textContent = 'Required Chain Nodes:';
      card.appendChild(needsTitle);

      const needsList = document.createElement('div');
      needsList.className = 'chain-needs-list';

      for (const need of chain.needs) {
        const needItem = document.createElement('span');
        const isMatched = isChainActive && matchedLeads.some((l) => l.tags.includes(need) || l.ruleId === need);
        needItem.className = `chain-need-item ${isMatched ? 'matched' : ''}`;
        needItem.textContent = `${isMatched ? '✔ ' : '○ '}${need}`;
        needsList.appendChild(needItem);
      }
      card.appendChild(needsList);

      // Correlated leads
      if (isChainActive && matchedLeads.length > 0) {
        const matchedTitle = document.createElement('div');
        matchedTitle.className = 'chain-step-title';
        matchedTitle.textContent = `Correlated Leads (${matchedLeads.length}):`;
        card.appendChild(matchedTitle);

        const matchedList = document.createElement('div');
        matchedList.className = 'chain-needs-list';
        for (const lead of matchedLeads) {
          const leadPill = document.createElement('span');
          leadPill.className = 'chain-need-item matched';
          leadPill.textContent = `${lead.ruleId}: ${lead.title}`;
          leadPill.style.cursor = 'pointer';
          leadPill.addEventListener('click', () => {
            switchTab('tab-findings');
            focusLeadCardInSidepanel(lead.id);
          });
          matchedList.appendChild(leadPill);
        }
        card.appendChild(matchedList);
      }

      // Next steps
      if (chain.next !== undefined && chain.next.length > 0) {
        const nextTitle = document.createElement('div');
        nextTitle.className = 'chain-step-title';
        nextTitle.textContent = 'Next Manual Testing Step:';
        card.appendChild(nextTitle);

        const nextText = document.createElement('div');
        nextText.className = 'chain-step-text';
        nextText.textContent = chain.next.join('\n');
        card.appendChild(nextText);
      }

      chainsListContainer.appendChild(card);
    }
  }

  // ── Recon View Implementation ────────────────────────────────
  async function fetchAndRenderRecon(): Promise<void> {
    if (privateTab) return;
    const epoch = pageEpoch;
    try {
      const res = (await sendToBackground({
        type: 'RECON_GET',
        origin: typeof activeOrigin === 'string' && activeOrigin.length > 0 ? activeOrigin : undefined,
      })) as { type?: string; memory?: ReconMemory } | undefined;

      if (privateTab || epoch !== pageEpoch) return;
      if (typeof res === 'object' && res !== null && res.type === 'RECON_GET_RESPONSE' && res.memory) {
        currentRecon = res.memory;
        renderReconView();
      }
    } catch {
      // Background SW warming up
    }
  }

  function renderReconView(): void {
    reconHostsCount.textContent = currentRecon.hosts.length.toString();
    reconEndpointsCount.textContent = currentRecon.endpoints.length.toString();
    reconParamsCount.textContent = currentRecon.params.length.toString();
    reconBucketsCount.textContent = currentRecon.buckets.length.toString();

    // Endpoints
    while (reconEndpointsList.firstChild) reconEndpointsList.removeChild(reconEndpointsList.firstChild);
    if (currentRecon.endpoints.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'recon-item';
      empty.textContent = 'No endpoints discovered yet.';
      reconEndpointsList.appendChild(empty);
    } else {
      for (const ep of currentRecon.endpoints) {
        const item = document.createElement('div');
        item.className = 'recon-item';
        const pathSpan = document.createElement('span');
        pathSpan.textContent = `${ep.method ?? 'GET'} ${ep.path}`;
        const tagPill = document.createElement('span');
        tagPill.className = 'recon-item-pill';
        tagPill.textContent = ep.origin || 'endpoint';
        item.appendChild(pathSpan);
        item.appendChild(tagPill);
        reconEndpointsList.appendChild(item);
      }
    }

    // Parameters
    while (reconParamsList.firstChild) reconParamsList.removeChild(reconParamsList.firstChild);
    if (currentRecon.params.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'recon-item';
      empty.textContent = 'No parameters discovered yet.';
      reconParamsList.appendChild(empty);
    } else {
      for (const p of currentRecon.params) {
        const item = document.createElement('div');
        item.className = 'recon-item';
        const nameSpan = document.createElement('span');
        nameSpan.textContent = p.name;
        const catPill = document.createElement('span');
        catPill.className = 'recon-item-pill';
        catPill.textContent = p.category ?? 'param';
        item.appendChild(nameSpan);
        item.appendChild(catPill);
        reconParamsList.appendChild(item);
      }
    }

    // Hosts
    while (reconHostsList.firstChild) reconHostsList.removeChild(reconHostsList.firstChild);
    if (currentRecon.hosts.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'recon-item';
      empty.textContent = 'No hosts discovered yet.';
      reconHostsList.appendChild(empty);
    } else {
      for (const h of currentRecon.hosts) {
        const item = document.createElement('div');
        item.className = 'recon-item';
        const hostSpan = document.createElement('span');
        hostSpan.textContent = h.hostname;
        const scopePill = document.createElement('span');
        scopePill.className = 'recon-item-pill';
        scopePill.textContent = h.scopeStatus || 'discovered';
        item.appendChild(hostSpan);
        item.appendChild(scopePill);
        reconHostsList.appendChild(item);
      }
    }

    // Buckets
    while (reconBucketsList.firstChild) reconBucketsList.removeChild(reconBucketsList.firstChild);
    if (currentRecon.buckets.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'recon-item';
      empty.textContent = 'No cloud buckets discovered yet.';
      reconBucketsList.appendChild(empty);
    } else {
      for (const b of currentRecon.buckets) {
        const item = document.createElement('div');
        item.className = 'recon-item';
        const bSpan = document.createElement('span');
        bSpan.textContent = b.bucket;
        const provPill = document.createElement('span');
        provPill.className = 'recon-item-pill';
        provPill.textContent = b.provider;
        item.appendChild(bSpan);
        item.appendChild(provPill);
        reconBucketsList.appendChild(item);
      }
    }
  }

  // Recon Subtabs
  const reconSubtabs = [
    { btn: reconSubtabEndpoints, sec: reconSectionEndpoints },
    { btn: reconSubtabParams, sec: reconSectionParams },
    { btn: reconSubtabHosts, sec: reconSectionHosts },
    { btn: reconSubtabBuckets, sec: reconSectionBuckets },
  ];

  for (const rst of reconSubtabs) {
    rst.btn.addEventListener('click', () => {
      for (const other of reconSubtabs) {
        other.btn.classList.remove('active');
        other.sec.hidden = true;
      }
      rst.btn.classList.add('active');
      rst.sec.hidden = false;
    });
  }

  downloadPathWordlistBtn.addEventListener('click', () => {
    const endpointPaths = currentRecon.endpoints.map((e) => e.path);
    const list = generateObservedPathWordlist(endpointPaths);
    downloadBlob(list, `aculyx-ffuf-paths-${Date.now()}.txt`, 'text/plain');
  });

  downloadParamWordlistBtn.addEventListener('click', () => {
    const paramNames = currentRecon.params.map((p) => p.name);
    const list = generateObservedParameterWordlist(paramNames);
    downloadBlob(list, `aculyx-ffuf-params-${Date.now()}.txt`, 'text/plain');
  });

  function promptGeneralConfirm(title: string, message: string, actionLabel = 'Confirm', signal?: AbortSignal): Promise<boolean> {
    const dialog = getEl<HTMLDialogElement>('confirm-modal-dialog');
    const titleEl = getEl<HTMLElement>('confirm-modal-title');
    const msgEl = getEl<HTMLElement>('confirm-modal-message');
    const confirmBtn = getEl<HTMLButtonElement>('confirm-modal-confirm-btn');
    const saveBtn = document.getElementById('confirm-modal-save-btn') as HTMLButtonElement | null;
    const cancelBtn = getEl<HTMLButtonElement>('confirm-modal-cancel-btn');
    const closeBtn = document.getElementById('confirm-modal-close-btn');

    titleEl.textContent = title;
    msgEl.textContent = message;
    if (saveBtn) saveBtn.hidden = true;
    confirmBtn.textContent = actionLabel;
    cancelBtn.textContent = 'Cancel';

    return new Promise<boolean>((resolve) => {
      const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      let resolved = false;

      const restoreOpenerFocus = () => {
        if (opener && opener.isConnected) {
          opener.focus();
        }
      };

      const cleanup = (restoreFocus: boolean) => {
        confirmBtn.removeEventListener('click', onConfirm);
        cancelBtn.removeEventListener('click', onCancel);
        closeBtn?.removeEventListener('click', onCancel);
        dialog.removeEventListener('close', onClose);
        signal?.removeEventListener('abort', onCancel);
        msgEl.textContent = '';
        if (dialog.open) {
          dialog.close();
        }
        if (restoreFocus) {
          restoreOpenerFocus();
        }
      };

      const onConfirm = () => {
        if (resolved) return;
        resolved = true;
        cleanup(false);
        resolve(true);
      };

      const onCancel = () => {
        if (resolved) return;
        resolved = true;
        cleanup(true);
        resolve(false);
      };

      const onClose = () => {
        if (resolved) return;
        resolved = true;
        cleanup(true);
        resolve(false);
      };

      confirmBtn.addEventListener('click', onConfirm);
      cancelBtn.addEventListener('click', onCancel);
      closeBtn?.addEventListener('click', onCancel);
      dialog.addEventListener('close', onClose);

      signal?.addEventListener('abort', onCancel, { once: true });
      dialog.showModal();
    });
  }

  function promptUnsavedSettings(): Promise<'save' | 'discard' | 'stay'> {
    const dialog = getEl<HTMLDialogElement>('confirm-modal-dialog');
    const titleEl = getEl<HTMLElement>('confirm-modal-title');
    const msgEl = getEl<HTMLElement>('confirm-modal-message');
    const confirmBtn = getEl<HTMLButtonElement>('confirm-modal-confirm-btn');
    const saveBtn = document.getElementById('confirm-modal-save-btn') as HTMLButtonElement | null;
    const cancelBtn = getEl<HTMLButtonElement>('confirm-modal-cancel-btn');
    const closeBtn = document.getElementById('confirm-modal-close-btn');

    titleEl.textContent = 'Discard Unsaved Settings?';
    msgEl.textContent = 'You have unsaved changes in Settings. Save your changes, discard them, or stay here?';
    if (saveBtn) saveBtn.hidden = false;
    confirmBtn.textContent = 'Discard';
    cancelBtn.textContent = 'Stay';

    return new Promise<'save' | 'discard' | 'stay'>((resolve) => {
      const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      let resolved = false;

      const cleanup = (restoreFocus: boolean) => {
        saveBtn?.removeEventListener('click', onSave);
        confirmBtn.removeEventListener('click', onDiscard);
        cancelBtn.removeEventListener('click', onStay);
        closeBtn?.removeEventListener('click', onStay);
        dialog.removeEventListener('close', onClose);
        if (saveBtn) saveBtn.hidden = true;
        confirmBtn.textContent = 'Confirm';
        cancelBtn.textContent = 'Cancel';
        if (dialog.open) {
          dialog.close();
        }
        if (restoreFocus && opener && opener.isConnected) {
          opener.focus();
        }
      };

      const onSave = () => {
        if (resolved) return;
        resolved = true;
        cleanup(false);
        resolve('save');
      };

      const onDiscard = () => {
        if (resolved) return;
        resolved = true;
        cleanup(false);
        resolve('discard');
      };

      const onStay = () => {
        if (resolved) return;
        resolved = true;
        cleanup(true);
        resolve('stay');
      };

      const onClose = () => {
        if (resolved) return;
        resolved = true;
        cleanup(true);
        resolve('stay');
      };

      saveBtn?.addEventListener('click', onSave);
      confirmBtn.addEventListener('click', onDiscard);
      cancelBtn.addEventListener('click', onStay);
      closeBtn?.addEventListener('click', onStay);
      dialog.addEventListener('close', onClose);

      dialog.showModal();
    });
  }

  resetReconBtn.addEventListener('click', () => {
    void promptGeneralConfirm(
      'Reset Recon Memory',
      'Reset all remembered recon memory (hosts, endpoints, params, buckets) for this session?'
    ).then((ok) => {
      if (!ok) return;
      void sendToBackground({ type: 'RECON_RESET' }).then(() => {
        currentRecon = { hosts: [], params: [], endpoints: [], buckets: [] };
        renderReconView();
      });
    });
  });

  // ── Subdomain Trust & APIs Implementation ────────────────────
  function renderSubdomainTrustAndApis(): void {
    // 1. Subdomain Trust Analysis
    while (subdomainVectorsList.firstChild) {
      subdomainVectorsList.removeChild(subdomainVectorsList.firstChild);
    }

    const trust = currentTabState?.subdomainTrust;
    if (trust) {
      const hasEscalation = trust.hasEscalationPath === true;
      subdomainEscalationPill.textContent = hasEscalation ? 'Escalation Detected' : 'No Escalation';
      subdomainEscalationPill.className = `status-pill ${hasEscalation ? 'pill-danger' : 'pill-safe'}`;

      if (trust.vectors.length > 0) {
        subdomainVectorsEmpty.hidden = true;
        for (const vec of trust.vectors) {
          const item = document.createElement('div');
          item.className = 'subdomain-vector-item';

          const topRow = document.createElement('div');
          topRow.className = 'vector-top-row';

          const titleSpan = document.createElement('span');
          titleSpan.className = 'vector-title';
          titleSpan.textContent = vec.label;
          topRow.appendChild(titleSpan);

          const riskBadge = document.createElement('span');
          riskBadge.className = `risk-badge risk-${vec.risk}`;
          riskBadge.textContent = vec.risk.toUpperCase();
          topRow.appendChild(riskBadge);

          const presentBadge = document.createElement('span');
          if (vec.present === true) {
            presentBadge.className = 'present-badge bridge-active';
            presentBadge.textContent = '✔ Bridge Active';
          } else if (vec.present === false) {
            presentBadge.className = 'present-badge bridge-blocked';
            presentBadge.textContent = '✘ Explicitly Blocked';
          } else {
            presentBadge.className = 'present-badge bridge-na';
            presentBadge.textContent = '— N/A';
          }
          topRow.appendChild(presentBadge);

          item.appendChild(topRow);

          if (vec.detail) {
            const detailDiv = document.createElement('div');
            detailDiv.className = 'vector-detail-text';
            detailDiv.textContent = vec.detail;
            item.appendChild(detailDiv);
          }

          subdomainVectorsList.appendChild(item);
        }
      } else {
        subdomainVectorsEmpty.hidden = false;
        subdomainVectorsList.appendChild(subdomainVectorsEmpty);
      }
    } else {
      subdomainEscalationPill.textContent = 'No Escalation';
      subdomainEscalationPill.className = 'status-pill pill-neutral';
      subdomainVectorsEmpty.hidden = false;
      subdomainVectorsList.appendChild(subdomainVectorsEmpty);
    }

    // 2. API Subresource Endpoints
    while (apiEndpointsList.firstChild) {
      apiEndpointsList.removeChild(apiEndpointsList.firstChild);
    }

    const apiMap = currentTabState?.apiEndpoints;
    let endpointEntries: ApiEndpointState[] = [];
    if (apiMap instanceof Map) {
      endpointEntries = Array.from(apiMap.values());
    } else if (typeof apiMap === 'object' && apiMap !== null) {
      endpointEntries = Object.values(apiMap);
    }

    apiEndpointsCount.textContent = endpointEntries.length.toString();

    if (endpointEntries.length === 0) {
      apiEndpointsEmpty.hidden = false;
      apiEndpointsList.appendChild(apiEndpointsEmpty);
    } else {
      apiEndpointsEmpty.hidden = true;
      for (const ep of endpointEntries) {
        const item = document.createElement('div');
        item.className = 'api-endpoint-item';

        const row = document.createElement('div');
        row.className = 'api-endpoint-row';

        const methodBadge = document.createElement('span');
        methodBadge.className = `api-method-badge method-${(ep.lastHop?.method ?? 'GET').toLowerCase()}`;
        methodBadge.textContent = ep.lastHop?.method ?? 'GET';
        row.appendChild(methodBadge);

        const pathSpan = document.createElement('span');
        pathSpan.className = 'api-path-text';
        pathSpan.textContent = ep.normalizedPath;
        pathSpan.title = ep.normalizedPath;
        row.appendChild(pathSpan);

        const partyBadge = document.createElement('span');
        partyBadge.className = `party-badge ${ep.isFirstParty ? 'party-first' : 'party-third'}`;
        partyBadge.textContent = ep.isFirstParty ? '1st-party' : '3rd-party';
        row.appendChild(partyBadge);

        if (ep.lastHop?.status !== undefined) {
          const statusSpan = document.createElement('span');
          statusSpan.className = 'api-status-code';
          statusSpan.textContent = ep.lastHop.status.toString();
          row.appendChild(statusSpan);
        }

        item.appendChild(row);

        if (ep.findings.length > 0) {
          const fCount = document.createElement('div');
          fCount.className = 'api-findings-note';
          fCount.textContent = `${ep.findings.length} finding(s) associated with this endpoint`;
          item.appendChild(fCount);
        }

        apiEndpointsList.appendChild(item);
      }
    }
  }

  // ── Activity Timeline & Ledger Implementation ────────────────
  function renderTimeline(): void {
    while (timelineStream.firstChild) {
      timelineStream.removeChild(timelineStream.firstChild);
    }

    if (currentLeads.length === 0) {
      timelineEmpty.hidden = false;
      timelineStream.hidden = true;
      timelineCountBadge.textContent = '0';
      return;
    }

    timelineEmpty.hidden = true;
    timelineStream.hidden = false;
    timelineCountBadge.textContent = currentLeads.length.toString();

    const chronological = [...currentLeads].sort((a, b) => b.timestamp - a.timestamp);

    for (const lead of chronological) {
      const eventEl = document.createElement('div');
      eventEl.className = 'timeline-event';

      const header = document.createElement('div');
      header.className = 'timeline-event-header';

      const time = document.createElement('span');
      time.className = 'timeline-event-time';
      time.textContent = new Date(lead.timestamp).toLocaleTimeString();
      header.appendChild(time);

      const sensor = document.createElement('span');
      sensor.className = 'timeline-event-sensor';
      sensor.textContent = lead.sourceSensor;
      header.appendChild(sensor);

      const potBadge = document.createElement('span');
      potBadge.className = `lead-tier-badge dot-${lead.potential}`;
      potBadge.textContent = lead.potential.toUpperCase();
      header.appendChild(potBadge);

      eventEl.appendChild(header);

      const title = document.createElement('div');
      title.className = 'timeline-event-title';
      title.textContent = `[${lead.ruleId}] ${lead.title}`;
      eventEl.appendChild(title);

      if (
        lead.evidence !== undefined &&
        typeof lead.evidence.preview === 'string' &&
        lead.evidence.preview.length > 0
      ) {
        const preview = document.createElement('div');
        preview.className = 'timeline-event-preview';
        preview.textContent = lead.evidence.preview;
        eventEl.appendChild(preview);
      }

      timelineStream.appendChild(eventEl);
    }
  }

  function renderCoverageLedger(): void {
    while (ledgerStream.firstChild) {
      ledgerStream.removeChild(ledgerStream.firstChild);
    }

    const ledger = currentTabState?.coverage?.ledger ?? [];
    ledgerCountBadge.textContent = ledger.length.toString();

    if (ledger.length === 0) {
      ledgerEmpty.hidden = false;
      ledgerStream.hidden = true;
      return;
    }

    ledgerEmpty.hidden = true;
    ledgerStream.hidden = false;

    const sorted = [...ledger].sort((a, b) => b.timestamp - a.timestamp);

    for (const entry of sorted) {
      const row = document.createElement('div');
      row.className = 'ledger-event-item';

      const header = document.createElement('div');
      header.className = 'ledger-event-header';

      const time = document.createElement('span');
      time.className = 'ledger-event-time';
      time.textContent = new Date(entry.timestamp).toLocaleTimeString();
      header.appendChild(time);

      const typeBadge = document.createElement('span');
      typeBadge.className = `ledger-badge type-${entry.type}`;
      typeBadge.textContent = entry.type;
      header.appendChild(typeBadge);

      const srcBadge = document.createElement('span');
      srcBadge.className = `ledger-badge source-${entry.source}`;
      srcBadge.textContent = entry.source;
      header.appendChild(srcBadge);

      if (entry.status !== undefined) {
        const statusSpan = document.createElement('span');
        statusSpan.className = 'ledger-status-code';
        statusSpan.textContent = `HTTP ${entry.status}`;
        header.appendChild(statusSpan);
      }

      row.appendChild(header);

      const urlDiv = document.createElement('div');
      urlDiv.className = 'ledger-event-url';
      urlDiv.textContent = entry.url;
      urlDiv.title = entry.url;
      row.appendChild(urlDiv);

      if (typeof entry.notes === 'string' && entry.notes.length > 0) {
        const noteDiv = document.createElement('div');
        noteDiv.className = 'ledger-event-notes';
        noteDiv.textContent = entry.notes;
        row.appendChild(noteDiv);
      }

      ledgerStream.appendChild(row);
    }
  }

  // ── Command Palette Implementation ───────────────────────────
  function openCommandPalette(): void {
    if (document.querySelector('dialog[open]')) return;
    if (typeof cmdPaletteDialog.showModal === 'function') {
      cmdPaletteDialog.showModal();
    } else {
      cmdPaletteDialog.setAttribute('open', '');
    }
    cmdPaletteInput.value = '';
    renderPaletteResults('');
    cmdPaletteInput.focus();
  }

  function closeCommandPalette(): void {
    if (typeof cmdPaletteDialog.close === 'function') {
      cmdPaletteDialog.close();
    } else {
      cmdPaletteDialog.removeAttribute('open');
    }
  }

  paletteOpenBtn.addEventListener('click', openCommandPalette);
  cmdPaletteCloseBtn.addEventListener('click', closeCommandPalette);
  cmdPaletteDialog.addEventListener('close', () => {
    if (cmdPaletteDialog.open) return;
    cmdPaletteInput.value = '';
    cmdPaletteInput.removeAttribute('aria-activedescendant');
    cmdPaletteResults.replaceChildren();
    getEl('cmd-palette-status').textContent = '';
  });

  cmdPaletteDialog.addEventListener('click', (e) => {
    if (e.target === cmdPaletteDialog) {
      closeCommandPalette();
    }
  });

  function renderPaletteResults(filter: string): void {
    while (cmdPaletteResults.firstChild) {
      cmdPaletteResults.removeChild(cmdPaletteResults.firstChild);
    }

    const commands = [
      { title: 'Switch to Overview', action: () => switchTab('tab-overview'), shortcut: 'Overview' },
      { title: 'Switch to Findings (Leads)', action: () => switchTab('tab-findings'), shortcut: 'Findings' },
      {
        title: 'Switch to Attack Surface Graph',
        action: () => {
          switchTab('tab-surface');
          switchSurfaceSubtab('surface-subtab-graph');
        },
        shortcut: 'Graph',
      },
      {
        title: 'Switch to Attack Vector Chains',
        action: () => {
          switchTab('tab-surface');
          switchSurfaceSubtab('surface-subtab-chains');
        },
        shortcut: 'Chains',
      },
      {
        title: 'Switch to Reconnaissance Intelligence',
        action: () => {
          switchTab('tab-surface');
          switchSurfaceSubtab('surface-subtab-recon');
        },
        shortcut: 'Recon',
      },
      {
        title: 'Switch to Subdomain Trust & APIs',
        action: () => {
          switchTab('tab-surface');
          switchSurfaceSubtab('surface-subtab-subdomains');
        },
        shortcut: 'Trust',
      },
      {
        title: 'Switch to Discovery Timeline',
        action: () => {
          switchTab('tab-activity');
          switchActivitySubtab('activity-subtab-timeline');
        },
        shortcut: 'Timeline',
      },
      {
        title: 'Switch to Coverage Ledger',
        action: () => {
          switchTab('tab-activity');
          switchActivitySubtab('activity-subtab-ledger');
        },
        shortcut: 'Ledger',
      },
      { title: 'Export Leads Report (Markdown)', action: () => exportLeadsMdBtn.click(), shortcut: 'MD' },
      { title: 'Export Leads Report (JSON)', action: () => exportLeadsJsonBtn.click(), shortcut: 'JSON' },
      { title: 'Export Leads Report (SARIF)', action: () => exportLeadsSarifBtn.click(), shortcut: 'SARIF' },
      { title: 'Export observed paths (Postman)', action: () => exportPostmanBtn.click(), shortcut: 'POSTMAN' },
      { title: 'Download ffuf Path Wordlist', action: () => downloadPathWordlistBtn.click(), shortcut: 'PATHS' },
      { title: 'Download ffuf Parameter Names', action: () => downloadParamWordlistBtn.click(), shortcut: 'PARAMS' },
      { title: 'Reset Recon Memory', action: () => resetReconBtn.click(), shortcut: 'Clear' },
      { title: 'Open Full Settings', action: () => { void openFullSettings(); }, shortcut: 'Settings' },
      { title: 'Manage Scope & Bug-Bounty Profiles', action: () => { void openFullSettings('scope'); }, shortcut: 'Scope' },
    ];

    const query = filter.trim().toLowerCase();
    const matched = commands.filter(c => c.title.toLowerCase().includes(query));
    cmdPaletteInput.removeAttribute('aria-activedescendant');
    getEl('cmd-palette-status').textContent = matched.length ? '' : 'No matching commands.';

    for (let i = 0; i < matched.length; i++) {
      const cmd = matched[i];
      if (!cmd) continue;
      const li = document.createElement('li');
      li.className = `cmd-palette-item ${i === 0 ? 'selected' : ''}`;
      li.id = 'palette-option-' + i;
      li.setAttribute('role', 'option');
      li.setAttribute('aria-selected', String(i === 0));
      if (i === 0) cmdPaletteInput.setAttribute('aria-activedescendant', li.id);

      const titleSpan = document.createElement('span');
      titleSpan.textContent = cmd.title;
      li.appendChild(titleSpan);

      if (cmd.shortcut) {
        const scSpan = document.createElement('span');
        scSpan.className = 'cmd-item-shortcut';
        scSpan.textContent = cmd.shortcut;
        li.appendChild(scSpan);
      }

      li.addEventListener('click', () => {
        closeCommandPalette();
        if (viewSettings.hidden) cmd.action();
        else void fullSettings.closeIfCleanOrPrompt().then(() => {
          if (viewSettings.hidden) cmd.action();
        });
      });

      cmdPaletteResults.appendChild(li);
    }
  }

  cmdPaletteInput.addEventListener('input', () => {
    renderPaletteResults(cmdPaletteInput.value);
  });

  cmdPaletteInput.addEventListener('keydown', event => {
    if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey) return;
    const selected = cmdPaletteResults.querySelector<HTMLElement>('[aria-selected="true"]');
    if (event.key === 'Enter') {
      event.preventDefault();
      selected?.click();
      return;
    }
    if (!selected || (event.key !== 'ArrowUp' && event.key !== 'ArrowDown')) return;
    event.preventDefault();
    const next = event.key === 'ArrowDown' ?
      selected.nextElementSibling ?? cmdPaletteResults.firstElementChild :
      selected.previousElementSibling ?? cmdPaletteResults.lastElementChild;
    if (!next) return;
    selected.classList.remove('selected');
    selected.setAttribute('aria-selected', 'false');
    next.classList.add('selected');
    next.setAttribute('aria-selected', 'true');
    cmdPaletteInput.setAttribute('aria-activedescendant', next.id);
    next.scrollIntoView({ block: 'nearest' });
  });

  // ── Keyboard Shortcuts (Ctrl+K, j/k, Enter/o, r, p, v) ──────────
  function updateSelectedLeadCard(filtered: Lead[]): Lead | undefined {
    const prevFocusedId = focusedLeadId;
    const cards = document.querySelectorAll<HTMLElement>('#sp-leads-list .lead-card');
    cards.forEach((c) => c.classList.remove('focused-card'));
    focusedLeadId = resolveFocusedLeadId(filtered, focusedLeadId);
    if (prevFocusedId !== null && prevFocusedId !== focusedLeadId) {
      document.querySelectorAll<HTMLElement>(`.lead-dataset-review[data-lead-id="${CSS.escape(prevFocusedId)}"]`).forEach((form) => {
        form.dispatchEvent(new CustomEvent('aculyx-reset-review-form'));
      });
    }
    const targetLead = filtered.find((l) => l.id === focusedLeadId);
    if (targetLead) {
      const el = document.getElementById(`sp-lead-card-${targetLead.id}`);
      if (el) {
        el.classList.add('focused-card');
        el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        leadsA11yStatus.textContent = `Focused ${targetLead.ruleId}: ${targetLead.title}`;
      }
    }
    return targetLead;
  }

  document.addEventListener('keydown', (e) => {
    if (document.querySelector('dialog[open]') !== null) return;
    if (e.key === 'Escape' && !viewSettings.hidden) {
      if (fullSettings.closeActiveGlossary(true)) {
        e.preventDefault();
        return;
      }
      e.preventDefault();
      void fullSettings.closeIfCleanOrPrompt();
      return;
    }

    if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
      e.preventDefault();
      openCommandPalette();
      return;
    }

    if ((e.ctrlKey || e.metaKey) && !e.altKey) {
      if (e.key === '=' || e.key === '+') {
        e.preventDefault();
        applySidepanelZoom(stepSidepanelZoom(currentZoom, 1));
        return;
      }
      if (e.key === '-' || e.key === '_') {
        e.preventDefault();
        applySidepanelZoom(stepSidepanelZoom(currentZoom, -1));
        return;
      }
      if (e.key === '0') {
        e.preventDefault();
        applySidepanelZoom(DEFAULT_SIDEPANEL_ZOOM);
        return;
      }
    }

    const activeEl = document.activeElement;
    if (
      activeEl &&
      (activeEl.tagName === 'INPUT' || activeEl.tagName === 'TEXTAREA' || activeEl.tagName === 'SELECT')
    ) {
      return;
    }

    if (e.defaultPrevented || e.isComposing || e.ctrlKey || e.altKey || e.metaKey ||
        !viewSettings.hidden || cmdPaletteDialog.open) return;

    const currentTabEl = document.querySelector('.nav-tab.active');
    if (currentTabEl?.id !== 'tab-findings') return;

    const filtered = getFilteredLeads();
    if (filtered.length === 0) return;

    const focusedLead = filtered.find((l) => l.id === focusedLeadId);

    if (e.key === 'j') {
      e.preventDefault();
      focusedLeadId = stepFocusedLeadId(filtered, focusedLeadId, 1);
      updateSelectedLeadCard(filtered);
    } else if (e.key === 'k') {
      e.preventDefault();
      focusedLeadId = stepFocusedLeadId(filtered, focusedLeadId, -1);
      updateSelectedLeadCard(filtered);
    } else if (
      (e.key === 'o' || (e.key === 'Enter' && (!activeEl || activeEl.tagName !== 'BUTTON'))) &&
      focusedLead !== undefined
    ) {
      const cardEl = document.getElementById(`sp-lead-card-${focusedLead.id}`);
      const toggleBtn = cardEl?.querySelector<HTMLButtonElement>('.lead-evidence-toggle');
      if (toggleBtn) {
        e.preventDefault();
        toggleBtn.click();
        const expanded = toggleBtn.getAttribute('aria-expanded') === 'true';
        leadsA11yStatus.textContent = expanded
          ? `Expanded details for ${focusedLead.ruleId}`
          : `Collapsed details for ${focusedLead.ruleId}`;
      }
    } else if (e.key === 'r' && focusedLead !== undefined) {
      e.preventDefault();
      const cardEl = document.getElementById(`sp-lead-card-${focusedLead.id}`);
      openFindingReportPreview(focusedLead, (activeEl instanceof HTMLElement ? activeEl : cardEl));
      leadsA11yStatus.textContent = `Opened report preview for ${focusedLead.ruleId}`;
    } else if (e.key === 'p' && focusedLead !== undefined) {
      e.preventDefault();
      void togglePinLead(focusedLead);
    } else if (e.key === 'v' && focusedLead !== undefined) {
      e.preventDefault();
      void cycleTriageLead(focusedLead);
    }
  });

  void initialiseDashboard().then(listenForSettings).catch(shortcutFailure);
});
