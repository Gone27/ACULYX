/**
 * panel.ts - Sensor 4 (S4) DevTools Network Body Analyzer
 *
 * Listens to chrome.devtools.network.onRequestFinished.
 * Analyzes response content in-memory using detector F7 (stack traces, JSON excessive
 * data exposure, banners, GraphQL errors).
 *
 * CRITICAL INVARIANT:
 * Raw response bodies are NEVER stored, cached, or persisted to disk or storage.
 * Only extracted Lead objects with strictly Masked evidence are forwarded and rendered.
 * Pure DOM construction only (zero innerHTML/outerHTML).
 */

import { boundBodyByUtf8Bytes, detectBodyLeads, MAX_BODY_BYTES } from '../leads/detectors/f7-body';
import { detectSecrets } from '../leads/detectors/f1-secrets';
import { detectEndpoints } from '../leads/detectors/f2-endpoints';
import { maskLocation } from '../leads/sieve/mask';
import { appendBoundedLead, clearPanelLeads, MAX_DEVTOOLS_PANEL_LEADS } from './capture';
import type { Lead } from '../leads/types';
import { devToolsResourceScope, validPanelPolicy } from '../shared/devtools-scope';
import type { DevToolsPolicySnapshot, GetDevToolsPolicySnapshotResponse } from '../shared/messaging';

const collectedLeads: Lead[] = [];

// DOM Element references
const tbody = document.getElementById('leads-tbody');
const emptyRow = document.getElementById('empty-row');
const hasNetworkPanel = typeof chrome !== 'undefined' &&
  typeof chrome.devtools?.network?.onRequestFinished?.addListener === 'function' &&
  typeof chrome.devtools?.network?.onNavigated?.addListener === 'function';
const btnClear = document.getElementById('btn-clear');
const statTotal = document.getElementById('stat-total-count');
const statCritical = document.getElementById('stat-critical-count');
const statHigh = document.getElementById('stat-high-count');
const statMedium = document.getElementById('stat-medium-count');
const statLow = document.getElementById('stat-low-count');
const statInfo = document.getElementById('stat-info-count');
const captureStatus = document.getElementById('capture-status');

let snapshot: DevToolsPolicySnapshot | undefined;
let epoch = 0;
let port: chrome.runtime.Port | undefined;
let closed = false;
let skipped = 0;
let discarded = 0;
const pendingReads = new Set<symbol>();
let expiresAt = 0;
const MAX_PENDING = 16;

function showPolicy(): void {
  if (!captureStatus) return;
  const ready = snapshot?.pageCaptureAllowed === true;
  const cell = emptyRow?.firstElementChild;
  if (cell) cell.textContent = ready ? 'No body leads detected yet.' : 'Body inspection paused.';
  captureStatus.dataset.state = ready ? 'ready' : 'blocked';
  captureStatus.textContent = (ready ? 'Body inspection enabled.' : 'Body inspection paused.') +
    ' Skipped before read: ' + skipped + '. Discarded after read: ' + discarded + '.';
}

function dropRows(): void {
  clearPanelLeads(collectedLeads, () => {
    if (emptyRow) tbody?.replaceChildren(emptyRow);
    else tbody?.replaceChildren();
  });
  updateStats();
}

async function refreshPolicy(renew = false): Promise<void> {
  const lastStamp = snapshot?.stamp;
  const version = ++epoch;
  pendingReads.clear();
  snapshot = undefined;
  expiresAt = 0;
  if (!renew) dropRows();
  showPolicy();
  if (!port || closed || document.hidden) return;
  try {
    const tabId = chrome.devtools.inspectedWindow.tabId;
    const reply: GetDevToolsPolicySnapshotResponse | undefined =
      await chrome.runtime.sendMessage({ type: 'GET_DEVTOOLS_POLICY_SNAPSHOT', tabId });
    if (epoch === version && !closed && !document.hidden && reply?.type === 'GET_DEVTOOLS_POLICY_SNAPSHOT_RESPONSE' &&
        reply.denied === false && reply.snapshot && validPanelPolicy(reply.snapshot, tabId)) {
      if (renew && reply.snapshot.stamp !== lastStamp) dropRows();
      snapshot = reply.snapshot;
      expiresAt = performance.now() + 30000;
      showPolicy();
    }
  } catch { /* Disconnected or navigating. Capture stays paused. */ }
  finally { if (renew && epoch === version && !snapshot) dropRows(); }
}

function connectPolicy(): void {
  if (closed || port || document.hidden) return;
  try {
    const connection = chrome.runtime.connect({ name: 'aculyx-devtools-policy' });
    port = connection;
    connection.onMessage.addListener((event: unknown) => {
      if (port !== connection) return;
      if (typeof event === 'object' && event !== null && 'navigatingTab' in event &&
          typeof event.navigatingTab === 'number' && event.navigatingTab !== chrome.devtools.inspectedWindow.tabId) return;
      void refreshPolicy();
    });
    connection.onDisconnect.addListener(() => {
      if (port !== connection) return;
      port = undefined;
      void refreshPolicy();
    });
  } catch { showPolicy(); }
}

function resetContext(): void {
  ++epoch;
  pendingReads.clear();
  snapshot = undefined;
  skipped = discarded = 0;
  dropRows();
  showPolicy();
  if (port) void refreshPolicy();
  else connectPolicy();
}

showPolicy();
if (hasNetworkPanel) {
  connectPolicy();
  chrome.devtools.network.onNavigated.addListener(resetContext);
  document.addEventListener('visibilitychange', resetContext);
  chrome.permissions?.onAdded?.addListener(resetContext);
  chrome.permissions?.onRemoved?.addListener(resetContext);
  chrome.storage?.onChanged?.addListener((changes, area) => {
    if (area === 'local' && 'settings' in changes) resetContext();
  });
  const policyTimer = window.setInterval(() => {
    if (!port) connectPolicy();
    else if (!document.hidden && performance.now() >= expiresAt) void refreshPolicy(true);
  }, 5000);
  window.addEventListener('pagehide', () => {
    closed = true;
    window.clearInterval(policyTimer);
    port?.disconnect();
    port = undefined;
    resetContext();
  });
}

function updateStats(): void {
  let crit = 0;
  let high = 0;
  let med = 0;
  let low = 0;
  let info = 0;

  for (const lead of collectedLeads) {
    switch (lead.potential) {
      case 'critical': crit++; break;
      case 'high': high++; break;
      case 'medium': med++; break;
      case 'low': low++; break;
      case 'info': info++; break;
    }
  }

  if (statTotal !== null) statTotal.textContent = String(collectedLeads.length);
  if (statCritical !== null) statCritical.textContent = String(crit);
  if (statHigh !== null) statHigh.textContent = String(high);
  if (statMedium !== null) statMedium.textContent = String(med);
  if (statLow !== null) statLow.textContent = String(low);
  if (statInfo !== null) statInfo.textContent = String(info);
}

function renderLeadRow(lead: Lead): void {
  if (tbody === null) return;
  if (emptyRow !== null && emptyRow.parentNode === tbody) {
    tbody.removeChild(emptyRow);
  }

  const tr = document.createElement('tr');

  // Potential badge cell
  const tdPotential = document.createElement('td');
  const badge = document.createElement('span');
  badge.className = `potential-badge potential-${lead.potential}`;
  badge.textContent = lead.potential;
  tdPotential.appendChild(badge);
  tr.appendChild(tdPotential);

  // Family cell
  const tdFamily = document.createElement('td');
  tdFamily.textContent = lead.family;
  tr.appendChild(tdFamily);

  // Rule ID cell
  const tdRule = document.createElement('td');
  const ruleChip = document.createElement('span');
  ruleChip.className = 'rule-chip';
  ruleChip.textContent = lead.ruleId;
  tdRule.appendChild(ruleChip);
  tr.appendChild(tdRule);

  // Title cell
  const tdTitle = document.createElement('td');
  tdTitle.textContent = lead.title;
  tr.appendChild(tdTitle);

  // Location cell
  const tdLoc = document.createElement('td');
  tdLoc.className = 'location-cell';
  tdLoc.textContent = lead.evidence.location;
  tr.appendChild(tdLoc);

  // Masked Evidence cell
  const tdEvidence = document.createElement('td');
  const evBox = document.createElement('div');
  evBox.className = 'evidence-cell';
  evBox.textContent = lead.evidence.preview;
  tdEvidence.appendChild(evBox);
  tr.appendChild(tdEvidence);

  // Time cell
  const tdTime = document.createElement('td');
  tdTime.className = 'time-cell';
  const d = new Date(lead.timestamp);
  tdTime.textContent = d.toTimeString().split(' ')[0] ?? '';
  tr.appendChild(tdTime);

  // Prepend to show newest first
  if (tbody.firstChild) {
    tbody.insertBefore(tr, tbody.firstChild);
  } else {
    tbody.appendChild(tr);
  }
}

if (btnClear !== null && tbody !== null) {
  btnClear.addEventListener('click', () => {
    ++epoch;
    pendingReads.clear();
    skipped = discarded = 0;
    dropRows();
    showPolicy();
  });
}

function toRequestOrigin(url: string): string | null {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed.origin : null;
  } catch {
    return null;
  }
}

function collectContent(content: string, url: string, mime: string, scope: 'in-scope' | 'unknown'): Lead[] {
  const { text: bounded } = boundBodyByUtf8Bytes(content.slice(0, MAX_BODY_BYTES), MAX_BODY_BYTES);
  const leads = [...detectBodyLeads(bounded, mime, url, scope), ...detectSecrets(bounded, url, scope)];
  if (mime.includes('javascript') || mime.includes('json')) leads.push(...detectEndpoints(bounded, url, scope));
  for (const lead of leads) {
    lead.sourceSensor = 'S4';
    lead.url = maskLocation(lead.url);
    // Body snippets and free-form context stay in the panel. Send only the masked summary.
    lead.evidence = { location: maskLocation(lead.evidence.location), preview: lead.evidence.preview };
  }
  return leads.slice(0, 50);
}

// ── Network listener ──────────────────────────────────────────────────────────
if (hasNetworkPanel) {
  chrome.devtools.network.onRequestFinished.addListener((request) => {
    const url = request.request?.url;
    if (typeof url !== 'string' || url.length === 0 || url.startsWith('chrome-extension://') || url.startsWith('data:')) {
      return;
    }

    const rawMime = request.response?.content?.mimeType;
    const mimeType = typeof rawMime === 'string' ? rawMime.split(';', 1)[0]?.trim().toLowerCase() : '';
    if (mimeType === undefined || !/^(?:text\/[a-z0-9.+-]+|application\/(?:[a-z0-9.+-]+\+)?(?:json|xml|javascript))$/.test(mimeType)) {
      skipped++;
      showPolicy();
      return;
    }

    const inspectedTabId = chrome.devtools.inspectedWindow?.tabId;
    const requestOrigin = toRequestOrigin(url);
    if (typeof inspectedTabId !== 'number' || inspectedTabId < 0 || requestOrigin === null) return;

    const policy = snapshot;
    const version = epoch;
    const scope = policy && devToolsResourceScope(policy, url);
    if (!scope || document.hidden || policy.tabId !== inspectedTabId ||
        performance.now() >= expiresAt || pendingReads.size >= MAX_PENDING) {
      skipped++;
      showPolicy();
      return;
    }
    const current = (): boolean => !closed && !document.hidden && epoch === version &&
      snapshot === policy && performance.now() < expiresAt && chrome.devtools.inspectedWindow.tabId === inspectedTabId;
    const read = Symbol();
    let delivered = false;
    pendingReads.add(read);
    try {
      request.getContent((content, encoding) => {
        if (delivered) return;
        delivered = true;
        void (async () => {
          if (!current()) { discarded++; return; }
          if (encoding || typeof content !== 'string' || !content) return;
          const leads = collectContent(content, url, mimeType, scope);
          if (!leads.length) return;
          const submission = { tabId: inspectedTabId, requestOrigin, resource: maskLocation(url), stamp: policy.stamp };
          const permission: { type?: string; stamp?: string } | undefined = await chrome.runtime.sendMessage({
            type: 'VALIDATE_DEVTOOLS_SUBMISSION', ...submission,
          });
          if (!current() || permission?.type !== 'DEVTOOLS_SUBMISSION_READY' || permission.stamp !== policy.stamp) {
            discarded++;
            if (current()) void refreshPolicy();
            return;
          }
          const reply: { type?: string; stamp?: string; leads?: Lead[] } | undefined = await chrome.runtime.sendMessage({
            type: 'DEVTOOLS_LEADS_COLLECTED', ...submission, leads,
          });
          if (!current() || reply?.type !== 'DEVTOOLS_ACCEPTED' || reply.stamp !== policy.stamp || !Array.isArray(reply.leads)) {
            discarded++;
            if (current()) void refreshPolicy();
            return;
          }
          for (const lead of reply.leads) {
            appendBoundedLead(collectedLeads, lead, () => tbody?.lastElementChild?.remove(), MAX_DEVTOOLS_PANEL_LEADS);
            renderLeadRow(lead);
          }
          updateStats();
        })().catch(() => { discarded++; }).finally(() => { pendingReads.delete(read); showPolicy(); });
      });
    } catch { pendingReads.delete(read); skipped++; showPolicy(); }
  });
}
