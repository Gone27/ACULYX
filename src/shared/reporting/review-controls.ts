import { REVIEW_DATA_KEY } from '../constants';
import { sendToBackground } from '../messaging';
import {
  formatUsefulnessStats,
  type DispositionReply,
  type DispositionRequest,
  type ProjectGroupRecord,
} from './disposition';
import type { PublicStudySessionView } from './study-session';

type SimpleAction = Extract<
  DispositionRequest['action'],
  | 'summary'
  | 'export'
  | 'enable'
  | 'disable'
  | 'clear'
  | 'enable_features'
  | 'disable_features'
  | 'create_group'
  | 'study_status'
  | 'study_start'
  | 'study_begin'
  | 'study_pause'
  | 'study_resume'
  | 'study_finish'
  | 'study_cancel'
  | 'study_reveal'
>;

function createGroupPanelDom(prefix: '' | 'sp-') {
  const wrap = document.createElement('div');
  wrap.id = `${prefix}review-group-panel`;
  wrap.className = 'review-group-bar';

  const label = document.createElement('label');
  label.htmlFor = `${prefix}review-group-select`;
  label.className = 'settings-field-label';
  label.textContent = 'Project group';

  const select = document.createElement('select');
  select.id = `${prefix}review-group-select`;
  select.className = 'panel-select';
  select.add(new Option('Unassigned', ''));

  const createBtn = document.createElement('button');
  createBtn.type = 'button';
  createBtn.id = `${prefix}review-group-create`;
  createBtn.className = 'lead-btn';
  createBtn.textContent = 'Create group';

  const unassignBtn = document.createElement('button');
  unassignBtn.type = 'button';
  unassignBtn.id = `${prefix}review-group-unassign`;
  unassignBtn.className = 'lead-btn';
  unassignBtn.textContent = 'Remove assignment';

  const deleteBtn = document.createElement('button');
  deleteBtn.type = 'button';
  deleteBtn.id = `${prefix}review-group-delete`;
  deleteBtn.className = 'lead-btn lead-btn-danger';
  deleteBtn.textContent = 'Delete group and its study data';

  const note = document.createElement('p');
  note.id = `${prefix}review-group-note`;
  note.className = 'settings-field-desc';
  note.textContent = 'Unassigned sessions still allow ordinary reviews, but are excluded from cross-project comparisons.';

  wrap.append(label, select, createBtn, unassignBtn, deleteBtn, note);
  return { wrap, select, createBtn, unassignBtn, deleteBtn, note };
}

function createStudyPanelDom(prefix: '' | 'sp-') {
  const wrap = document.createElement('div');
  wrap.id = `${prefix}review-study-panel`;
  wrap.className = 'review-study-box';

  const heading = document.createElement('strong');
  heading.className = 'settings-field-label';
  heading.textContent = 'Local Blinded Study Session';

  const stateLine = document.createElement('p');
  stateLine.id = `${prefix}review-study-state`;
  stateLine.className = 'settings-field-desc';
  stateLine.setAttribute('role', 'status');

  const notice = document.createElement('p');
  notice.id = `${prefix}review-study-notice`;
  notice.className = 'settings-field-desc';

  const feedback = document.createElement('p');
  feedback.id = `${prefix}review-study-feedback`;
  feedback.className = 'settings-field-desc';
  feedback.setAttribute('role', 'alert');
  feedback.hidden = true;

  const counters = document.createElement('p');
  counters.id = `${prefix}review-study-counters`;
  counters.className = 'settings-field-desc';

  const tasksBox = document.createElement('div');
  tasksBox.id = `${prefix}review-study-tasks`;
  tasksBox.className = 'review-study-tasks';

  const actions = document.createElement('div');
  actions.className = 'sp-inline-actions';

  const makeBtn = (suffix: string, label: string, danger = false): HTMLButtonElement => {
    const b = document.createElement('button');
    b.type = 'button';
    b.id = `${prefix}review-study-${suffix}`;
    b.className = danger ? 'lead-btn lead-btn-danger' : 'lead-btn';
    b.textContent = label;
    return b;
  };

  const startBtn = makeBtn('start', 'Start session');
  const beginBtn = makeBtn('begin', 'Begin tasks');
  const pauseBtn = makeBtn('pause', 'Pause');
  const resumeBtn = makeBtn('resume', 'Resume');
  const finishBtn = makeBtn('finish', 'Confirm finish');
  const revealBtn = makeBtn('reveal', 'Reveal condition');
  const cancelBtn = makeBtn('cancel', 'Cancel session', true);

  actions.append(startBtn, beginBtn, pauseBtn, resumeBtn, finishBtn, revealBtn, cancelBtn);
  wrap.append(heading, stateLine, notice, feedback, counters, tasksBox, actions);
  return {
    wrap, stateLine, notice, feedback, counters, tasksBox,
    startBtn, beginBtn, pauseBtn, resumeBtn, finishBtn, revealBtn, cancelBtn,
  };
}

/** The full options page and side panel share the same worker-owned preferences. */
export function bindReviewControls(prefix: '' | 'sp-', confirm: (title: string, body: string) => Promise<boolean>) {
  function control<T extends HTMLElement>(name: string): T {
    const element = document.getElementById(prefix + 'review-' + name);
    if (!element) throw new Error('Missing review control ' + name);
    return element as T;
  }
  const enabled = control<HTMLInputElement>('data-enable');
  const features = control<HTMLInputElement>('feature-enable');
  const status = control('data-status');
  const progress = control('data-progress');
  const preview = control<HTMLDialogElement>('data-preview');
  const output = control('export-text');
  const clear = control<HTMLButtonElement>('data-clear');
  const show = control<HTMLButtonElement>('data-export');

  const groupDom = createGroupPanelDom(prefix);
  const studyDom = createStudyPanelDom(prefix);
  progress.insertAdjacentElement('afterend', studyDom.wrap);
  progress.insertAdjacentElement('afterend', groupDom.wrap);

  let committed = { enabled: false, features: false, revision: 0, activeGroupId: null as string | null, groups: [] as ProjectGroupRecord[] };
  let studyView: PublicStudySessionView | undefined;
  let activeSessionId: string | undefined;
  // QA-05: Retain unsaved radio selections per (sessionId, taskId) across partial saves & retries.
  const pendingTaskChoices = new Map<string, string>();
  let revision = 0;
  let busy = false;
  let refreshPending: 'summary' | 'study_status' | null = null;
  const queuedRequests: Array<{
    req: DispositionRequest;
    meta?: { clearDraftKey?: string; focusNextAfterTaskId?: string };
  }> = [];

  function draftKey(sessionId: string, taskId: string): string {
    return `${sessionId}::${taskId}`;
  }

  function clearDraftsForOtherSessions(currentSid: string | undefined): void {
    for (const k of pendingTaskChoices.keys()) {
      if (currentSid === undefined || !k.startsWith(`${currentSid}::`)) {
        pendingTaskChoices.delete(k);
      }
    }
  }

  function setFeedback(msg: string | null): void {
    studyDom.feedback.textContent = msg ?? '';
    studyDom.feedback.hidden = msg === null || msg.length === 0;
  }

  function focusFirstPendingTask(): boolean {
    const card = studyDom.tasksBox.querySelector('[data-task-status="pending"]');
    const target = card?.querySelector<HTMLInputElement>('input:checked') ?? card?.querySelector<HTMLInputElement>('input[type="radio"]');
    target?.focus();
    return Boolean(target);
  }

  let renderedTaskVersion: string | undefined;
  function renderStudy(focusSavedTaskId?: string): void {
    const view = studyView;
    const isEnabled = committed.enabled;
    const st = view?.state ?? 'idle';
    if (view?.sessionId !== activeSessionId) {
      clearDraftsForOtherSessions(view?.sessionId);
      activeSessionId = view?.sessionId;
    }

    studyDom.stateLine.textContent = `Study status: ${st}`;
    studyDom.notice.textContent = view?.notice ?? '';
    studyDom.counters.textContent =
      view && st !== 'idle'
        ? `${view.offeredCount} offered · ${view.answeredCount}/${view.expectedCount} answered · ${view.skippedCount} skipped`
        : '';

    studyDom.startBtn.hidden = st !== 'idle' && st !== 'finished' && st !== 'cancelled';
    studyDom.beginBtn.hidden = st !== 'prepared';
    studyDom.pauseBtn.hidden = st !== 'running';
    studyDom.resumeBtn.hidden = st !== 'paused';
    studyDom.finishBtn.hidden = st !== 'running' && st !== 'paused';
    studyDom.revealBtn.hidden = st !== 'finished' || view?.summary?.conditionRevealed === true;
    studyDom.cancelBtn.hidden = st === 'idle' || st === 'finished' || st === 'cancelled';

    for (const btn of [studyDom.startBtn, studyDom.beginBtn, studyDom.pauseBtn, studyDom.resumeBtn, studyDom.finishBtn, studyDom.revealBtn, studyDom.cancelBtn]) {
      btn.disabled = busy || !isEnabled;
    }

    // A status refresh can follow a local save. Preserve the focused DOM node.
    const version = st === 'running' ? [view?.sessionId, view?.sessionRevision, busy].join('/') : undefined;
    if (version !== undefined && version === renderedTaskVersion && focusSavedTaskId === undefined) return;
    renderedTaskVersion = version;
    if (st === 'finished' && view?.summary) {
      studyDom.tasksBox.textContent = '';
      const sum = document.createElement('p');
      sum.className = 'settings-field-desc';
      sum.textContent = view.summary.conditionRevealed && view.summary.revealedCondition
        ? `Session complete (${view.summary.answeredCount}/${view.summary.expectedCount} answered, ${view.summary.skippedCount} skipped). Assigned condition: ${view.summary.revealedCondition}.`
        : `Session complete (${view.summary.answeredCount}/${view.summary.expectedCount} answered, ${view.summary.skippedCount} skipped). Condition remains hidden until you click Reveal condition.`;
      studyDom.tasksBox.appendChild(sum);
    } else if (st === 'running' && view?.sessionId !== undefined && view.sessionId.length > 0) {
      const sessionId = view.sessionId;
      const expectedRev = view.sessionRevision;
      studyDom.tasksBox.textContent = '';

      for (const task of view.tasks) {
        const card = document.createElement('fieldset');
        card.className = 'review-study-task-card';
        card.dataset.taskId = task.id;
        card.dataset.taskStatus = task.status;

        const legend = document.createElement('legend');
        legend.textContent = `${task.title} (${task.status})`;
        const prompt = document.createElement('p');
        prompt.className = 'settings-field-desc';
        prompt.textContent = task.prompt;
        card.append(legend, prompt);

        const groupName = `${prefix}study-opt-${task.id}`;
        const dKey = draftKey(sessionId, task.id);
        const retainedChoice = pendingTaskChoices.get(dKey) ?? '';

        for (const opt of task.options) {
          const optLabel = document.createElement('label');
          optLabel.className = 'radio-label';
          const radio = document.createElement('input');
          radio.type = 'radio';
          radio.name = groupName;
          radio.value = opt.id;
          radio.checked = retainedChoice === opt.id;
          radio.disabled = busy;
          radio.addEventListener('change', () => {
            if (radio.checked) {
              pendingTaskChoices.set(dKey, opt.id);
            }
          });
          const span = document.createElement('span');
          span.textContent = opt.label;
          optLabel.append(radio, span);
          card.appendChild(optLabel);
        }

        const btnRow = document.createElement('div');
        btnRow.className = 'sp-inline-actions';
        const saveTaskBtn = document.createElement('button');
        saveTaskBtn.type = 'button';
        saveTaskBtn.className = 'lead-btn';
        saveTaskBtn.textContent = 'Save task';
        saveTaskBtn.disabled = busy;
        saveTaskBtn.addEventListener('click', () => {
          const currentChoice = pendingTaskChoices.get(dKey) ?? '';
          if (!currentChoice) {
            setFeedback('Select an option or choose Skip before saving this task.');
            return;
          }
          setFeedback(null);
          void runRequest({
            type: 'REVIEW_DATA',
            action: 'study_answer',
            sessionId,
            expectedSessionRevision: expectedRev,
            taskId: task.id,
            decision: 'answer',
            choice: currentChoice,
          }, { clearDraftKey: dKey, focusNextAfterTaskId: task.id });
        });
        const skipTaskBtn = document.createElement('button');
        skipTaskBtn.type = 'button';
        skipTaskBtn.className = 'lead-btn';
        skipTaskBtn.textContent = 'Skip';
        skipTaskBtn.disabled = busy;
        skipTaskBtn.addEventListener('click', () => {
          setFeedback(null);
          void runRequest({
            type: 'REVIEW_DATA',
            action: 'study_answer',
            sessionId,
            expectedSessionRevision: expectedRev,
            taskId: task.id,
            decision: 'skip',
          }, { clearDraftKey: dKey, focusNextAfterTaskId: task.id });
        });
        btnRow.append(saveTaskBtn, skipTaskBtn);
        card.appendChild(btnRow);
        studyDom.tasksBox.appendChild(card);
      }

      if (focusSavedTaskId !== undefined && !busy && !focusFirstPendingTask()) {
        studyDom.finishBtn.focus();
      }
    } else {
      studyDom.tasksBox.textContent = '';
    }
  }

  function applyReply(reply: DispositionReply): void {
    committed = {
      enabled: reply.enabled,
      features: reply.enabled && reply.featuresEnabled,
      revision: reply.revision ?? 0,
      activeGroupId: reply.activeGroupId ?? null,
      groups: reply.groups ?? [],
    };
    studyView = reply.studyView;
    if (!reply.enabled) {
      pendingTaskChoices.clear();
    }

    status.textContent = String(reply.count) + ' saved reviews';
    const summary = reply.summary;
    if (summary !== undefined) {
      progress.hidden = !reply.enabled;
      progress.textContent = reply.enabled ? [
        summary.eligible + '/500 eligible reviews across ' + summary.families + ' families',
        summary.confirmed + '/100 confirmed',
        summary.false_positive + '/100 false positives',
        summary.historicalLabelCount + ' label-only reviews',
        summary.featureRowCount + ' snapshots',
        summary.groupedReviewCount + ' assigned to a group',
        summary.unassignedReviewCount + ' unassigned (excluded from cross-project comparisons)',
        summary.completeQueueCount + ' fully reviewed queues',
        formatUsefulnessStats(summary.usefulCount, summary.notUsefulCount, reply.count),
        ...(summary.expiringSoonCount > 0 ? [summary.expiringSoonCount + ' expiring soon'] : []),
        summary.uncertain + ' uncertain and ' + summary.excluded + ' samples excluded',
        summary.reviewThresholdMet ? 'Label target reached. Training stays off.' : 'Label target requires both outcomes and at least two families.',
      ].join(' · ') : '';
    } else if (!reply.enabled) {
      progress.hidden = true;
      progress.textContent = '';
    }
  }

  function render(focusSavedTaskId?: string): void {
    if (!busy) {
      enabled.checked = committed.enabled;
      features.checked = committed.features;
    }
    enabled.disabled = busy;
    features.disabled = busy || !committed.enabled;
    clear.disabled = busy || !committed.enabled;
    show.disabled = busy || !committed.enabled || chrome.extension?.inIncognitoContext === true;

    groupDom.select.textContent = '';
    groupDom.select.add(new Option('Unassigned', ''));
    for (const g of committed.groups) {
      groupDom.select.add(new Option(g.label, g.id));
    }
    groupDom.select.value = committed.activeGroupId ?? '';
    groupDom.select.disabled = busy || !committed.enabled;
    groupDom.createBtn.disabled = busy || !committed.enabled;
    groupDom.unassignBtn.disabled = busy || !committed.enabled || committed.activeGroupId === null;
    groupDom.deleteBtn.disabled = busy || !committed.enabled || committed.activeGroupId === null;

    renderStudy(focusSavedTaskId);
  }

  async function runRequest(
    req: DispositionRequest,
    meta?: { clearDraftKey?: string; focusNextAfterTaskId?: string },
  ): Promise<void> {
    if (busy) {
      if (req.action === 'summary' || req.action === 'study_status') {
        refreshPending = req.action === 'summary' || refreshPending === 'summary' ? 'summary' : 'study_status';
      } else {
        queuedRequests.push({ req, ...(meta !== undefined ? { meta } : {}) });
      }
      return;
    }
    const action = req.action;
    if (action === 'disable' && !await confirm('Disable local review dataset?', 'This deletes all saved reviews, study records, and snapshots. Continue?')) {
      render();
      return;
    }
    if (action === 'disable_features' && !await confirm('Disable feature snapshots?', 'Delete saved snapshots and keep review labels?')) {
      render();
      return;
    }
    if (action === 'clear' && !await confirm('Delete dataset reviews?', 'Delete all saved reviews, study records, and snapshots?')) {
      return;
    }
    busy = true;
    let nextFocusTaskId: string | undefined;
    let focusPending = false;
    const refreshing = action === 'summary' || action === 'study_status';
    if (!refreshing) render();
    try {

      const before = revision;
      const reply = await sendToBackground(req) as DispositionReply;
      if (reply.type !== 'REVIEW_DATA_RESULT') {
        throw new Error('unavailable');
      }
      if (!reply.ok) {
        if (action === 'delete_group' && reply.error === 'conflict') {
          setFeedback('The dataset or study changed. Review the counts and confirm deletion again.');
          applyReply(reply);
          return;
        }
        if (reply.studyView !== undefined) {
          studyView = reply.studyView;
        }
        if (reply.error !== undefined && reply.error.length > 0 && action.startsWith('study_')) {
          setFeedback(reply.error);
          focusPending = action === 'study_finish';
          return;
        }
        throw new Error(reply.error ?? 'unavailable');
      }

      if (meta?.clearDraftKey !== undefined) {
        pendingTaskChoices.delete(meta.clearDraftKey);
      }
      if (action === 'study_finish' || action === 'study_cancel' || action === 'disable' || action === 'clear') {
        pendingTaskChoices.clear();
      }
      if (action === 'study_cancel') {
        setFeedback(
          reply.count > 0
            ? `Session cancelled and unsaved drafts discarded. A cancelled summary remains in the local dataset (${reply.count} record(s) total); click Delete reviews to remove everything.`
            : 'Session cancelled and unsaved drafts discarded. Cancelled session summary recorded if applicable; click Delete reviews to clear all records.',
        );
      } else if (refreshing || action === 'export') {
        if (studyView?.sessionId !== reply.studyView?.sessionId ||
            studyView?.sessionRevision !== reply.studyView?.sessionRevision) setFeedback(null);
      } else {
        setFeedback(null);
      }
      nextFocusTaskId = meta?.focusNextAfterTaskId;
      applyReply(reply);

      if (action === 'export' && chrome.extension?.inIncognitoContext !== true &&
          before === revision && reply.enabled && typeof reply.json === 'string') {
        output.textContent = reply.json;
        preview.returnValue = '';
        preview.showModal();
      }
    } catch {
      if (!req.action.startsWith('study_')) {
        progress.hidden = true;
        status.textContent = 'Review dataset unavailable. Check settings again before continuing.';
      }
      if (req.action !== 'summary' && req.action !== 'study_status') refreshPending = 'summary';
    } finally {
      busy = false;
      render(nextFocusTaskId);
      if (focusPending) focusFirstPendingTask();
      const nextQueued = queuedRequests.shift();
      if (nextQueued !== undefined) {
        void runRequest(nextQueued.req, nextQueued.meta);
      } else if (refreshPending !== null) {
        const nextRefresh = refreshPending;
        refreshPending = null;
        void update(nextRefresh);
      }
    }
  }

  function update(action: SimpleAction = 'summary'): Promise<void> {
    return runRequest({ type: 'REVIEW_DATA', action });
  }

  enabled.addEventListener('change', () => { void update(enabled.checked ? 'enable' : 'disable'); });
  features.addEventListener('change', () => { void update(features.checked ? 'enable_features' : 'disable_features'); });
  clear.addEventListener('click', () => { void update('clear'); });
  show.addEventListener('click', () => { void update('export'); });

  groupDom.select.addEventListener('change', () => {
    const val = groupDom.select.value || null;
    void runRequest({ type: 'REVIEW_DATA', action: 'select_group', groupId: val, expectedRevision: committed.revision });
  });
  groupDom.createBtn.addEventListener('click', () => { void update('create_group'); });
  groupDom.unassignBtn.addEventListener('click', () => {
    void runRequest({ type: 'REVIEW_DATA', action: 'remove_assignment', groupId: committed.activeGroupId, expectedRevision: committed.revision });
  });
  groupDom.deleteBtn.addEventListener('click', () => {
    const targetId = committed.activeGroupId;
    if (targetId === null || targetId.length === 0) return;
    void sendToBackground({ type: 'REVIEW_DATA', action: 'group_impact', groupId: targetId }).then(async (impactReply) => {
      if (impactReply.type !== 'REVIEW_DATA_RESULT' || !impactReply.ok || !impactReply.groupImpact) return;
      const imp = impactReply.groupImpact;
      const activeText = imp.activeInProgress === true ? ' (including 1 active in-progress session)' : '';
      const ok = await confirm(
        `Delete ${imp.label} and its study data?`,
        `This will delete ${imp.reviewCount} group-linked review(s) and ${imp.sessionCount} study session(s)${activeText}. Unrelated ordinary reviews remain intact.`,
      );
      if (ok) {
        await runRequest({
          type: 'REVIEW_DATA', action: 'delete_group', groupId: targetId,
          expectedRevision: impactReply.revision,
          expectedSessionRevision: impactReply.studyView?.sessionRevision,
        });
      }
    }).catch(() => undefined);
  });

  studyDom.startBtn.addEventListener('click', () => {
    setFeedback(null);
    void update('study_start');
  });
  studyDom.beginBtn.addEventListener('click', () => {
    setFeedback(null);
    void runRequest({
      type: 'REVIEW_DATA',
      action: 'study_begin',
      sessionId: studyView?.sessionId,
      expectedSessionRevision: studyView?.sessionRevision,
    });
  });
  studyDom.pauseBtn.addEventListener('click', () => {
    void runRequest({
      type: 'REVIEW_DATA',
      action: 'study_pause',
      sessionId: studyView?.sessionId,
      expectedSessionRevision: studyView?.sessionRevision,
    });
  });
  studyDom.resumeBtn.addEventListener('click', () => {
    void runRequest({
      type: 'REVIEW_DATA',
      action: 'study_resume',
      sessionId: studyView?.sessionId,
      expectedSessionRevision: studyView?.sessionRevision,
    });
  });
  studyDom.finishBtn.addEventListener('click', () => {
    void runRequest({
      type: 'REVIEW_DATA',
      action: 'study_finish',
      sessionId: studyView?.sessionId,
      expectedSessionRevision: studyView?.sessionRevision,
    });
  });
  studyDom.revealBtn.addEventListener('click', () => {
    if (studyView?.sessionId !== undefined && studyView.sessionId.length > 0) {
      void runRequest({
        type: 'REVIEW_DATA',
        action: 'study_reveal',
        sessionId: studyView.sessionId,
        expectedSessionRevision: studyView.sessionRevision,
      });
    }
  });
  studyDom.cancelBtn.addEventListener('click', () => {
    void runRequest({
      type: 'REVIEW_DATA',
      action: 'study_cancel',
      sessionId: studyView?.sessionId,
      expectedSessionRevision: studyView?.sessionRevision,
    });
  });

  if (typeof chrome !== 'undefined' && typeof chrome.runtime?.onMessage?.addListener === 'function') {
    chrome.runtime.onMessage.addListener((msg: unknown) => {
      if (typeof msg === 'object' && msg !== null && (msg as { type?: string }).type === 'REVIEW_DATA_SYNC') {
        const incoming = (msg as { sessionRevision?: number }).sessionRevision;
        if (incoming !== studyView?.sessionRevision) void update('study_status');
      }
    });
  }

  window.addEventListener('focus', () => {
    if (!busy && committed.enabled) {
      void update('study_status');
    }
  });

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local' || !(REVIEW_DATA_KEY in changes)) return;
    revision++;
    output.textContent = '';
    if (preview.open) preview.close('');
    void update();
  });
  preview.addEventListener('close', () => {
    if (preview.returnValue === 'download' && output.textContent && chrome.extension?.inIncognitoContext !== true) {
      const link = document.createElement('a');
      link.href = URL.createObjectURL(new Blob([output.textContent], { type: 'application/json' }));
      link.download = 'aculyx-local-reviews.json';
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    }
    output.textContent = '';
    // The export request temporarily disables its trigger. By the time the
    // reply arrives, document.activeElement can already be the page body.
    if (!show.disabled && show.isConnected) show.focus();
  });
  render();
  return () => update();
}
