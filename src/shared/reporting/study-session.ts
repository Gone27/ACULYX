import { formatCoarseDayBucket } from './feature-snapshot';

export const STUDY_TASK_SET_VERSION = '1.0.0';

export interface NeutralStudyTask {
  readonly id: string;
  readonly title: string;
  readonly prompt: string;
  readonly options: readonly { readonly id: string; readonly label: string }[];
  readonly expectedOptionId: string;
}

/**
 * Neutral prewritten tasks confined strictly to settings and local review
 * workflows — no live sites or arbitrary browsing content are used.
 */
export const NEUTRAL_STUDY_TASKS: readonly NeutralStudyTask[] = [
  {
    id: 'study-task-pref',
    title: 'Choose data storage preference',
    prompt: 'Which option keeps explicit review labels enabled while keeping numeric feature vectors disabled?',
    options: [
      { id: 'labels-only', label: 'Enable local explicit review dataset only' },
      { id: 'both-on', label: 'Enable both dataset and v3 feature snapshots' },
      { id: 'both-off', label: 'Turn off both dataset toggles' },
    ],
    expectedOptionId: 'labels-only',
  },
  {
    id: 'study-task-doc',
    title: 'Locate saved document rule',
    prompt: 'How long are saved explicit review entries retained locally before automatic expiry?',
    options: [
      { id: '180d', label: '180 days from review time' },
      { id: '7d', label: '7 days from review time' },
      { id: 'forever', label: 'Indefinitely without expiry' },
    ],
    expectedOptionId: '180d',
  },
  {
    id: 'study-task-ret',
    title: 'Interpret snapshot opt-out notice',
    prompt: 'What happens to previously saved explicit review labels when only snapshot collection is turned off?',
    options: [
      { id: 'strip-vectors', label: 'Vectors are removed while eligible review labels stay' },
      { id: 'delete-all', label: 'Both vectors and all review labels are deleted' },
      { id: 'upload-first', label: 'Vectors are archived remotely before clearing' },
    ],
    expectedOptionId: 'strip-vectors',
  },
  {
    id: 'study-task-cancel',
    title: 'Cancel a deletion request',
    prompt: 'If you cancel a confirmation prompt for deleting reviews, what happens to the stored dataset?',
    options: [
      { id: 'preserved', label: 'Existing saved reviews remain unchanged' },
      { id: 'wiped', label: 'Existing saved reviews are cleared immediately' },
      { id: 'exported', label: 'Existing saved reviews are downloaded first' },
    ],
    expectedOptionId: 'preserved',
  },
];

export type StudySessionLifecycleState =
  | 'idle'
  | 'prepared'
  | 'running'
  | 'paused'
  | 'finished'
  | 'cancelled';

export type StudyCondition = 'A' | 'B';

export interface StudySessionRecord {
  schemaVersion: 1;
  sessionId: string;
  projectGroupId?: string | undefined;
  taskSetVersion: string;
  assignedCondition?: StudyCondition | undefined;
  expectedCount: number;
  answeredCount: number;
  skippedCount: number;
  coarseDate: string;
  completionState: 'finished' | 'incomplete' | 'cancelled';
  conditionRevealed: boolean;
}

/** Public view exposed to the study UI while blinded; never leaks hidden condition before finish. */
export interface PublicStudySessionView {
  state: StudySessionLifecycleState;
  sessionRevision: number;
  sessionId?: string | undefined;
  projectGroupId?: string | null | undefined;
  taskSetVersion: string;
  notice?: string | undefined;
  expectedCount: number;
  offeredCount: number;
  answeredCount: number;
  skippedCount: number;
  tasks: readonly {
    id: string;
    title: string;
    prompt: string;
    options: readonly { id: string; label: string }[];
    status: 'pending' | 'answered' | 'skipped';
  }[];
  summary?: {
    expectedCount: number;
    answeredCount: number;
    skippedCount: number;
    completionState: 'finished' | 'incomplete' | 'cancelled';
    conditionRevealed: boolean;
    revealedCondition?: StudyCondition | undefined;
  } | undefined;
}

interface ActiveBlindedSession {
  state: StudySessionLifecycleState;
  sessionRevision: number;
  sessionId: string;
  projectGroupId: string | null;
  taskSetVersion: string;
  assignedCondition: StudyCondition;
  tasks: readonly NeutralStudyTask[];
  frozenTaskIds: readonly string[];
  offeredTaskIds: Set<string>;
  answers: Map<string, string>;
  skipped: Set<string>;
  coarseDate: string;
  finishedRecord?: StudySessionRecord | undefined;
}

const VALID_CONDITIONS: readonly StudyCondition[] = ['A', 'B'];

function randomStudySessionId(): string {
  return 'sess-' + crypto.randomUUID().replaceAll('-', '').slice(0, 12);
}

function deterministicShuffle(tasks: readonly NeutralStudyTask[], seedHex: string): NeutralStudyTask[] {
  const copy = [...tasks];
  for (let i = copy.length - 1; i > 0; i--) {
    const byte = Number.parseInt(seedHex.slice((i * 2) % (seedHex.length - 2), ((i * 2) % (seedHex.length - 2)) + 2), 16);
    const j = Number.isFinite(byte) ? byte % (i + 1) : 0;
    const temp = copy[i];
    const swap = copy[j];
    if (temp !== undefined && swap !== undefined) {
      copy[i] = swap;
      copy[j] = temp;
    }
  }
  return copy;
}

export class BlindedStudyController {
  private active: ActiveBlindedSession | null = null;
  private globalRevision = 0;

  private isInProgressState(state: StudySessionLifecycleState): boolean {
    return state === 'prepared' || state === 'running' || state === 'paused';
  }

  public hasActiveInProgressForGroup(groupId: string): boolean {
    return (
      this.active !== null &&
      this.active.projectGroupId === groupId &&
      this.isInProgressState(this.active.state)
    );
  }

  public clearIfGroup(groupId: string): boolean {
    if (this.active !== null && this.active.projectGroupId === groupId) {
      this.active = null;
      this.globalRevision++;
      return true;
    }
    return false;
  }

  public start(params: {
    consentEnabled: boolean;
    projectGroupId: string | null;
    tasks?: readonly NeutralStudyTask[];
    now?: number;
  }): { ok: true; view: PublicStudySessionView } | { ok: false; conflict?: boolean; error: string; view?: PublicStudySessionView } {
    if (!params.consentEnabled) {
      return { ok: false, error: 'Explicit local review dataset consent is required before starting a study session.' };
    }
    // QA-03: Never silently replace an active unfinished session from a second window.
    if (this.active !== null && this.isInProgressState(this.active.state)) {
      return {
        ok: false,
        conflict: true,
        error: 'A study session is already active. Resume or cancel the current session before starting a new one.',
        view: this.getPublicView(),
      };
    }
    const baseTasks = params.tasks && params.tasks.length > 0 ? params.tasks : NEUTRAL_STUDY_TASKS;
    const sessionId = randomStudySessionId();
    const randByte = crypto.getRandomValues(new Uint8Array(1))[0] ?? 0;
    const condition = VALID_CONDITIONS[randByte % 2] ?? 'A';
    this.globalRevision++;
    this.active = {
      state: 'prepared',
      sessionRevision: this.globalRevision,
      sessionId,
      projectGroupId: params.projectGroupId,
      taskSetVersion: STUDY_TASK_SET_VERSION,
      assignedCondition: condition,
      tasks: baseTasks,
      frozenTaskIds: baseTasks.map((t) => t.id),
      offeredTaskIds: new Set<string>(),
      answers: new Map<string, string>(),
      skipped: new Set<string>(),
      coarseDate: formatCoarseDayBucket(params.now ?? Date.now()),
    };
    return { ok: true, view: this.getPublicView() };
  }

  public begin(params: {
    consentEnabled: boolean;
    projectGroupId: string | null;
    sessionId?: string | undefined;
    expectedRevision?: number | undefined;
    condition?: StudyCondition;
  }): { ok: true; view: PublicStudySessionView } | { ok: false; error: string; view?: PublicStudySessionView } {
    if (!params.consentEnabled || this.active === null || this.active.state !== 'prepared') {
      return { ok: false, error: 'Study session must be prepared with active consent before beginning.', view: this.getPublicView() };
    }
    if (params.sessionId !== undefined && params.sessionId !== this.active.sessionId) {
      return { ok: false, error: 'Stale study window; session ID changed.', view: this.getPublicView() };
    }
    if (params.expectedRevision !== undefined && params.expectedRevision !== this.active.sessionRevision) {
      return { ok: false, error: 'Stale study window; refreshed latest state.', view: this.getPublicView() };
    }
    if (this.active.projectGroupId !== params.projectGroupId) {
      this.active = null;
      this.globalRevision++;
      return { ok: false, error: 'Project group changed while preparing; start a new study session.', view: this.getPublicView() };
    }
    const seed = crypto.randomUUID().replaceAll('-', '');
    const shuffled = deterministicShuffle(this.active.tasks, seed);
    this.active.tasks = shuffled;
    this.active.frozenTaskIds = shuffled.map((t) => t.id);
    if (params.condition !== undefined && VALID_CONDITIONS.includes(params.condition)) {
      this.active.assignedCondition = params.condition;
    }
    this.globalRevision++;
    this.active.sessionRevision = this.globalRevision;
    this.active.state = 'running';
    // QA-06: All frozen cards rendered on presentation count consistently as offered (4 offered).
    this.active.offeredTaskIds = new Set<string>(this.active.frozenTaskIds);
    return { ok: true, view: this.getPublicView() };
  }

  public offerTask(taskId: string): void {
    if (this.active !== null && this.active.state === 'running' && this.active.frozenTaskIds.includes(taskId)) {
      this.active.offeredTaskIds.add(taskId);
    }
  }

  public recordTaskDecision(params: {
    consentEnabled: boolean;
    sessionId: string;
    expectedRevision?: number | undefined;
    taskId: string;
    decision: 'answer' | 'skip';
    choice?: string | undefined;
  }): { ok: true; view: PublicStudySessionView } | { ok: false; error: string; view?: PublicStudySessionView } {
    if (!params.consentEnabled || this.active === null || this.active.state !== 'running') {
      return { ok: false, error: 'No running study session with active consent.', view: this.getPublicView() };
    }
    if (this.active.sessionId !== params.sessionId) {
      return { ok: false, error: 'Stale or mismatched session ID.', view: this.getPublicView() };
    }
    if (params.expectedRevision !== undefined && params.expectedRevision !== this.active.sessionRevision) {
      return { ok: false, error: 'Stale study window; refreshed current session state.', view: this.getPublicView() };
    }
    const task = this.active.tasks.find((t) => t.id === params.taskId);
    if (task === undefined) {
      return { ok: false, error: 'Task does not belong to frozen session set.', view: this.getPublicView() };
    }
    this.active.offeredTaskIds.add(params.taskId);

    if (params.decision === 'skip') {
      this.active.answers.delete(params.taskId);
      this.active.skipped.add(params.taskId);
      this.globalRevision++;
      this.active.sessionRevision = this.globalRevision;
      return { ok: true, view: this.getPublicView() };
    }

    if (typeof params.choice !== 'string' || !task.options.some((o) => o.id === params.choice)) {
      return { ok: false, error: 'Invalid prewritten task option.', view: this.getPublicView() };
    }
    // Re-answering the same task replaces the response without inflating coverage.
    this.active.skipped.delete(params.taskId);
    this.active.answers.set(params.taskId, params.choice);
    this.globalRevision++;
    this.active.sessionRevision = this.globalRevision;
    return { ok: true, view: this.getPublicView() };
  }

  public pause(params?: { sessionId?: string | undefined; expectedRevision?: number | undefined }): { ok: true; view: PublicStudySessionView } | { ok: false; error: string; view?: PublicStudySessionView } {
    if (this.active === null || this.active.state !== 'running') {
      return { ok: false, error: 'Only a running session can be paused.', view: this.getPublicView() };
    }
    if (params?.sessionId !== undefined && params.sessionId !== this.active.sessionId) {
      return { ok: false, error: 'Stale session ID; cannot pause newer session.', view: this.getPublicView() };
    }
    if (params?.expectedRevision !== undefined && params.expectedRevision !== this.active.sessionRevision) {
      return { ok: false, error: 'Stale study revision; refreshed current session.', view: this.getPublicView() };
    }
    this.globalRevision++;
    this.active.sessionRevision = this.globalRevision;
    this.active.state = 'paused';
    return { ok: true, view: this.getPublicView() };
  }

  public resume(params: {
    consentEnabled: boolean;
    projectGroupId: string | null;
    sessionId?: string | undefined;
    expectedRevision?: number | undefined;
  }): { ok: true; view: PublicStudySessionView } | { ok: false; error: string; incompleteRecord?: StudySessionRecord; view?: PublicStudySessionView } {
    if (this.active === null) {
      return { ok: false, error: 'In-memory task list is missing after restart; session marked incomplete.', view: this.getPublicView() };
    }
    if (params.sessionId !== undefined && params.sessionId !== this.active.sessionId) {
      return { ok: false, error: 'Stale session ID; cannot resume.', view: this.getPublicView() };
    }
    if (params.expectedRevision !== undefined && params.expectedRevision !== this.active.sessionRevision) {
      return { ok: false, error: 'Stale study revision; refreshed current state.', view: this.getPublicView() };
    }
    if (!params.consentEnabled || this.active.projectGroupId !== params.projectGroupId) {
      const record = this.buildRecord('incomplete', false);
      this.active = null;
      this.globalRevision++;
      return { ok: false, error: 'Consent or group assignment changed; session marked incomplete.', incompleteRecord: record, view: this.getPublicView() };
    }
    if (this.active.state !== 'paused') {
      return { ok: false, error: 'Only a paused session can be resumed.', view: this.getPublicView() };
    }
    this.globalRevision++;
    this.active.sessionRevision = this.globalRevision;
    this.active.state = 'running';
    return { ok: true, view: this.getPublicView() };
  }

  /**
   * Validates exact frozen task-set coverage before producing a finish summary.
   * Keeps condition blinded (`conditionRevealed: false`) until explicit reveal.
   */
  public finish(params: {
    consentEnabled: boolean;
    sessionId?: string | undefined;
    expectedRevision?: number | undefined;
  }): { ok: true; record: StudySessionRecord; view: PublicStudySessionView } | { ok: false; error: string; record?: StudySessionRecord; view?: PublicStudySessionView } {
    if (!params.consentEnabled || this.active === null || (this.active.state !== 'running' && this.active.state !== 'paused')) {
      return { ok: false, error: 'No active study session available to finish.', view: this.getPublicView() };
    }
    if (params.sessionId !== undefined && params.sessionId !== this.active.sessionId) {
      return { ok: false, error: 'Session ID mismatch.', view: this.getPublicView() };
    }
    if (params.expectedRevision !== undefined && params.expectedRevision !== this.active.sessionRevision) {
      return { ok: false, error: 'Stale study revision; refreshed current session.', view: this.getPublicView() };
    }
    const allExpectedAnswered =
      this.active.frozenTaskIds.length > 0 &&
      this.active.answers.size === this.active.frozenTaskIds.length &&
      this.active.frozenTaskIds.every((id) => this.active?.answers.has(id) === true);

    if (!allExpectedAnswered) {
      const remaining = this.active.frozenTaskIds.length - this.active.answers.size;
      const incomplete = this.buildRecord('incomplete', false);
      return {
        ok: false,
        error: `Cannot finish yet: ${remaining} task(s) remain unanswered (${this.active.answers.size}/${this.active.frozenTaskIds.length} answered).`,
        record: incomplete,
        view: this.getPublicView(),
      };
    }

    const finished = this.buildRecord('finished', false);
    this.globalRevision++;
    this.active.sessionRevision = this.globalRevision;
    this.active.state = 'finished';
    this.active.finishedRecord = finished;
    return { ok: true, record: finished, view: this.getPublicView() };
  }

  public revealCondition(sessionId: string): { ok: true; condition: StudyCondition; view: PublicStudySessionView } | { ok: false; error: string } {
    if (this.active === null || this.active.sessionId !== sessionId || this.active.state !== 'finished' || !this.active.finishedRecord) {
      return { ok: false, error: 'Condition stays hidden until a valid finished session exists.' };
    }
    this.globalRevision++;
    this.active.sessionRevision = this.globalRevision;
    this.active.finishedRecord = {
      ...this.active.finishedRecord,
      conditionRevealed: true,
    };
    return {
      ok: true,
      condition: this.active.assignedCondition,
      view: this.getPublicView(),
    };
  }

  public cancel(params?: { sessionId?: string | undefined; expectedRevision?: number | undefined }): {
    ok: boolean;
    error?: string;
    record: StudySessionRecord | null;
    view: PublicStudySessionView;
  } {
    if (this.active === null) {
      return { ok: true, record: null, view: this.getPublicView() };
    }
    if (params?.sessionId !== undefined && params.sessionId !== this.active.sessionId) {
      return { ok: false, error: 'Stale view cannot cancel a newer session.', record: null, view: this.getPublicView() };
    }
    if (params?.expectedRevision !== undefined && params.expectedRevision !== this.active.sessionRevision) {
      return { ok: false, error: 'Stale view cannot cancel an updated session.', record: null, view: this.getPublicView() };
    }
    const record =
      this.active.state !== 'idle' && this.active.state !== 'finished'
        ? this.buildRecord('cancelled', false)
        : null;
    this.active = null;
    this.globalRevision++;
    return { ok: true, record, view: this.getPublicView() };
  }

  public reset(): void {
    this.active = null;
    this.globalRevision++;
  }

  public getPublicView(): PublicStudySessionView {
    if (this.active === null) {
      return {
        state: 'idle',
        sessionRevision: this.globalRevision,
        taskSetVersion: STUDY_TASK_SET_VERSION,
        notice: 'Review study data is local only, expires in 180 days, and can be cancelled or deleted anytime.',
        expectedCount: NEUTRAL_STUDY_TASKS.length,
        offeredCount: 0,
        answeredCount: 0,
        skippedCount: 0,
        tasks: [],
      };
    }
    const cur = this.active;
    return {
      state: cur.state,
      sessionRevision: cur.sessionRevision,
      sessionId: cur.sessionId,
      projectGroupId: cur.projectGroupId,
      taskSetVersion: cur.taskSetVersion,
      notice:
        cur.state === 'prepared'
          ? `Purpose: evaluate local review clarity across ${cur.frozenTaskIds.length} prewritten tasks. Stored locally for 180 days; cancel anytime.`
          : undefined,
      expectedCount: cur.frozenTaskIds.length,
      offeredCount: cur.offeredTaskIds.size,
      answeredCount: cur.answers.size,
      skippedCount: cur.skipped.size,
      // While running/prepared/paused, NEVER include expectedOptionId or assignedCondition!
      tasks: cur.tasks.map((t) => ({
        id: t.id,
        title: t.title,
        prompt: t.prompt,
        options: t.options.map((o) => ({ id: o.id, label: o.label })),
        status: cur.answers.has(t.id) ? 'answered' : cur.skipped.has(t.id) ? 'skipped' : 'pending',
      })),
      summary: cur.finishedRecord
        ? {
            expectedCount: cur.finishedRecord.expectedCount,
            answeredCount: cur.finishedRecord.answeredCount,
            skippedCount: cur.finishedRecord.skippedCount,
            completionState: cur.finishedRecord.completionState,
            conditionRevealed: cur.finishedRecord.conditionRevealed,
            ...(cur.finishedRecord.conditionRevealed
              ? { revealedCondition: cur.assignedCondition }
              : {}),
          }
        : undefined,
    };
  }

  private buildRecord(
    completionState: 'finished' | 'incomplete' | 'cancelled',
    conditionRevealed: boolean,
  ): StudySessionRecord {
    const cur = this.active;
    if (!cur) throw new Error('No active session record');
    return {
      schemaVersion: 1,
      sessionId: cur.sessionId,
      ...(typeof cur.projectGroupId === 'string' && cur.projectGroupId.length > 0
        ? { projectGroupId: cur.projectGroupId }
        : {}),
      taskSetVersion: cur.taskSetVersion,
      ...(completionState === 'finished' ? { assignedCondition: cur.assignedCondition } : {}),
      expectedCount: cur.frozenTaskIds.length,
      answeredCount: cur.answers.size,
      skippedCount: cur.skipped.size,
      coarseDate: cur.coarseDate,
      completionState,
      conditionRevealed,
    };
  }
}

export const globalBlindedStudy = new BlindedStudyController();
