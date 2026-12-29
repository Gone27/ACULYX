import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  formatUsefulnessStats,
  purgeExpiredDispositionsOnStartup,
  updateDispositions,
} from '../../src/shared/reporting/disposition';
import {
  EphemeralSnapshotBuffer,
  sampleEvaluationCandidates,
} from '../../src/shared/reporting/feature-snapshot';
import { globalBlindedStudy, NEUTRAL_STUDY_TASKS } from '../../src/shared/reporting/study-session';
import { maskLocation, maskSecret } from '../../src/leads/sieve/mask';
import { prepareReviews } from '../../scripts/ml/prepare-reviews';
import type { Lead } from '../../src/leads/types';

function makeLead(id: string, overrides: Partial<Lead> = {}): Lead {
  return {
    id,
    ruleId: 'SEC-003',
    family: 'F1',
    tier: 'observed',
    potential: 'high',
    confidence: 0.9,
    title: `Lead ${id}`,
    needs: ['Verify'],
    doesNotProve: ['Exploit'],
    evidence: {
      preview: maskSecret(`secret_token_${id}`),
      location: maskLocation(`https://private-${id}.example/app.js`),
    },
    tags: [],
    scopeStatus: 'in-scope',
    timestamp: Date.now(),
    origin: `https://private-${id}.example`,
    url: `https://private-${id}.example/app.js`,
    sourceSensor: 'S2',
    ...overrides,
  };
}

describe('V5 Plan I: Opt-in v3 feature snapshots, memory-only buffer, privacy boundaries, and TTL lifecycle', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it('keeps label-only v2 and pre-review v3 feature snapshots strictly separate and freezes pre-review features', async () => {
    const local: Record<string, unknown> = {};
    vi.stubGlobal('chrome', {
      runtime: { getManifest: () => ({ version: '2.0.6' }) },
      storage: {
        local: {
          get: () => Promise.resolve(local),
          set: (v: object) => Promise.resolve(Object.assign(local, v)),
          remove: (k: string) => {
            delete local[k];
            return Promise.resolve();
          },
        },
      },
    });

    const buffer = new EphemeralSnapshotBuffer();
    const lead1 = makeLead('A', { scopeStatus: 'in-scope', tier: 'observed' });
    const lead2 = makeLead('B', { family: 'F8', ruleId: 'MEDIA-OBS-001', potential: 'low' });

    // Incognito and opted-out displays never enter RAM buffer
    buffer.recordDisplay({ tabId: 10, leads: [lead1], optedIn: false, isIncognito: false });
    buffer.recordDisplay({ tabId: 11, leads: [lead1], optedIn: true, isIncognito: true });
    expect(buffer.sizeForTesting()).toBe(0);

    // Enable label-only dataset first -> featuresEnabled MUST remain false
    const labelOnly = await updateDispositions({ type: 'REVIEW_DATA', action: 'enable' });
    expect(labelOnly.enabled).toBe(true);
    expect(labelOnly.featuresEnabled).toBe(false);

    // Record a historical label-only row
    await updateDispositions(
      { type: 'REVIEW_DATA', action: 'record', tabId: 10, leadId: lead2.id, reason: 'expected-behavior' },
      () => Promise.resolve(lead2),
    );

    // Explicitly opt in to v3 pre-review feature snapshots
    const featOptIn = await updateDispositions({ type: 'REVIEW_DATA', action: 'enable_features' });
    expect(featOptIn.featuresEnabled).toBe(true);

    // Record pre-review RAM snapshot at display, then mutate lead post-review before saving
    buffer.recordDisplay({ tabId: 10, leads: [lead1], optedIn: true, isIncognito: false });
    expect(buffer.sizeForTesting()).toBe(1);
    const mutatedAfterReview = { ...lead1, tier: 'whisper' as const, scopeStatus: 'out-of-scope' as const };

    await updateDispositions(
      {
        type: 'REVIEW_DATA',
        action: 'record',
        tabId: 10,
        leadId: lead1.id,
        reason: 'reviewed-impact',
        usefulness: 'useful',
      },
      () => Promise.resolve(mutatedAfterReview),
      () => buffer.getPreReview(10, lead1.id),
    );

    const exported = await updateDispositions({ type: 'REVIEW_DATA', action: 'export' });
    if (exported.json === undefined) throw new Error('Expected JSON export');
    const parsed = JSON.parse(exported.json) as {
      schemaVersion: number;
      summary: { historicalLabelCount: number; featureRowCount: number; usefulCount: number };
      rows: Array<{ featureSnapshot?: { features: Record<string, number> }; snapshotContext?: { projectGroupAlias: string } }>;
    };

    expect(parsed.schemaVersion).toBe(3);
    expect(parsed.summary.historicalLabelCount).toBe(1);
    expect(parsed.summary.featureRowCount).toBe(1);
    expect(parsed.summary.usefulCount).toBe(1);
    // Must contain frozen pre-review features (in-scope=1, observed=1), NOT post-review mutated values
    const featureRow = parsed.rows.find((r) => r.featureSnapshot !== undefined);
    expect(featureRow?.featureSnapshot?.features.isScopeInScope).toBe(1);
    expect(featureRow?.featureSnapshot?.features.isObservedTier).toBe(1);
    expect(featureRow?.snapshotContext?.projectGroupAlias).toMatch(/^proj-[0-9a-f]{12}$/);
    expect(exported.json).not.toMatch(/private-A|private-B|secret_token/);

    // Disabling feature snapshots strips feature vectors cleanly while keeping historical label counts
    const stripped = await updateDispositions({ type: 'REVIEW_DATA', action: 'disable_features' });
    expect(stripped.featuresEnabled).toBe(false);
    expect(stripped.summary?.featureRowCount).toBe(0);
    expect(stripped.summary?.historicalLabelCount).toBe(2);

    // Unreviewed tab close discards ephemeral RAM buffer
    buffer.recordDisplay({ tabId: 10, leads: [lead1], optedIn: true, isIncognito: false });
    buffer.clearTab(10);
    expect(buffer.sizeForTesting()).toBe(0);

    // Startup purge removes expired >180d rows
    vi.useFakeTimers();
    vi.setSystemTime(Date.now() + 181 * 86400000);
    await purgeExpiredDispositionsOnStartup();
    const afterPurge = await updateDispositions({ type: 'REVIEW_DATA', action: 'summary' });
    expect(afterPurge.count).toBe(0);

    await updateDispositions({ type: 'REVIEW_DATA', action: 'disable' });
    expect(local).toEqual({});
  });

  function dataset() {
    const key = 'aculyx_review_dispositions_v1';
    const data: Record<string, unknown> = {};
    const set = vi.fn((value: object) => Promise.resolve(Object.assign(data, structuredClone(value))));
    vi.stubGlobal('chrome', {
      runtime: { getManifest: () => ({ version: '2.0.6' }) },
      storage: { local: {
        get: () => Promise.resolve(structuredClone(data)), set,
        remove: () => { delete data[key]; return Promise.resolve(); },
      } },
    });
    const action = (name: 'enable' | 'disable' | 'enable_features' | 'disable_features' | 'clear' | 'export' | 'summary' | 'create_group') =>
      updateDispositions({ type: 'REVIEW_DATA', action: name });
    const buffer = new EphemeralSnapshotBuffer();
    const display = (leads: Lead[]) => buffer.recordDisplay({ tabId: 8, optedIn: true, isIncognito: false, leads });
    const save = (lead: Lead, tabId = 8) => updateDispositions({
      type: 'REVIEW_DATA', action: 'record', tabId, leadId: lead.id, reason: 'reviewed-impact',
    }, () => Promise.resolve(lead), () => buffer.getPreReview(tabId, lead.id));
    const rows = () => Object.values((data[key] as { records: Record<string, Record<string, unknown>> }).records);
    return { data, key, set, action, buffer, display, save, rows };
  }

  it('requires both opt-ins and never recreates missing snapshots during a correction or restart', async () => {
    const { action, data, display, save, buffer } = dataset();
    expect((await action('enable_features')).ok).toBe(false);
    expect(data).toEqual({});
    await action('enable');
    const a = makeLead('A');
    await save(a);
    await action('enable_features');
    display([a]);
    await save(a);
    buffer.clearAll();
    await save(makeLead('B'));
    expect((await action('export')).summary).toMatchObject({ historicalLabelCount: 2, featureRowCount: 0 });
    expect(JSON.stringify(data)).not.toMatch(/projectGroupAlias|snapshotContext|featureSnapshot/);
  });

  it('counts complete pools only, refreshes all preview aliases and coarsens v3 dates', async () => {
    const { action, display, save, rows } = dataset();
    await action('enable');
    await action('enable_features');
    const a = makeLead('a');
    const b = { ...a, id: 'b' };
    display([a, b]);
    await save(a);
    expect((await action('summary')).summary?.completeQueueCount).toBe(0);
    await save(b);
    const first = await action('export');
    expect(first.summary?.completeQueueCount).toBe(1);
    const context = rows()[0]?.snapshotContext as Record<string, string>;
    const exported = JSON.parse(first.json ?? '{}') as {
      rows: { reviewedAt: number; projectGroupAlias: string; snapshotContext: Record<string, string> }[];
    };
    const row = exported.rows[0];
    if (!row) throw new Error('Expected a reviewed row');
    expect(row.reviewedAt % 86400000).toBe(0);
    expect(row.projectGroupAlias).toBe(row.snapshotContext.projectGroupAlias);
    expect(row.projectGroupAlias).toBe(exported.rows[1]?.projectGroupAlias);
    const second = await action('export');
    const prepared = prepareReviews([first, second].map(reply => ({
      group: 'group-0000000000000000', data: JSON.parse(reply.json ?? '{}') as unknown,
    })));
    expect(prepared.report).toMatchObject({ inputRows: 4, kept: 1, excluded: { repeated: 3 } });
    for (const k of ['projectGroupAlias', 'ephemeralCaseAlias', 'ephemeralSessionAlias']) {
      expect(first.json).not.toContain(context[k]);
      expect(second.json).not.toContain(row.snapshotContext[k]);
    }
    const duplicate = rows()[1];
    if (!duplicate) throw new Error('Expected a second reviewed row');
    duplicate.snapshotContext = { ...context };
    expect((await action('summary')).summary?.completeQueueCount).toBe(0);
  });

  it('scrubs unrecognized nested fields, aliases and free text while preserving valid labels', async () => {
    const { action, data, display, save, rows } = dataset();
    await action('enable');
    await action('enable_features');
    const a = makeLead('a');
    display([a]);
    await save(a);
    const row = rows()[0];
    if (!row) throw new Error('Missing stored row');
    Object.assign(row.snapshotContext as object, { raw: 'PRIVATE_MARKER' });
    Object.assign(row, { usefulness: 'PRIVATE_MARKER', consistencyAgreement: 'PRIVATE_MARKER', note: 'PRIVATE_MARKER' });
    const exported = await action('export');
    expect(exported.json).not.toContain('PRIVATE_MARKER');
    expect(exported.summary).toMatchObject({ historicalLabelCount: 1, featureRowCount: 0 });
    expect(JSON.stringify(data)).not.toMatch(/PRIVATE_MARKER|featureSnapshot|projectGroupAlias/);
  });

  it('isolates identical masked reviews across tabs and deletes only the chosen record', async () => {
    const { action, save, display, buffer } = dataset();
    await action('enable');
    await action('enable_features');
    const a = makeLead('A');
    display([a]);
    await Promise.all([save(a), save(a, 9)]);
    expect((await action('summary')).count).toBe(2);
    const remove = { type: 'REVIEW_DATA', action: 'remove', tabId: 8, leadId: a.id } as const;
    expect((await updateDispositions(remove, () => Promise.resolve(a))).count).toBe(1);
    buffer.remove(8, a.id);
    expect(buffer.getPreReview(8, a.id)).toBeUndefined();
    expect((await action('summary')).summary?.featureRowCount).toBe(0);
    expect((await updateDispositions(remove, () => Promise.resolve(a))).ok).toBe(false);
  });

  it('survives rejected writes and expires records at exactly 180 days', async () => {
    vi.useFakeTimers();
    const now = Date.now();
    vi.setSystemTime(now);
    const { action, save, set } = dataset();
    await action('enable');
    set.mockRejectedValueOnce(new Error('full'));
    await expect(action('enable_features')).rejects.toThrow('full');
    expect((await action('summary')).featuresEnabled).toBe(false);
    await save(makeLead('A'));
    vi.setSystemTime(now + 180 * 86400000 - 1);
    expect((await action('summary')).count).toBe(1);
    vi.setSystemTime(now + 180 * 86400000);
    await purgeExpiredDispositionsOnStartup();
    expect((await action('summary')).count).toBe(0);
  });

  it('assigns blinded rank bands and ~10% consistency re-review sampling across pools', () => {
    const leads = Array.from({ length: 40 }, (_, i) => makeLead(`S-${i}`));
    const sampled = sampleEvaluationCandidates(leads, 7);
    expect(sampled).toHaveLength(40);
    expect(sampled.some((s) => s.samplingStratum === 'top-band')).toBe(true);
    expect(sampled.some((s) => s.samplingStratum === 'mid-band')).toBe(true);
    expect(sampled.some((s) => s.samplingStratum === 'lower-band')).toBe(true);
    expect(sampled.filter((s) => s.isConsistencyReReview).length).toBeGreaterThanOrEqual(1);
  });

  it('supports project groups, unassigned isolation, remove assignment vs delete group, and non-origin IDs', async () => {
    const { action, data, key, display, save } = dataset();
    await action('enable');

    // Ordinary review when Unassigned -> allowed, counted in descriptive totals, excluded from grouped total
    const ordinaryLead = makeLead('ORD');
    await save(ordinaryLead, 21);
    const sum = await action('summary');
    expect(sum.activeGroupId).toBeNull();
    expect(sum.summary?.unassignedReviewCount).toBe(1);
    expect(sum.summary?.groupedReviewCount).toBe(0);

    // Explicitly create Group 01 -> never encodes origin or tabId
    const g1 = await action('create_group');
    expect(g1.ok).toBe(true);
    expect(g1.groups?.[0]?.label).toBe('Group 01');
    expect(g1.activeGroupId).toMatch(/^grp-[0-9a-f]{12}$/);
    const groupId = g1.activeGroupId ?? '';
    const leadG1a = makeLead('G1A');
    const leadG1b = makeLead('G1B');
    display([leadG1a, leadG1b]);
    await save(leadG1a, 8);
    await save(leadG1b, 8);
    expect(JSON.stringify(data[key])).not.toContain('private-G1A');

    // Preview assigns shared alias to Group 01 rows, fresh alias on next export
    const ex1 = await action('export');
    const ex2 = await action('export');
    const parsed1 = JSON.parse(ex1.json ?? '{}') as { rows?: Array<{ projectGroupAlias?: string; projectGroupId?: string }> };
    const parsed2 = JSON.parse(ex2.json ?? '{}') as { rows?: Array<{ projectGroupAlias?: string; projectGroupId?: string }> };
    const rows1 = parsed1.rows ?? [];
    const rows2 = parsed2.rows ?? [];
    const aliases1 = rows1.map((r) => r.projectGroupAlias).filter((x): x is string => Boolean(x));
    const aliases2 = rows2.map((r) => r.projectGroupAlias).filter((x): x is string => Boolean(x));
    expect(aliases1).toHaveLength(2);
    expect(aliases1[0]).toBe(aliases1[1]);
    expect(aliases2[0]).toBe(aliases2[1]);
    expect(aliases1[0]).not.toBe(aliases2[0]);
    expect(rows1.every((r) => r.projectGroupId === undefined)).toBe(true);

    // Create Group 02 and test remove_assignment keeps reviews while clearing group reference
    const g2 = await action('create_group');
    expect(g2.groups).toHaveLength(2);
    expect(g2.groups?.[1]?.label).toBe('Group 02');
    const leadG2 = makeLead('G2A');
    await save(leadG2, 31);
    const removedAssign = await updateDispositions({ type: 'REVIEW_DATA', action: 'remove_assignment', groupId: g2.activeGroupId ?? null });
    expect(removedAssign.count).toBe(4);
    expect(removedAssign.activeGroupId).toBeNull();

    // group_impact + delete_group deletes ONLY Group 01 records while keeping ordinary + unassigned reviews intact
    const impact = await updateDispositions({ type: 'REVIEW_DATA', action: 'group_impact', groupId });
    expect(impact.groupImpact).toMatchObject({ label: 'Group 01', reviewCount: 2, sessionCount: 0 });
    const deleted = await updateDispositions({ type: 'REVIEW_DATA', action: 'delete_group', groupId });
    expect(deleted.count).toBe(2);
    expect(deleted.groups?.some((g) => g.id === groupId)).toBe(false);
  });

  it('enforces blinded study task coverage, hidden condition until reveal, restart handling, and cancel', async () => {
    globalBlindedStudy.reset();
    const { action } = dataset();
    expect((await updateDispositions({ type: 'REVIEW_DATA', action: 'study_start' })).ok).toBe(false);

    await action('enable');
    await action('create_group');
    const prepared = await updateDispositions({ type: 'REVIEW_DATA', action: 'study_start' });
    expect(prepared.ok).toBe(true);
    expect(prepared.studyView?.state).toBe('prepared');

    const running = await updateDispositions({ type: 'REVIEW_DATA', action: 'study_begin', condition: 'B' });
    expect(running.ok).toBe(true);
    expect(running.studyView?.state).toBe('running');
    expect(running.studyView?.summary).toBeUndefined();
    expect(JSON.stringify(running.studyView)).not.toContain('assignedCondition');

    const sid = running.studyView?.sessionId;
    if (sid === undefined || sid.length === 0) throw new Error('Expected sessionId');

    // Duplicate answers across same tasks + missing task 3 must NOT satisfy finish
    const tasks = running.studyView?.tasks ?? [];
    expect(tasks).toHaveLength(NEUTRAL_STUDY_TASKS.length);
    for (const idx of [0, 1, 1, 3]) {
      const t = tasks[idx];
      if (!t || !t.options[0]) throw new Error('Missing task');
      await updateDispositions({
        type: 'REVIEW_DATA',
        action: 'study_answer',
        sessionId: sid,
        taskId: t.id,
        decision: 'answer',
        choice: t.options[0].id,
      });
    }
    const premFinish = await updateDispositions({ type: 'REVIEW_DATA', action: 'study_finish', sessionId: sid });
    expect(premFinish.ok).toBe(false);
    expect(premFinish.error).toContain('3/4');

    // Skip task 3 still leaves answered=3 (only answered counts toward full answer check), then answer task 3 to finish cleanly
    const t2 = tasks[2];
    if (!t2 || !t2.options[0]) throw new Error('Missing task 2');
    const skipped = await updateDispositions({ type: 'REVIEW_DATA', action: 'study_answer', sessionId: sid, taskId: t2.id, decision: 'skip' });
    expect(skipped.studyView?.skippedCount).toBe(1);
    expect(skipped.studyView?.answeredCount).toBe(3);

    await updateDispositions({
      type: 'REVIEW_DATA',
      action: 'study_answer',
      sessionId: sid,
      taskId: t2.id,
      decision: 'answer',
      choice: t2.options[0].id,
    });
    const finished = await updateDispositions({ type: 'REVIEW_DATA', action: 'study_finish', sessionId: sid });
    expect(finished.ok).toBe(true);
    expect(finished.studyView?.summary?.conditionRevealed).toBe(false);
    expect(finished.studyView?.summary?.revealedCondition).toBeUndefined();

    const revealed = await updateDispositions({ type: 'REVIEW_DATA', action: 'study_reveal', sessionId: sid });
    expect(revealed.ok).toBe(true);
    expect(revealed.studyView?.summary?.conditionRevealed).toBe(true);
    expect(revealed.studyView?.summary?.revealedCondition).toBe('B');

    // Disabling dataset deletes study sessions cleanly
    const disabled = await action('disable');
    expect(disabled.studySessions).toEqual([]);
  });

  it('handles usefulness omission vs explicit unrated clearing, rated fraction stats, conflicts, and 2,001st row rejection', async () => {
    expect(formatUsefulnessStats(12, 3, 20)).toBe('15/20 rated · 12/15 useful among rated responses');
    expect(formatUsefulnessStats(0, 0, 5)).toBe('No ratings yet');

    const { action, data, display, rows } = dataset();
    await action('enable');
    await action('enable_features');
    const a = makeLead('U1');
    display([a]);

    // Save initial with usefulness='useful'
    const r1 = await updateDispositions(
      { type: 'REVIEW_DATA', action: 'record', tabId: 8, leadId: a.id, reason: 'reviewed-impact', usefulness: 'useful' },
      () => Promise.resolve(a),
      () => undefined,
    );
    expect(r1.ok).toBe(true);
    expect(rows()[0]?.usefulness).toBe('useful');

    // Correction omitting usefulness preserves prior rating
    const r2 = await updateDispositions(
      { type: 'REVIEW_DATA', action: 'record', tabId: 8, leadId: a.id, reason: 'wrong-context', expectedRevision: r1.revision },
      () => Promise.resolve(a),
    );
    expect(r2.ok).toBe(true);
    expect(rows()[0]?.usefulness).toBe('useful');

    // Stale expectedRevision reports conflict without overwriting
    const stale = await updateDispositions(
      { type: 'REVIEW_DATA', action: 'record', tabId: 8, leadId: a.id, reason: 'reviewed-impact', expectedRevision: r1.revision },
      () => Promise.resolve(a),
    );
    expect(stale.ok).toBe(false);
    expect(stale.error).toBe('conflict');
    expect(rows()[0]?.reason).toBe('wrong-context');

    // Explicit usefulness='unrated' clears stored rating
    const r3 = await updateDispositions(
      { type: 'REVIEW_DATA', action: 'record', tabId: 8, leadId: a.id, reason: 'reviewed-impact', usefulness: 'unrated', expectedRevision: r2.revision },
      () => Promise.resolve(a),
    );
    expect(r3.ok).toBe(true);
    expect(rows()[0]?.usefulness).toBeUndefined();

    // Seed 1,999 existing rows in storage cleanly, add 2,000th, then verify 2,001st is rejected without deletion
    const seededCorpus = data['aculyx_review_dispositions_v1'] as { records: Record<string, Record<string, unknown>> };
    const templateRow = rows()[0];
    if (!templateRow) throw new Error('Expected template row');
    for (let i = 1; i < 2000; i++) {
      const k = i.toString(16).padStart(64, '0');
      seededCorpus.records[k] = { ...templateRow };
    }
    expect(rows()).toHaveLength(2000);
    const overflow = makeLead('CAP-2001');
    const overRes = await updateDispositions(
      { type: 'REVIEW_DATA', action: 'record', tabId: 8, leadId: overflow.id, reason: 'reviewed-impact' },
      () => Promise.resolve(overflow),
    );
    expect(overRes.ok).toBe(false);
    expect(rows()).toHaveLength(2000);
  });

  it('QA-03, QA-04, QA-06, QA-07: enforces single active study, revision check, 4 offered cards, incomplete feedback, and group deletion cleanup', async () => {
    globalBlindedStudy.reset();
    const { action } = dataset();
    await action('enable');
    const grp = await action('create_group');
    const groupId = grp.activeGroupId;
    if (groupId === null || groupId === undefined) throw new Error('Expected activeGroupId');

    // Start first study
    const s1 = await updateDispositions({ type: 'REVIEW_DATA', action: 'study_start', condition: 'A' });
    expect(s1.ok).toBe(true);
    const sid = s1.studyView?.sessionId;
    const rev1 = s1.studyView?.sessionRevision ?? 0;
    if (sid === undefined || sid.length === 0) throw new Error('Expected sessionId');

    // QA-03: second start rejected while active
    const s2 = await updateDispositions({ type: 'REVIEW_DATA', action: 'study_start', condition: 'B' });
    expect(s2.ok).toBe(false);
    expect(s2.error).toContain('already active');

    // QA-03: stale revision rejected
    const staleBegin = await updateDispositions({
      type: 'REVIEW_DATA',
      action: 'study_begin',
      sessionId: sid,
      expectedSessionRevision: rev1 - 1,
    });
    expect(staleBegin.ok).toBe(false);
    expect(staleBegin.error).toContain('Stale study window');

    // QA-06: begin immediately marks all 4 frozen cards as offered
    const began = await updateDispositions({
      type: 'REVIEW_DATA',
      action: 'study_begin',
      sessionId: sid,
      expectedSessionRevision: rev1,
    });
    expect(began.ok).toBe(true);
    expect(began.studyView?.offeredCount).toBe(4);
    expect(began.studyView?.answeredCount).toBe(0);

    // QA-04: group_impact accounts for active in-progress study
    const impact = await updateDispositions({ type: 'REVIEW_DATA', action: 'group_impact', groupId });
    expect(impact.groupImpact?.activeInProgress).toBe(true);
    expect(impact.groupImpact?.sessionCount).toBeGreaterThanOrEqual(1);

    // Answer only 3 of 4 tasks -> QA-07 finish error includes remaining count (1)
    let currentRev = began.studyView?.sessionRevision ?? 0;
    for (let i = 0; i < 3; i++) {
      const task = NEUTRAL_STUDY_TASKS[i];
      const opt = task?.options[0];
      if (!task || !opt) throw new Error('Missing task');
      const ans = await updateDispositions({
        type: 'REVIEW_DATA',
        action: 'study_answer',
        sessionId: sid,
        expectedSessionRevision: currentRev,
        taskId: task.id,
        decision: 'answer',
        choice: opt.id,
      });
      expect(ans.ok).toBe(true);
      currentRev = ans.studyView?.sessionRevision ?? currentRev;
    }
    const incompleteFinish = await updateDispositions({
      type: 'REVIEW_DATA',
      action: 'study_finish',
      sessionId: sid,
      expectedSessionRevision: currentRev,
    });
    expect(incompleteFinish.ok).toBe(false);
    expect(incompleteFinish.error).toContain('1 task(s) remain unanswered');

    // A change during confirmation invalidates the displayed impact, even without a storage write.
    const staleDelete = await updateDispositions({
      type: 'REVIEW_DATA', action: 'delete_group', groupId,
      expectedRevision: impact.revision, expectedSessionRevision: impact.studyView?.sessionRevision,
    });
    expect(staleDelete.error).toBe('conflict');
    const staleReveal = await updateDispositions({
      type: 'REVIEW_DATA', action: 'study_reveal', sessionId: 'removed-session',
    });
    expect(staleReveal.ok).toBe(false);
    expect(staleReveal.studyView?.sessionId).toBe(sid);
    expect(staleReveal.studyView?.answeredCount).toBe(3);

    // QA-04: delete_group clears active study AND blocks later reveal
    const deleted = await updateDispositions({ type: 'REVIEW_DATA', action: 'delete_group', groupId });
    expect(deleted.ok).toBe(true);
    expect(deleted.studyView?.state).toBe('idle');
    expect(deleted.studyView?.sessionId).toBeUndefined();

    const revealAfterDelete = await updateDispositions({
      type: 'REVIEW_DATA',
      action: 'study_reveal',
      sessionId: sid,
    });
    expect(revealAfterDelete.ok).toBe(false);

    // Finished study followed by delete_group also blocks later reveal
    const grp2 = await action('create_group');
    const gid2 = grp2.activeGroupId;
    if (gid2 === null || gid2 === undefined) throw new Error('Expected second groupId');
    await updateDispositions({ type: 'REVIEW_DATA', action: 'study_start', condition: 'A' });
    const run2 = await updateDispositions({ type: 'REVIEW_DATA', action: 'study_begin' });
    const sid2 = run2.studyView?.sessionId;
    if (sid2 === undefined || sid2.length === 0) throw new Error('Expected sid2');
    for (const task of NEUTRAL_STUDY_TASKS) {
      const opt = task.options[0];
      if (!opt) throw new Error('Missing opt');
      await updateDispositions({
        type: 'REVIEW_DATA',
        action: 'study_answer',
        sessionId: sid2,
        taskId: task.id,
        decision: 'answer',
        choice: opt.id,
      });
    }
    const fin2 = await updateDispositions({ type: 'REVIEW_DATA', action: 'study_finish', sessionId: sid2 });
    expect(fin2.ok).toBe(true);
    await updateDispositions({ type: 'REVIEW_DATA', action: 'delete_group', groupId: gid2 });
    const revealFinishedAfterDelete = await updateDispositions({ type: 'REVIEW_DATA', action: 'study_reveal', sessionId: sid2 });
    expect(revealFinishedAfterDelete.ok).toBe(false);
  });
});
