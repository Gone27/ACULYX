# ACULYX V5 completion guide

**December 16, 2026 · ACULYX 2.0.6 · Implementation and verification plan**

Use this guide with the [V5 checkpoint](V5_PROGRESS.md) and [original proposal](ACULYX_V5_UPGRADE_PLAN.md). The instructions below cover four open areas. The proposed files, trial results and benchmarks are future work. The previous checkpoint recorded 1,443 passing tests and two earlier browser timeouts. Those results cover the tests that existed at that point.

## Delivery order

| Order | Change | Depends on | Suggested effort | Evidence needed to close |
|---|---|---|---|---|
| 1 | [Browser permission and lifecycle tests](#1-browser-permissions-and-lifecycle) | Disposable profiles and local pages | 2–4 days | Results for each browser, permission transition and restart type |
| 2 | [Project groups, blinded sessions and ratings](#2-project-groups-blinded-sessions-and-usefulness) | Consent and deletion tests from step 1 | 3–5 days | Two-window test, deletion test and a completed synthetic session |
| 3 | [Controlled evaluation](#3-controlled-evaluation-and-real-use-measurements) | Stable session controls | 2–3 days for the harness, plus trial time | Frozen run record, paired observations and documented limitations |
| 4 | [Performance benchmarks](#4-performance-benchmarks) | Baseline before changes, final build after changes | 2–3 days | Raw timings, memory and size measurements, comparison and decision |

These are planning estimates for one maintainer. Collect the baseline before changing the extension. Run a small pilot before committing to a long trial. Treat missing evidence as **unverified**. A skipped scenario remains open.

**Scope.** Use inert local fixtures and ordinary document-management tasks. The ML work here checks consent, reproducibility, failure handling, user experience and runtime cost. It does not establish vulnerability detection accuracy or authorize model promotion. Keep production scoring, network behavior, permissions and defaults unchanged.

## 1. Browser permissions and lifecycle

### Start from the existing coverage

| Existing file | What to preserve | What to add |
|---|---|---|
| [Permission reconciliation tests](../../tests/background/permissions.test.ts) | Grant changes and startup cleanup | Verify the effective permission after a real browser settings change |
| [Worker privacy tests](../../tests/background/dom-privacy.test.ts) | Invalid, expired and stale approvals | Record the last completed step and assert the next step never runs after cancellation |
| [Collector browser test](../../tests/e2e/dom-collector.spec.ts) | A real document with a simulated worker | A separate run with the installed extension and a real permission change |
| [Navigation tests](../../tests/e2e/navigation-reset.spec.ts) | History isolation and confirmed deletion | Back, forward, same-site reload and tab closure during a pending action |
| [Private-mode tests](../../tests/shared/incognito-isolation.test.ts) | Local storage cleanup | Separate regular and private windows across restart |
| [Firefox test](../../tests/e2e/firefox.spec.ts) | Installation and startup | Check the actual test result for a skip. Record Firefox lifecycle results separately |

### Build a repeatable test setup

1. Copy the baseline release and its checksums to a separate results directory outside the project and release paths. Record the Git revision, dirty working tree status, build hash, browser version, operating system and test date. A commit ID alone cannot identify uncommitted changes.
2. Use a fresh test profile for each browser. Serve two plain pages on loopback using the existing [local server](../../tests/server/index.ts). Give each page a different inert text marker. Two ports work for testing distinct origins. For permission tests, verify that the browser can actually grant and revoke each test site independently. Do not assume a port change creates a separate permission.
3. Start with monitoring off. Open a regular tab for each page. Record the expected tab, currently visible page and permission state. Verify that the markers are absent from saved reviews, previews and history. Use a separate positive control to establish that the counters actually work.
4. In a test-only build, pause a pending operation at a named boundary using a promise controlled by the test. Send only the boundary name and numeric counters to the harness. Do not log page contents or add a production message endpoint. Keep a second, unmodified build for a manual confirmation.
5. Once the test reaches the boundary, revoke access through the browser UI, turn off the setting, navigate or reset. Wait for the corresponding browser event and read back the new state. Release the pending operation. Wait for the operation to settle and any queued writes to finish. Reopen the panel and check persisted state after restart.
6. Repeat with the page DevTools closed and open. For worker-restart runs, close any worker debugger and confirm that a new worker instance actually started. Record a run where restart could not be induced as **unverified**.

### Minimum test matrix

Run each applicable row in Chromium and Firefox. For rows P2–P7 run both page DevTools states. Run each race three times in each configuration. Keep a result per attempt. A manual run can close a browser-specific gap when the automation cannot reproduce it.

| ID | Transition | Expected result |
|---|---|---|
| P1 | Fresh profile, access denied, then reload | Zero protected page reads, data sends, saved rows and rendered records for the denied page |
| P2 | Access removed while approval is pending | A late reply cannot start a read. Fresh access requires a new request |
| P3 | Turn monitoring off after a read, before delivery | No data delivery, persistence or rendering for that attempt. Report any earlier read accurately |
| P4 | Reset while a write is queued | Reset finishes with empty derived state. Restart cannot restore deleted rows or an open preview |
| P5 | Reload, back, forward, cross-site navigation, close and reopen | Delayed results stay out of the new document. Independent regular tabs retain their own state |
| P6 | Restart the background worker while approval is pending | Old approval expires. A new instance cannot resume the pending operation |
| P7 | Revoke one site while another remains allowed | The revoked site stops. The other site's preferences and history stay intact |
| P8 | Private window alongside a regular one, close private window, restart browser | No private marker, snapshot, export or review survives. The regular control remains intact |
| P9 | Browser restart with access already removed | Startup reconciliation completes before any stale page data can be displayed |
| P10 | Denied storage write, then retry and reset | The UI reports failure honestly. No phantom success, duplicate row or stale preview appears |

When private browsing is unavailable, record the browser policy and the missing case. Do not loosen the shipping manifest to make the test work. Distinguish a grant that has been removed from one that remains effective through another permission.

**Pass rule.** Require zero wrong-document writes, unauthorized post-cancellation operations, private records in persistent storage and resurrected deletions. Count permission requests separately from data messages. A read completed before revocation cannot be undone. Fail the test on an absent positive control, a missing event or an unconfirmed restart.

**Failure diagnosis.** Check the earliest incorrect boundary in [worker coordination](../../src/background/index.ts), [approval handling](../../src/background/dom-privacy.ts), [content lifecycle](../../src/content/dom-collector.ts) or [session persistence](../../src/leads/store/lead-store.ts). Add a failing regression for that boundary first. Preserve the original timeout and trace when a run flakes. Retest the case alone, then repeat the complete suite.

## 2. Project groups, blinded sessions and usefulness

### Preserve the existing data contract

The [review store](../../src/shared/reporting/disposition.ts) already supports explicit reviews, optional numeric snapshots, a 2,000-row cap and 180-day expiry. The [snapshot buffer](../../src/shared/reporting/feature-snapshot.ts) holds unreviewed entries in memory. The [shared settings controls](../../src/shared/reporting/review-controls.ts) serve Options and the side panel.

Three distinctions matter here.

- A temporary alias derived from a display cannot establish that two sessions belong to the same user-selected project.
- A full set of displayed positions proves coverage of that display. A controlled study also needs an explicit start, a fixed task set and a valid finish.
- A usefulness rating describes the experience of using the interface. It must remain independent of the saved decision.

### Project groups

1. In the shared review controls, add **Project group**, **Create group**, **Remove assignment** and **Delete group**. Default to **Unassigned**. Show identifiers such as “Group 01” rather than asking for a customer name or URL.
2. Have the worker generate a random local ID when the user explicitly creates a group. Keep the display number separate. Never use the origin, account, profile name or tab ID as a durable project identifier. Assign a group only to the selected local study.
3. Save a reference only with an explicit review. Keep ordinary browsing and unreviewed items out of the group registry. A user can keep labels enabled while leaving snapshots disabled.
4. If an assignment is missing, allow ordinary reviews and display descriptive totals. Exclude the session from cross-project comparisons. Never infer a historical group from a masked value or a similar timestamp.
5. On export, generate a fresh mapping per preview. Two rows in one group share an alias inside that preview. A second preview must generate different identifiers. Invalidate both open previews when an assignment changes.
6. Offer two separate actions. **Remove assignment** keeps the review but drops the group reference. **Delete group and its study data** shows the affected counts and asks for confirmation. Remove associated session summaries and recompute totals after deletion. Keep unrelated ordinary reviews intact.

### Blinded sessions

Use a dedicated local study screen with an explicit **Start session** action. Limit the pilot to neutral, prewritten tasks such as choosing a preference, locating a saved document, interpreting a retention notice or cancelling a deletion. No live site or page contents are needed.

| State | User action | Required behavior |
|---|---|---|
| Idle | Start | Show the purpose, group, number of tasks, retention and cancellation policy. Check consent again in the worker |
| Prepared | Begin | Freeze the task IDs and order in memory. Use a new random session ID. Hide version names, scores and prior answers |
| Running | Save or skip | Save only explicit decisions. Keep separate counts for offered, answered and skipped tasks |
| Paused | Resume | Recheck consent, group and session identity. If the in-memory task list is gone, mark the session incomplete |
| Finished | Confirm finish | Check that every expected task was answered once and the set stayed unchanged. Show a summary before revealing the condition |
| Cancelled | Cancel, opt out or close | Discard pending material. Tell the user which explicit reviews remain and offer deletion |

A proposed session record needs only a schema version, random local session ID, optional group reference, task-set version, assigned condition, expected count, answered count, skipped count, coarse date and completion state. Keep the condition inaccessible to the reviewer until finish. Do not store free-text answers, raw page content, exact browsing times or an event trail. If the worker restarts, preserve explicitly saved rows, discard unfinished in-memory work and exclude the partial block from paired results.

**Completion example.** Four expected tasks with answers for 1, 2, 2 and 4 give three distinct answers and one duplicate. Mark the block incomplete. A correction replaces the response for task 2 without increasing coverage. A later deletion of task 3 reopens the gap in any derived summary.

### Usefulness control

The [side-panel review form](../../src/sidepanel/sidepanel.ts) currently saves a reason. The existing rating type already allows `useful`, `not-useful` and `unrated`.

- Add a labelled radio group asking “Did this explanation help you complete the task?” Provide **Useful**, **Not useful** and **Not rated**. Default to **Not rated** and support keyboard navigation.
- Introduce a single **Save review** action so changing the first selector cannot save before the second field is chosen. Send the reason and rating together. Preserve the current tab and item checks. Reject unknown enum values and duplicate submissions.
- Give omission and clearing different meanings. Omitting a rating on correction preserves the previous one. Explicitly selecting `unrated` clears it. Keep one authoritative value. If a compatibility field must remain, update both values in the same write.
- On failed storage writes, retain the unsaved choice in the form, announce the error and allow retry. Announce success only after the worker acknowledges persistence. Reset the form when the selected item changes.
- Report both the rated fraction and the breakdown. For 12 useful, 3 not useful and 5 unrated, show **15/20 rated** and **12/15 useful among rated responses**. If nobody rated, display **No ratings yet**.

### Acceptance tests for the new controls

Extend [review lifecycle tests](../../tests/reporting/v5i-feature-lifecycle.test.ts), [disposition tests](../../tests/reporting/disposition.test.ts) and the [cross-window browser test](../../tests/e2e/sidepanel-settings-mode.spec.ts).

- [ ] Label-only mode persists no vector. A legacy review never gains a fabricated snapshot.
- [ ] Changing the group in Options closes an old side-panel preview. Two exports use different aliases.
- [ ] Repeated saves, corrections, duplicate task IDs and skipped tasks cannot inflate completion.
- [ ] Disabling snapshots removes vectors and context while keeping eligible labels. Disabling the dataset deletes associated study data and pending sessions.
- [ ] Row 2,001 is rejected without deleting an earlier review. Expiry at exactly 180 days removes stale references and recalculates totals.
- [ ] Keyboard-only review, cancellation, offline restart, private windows and simultaneous edits are covered. A stale edit reports a conflict instead of overwriting a newer choice.

## 3. Controlled evaluation and real-use measurements

Keep software reliability, human usability and predictive quality as separate questions. This protocol measures the first two. A faster interface or a larger review count cannot establish predictive quality.

### A. Verify the existing model in isolation

Use a read-only copy of the shipping artifact with the existing model disabled in production. Use synthetic numeric inputs and check software behavior without changing the model, feature weights or review order.

| Check | Method | Required result |
|---|---|---|
| Reproducibility | Record the artifact digest and schema version. Send the same fixed synthetic batch twice through the same build and once after restart | Stable output for the same input and version, or a documented numerical tolerance established before testing |
| Compatibility | Supply a supported fixture, then copies with a missing field, wrong schema, non-finite number or mismatched digest | Invalid input produces an explicit unavailable state. The normal interface remains usable |
| Isolation | Compare disabled mode and local shadow mode on identical synthetic tasks | No changes to access decisions, visible ordering, saved review answers, default permissions or requests |
| Privacy | Start with both opt-ins off. Repeat with labels only and then with snapshots explicitly enabled | Only approved data survives. No raw text, site identifier or unreviewed vector appears in exported data |
| Resource use | Measure the same warm batch with and without shadow computation | Report added time and asset size using section 4 |

Keep a machine-readable result for every fixture. Use reason codes such as `unsupported_schema`, `invalid_input` and `unavailable`. A missing result is not zero. Do not include input contents in failure logs.

The existing label target is 500 eligible reviews, with at least 100 of each eligible outcome across at least two families. Treat this as a count of reviews. Report historical labels, valid snapshots and completed study sessions separately. For example, 520 eligible labels with 80 usable snapshots still provide only 80 usable snapshots. No model release decision follows from that count.

### B. Run a controlled usability trial

1. **Define the question in advance.** Example question — can a reviewer correctly identify what will be deleted and complete a review without accidentally sharing data? Pick one primary measure, such as correctly completed tasks per 30-minute block. Also track mistakes, cancellations, skipped tasks and elapsed time.
2. **Create matched sets.** Use two sets of ten 30-minute blocks as proposed in V5. Pair blocks by difficulty, number of actions and reading load. Prepare a written answer key and a time limit for each task. Use equivalent examples, so remembering an earlier answer does not complete the next task.
3. **Pilot one pair.** Use fictional documents and test profiles. Check the timer, keyboard navigation, consent prompts, save failure, cancellation and cleanup. Correct the protocol before the formal run. Exclude pilot results.
4. **Counterbalance the order.** Label versions A and B. For half of the matched pairs run A first, then B. Reverse the order for the rest. Rotate which example set goes with each version. Hide build names and hints that reveal the assignment. If visual differences reveal the version, record that limitation.
5. **Collect real-use timing locally.** Have volunteers perform ordinary settings and document-review tasks on their own devices using the same fictional inputs. Record only aggregate task outcomes, duration, device class and browser version. Do not record browsing history, keystrokes, screen contents or personal profiles. Offer a clear stop-and-delete action.
6. **Account for exclusions.** Publish counts for offered, completed, interrupted and excluded blocks with reasons. Show the number of matched pairs that remain. Count mistakes and timeouts even when a pair is excluded from the timing comparison. A solo run supports a personal usability observation only.
7. **Check consistency.** For a pilot, repeat a preselected 10% of the neutral tasks after at least a day with answers hidden. Report the repeat count and disagreements separately. Never overwrite the first response or silently count the repeat as a new independent task.

### C. Calculate and report the result

For each complete pair, subtract A from B for the number of correct tasks and elapsed time. Report the median paired difference, the range, the number of pairs favoring each version and the raw counts. Use percent change only when the baseline is positive. A shorter time counts as an improvement only if task completion and privacy outcomes hold.

**Worked example, fictional data**

| Pair | Correct tasks A | Correct tasks B | B minus A | Unintended disclosures |
|---|---:|---:|---:|---:|
| 1 | 8 | 10 | +2 | 0 |
| 2 | 7 | 7 | 0 | 0 |
| 3 | 10 | 9 | −1 | 0 |

The median change is zero. One pair improved, one tied and one regressed. A total of 26 versus 25 correct tasks alone would hide that variation. Report the result as inconclusive.

**Suggested decision rule.** A privacy failure blocks release of the affected change. For an interface improvement claim, require the predeclared primary measure to improve in a second fresh block of tasks with no increase in errors. Otherwise publish the observations and retain the existing default. Keep the V5 reviewer trial and any model promotion decision separate.

## 4. Performance benchmarks

### Baseline and test environment

The current [performance bounds tests](../../tests/performance-bounds.test.ts) check limits. They do not supply browser timings, memory curves or paired measurements. Add a dedicated performance suite outside the default unit-test path. Suggested new files are listed below. None is an existing command.

| Proposed file | Responsibility |
|---|---|
| `tests/perf/fixtures.ts` | Generate inert HTML, repeated UI edits and fixed-size dummy review datasets from a recorded seed |
| `tests/perf/lifecycle.spec.ts` | Drive the same sequence for the baseline and candidate, including teardown |
| `scripts/perf/summarize.mjs` | Validate sample counts and units, compute percentiles and produce a comparison table |
| `docs/performance-results.md` | Keep the final aggregate report and limitations. Store raw traces outside release archives |

Use the same machine, power mode, browser build, viewport, profile setup, test seed and extension settings. Disable unrelated extensions. Run browser measurements with one worker and no simultaneous builds, lint jobs or unit tests. Record observations with developer tools open separately. Include an extension-disabled control for browser and fixture overhead.

### Workload matrix

| ID | Fixture and sequence | Measurements |
|---|---|---|
| W1 | Fresh profile, first launch, first settings open, then reopen in the same profile | Cold start, warm open, time to interactive controls |
| W2 | Static local page with 5,000 ordinary text elements | Main-thread work, time until the settings panel responds, peak memory |
| W3 | Ten local route changes 100 ms apart, then back and forward | Last navigation to settled UI, stale renders, pending work after cleanup |
| W4 | Update 25 inert text nodes every 100 ms for 60 seconds | Longest task, input delay, memory growth and recovery |
| W5 | Rotate through 30 local tabs twice, close 29 and return to the first | Tab-switch latency, retained heap, listeners and live buffers |
| W6 | Open, preview, cancel and delete synthetic datasets of 0, 100, 1,000 and 2,000 rows | Preview latency, serialized bytes, write time and residual data after deletion |
| W7 | Process a fixed batch of 500 synthetic numeric inputs with shadow computation disabled and enabled | Paired added latency, cold initialization and compressed asset delta |
| W8 | Repeat 20 open/close cycles and simulate a rejected storage write | Memory after cleanup, error recovery, duplicate event callbacks and UI responsiveness |

The workload sizes derived from the V5 proposal are 5,000 elements, ten route changes, 30 tabs and the 500-input timing batch. Other counts and intervals above are proposed defaults. Freeze them before comparing versions.

### Measurement procedure

1. Start with the same clean state for both builds. Use separate profiles and a copy of the same synthetic data. Recreate each cold-start sample in a fresh process. Report first-install and ordinary restart separately.
2. For each warm workload, run five discarded warmups per build. Then take at least 25 measured samples per build for each of three matched runs. Alternate which version runs first. One workload on one browser therefore produces at least 150 measured warm samples across both versions. Keep cold samples in a separate block and record their count.
3. Put start and end marks in the same execution context. Measure end-to-end UI delay from the user action to the first rendered frame containing the expected state. Record worker duration independently. Avoid subtracting unrelated process clocks.
4. Measure serialized payload bytes with UTF-8 encoding. Include the event count and peak queue length. For a memory check, record baseline, peak and the settled value 30 seconds after closing the extra tabs. Repeat with the same cleanup interval. Report a missing memory measurement as unavailable.
5. Attribute long tasks only where the trace supports the attribution. Keep browser work, fixture work and unknown work separate. Record the longest duration and the number above 50 ms. If a browser lacks an equivalent measurement, document the gap.
6. Save failures and timeouts alongside successful samples. A timed-out trial cannot disappear from the denominator. Mark the workload inconclusive if it has fewer than 25 valid warm samples per build in a run. Keep the failed run and repeat it as a new run.
7. Compute results separately by browser, workload, build, cold/warm state and run. Do not pool slow and fast machines into one percentile.

### Calculations and release criteria

- **Median** — sort values and use the middle value, or average the two middle values for an even count.
- **p95** — sort ascending and take the one-based position `ceil(0.95 × n)`. For 25 samples this is position 24. Report the maximum too.
- **Relative change** — `100 × (candidate − baseline) / baseline`. For a zero baseline, report the absolute difference only.
- **Retained memory** — settled bytes minus baseline bytes. Compare the trend over repeated cycles. Investigate persistent growth alongside the number of remaining objects.
- **Added shadow cost** — for each paired batch subtract the disabled time from the enabled time, then compute p95 of the paired differences. Keep negative values as measured. Compare compressed assets built with identical settings.

| Gate | Decision |
|---|---|
| Any unauthorized read or write, private record persistence or stale review after successful deletion | Block the affected release and retain the failing fixture |
| More than 20% p95 regression in the same workload in all three matched runs | Investigate the slowest stage before approval. Report noisy or mixed runs separately |
| Extension-attributable tasks over 50 ms during steady activity | V5 target is zero. Save the trace and repeat with the disabled control |
| More than 10 ms warm p95 added cost for 500 inputs or more than 100 KiB additional compressed model assets | Keep the optional model path disabled and report the measured overage |
| Missing cold data, unsupported memory counters or incomplete sample count | Mark that measurement unverified. Do not substitute a zero |

**Example.** If baseline p95 is 40 ms and candidate p95 is 50 ms, the increase is 25%. Investigate if the same workload exceeds 20% in all three matched runs. A single run of 25 samples is insufficient for that decision.

## 5. Local verification and handoff

### Commands available today

Run these from `D:\Projects\ACULYX` in PowerShell with the repository dependencies and browser binaries installed. Run each block in order. Stop on a nonzero exit code and preserve its output. The first block runs the focused regression tests.

```powershell
npm run typecheck
npm run lint
npm test -- --reporter=dot tests/background/permissions.test.ts tests/background/dom-privacy.test.ts tests/background/monitoring-off-collection.test.ts tests/shared/incognito-isolation.test.ts tests/integration/privacy-lifecycle.test.ts tests/leads/navigation-reset.test.ts tests/reporting/disposition.test.ts tests/reporting/v5i-feature-lifecycle.test.ts tests/performance-bounds.test.ts
```

Run the complete local suites serially for the release candidate. The browser command uses the builds produced immediately beforehand. Check whether Firefox actually launched and whether any case was skipped.

```powershell
npm test -- --reporter=dot
npm run build:all
npm run test:artifacts
npm run lint:amo
npx --no-install playwright test --reporter=line
```

The current project scripts do not implement the matched performance study in section 4. A green unit suite cannot close it. After each project edit, refresh the archives. Rebuild first if runtime code changed. Preserve a separate baseline copy before overwriting release files.

```powershell
npm run pack -- --overwrite
npm run verify:pack
git -c core.safecrlf=false diff --check
```

Verify all five checksums and the full-project alias independently.

```powershell
$root = (Resolve-Path ..).Path
$names = 'ACULYX.zip','ACULYX-full.zip','ACULYX-source.zip','ACULYX-chrome.zip','ACULYX-firefox.zip'
$lines = Get-Content -LiteralPath (Join-Path $root 'SHA256SUMS')
if ($lines.Count -ne $names.Count) { throw 'Unexpected checksum count' }
$verified = @{}
foreach ($line in $lines) {
    $digest, $name = $line.Trim() -split '\s+', 2
    if ($name -notin $names -or $verified.ContainsKey($name)) { throw 'Unexpected archive entry' }
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $root $name)).Hash
    if ($hash -ne $digest) { throw "Hash mismatch for $name" }
    $verified[$name] = $hash
}
if ($verified['ACULYX.zip'] -ne $verified['ACULYX-full.zip']) { throw 'Full archive mismatch' }
$verified
```

### Result templates

Store only non-sensitive test identifiers and aggregate data. Keep traces in a private directory outside the repository. Review any trace before sharing it.

```text
Lifecycle
build_id,browser,version,profile_type,devtools,scenario,attempt,transition_observed,reads_after_cancel,sends_after_cancel,stale_writes,stale_renders,result

Usability
study_id,condition,task_set,block,offered,answered,skipped,correct,errors,elapsed_ms,useful,not_useful,unrated,exclusion_reason

Performance
build_id,browser,workload,seed,run,sample,cold_or_warm,duration_ms,bytes,peak_heap_bytes,settled_heap_bytes,longest_task_ms,status
```

### Final sign-off

| Area | Owner records | Close when |
|---|---|---|
| Browser lifecycle | Per-attempt matrix, browser versions, failures and skipped combinations | Each required row has evidence and privacy failures are resolved |
| Study controls | Two-window test, keyboard checks, expiry and deletion results | Both opt-ins are independent and stale data cannot be saved or exported |
| Controlled evaluation | Frozen protocol, aggregate outcomes, repeat results and exclusions | The report clearly separates observed results, unsupported claims and inconclusive comparisons |
| Performance | Baseline hashes, matched runs, percentiles, memory and size deltas | Regressions are resolved or explicitly documented with the affected feature disabled |
| Packaging | Build IDs, five verified hashes and archive contents | The tested build and documentation match the release files |

**Rollback.** If a privacy check fails, stop the affected recording path, invalidate pending work, close previews and verify that opt-out and deletion still work. Preserve unrelated explicit reviews. Restore the last verified build only after checking that it can read the current data safely. Do not restore deleted records from a backup. Re-run the failing test, its neighboring lifecycle cases and the full release checks before changing the checkpoint.
