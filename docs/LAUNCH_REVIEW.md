# ACULYX 2.0.6 · Local release review

**22 December 2026 · Hold public release.** The reported Brave incident remains open. No refresh and session code pair from the affected profile was available. No customer site or existing profile was opened. The findings below distinguish the 22 December follow-up from the earlier baseline.

### Additional accuracy review

The [defensive accuracy plan and results](DEFENSIVE_ACCURACY_PLAN.md) cover the subsequent privacy notice changes and the [offline review-model audit](review-model-audit.json). Earlier test counts and model notes below refer to their respective snapshots. The model has coefficients fitted on synthetic examples. It remains unvalidated on real use, unpromoted and disabled by default.

## 22 December follow-up

| Area | What was verified | Remaining limit |
|---|---|---|
| Brave refresh | In a disposable Brave 159.1.101.67 profile, a valid A grade preceded simulated missing, invalid, stale, disconnected, permission and timeout responses. The grade changed to an unknown value, the diagnostic code matched each fault, no tab reload occurred and local storage stayed unchanged. The fixture returned to collecting. Settings and the test review also passed a separate browser restart and deliberate deletion check. | No evidence identifies the cause on the affected page. Capture browser version, both code values and the immediately preceding event before attempting a comparison. See [local support](LOCAL_SUPPORT.md). Do not reset the profile. |
| Export privacy | Credential families use exact provider-specific labels on intake, restoration, persistence and export. The single-case dialog starts minimized. Direct copy of a detailed report was removed. Bulk text outputs require preview and confirmation. Unknown object properties in CLI bundles and comparisons have narrower projections. See the [output matrix](EXPORT_PRIVACY_REVIEW.md). | Text, names, timestamps and identifiers may still identify people or projects. No blanket privacy certification. |
| Private storage | Chromium 153.0.8010.12 and Brave engine 159.0.8154.113 passed single failure, sustained temporary failure, recovery and worker restart checks. Three forced maintenance retries failed while the warning stayed visible. The next retry succeeded. A separate orphan and warning survived a forced worker stop and were removed on startup. Ordinary session and local controls survived. | The fixture accelerated alarms in disposable profiles. Real maintenance is scheduled at 30-minute intervals. A permanent outage cannot guarantee erasure or even a saved warning. Recheck the new recovery flow in Firefox. |
| Populated panel | At 320 pixels, five synthetic batches of 250 findings and 40 media rows rendered in 84–144 ms. Filtering took 13–14 ms, restoring the queue took 85–94 ms and post-collection JavaScript heap was 3.9–4.0 MiB. | Local budgets are 3 seconds for rendering and restoring, 1.2 seconds for filtering, 96 MiB of retained heap and 16 MiB growth over five passes. These are regression limits for this fixture. They exclude whole-browser memory, graph load, slower machines and customer workloads. |
| Accessibility and ML | The five-person trial remains deferred. Shadow scoring is off by default and the artifact hash is unchanged. | NVDA was unavailable for the final listening pass. No representative labeled data or production accuracy result was supplied. |

**Checks on 22 December.** All 1,429 unit tests and 26 package tests passed. Type checking, lint and Firefox package validation passed. The first browser run passed 39 of 40 tests. The cookie provenance fixture timed out once. It passed three isolated reruns and all 40 tests passed together on an unchanged rerun. The cause of the first timeout is unknown. The older totals below describe the 20 December build.

To repeat the new checks after building, run [the populated-panel sample](../scripts/check-populated-panel.mjs) with `node scripts/check-populated-panel.mjs`. The [private-window fixture](../scripts/check-private-cleanup.mjs) and [local recovery fixture](../scripts/check-local-recovery.mjs) take an optional local Chromium-family executable path. Each uses a disposable profile. Only the private-window fixture grants private access in that profile.

### Release decision

Keep the hold until the Brave issue has a reproducible fix or the release owner accepts a documented limitation with a tested recovery. A retry reads extension state. Reopening the panel can restore the connection. If it does not, keep the codes and treat results as unavailable. No automatic page reload is part of recovery.

Before considering model promotion, freeze and validate feature ranges and version compatibility, establish human labeling rules, remove duplicates and split by program and time. Compare against the existing baseline on held-out groups. Report precision, recall, calibration, uncertainty and false positives by family. Require representative shadow results, abstention outside the evaluated range and a tested rollback. Leave permissions and network actions independent of model output.

## 20 December baseline

**20 December 2026 · Hold public release.** Private cleanup passed in five disposable browser configurations. We tested the declared minimum browser versions, narrowed exports and checked real NVDA speech output. The five-person trial is ready to run later. The final spoken tab announcements still need confirmation. No user profile, permission default, model or release version changed. Nothing was published.

[User guide](LOCAL_SUPPORT.md) · [First-use trial](ONBOARDING_TRIAL.md) · [Evidence and raw timings](launch-evidence.json) · [Privacy](PRIVACY_POLICY.md) · [Export review](EXPORT_PRIVACY_REVIEW.md) · [Previous settings review](PLAYWRIGHT_QA_REVIEW.md)

## Priorities and decisions

| Priority | Evidence and impact | Change or required decision | Status |
|---|---|---|---|
| P0 · High | A null row in a v3 session caused the entire temporary index to be scheduled for removal. A separate read failure left a later save free to overwrite the unread cache. | Validate before insertion, reject ambiguous IDs as a group, re-save independent records and block ordinary persistence after a failed read. | Fixed for the tested data shapes |
| P0 · High | The same refresh banner covered absent and outdated replies and an eight-second timeout. Users could not distinguish a page change from a background outage. | Keep the deadline. Check the request sequence, current page and wire version. Invalidate late list callbacks and expose a fixed code with a recovery action. | Simulated and fixed. Original Brave cause open |
| P0 · High | The old write-error path swallowed a rejected cleanup. A user could assume an old copy was gone. | Count failed writes, separate failed deletion from invalid data, and never copy the browser error into support output. | Covered by local tests |
| P0 · High | Invariant 4 described every extension operation as passive. The permission UI and privacy policy describe separate actions that can send requests. | Scope the passive guarantee to ordinary observation. Keep the ban on synthetic backfill. Disclose separately confirmed network actions before users grant access. | Contract clarified. Independent release review remains |
| P1 · Medium | The panel suggested per-site approval meant probing. Options claimed the experimental toggle had no UI effect, although an optional sort exists. | Explain permission scope, deletion, partial observations and synthetic evidence in the panel, Options and popup. | Updated with no default changes |
| P1 · Medium | Ordinary manual support reports might include site or browser data. | Provide preview and explicit local download of a three-field document. Reject inherited property names and all non-enumerated values. | Tested with synthetic canaries |
| P0 · High | The privacy review identified an early write during a delayed read. A private tab could also populate the panel hostname even though its status was unsupported. | Hold saves until the read settles, honor explicit removals, suppress private metadata and reject late UI updates. Use the shared private cleanup helper. | Covered with delayed reads and simulated private tabs. With private access enabled, see the five browser results below. |
| P1 · Medium | Tab from History reached Overview controls. Retry could leave focus on the document. Some labels were difficult to read. | Fix keyboard order and return focus after recovery. Present the reason together with the status and improve label contrast. | Tested in a native sidebar and extension documents. Human walkthrough pending. |
| P1 · Medium | An unavailable settings shortcut could be mistaken for failed session recovery. | Give shortcut failures a separate notice and catch failed marker reads and removal. | Both fault cases passed without changing the session code. |
| P2 · Release evidence | The repository includes a local experimental model and a dataset preflight. Neither establishes representative accuracy. | Hold promotion and avoid accuracy claims. Leave the artifact, labels and defaults unchanged. | Blocked |

## What was reviewed

The baseline was the existing `D:\Projects\ACULYX.zip`, SHA-256 `87fcf5fd35ab15b4055beb3e383dffb1910de8b73e54f591bd8653ae62b41269`. All 432 entries matched the workspace before changes. The archive included 139 source files, 133 test files, 30 scripts, 20 documentation files, 43 files per browser build and 24 other files. No additional files appeared in the six compared project trees. ZIP CRC validation passed. A fresh build also matched every original packaged browser asset. The similarly named backup and advisory integration ZIPs were not merged.

The follow-up started from 439 entries in the then-current ZIP, SHA-256 `d315dbb4384a90ffecc2ba9724d9f32073e7076b75bc9e53ccd8d65cd198a7b9`. The ZIP passed CRC checks and matched the workspace. The cumulative changes below compare the current package against the original 432-entry backup.

This was a complete archive inventory and a targeted source review of local storage, settings, UI, messaging, browser manifests and packaging. It was not a line-by-line audit of all source, an independent assessment of detection, or a review of the offensive workflows. No evidence of an out-of-date browser bundle was found in the supplied archive.

| Area | Relevant paths | Release boundary |
|---|---|---|
| Chromium and Firefox | `manifest.json`, `manifest.firefox.json`, `vite.config.ts`, `scripts/build-firefox.js` | Chromium declares 116 and a module service worker with side panel. Firefox declares 142.0 and module background scripts with a popup. Both declared minimums received the limited checks below. |
| Access and consent | `src/background/permissions.ts`, `src/background/capture-policy.ts`, `src/shared/constants.ts` | Per-site and Normal are defaults. Broad host access is optional. A permission API error can now be surfaced separately in the panel. Browser permission requests and defaults are unchanged. |
| State and UI | `src/background/index.ts`, `src/shared/messaging.ts`, `src/sidepanel/`, `src/options/`, `src/popup/` | The overview reads current state and a separate list. A different page, generation or missing response must not become a successful empty assessment. |
| Lifetime | `src/shared/storage.ts`, `src/shared/settings.ts`, `src/leads/store/lead-store.ts` | Browser session storage holds transient records. Local storage holds preferences and bounded history. History defaults are seven days and ten entries per origin. |
| Reviews and exports | `src/shared/reporting/disposition.ts`, `triage-store.ts`, `review-controls.ts`, `src/shared/export.ts`, `src/shared/local-status.ts` | Review data has independent controls, a 2,000-row cap and 180-day expiry. A diagnostic file excludes observations, IDs, times, settings and all free text. Other export formats require their own acceptance evidence. |
| Existing analysis | `src/rules/`, `src/leads/detectors/`, `src/leads/ml/model-artifact.ts`, `scripts/ml/` | F1–F8 and the separate rules path are present. The advisory toggle defaults off. The local artifact is version 1.2.0 with 14 inputs and schema 1.0.0. It declares synthetic fixture checks and uncalibrated scores. No detector, active action, ranking, trainer or input schema was changed. |
| Packaging and CI | `.github/workflows/ci.yml`, `scripts/pack-release.mjs`, `scripts/verify-release-zip.mjs` | CI includes installation, checks, build and packaging. Local runs used existing dependencies. No remote CI, dependency advisory query, upload, signing or store submission ran. |

## Failure paths and recovery

1. The panel resolves the active tab and checks browser access. A versioned one-shot message asks the worker for state. A second response carries the temporary data notice. The worker waits for startup hydration. A disconnected channel now invalidates pending UI work. Close and reopen the panel to re-establish live updates.
2. The same eight-second limit applies to the combined refresh. An unanswered message produces a timeout. A callback with no value produces a missing response. Incompatible versions and stale replies have separate codes. Version 1 remains compatible with unversioned replies. Retry does not reload the website or restore a previous background session.
3. The old session loader caught errors across a complete batch. It removed the v3 key even when a single row failed. The replacement checks each row independently using existing masking and ownership validation. It rejects every copy of a colliding normalized ID. No settings or review writes are part of that repair.
4. For an incompatible envelope the previous removal policy still applies to that session key. Legacy records lack reliable ownership. Transient read errors leave the unread cache alone and prevent ordinary saves for that worker lifetime. No new persistent schema was introduced. On write failure, removal of potentially obsolete session data remains intentional. A failed removal gets its own notice. Any removed invalid temporary data is unrecoverable.
5. The support file is constructed from two allowlists and an integer version. It has no event history. The download requires a button click, is suppressed on private tabs and is separate from review exports. All tested code pairs were under 128 characters. A successful refresh clears its own reason independently of session status.

The exact site incident could involve more than one failure. A background outage, navigation race, invalid record or permission failure must remain a hypothesis until the codes are observed during the incident. If it happens again, retain just the preview codes and browser version. Never request browsing data or ask a user to reset the extension as a diagnostic step.

## Verification record

| Check | Observed outcome |
|---|---|
| Toolchain and static checks | Windows, Node 24.15.0, npm 11.12.1, Playwright 1.63.0. TypeScript and ESLint passed. Three new lint violations in test conditions were corrected before the final run. Firefox lint reported zero errors, notices or warnings. |
| Unit and artifacts | 1,412 unit tests in 97 files passed. The 27 storage/navigation checks are included. Separately, 26 build checks in two files passed. |
| Playwright | All 39 passed including the separate Firefox runtime test. No skips. Additional scripts below are outside the 39. |
| Profile restart | Three launches per browser. Off and 13 days persisted. Optional reviews remained enabled and feature snapshots stayed off. A completed four-task synthetic study survived one restart. The transient session marker disappeared and the live study returned to idle. Deleting the group survived another restart. No host grants or uncaught page errors. |
| Worker restart | Stopped the specific ACULYX worker and waited for the stopped event. A new local request woke it, returned protocol 1 and preserved the session marker. This is a forced lifecycle transition. Natural idle suspension remains unverified. |
| Private scope | With private extension access disabled, an offline off-the-record blank context was invisible to ordinary extension tab queries. Its synthetic marker was absent from local and session storage after closing. A separate synthetic tab switch checked that the hostname, codes and download control vanished and no local site data requests occurred. An older suite's private case can skip work when no worker exists. We rely on the explicit new checks for these limited claims. |
| Keyboard | Tested the browser's actual SIDE_PANEL context in headless Chromium 153.0.8010.12 (360 × 577) and Brave 159.0.8154.113 (417 × 631). Brave file version 159.1.101.67. Verified four named tabs in the accessibility tree, arrow navigation, opening the guide, entry into History and Escape focus restoration. An early viewport reading was 0 × 0 during opening. The saved test now waits for a positive size. |
| Support and privacy | Chromium, Brave and Chrome 116 passed the six injected error checks and a successful retry. A synthetic null session row stayed independently classified. The exported support JSON carried only the three allowed fields. These tests cover the local support path. A source review and local test fixtures cannot establish privacy across every export or real-world data source. |
| Packaging | Rebuilt Chrome and Firefox. All 86 browser assets matched the archived files again. The source, full and browser package checks passed. The unchanged model source, package version, manifests and lockfile were compared with the original backup. |

### 20 December follow-up

The resumed workspace matched all 445 entries in the previous ZIP. The browser checks used disposable profiles on Windows. No website access was granted in the private-window checks. Browser versions below identify test coverage only.

| Browser | Private access enabled | Other checks |
|---|---|---|
| Chrome for Testing 116.0.5845.96 | Normal close and one failed removal passed | Minimum major version. Settings persisted across restarts, worker recovery, private isolation with access disabled and native keyboard checks passed. |
| Chromium 153.0.8010.12 | Both passed | Same checks. NVDA results below. |
| Brave 159.0.8154.113 | Both passed | Same restart, recovery, isolation and keyboard checks. |
| Firefox 142.0 | Both passed | Minimum version. Temporary installation, Off after reload, History, native popup opening with Hygiene selected and popup document loading passed with geckodriver 0.36.0. |
| Firefox 161.0.1 | Both passed | Temporary installation, Off after reload, History and native popup checks passed with geckodriver 0.37.1 and explicit extension-page automation on loopback. |

**Private cleanup.** We verified the browser's private grant, opened two real blank private windows and inserted synthetic session rows. Closing the first removed its row and preserved the second and an orphaned private row. Closing the last removed all three. We repeated the test with one rejected single-tab removal and confirmed the failure actually fired. The final sweep cleared the orphan and the failed deletion. The ordinary session control and local storage remained unchanged. Chromium-based tests included a saved review group. These tests exercise cleanup of seeded records. They do not establish that private content is never written or that a sustained storage outage is recoverable.

**Local review drafts.** A lifecycle run initially failed because a review form reported a changed page on retry. The list could reuse forms built before the navigation generation arrived. The render key now includes tab, origin and generation. The save guard remains in place. The test explicitly fails the review storage write once and requires a real save error before retrying. The full suite and three extra isolated repetitions passed. A Windows Vitest worker intermittently exited during parallel runs. All 97 files passed in the serial rerun.

**Screen reader.** We ran portable NVDA 2026.3.2 with silent speech and checked expected phrases in Speech Viewer. We saved neither audio nor a transcript. This checks generated speech text. Human listening, timing and comprehension still need evaluation.

| Surface | Result |
|---|---|
| Chromium native panel | NVDA reported the collapsed guide, its expansion, Close settings and the return to Manage history. Simultaneous selection and focus produced two occurrences each. Trials with 25 ms and 150 ms separation each produced one. The panel now waits 50 ms, coalesces successive keys and checks that focus has stayed on the tab bar. Browser tests verify rapid movement and cancellation. Foreground loss prevented reliable speech counts on the final build. |
| Chromium local error fixture | The missing-reply reason initially appeared twice. Moving the live status to the explanatory line reduced it to once in each of two repetitions. Focusing Retry also reads its description. After recovery, focus returned to Refresh site data twice. |
| Chromium and Firefox 142 Options | Speech Viewer included Monitoring and Save settings. |
| Firefox 142 and 161 native popup | The opening test previously moved focus itself. After removing that step, Firefox 142 sometimes left focus on the body. The popup now waits for window focus and visibility. Both versions passed the initial focus check and keyboard sequence, including two extra runs each. Speech Viewer did not reliably report both tab names. |
| First use | No participants tested. The [facilitator worksheet](ONBOARDING_TRIAL.md) is ready for five later sessions. |

**Keyboard behavior.** In the popup, Left and Right wrap. Home and End move to the first and last tab. Enter or Space activates the focused tab. Tab exits the control. Arrow movement alone does not run a button action. Chromium panel arrows select immediately.

**Export privacy.** The [output inventory and verification matrix](EXPORT_PRIVACY_REVIEW.md) covers the browser and CLI. Checks include private and stale output controls, minimized cases, CSV, report drafts, synthetic media counts, local reviews and the support download. An offline CLI fixture passed JSON, Markdown, SARIF, bundle, both comparison formats and a malformed-input check. Review retained project information before sharing files.

### Accessibility verification still needed

With NVDA, keep the test browser in front. Open the toolbar popup and check the initially selected tab. Move to Leads and back without activating either tab. Check that the labels and selection state are spoken. In Chromium, start on Overview, press ArrowLeft and then Home. Listen for a single name per movement. Move focus out immediately after an arrow and check it stays out. Record only counts, browser and reader versions. Keep this separate from the deferred five-person trial.

### Contrast and focus

The focused test samples computed foregrounds and solid background layers in a 300 × 620 Chromium document. The project target was 4.5 or higher for the sampled text. The category controls are now at least 32 pixels tall. The Options sidebar uses ordinary navigation buttons. A disappearing Retry button returns focus to Refresh site data. The status region groups the message and reason.

| Sample | Dark ratio | Light ratio |
|---|---:|---:|
| Selected main tab | 5.40 | 7.74 |
| Selected settings category | 7.12 | 7.12 |
| Settings heading | 6.01 | 8.74 |
| Options navigation | 5.40 | 7.74 |
| Options guide | 9.06 | 6.69 |

A second review of the 320-pixel dark overview screenshot confirmed the guide remained below the main action. Contrast measurements exclude gradients, images and other unsampled states. The NVDA results above were collected separately.

### Packaged UI measurements from 17 December

The following timings and memory samples predate the latest changes. They are historical observations only.

Two fresh Chromium profiles each opened 25 panel documents from the unpacked release ZIP, rotating the first width between passes. Each document used a blank unsupported tab and keyboard activation of the guide. The ZIP entries were byte-checked before extraction. Both profiles had zero page errors, zero new host grants and no measured horizontal overflow. Browser launch to worker discovery took 809 and 568 ms, including browser startup.

| CSS width | Documents | Median first paint, ms | Median navigation to guide, ms | Slowest guide, ms |
|---:|---:|---:|---:|---:|
| 300 | 10 | 92 | 156 | 562 |
| 320 | 10 | 94 | 170.5 | 294 |
| 340 | 10 | 88 | 152 | 190 |
| 380 | 10 | 90 | 157.5 | 186 |
| 420 | 10 | 92 | 158 | 197 |

Across 50 measurements the median first contentful paint was 92 ms and the median time to the visible guide was 158 ms. The respective 95th percentiles were 232 and 294 ms using the nearest rank. The panel made 200 storage read calls and one write call. The counter does not inspect argument values or include other processes.

Unforced heap estimates rose over repeated navigation. In a separate 25-navigation run against the equivalent build, six post-collection samples ranged from 2,719,136 to 2,726,824 bytes. Each had one document, 3,475 nodes and 269 listeners. This fixture showed no sustained rise after collection. It provides no bound on memory in a populated session. No heap contents were saved.

### Reproduce from a working copy

Set CHROME_116, FIREFOX_142, FIREFOX_161, GECKODRIVER and GECKODRIVER_0371 to the matching executable paths for the version checks. Verify the versions printed by the scripts. The private tests use temporary profiles and blank windows. Firefox private access is requested only with the explicit flag. The native Firefox test adds a temporary button to the running Options document so WebDriver can open the real popup. Keep older test binaries separate from normal browsing. Only the newer Firefox test uses [Mozilla’s privileged automation flag](https://source.firefox.dev/docs/testing/geckodriver/Flags.html#allow-system-access). Use it solely for the isolated local extension test. It is off by default.

Use a separate output directory or preserve the existing ZIPs before overwriting them. The following assumes the locked dependencies and browser binaries are available. The final two commands replace release archives in the parent directory and verify them.

```powershell
npm run typecheck
npm run lint
npm test -- --reporter=dot --maxWorkers=1
npm run build:all
npm run test:artifacts
npm run lint:amo
npx --no-install playwright test --reporter=line
node scripts/check-local-recovery.mjs
node scripts/check-local-recovery.mjs "C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"
node scripts/check-native-lifecycle.mjs
node scripts/check-private-cleanup.mjs
node scripts/check-private-cleanup.mjs "C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"
node scripts/check-private-cleanup.mjs "$env:CHROME_116"
node scripts/check-native-lifecycle.mjs "$env:CHROME_116"
node scripts/check-local-recovery.mjs "$env:CHROME_116"
node scripts/check-profile-restart.mjs "$env:CHROME_116"
node scripts/check-firefox-settings.mjs "$env:FIREFOX_142" "$env:GECKODRIVER" --private
node scripts/check-firefox-settings.mjs "$env:FIREFOX_161" "$env:GECKODRIVER_0371" --private --allow-system-access
node scripts/check-profile-restart.mjs
node scripts/check-native-lifecycle.mjs "C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"
node scripts/check-profile-restart.mjs "C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"
node scripts/check-ui-contrast.mjs
node scripts/measure-local-panel.mjs dist 5
node scripts/measure-local-panel.mjs dist 5 --memory
npm run pack -- --overwrite
npm run verify:pack
```

To repeat the package measurement, extract the Chromium ZIP into an empty directory and pass its path in place of `dist` to `scripts/measure-local-panel.mjs` with five passes. Repeat the timing run twice. The script opens a new temporary profile and an extension document. The diagnostic simulation uses a disposable copy of the build. The [machine-readable record](launch-evidence.json) includes the exact tree hashing procedure, both packaged samples and changed paths.

## Changed files

- [`docs/BEHAVIOR_CONTRACT.md`](../docs/BEHAVIOR_CONTRACT.md)
- [`docs/EXPORT_PRIVACY_REVIEW.md`](../docs/EXPORT_PRIVACY_REVIEW.md)
- [`docs/LAUNCH_REVIEW.md`](../docs/LAUNCH_REVIEW.md)
- [`docs/LOCAL_SUPPORT.md`](../docs/LOCAL_SUPPORT.md)
- [`docs/ONBOARDING_TRIAL.md`](../docs/ONBOARDING_TRIAL.md)
- [`docs/PRIVACY_POLICY.md`](../docs/PRIVACY_POLICY.md)
- [`docs/launch-evidence.json`](../docs/launch-evidence.json)
- [`scripts/check-firefox-settings.mjs`](../scripts/check-firefox-settings.mjs)
- [`scripts/check-local-recovery.mjs`](../scripts/check-local-recovery.mjs)
- [`scripts/check-native-lifecycle.mjs`](../scripts/check-native-lifecycle.mjs)
- [`scripts/check-private-cleanup.mjs`](../scripts/check-private-cleanup.mjs)
- [`scripts/check-profile-restart.mjs`](../scripts/check-profile-restart.mjs)
- [`scripts/check-ui-contrast.mjs`](../scripts/check-ui-contrast.mjs)
- [`scripts/measure-local-panel.mjs`](../scripts/measure-local-panel.mjs)
- [`src/background/index.ts`](../src/background/index.ts)
- [`src/background/permissions.ts`](../src/background/permissions.ts)
- [`src/cli.ts`](../src/cli.ts)
- [`src/leads/export/export.ts`](../src/leads/export/export.ts)
- [`src/leads/export/handoff.ts`](../src/leads/export/handoff.ts)
- [`src/leads/store/lead-store.ts`](../src/leads/store/lead-store.ts)
- [`src/options/options.css`](../src/options/options.css)
- [`src/options/options.html`](../src/options/options.html)
- [`src/popup/popup.html`](../src/popup/popup.html)
- [`src/popup/popup.ts`](../src/popup/popup.ts)
- [`src/shared/export.ts`](../src/shared/export.ts)
- [`src/shared/local-status.ts`](../src/shared/local-status.ts)
- [`src/shared/messaging.ts`](../src/shared/messaging.ts)
- [`src/shared/reporting/disposition.ts`](../src/shared/reporting/disposition.ts)
- [`src/shared/reporting/report-builder.ts`](../src/shared/reporting/report-builder.ts)
- [`src/shared/reporting/review-controls.ts`](../src/shared/reporting/review-controls.ts)
- [`src/sidepanel/dashboard.ts`](../src/sidepanel/dashboard.ts)
- [`src/sidepanel/settings-full.ts`](../src/sidepanel/settings-full.ts)
- [`src/sidepanel/sidepanel.css`](../src/sidepanel/sidepanel.css)
- [`src/sidepanel/sidepanel.html`](../src/sidepanel/sidepanel.html)
- [`src/sidepanel/sidepanel.ts`](../src/sidepanel/sidepanel.ts)
- [`tests/e2e/basic.spec.ts`](../tests/e2e/basic.spec.ts)
- [`tests/e2e/browser-lifecycle-matrix.spec.ts`](../tests/e2e/browser-lifecycle-matrix.spec.ts)
- [`tests/e2e/dashboard.spec.ts`](../tests/e2e/dashboard.spec.ts)
- [`tests/integration/canary-leak.test.ts`](../tests/integration/canary-leak.test.ts)
- [`tests/leads/navigation-reset.test.ts`](../tests/leads/navigation-reset.test.ts)
- [`tests/leads/sanitized-case-export.test.ts`](../tests/leads/sanitized-case-export.test.ts)
- [`tests/reporting/disposition.test.ts`](../tests/reporting/disposition.test.ts)
- [`tests/reporting/handoff-privacy.test.ts`](../tests/reporting/handoff-privacy.test.ts)
- [`tests/shared/local-status.test.ts`](../tests/shared/local-status.test.ts)

## 20 December release gates and rollback

**P0 · Resolve the field incident and remaining lifecycle gaps.** If the original Brave error recurs, record the two local status codes and browser version only. Test prolonged storage failure separately. Repeat permission removal during navigation in each target browser. Require zero stale grades, zero unexpected grants and unchanged unrelated preferences and reviews. Neither the injected fault checks nor the disabled-private-access test establishes the cause of the live-site report.

**P1 · Complete the [first-use and screen-reader trial](ONBOARDING_TRIAL.md).** No participant responses have been collected. Listen for tab names in Firefox and repeated tab feedback in Chromium. Repeat with increased zoom. Measure large, populated projects separately.

**P2 · Decide separately on evidence and distribution.** The existing CSV preflight and synthetic model are insufficient to establish label provenance, privacy across the entire data path, representativeness or calibrated accuracy. No new intake, promotion, ranking or training work was performed. Detection quality, active-feature assurance, broad release privacy review and large-queue performance remain outside this sign-off. Keep the experimental switch off by default. Obtain release-owner review of documentation and browser support, choose a new version before distribution, rerun CI in a clean environment, check checksums and obtain explicit publishing approval.

**Rollback.** The unchanged backup is `D:\Projects\ACULYX-before-87fcf5fd.zip`. Verify its SHA-256 against the baseline above. Extract it into a separate empty directory, compare the changed paths and preserve newer work before restoring any file. Keep the same extension identity and profile when reverting a development build. Avoid uninstalling, resetting data or overwriting a working profile. There is no new persistent schema to reverse. Reverting restores the original whole-cache failure behavior and cannot reconstruct discarded session records. The generated JSON support file is independent and can be deleted manually.

