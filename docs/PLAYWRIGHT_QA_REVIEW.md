# ACULYX 2.0.6 · Playwright findings review

**16 December 2026 · Chromium · Local extension QA**

## Retest after repairs

**The ten original failures no longer reproduced in the checks below.** The first three browser regression tests passed on the supplied revision. Additional two-window checks still reproduced silent overwrites, lost keyboard focus and outdated warnings. The fixes and follow-up evidence are recorded here. The original observations below describe the earlier build.

| Issue | What changed or was confirmed | Evidence after repair |
|---|---|---|
| QA-01 · Settings | Kept each unsaved field's original value for comparison and serialized editor saves and reset writes using Web Locks. A failed read stops the save. | With 10 days pending, the panel warned about 21 and then 22 days saved elsewhere. Neither warning changed storage. A deliberate retry saved 10. In reverse, Options kept 17 until a retry saved 12. Independent fields and reset also passed. |
| QA-02 · Retention | The explicit no-age-limit control and integer validation were already working. Incomplete numeric drafts now survive unrelated updates. | Saving 1, 365 and 14 worked. Blank, −1, 1.5 and 366 each left 14 in storage. The deliberate no-limit selection survived reload. |
| QA-03 · Session ownership | A second window sees the active study. | Its Start control disappeared. Stale Start requests were rejected, including while paused with one saved answer. |
| QA-04 · Deletion | The original cleanup worked. Deletion now checks the dataset and study revisions shown at confirmation. A stale Reveal request cannot reset another study. | Unit tests rejected a stale confirmation and preserved three saved answers. Deleting an unrevealed result left Reveal unavailable after reload. In a separate run, deleting a revealed study returned both views to idle and the export contained zero study sessions. Dismissing confirmation twice preserved the paused study. |
| QA-05 · Task editing | Unchanged refreshes preserve the focused element. Save moves focus after the controls are enabled again. | A choice on task 2 stayed checked and focused after saving task 1. Only one answer was recorded. |
| QA-06 · Counts | The offered count reflects the cards presented. | All four were counted when the tasks opened. Answering task 4 first and revising it kept the count at four offered and one answered. |
| QA-07 · Finish | A rejected Finish returns focus to the pending task. Feedback clears when another window changes the session. | With one answer, the warning reported three remaining. Pause and resume preserved the draft. Remote cancellation returned to idle without the old warning. |
| QA-08 · Tabs | Keyboard selection and focus followed the same category. | Arrow keys, Home and End worked at 340 pixels. At 300 pixels the selected tab also remained inside the viewport. |
| QA-09 · Toolbar | The group action was reachable in Options. | At 1200 × 830 the button received the center hit at 100% and 120% CSS zoom. Pointer and Enter both opened confirmation. |
| QA-10 · Escape | One press closed only the topmost dialog. | Mode confirmation, review preview and deletion prompt restored their opener. Preview text cleared. An unsaved theme prompted only on the second press. |

**Privacy check.** The study notification sent to other extension views contained only the message type and session revision. Full replies, including preview JSON, stay with the requesting view. This check covers the notification channel.

**Automated results.** All 38 Playwright tests, 1,396 unit tests and 26 build artifact tests passed. TypeScript, ESLint, Firefox extension lint and the Chrome and Firefox builds passed. The additional walkthroughs above used disposable local profiles and are separate from the automated totals.

**Coverage limits.** Playwright opened the side-panel document in a Chromium tab. The browser's native sidebar, screen-reader announcements and restart behavior with a persistent profile remain unverified. These results cover local settings and study workflows. They establish no website detection or model accuracy claims.

Regression coverage lives in [Playwright settings tests](../tests/e2e/sidepanel-settings-mode.spec.ts), [settings storage tests](../tests/shared/settings.test.ts) and [study lifecycle tests](../tests/reporting/v5i-feature-lifecycle.test.ts).

---

## Original review before repairs

The priorities below describe product impact. The recommendations and reproduction steps refer to the earlier build.

## Scope and evidence

| Area | What was tested | What the result supports |
|---|---|---|
| Test website | A temporary loopback site called Orchard Local. Filter the list, open a detail page, go back and reload | Ordinary browser navigation while ACULYX is installed |
| Extension | Actual unpacked Chromium build from `dist`, fresh temporary profiles, Playwright 1.63.0 and Chromium build 1243 | User actions in Options and the side-panel document opened in a browser tab |
| Data | Synthetic choices and ordinary settings only. Read back the saved settings, inspect the review preview and check for a unique fixture marker in extension local and session storage | Specific preference changes and visible data lifecycle behavior |
| Display | 300, 340 and 420 CSS pixels wide at 720 pixels high, plus 120% panel zoom at 340 pixels | Layout, keyboard and reload behavior at those sizes |
| Website leads, header warnings and cookie warnings | No site access was granted. No website security finding was independently checked | **Unassessed.** No true-positive rate, false-positive rate or statement about website security follows from this review |

I used the extension controls to change settings. I did not seed extension state or patch the built files. Readbacks served as independent checks on the UI. No production site, account, personal browser profile or real review data was used. The side-panel tab does not reproduce every aspect of the docked browser sidebar. Firefox, private windows and browser-process restarts were outside this walkthrough.

The tested manifest SHA-256 was `3b95951de9087f66a6b6850b8a06be54c2c6410f9d3da4d04d6d6a08d0258e59`. This identifies the manifest only.

## Follow-up · Normal mode and permission prompts

**Six additional Playwright walkthroughs** used separate disposable Chromium 153.0.8010.12 profiles. Each opened the local Orchard page, Options and the panel document. I used visible controls and keyboard input, checked the stored preferences and inspected the displayed result after reload. This was a focused retest of user controls. There was no full regression-suite rerun or runtime code change.

| Boundary | Result |
|---|---|
| Normal mode | Checked default preferences, monitoring Off, appearance, history, review settings, export preview, study state and reset |
| Hunter consent UI | Opened the prompt with pointer and keyboard, tested Escape, explicit cancellation, close and reload. The mode remained Normal. No permission was granted |
| Hunter execution and website findings | Not tested. No public lab was contacted. The PHP, HTML5 and .NET Vulnweb sites, PortSwigger Academy, Juice Shop, Zero Bank, BadSSL and httpbin have no results in this report |
| Interpretation | The results describe ACULYX behavior in a local test profile. They cannot confirm or dismiss any website lead, header warning or cookie warning |

### What changed in the assessment

The settings problem is broader than the original theme test. Both editors can overwrite newer preferences, and an old editor can undo the monitoring choice made by a full reset. Test this first when reviewing a fix.

| Retest | Observed outcome |
|---|---|
| QA-01 · Panel saved last | Options saved Off and nine days. Saving Light in the older panel restored Per-site and seven days |
| QA-01 · Options saved last | Options had an unsaved change from five to ten days. The panel saved Off. Saving the Options change persisted ten days **and changed monitoring back to Per-site**. Reload confirmed it |
| QA-01 · Full reset | Two profiles showed Off in storage and Per-site in the still-open panel. Reloading the panel first reflected Off. In the other profile, saving Dark before reload restored Per-site and it persisted |
| QA-02 · Retention | Panel inputs 14, blank, −1, 1.5 and 366 persisted as 14, 0, 0, 1 and 365 days respectively. Blank in Options also persisted as zero |
| QA-03 to QA-07 · Study | The stale second window replaced a running study. Deletion still left a revealable result despite an empty export. Lost drafts, the offered-count discrepancy and missing incomplete-finish feedback all recurred |
| QA-08 · Keyboard | Right Arrow again left focus and selection on the first settings category |
| QA-09 · Toolbar | This time the ordinary click reached the confirmation dialog. The earlier obstruction remains intermittent |
| QA-10 · Modal cancellation | Newly reproduced in three dialogs. See [QA-10](#qa-10--escape-closes-the-settings-page-underneath-an-open-dialog) |

### Reset and consent controls that worked

- At 300, 340 and 420 pixels wide, the initial consent prompt showed “No site access requested” with confirmation disabled. Explicit cancellation and the close button returned focus to the opener. Reloading with the prompt open dismissed it. The checked profiles retained zero granted origins.
- In both reset runs, cancelling reset preserved the single fictional group, cancelled study summary and open preview. Clearing ordinary history also left the separate review dataset intact.
- Confirming the full reset removed the saved review dataset, cleared the group list, turned off optional snapshots and closed the other view's preview. Its text length went from 885 characters to zero. Saving an unrelated theme did **not** bring the deleted data back. The monitoring preference was the part that regressed.

## Triage

| ID | Priority | Reproduced behavior | Area |
|---|---|---|---|
| QA-01 | High | A theme save overwrites newer monitoring and retention choices | Settings |
| QA-02 | High | A blank duration silently removes age-based history expiry | Retention |
| QA-03 | High | Starting from a second window replaces an unfinished study | Study continuity |
| QA-04 | High | A deleted group's finished study can still be revealed | Deletion |
| QA-05 | Medium | Saving one task discards another task's draft and loses focus | Editing |
| QA-06 | Medium | The offered count disagrees with the cards presented | Measurement |
| QA-07 | Medium | Incomplete finish gives no lasting explanation | Feedback |
| QA-08 | Low | Settings categories advertise tabs but do not support arrow navigation | Keyboard access |
| QA-09 | Medium | Sticky toolbar can intercept the Delete group button | Layout |
| QA-10 | Medium | Escape hides Settings behind a dialog or opens a second prompt | Dialog handling |

## QA-01 · Unrelated changes can undo monitoring preferences

**Reproduce**

1. With Options and the panel open, select Light in the panel's Appearance section. Leave it unsaved.
2. In Options, set monitoring to Off and save. Set History to nine days and save separately.
3. Confirm the newer values have reached storage. Return to the original panel and save the theme.
4. Read the saved preferences again.

| Checkpoint | Monitoring | History days | Theme |
|---|---|---:|---|
| Fresh profile | Per-site | 7 | System |
| After Options saves | Off | 9 | System |
| After saving the panel's theme | Per-site | 7 | Light |
| Expected final state | Off | 9 | Light |

In a second fresh profile I changed only the panel theme to Dark, saved Off in Options, brought the panel forward and saved the theme. Monitoring again changed from Off to Per-site. Reloading Options confirmed the persisted value.

**Impact.** The user's explicit Off setting was lost. Per-site mode still requires matching access. The test profile had zero granted origins and this test did not show resumed site collection.

**Likely cause.** [Panel settings](../src/sidepanel/settings-full.ts) reads all fields from an older form in `readFormValues`. The save path passes the entire object into [SettingsService](../src/shared/settings.ts). Merging a current object with an old full form can replace fields the user never touched.

**Correction.** Keep the values that were loaded when editing began. Track changes per field, build a patch from touched fields only and apply it against the latest version in one serialized write. If both editors changed the same field, show the conflict with the saved and proposed values. Keep the more restrictive monitoring choice until the user explicitly confirms a change. Refresh untouched fields in every open editor. Use the worker's committed reply for subsequent rendering.

**Acceptance test.** Run both save orders and both theme choices in two windows. Verify the exact persisted values after each save, a page reload and a fresh panel open. Include a same-field conflict and a rejected write. Neither should show an inaccurate success message.

**Additional reset safeguard.** Invalidate old settings drafts at the start of a full reset. Give each open editor a reset generation. Reject a save from an older generation, reload the saved state and tell the user why the draft expired. Apply this in both directions through [Options](../src/options/options.ts), [the panel](../src/sidepanel/settings-full.ts) and [the worker reset path](../src/background/index.ts). Test a clean editor, an editor with unsaved changes and an editor left open during reset. A theme change must never restore an earlier monitoring preference.

**Workaround.** Until corrected, use one settings window at a time. Reload both editors after a reset. Reopen the panel before editing and recheck monitoring after a save.

## QA-02 · Clearing the history duration removes age expiry

**Reproduce.** Save 14 days in the side panel. Erase the value, press Save Changes and reopen History. Repeat in Options. Also try these values individually in the panel.

| Entered | Browser field validity in panel | Saved days |
|---|---|---:|
| 14 | Valid | 14 |
| Empty | Valid because optional | 0 |
| −1 | Invalid | 0 |
| 1.5 | Invalid | 1 |
| 366 | Invalid | 365 |

Options also saved a blank field as zero. After reloading Options the field showed 0 and its hint read “0 = keep forever.” [History pruning](../src/shared/storage.ts) applies age expiry only above zero. The count cap remains in effect. This concerns audit history, separate from the review dataset's 180-day policy.

**Likely cause.** Both [Options](../src/options/options.ts) and [panel settings](../src/sidepanel/settings-full.ts) parse the value as an integer, substitute zero on failure and clamp the result before saving. The field's own validity check is ineffective once the original value is discarded.

**Correction.** Validate the raw input before converting it. Reject blank values, fractions and values outside the allowed range. Preserve the previous setting and focus the invalid field. Offer an explicit “No age limit” choice with a count-cap explanation. Enforce the same rules in both screens and at the settings write boundary. Preserve existing intentional zero values during migration.

**Acceptance test.** For each invalid input, start at 14 days and verify 14 survives in storage and after reload. Verify that 1 and 365 are accepted. Only a deliberate no-age-limit selection should produce zero.

## QA-03 · A second window can replace an in-progress study

**Reproduce.** Open the two review settings views before starting. In Options create Group 01, start the study, begin tasks and save one answer. Bring the panel forward. It still shows Idle and offers Start session. Click it and reload Options.

**Observed.** Options went from Running with 1/4 answered to Prepared with 0/4 answered. No replacement confirmation was presented. Group selection synchronized, making the stale study status particularly confusing.

**Likely cause.** [Review controls](../src/shared/reporting/review-controls.ts) listen for saved dataset changes. Several session transitions are memory-only. In [the study controller](../src/shared/reporting/study-session.ts), starting a new session replaces the active object.

**Correction.** Make the worker reject a second start while a prepared, running or paused study exists. Return the current view with a Resume option. Require explicit cancellation before replacement. Broadcast a session revision on each transition, refresh on focus, and require matching session ID and revision for all mutations, including pause and cancel. Broadcast minimal status only.

**Acceptance test.** With one answer saved, issue Start from a stale second view. Both screens should converge to the same state and count. Repeat while paused and after changing focus. Confirm that stale controls cannot cancel a newer session.

## QA-04 · Group deletion leaves the finished result available

**Reproduce.** Complete all four tasks under Group 01. Leave the condition hidden. Confirm the preview contains one study. Choose Delete group and its study data. Confirm the dialog listing one session.

| Observation | Result |
|---|---|
| Group selector after deletion | Unassigned, zero groups |
| Export preview after deletion | Zero study sessions |
| Study card after deletion | Finished, 4/4 answered |
| Reveal condition after deletion | Still available and displayed the assigned condition |
| Options reload in the same browser | Finished summary still visible |
| Export after reveal | Still zero sessions |

This is a discrepancy between the live study and the stored export. It does **not** prove that a deleted session remained on disk or survived a browser restart.

**Related running-session case.** I deleted a group while its study was at 1/4 answered. The dialog reported zero sessions. After deletion the selector read Unassigned, yet the study was still running at 1/4. Cancelling then produced one cancelled session summary in the export without a project-group flag. The confirmation counted saved sessions but left out the in-progress work.

**Likely cause.** The `delete_group` branch in [disposition handling](../src/shared/reporting/disposition.ts) removes saved rows and groups. The separate controller still owns a current session. The reveal path asks that controller for a result before checking whether a saved session still exists.

**Correction.** Include active work in the impact preview. Recheck the same group and revision on confirmation. Invalidate only that group's live session and its outstanding controls, delete its linked data, close previews and publish the updated state. Require an existing, finished record for reveal. If persistence fails, show an error and refresh from the actual stored state.

**Acceptance test.** Check deletion before and after reveal, while running and while paused. Verify both windows, exports, reload and browser restart. Unrelated groups must survive. A cancelled confirmation must leave the original state intact.

## QA-05 · Saving one response discards another draft

**Reproduce.** In a running study select a radio choice on each of the first two task cards. Click Save task on the first card. Before saving, two radio buttons were selected. Afterwards the counter correctly showed 1/4 answered, but there were zero selected radio buttons. The second card lost its unsaved choice. Focus moved to the page body. This occurred in two fresh profiles.

**Likely cause.** [The form renderer](../src/shared/reporting/review-controls.ts) clears the tasks container on every render and keeps each selection in a local variable within the rebuilt card.

**Correction.** Keep pending choices in an in-memory map keyed by session and task. Update the affected card in place. Retain other drafts on save, validation errors and retries. Restore focus to the saved card's status or next pending task. Clear drafts on cancellation, group deletion, consent withdrawal and session replacement.

**Acceptance test.** Select two different answers, save one and verify the second remains checked but unsaved. Press Tab and confirm focus continues in the task list. Repeat with a rejected save.

## QA-06 · Offered count disagrees with available tasks

**Observed.** Begin tasks rendered four actionable cards, yet the counter showed “1 offered · 0/4 answered · 0 skipped.” Answering the first card kept the offered count at one. Answering the second card first in a different run produced two offered with only one answered.

**Cause and correction.** [Study session state](../src/shared/reporting/study-session.ts) counts the first task at begin and adds others when touched. Decide what “offered” means. If it means available to answer, count all four cards on presentation. If it means viewed, count distinct visible cards and label the metric “Viewed.” Keep answered and skipped counts separate.

**Acceptance test.** In a four-card screen, answering task four first and answering task one first must yield the same available count. Review the same card twice and confirm the count does not grow.

## QA-07 · Rejected completion has no lasting explanation

**Observed.** Confirm finish at 0/4 and 1/4 correctly kept the study running. The notice was empty after the UI settled. In contrast, Save task without choosing an option displayed a clear prompt. After cancellation, the interface returned to Idle and displayed a generic retention notice. A cancelled session summary was still present in the preview.

**Likely cause.** [Review controls](../src/shared/reporting/review-controls.ts) assigns an error or cancellation notice directly to the DOM. The subsequent render derives notice text from the current session view, overwriting transient feedback.

**Correction.** Keep a separate status message in the view state until the next relevant action. Say how many tasks remain, direct focus to the first unanswered card and explain that cancellation keeps a summary. Distinguish cancellation from deletion in the confirmation text.

**Acceptance test.** With one answer saved, the message should say three tasks remain after the next refresh. Announce it once to assistive technology. After Cancel session, state exactly which data remains and where to remove it.

## QA-08 · Keyboard behavior does not match the settings tab roles

**Observed.** All ten categories responded to clicks. With keyboard focus on Overview & Mode, Right Arrow left both focus and selection there. All ten tab controls remained in the normal Tab sequence. This was reproduced twice.

**Correction.** The current [settings navigator](../src/sidepanel/settings-full.ts) scrolls to sections. If these are section links, use navigation semantics and indicate the current section. If the [tab roles](../src/sidepanel/sidepanel.html) remain, implement a single keyboard entry point, arrow navigation, Home and End, a visible focus indicator and matching panel associations.

**Acceptance test.** Traverse the settings categories with only the keyboard at widths of 300 and 340 pixels. Verify focus stays visible, the selected category matches the content, and Escape returns focus to the opener.

## QA-09 · Toolbar can obscure a group action

**Reproduce.** In Options at 1200 × 830 pixels, create a group, begin a study, save a response in the second card and go back to Delete group and its study data. The ordinary Playwright click timed out in two fresh runs. No forced click was used.

**Evidence.** The button's vertical bounds were 10–29 pixels. The sticky toolbar ended at 52 pixels and was the hit target at the button's center. An initial check after a wheel gesture still showed the obstruction. A later normal click reached the confirmation dialog. This was intermittent, and the control remained recoverable.

**Correction.** In [Options styling](../src/options/options.css), reserve space equal to the sticky header height in the actual scroll container. Set the corresponding scroll margin on controls and prevent task rerenders from moving the active control underneath the header.

**Acceptance test.** Repeat after a form refresh and at different zoom levels. Once the control is scrolled into view, the center hit target must be the button or a descendant. Verify activation with both a pointer and keyboard.

## QA-10 · Escape closes the settings page underneath an open dialog

**Reproduce.** Open panel settings in a fresh profile. Open the mode-change confirmation without approving any permission. Press Escape once, then a second time. Repeat with the local review preview and the Delete reviews confirmation. Finally, select an unsaved theme before opening the mode-change confirmation and press Escape.

| Starting point | First Escape | Second Escape |
|---|---|---|
| Mode-change confirmation | Settings became hidden. The confirmation and its close button retained focus | Dialog closed. Focus moved to the document body |
| Local review preview | Settings became hidden. The preview remained open with 632 characters of synthetic JSON | Preview closed, text cleared and focus moved to the body |
| Delete reviews confirmation | Settings became hidden. The deletion prompt stayed open | Prompt closed. Focus moved to the body |
| Unsaved theme plus mode-change confirmation | An unsaved-changes prompt appeared while the first dialog was still open | Not exercised |

The clean mode-change case reproduced after both pointer and keyboard entry. Using the explicit cancel or close button correctly left Settings open and returned focus to the mode switch. The Escape problem affects navigation and preview dismissal. No permission was granted and the operating mode stayed Normal.

**Likely cause.** The document-level key handler in [sidepanel.ts](../src/sidepanel/sidepanel.ts) around lines 4658–4667 checks two dialogs individually. When Settings is visible, the handler prevents the default Escape behavior and requests that Settings close. Other modal dialogs still need their own cancellation event. With unsaved changes, [closeIfCleanOrPrompt](../src/sidepanel/settings-full.ts) then opens another prompt.

**Correction.** Give the topmost dialog ownership of Escape. Leave native dialog cancellation in place when a modal is open. Route close, cancel and Escape through the same cleanup logic. Keep the underlying settings screen and edits intact. Restore focus to the trigger. Run the Settings-level close action only when no modal or glossary is active.

**Acceptance test.** Extend [the cross-window Playwright test](../tests/e2e/sidepanel-settings-mode.spec.ts) with clean and dirty settings. After one Escape, assert that there are no open dialogs, Settings is visible, preview text is empty, the initiating control has focus and no preferences changed. Only a second Escape should leave Settings or prompt about unsaved changes. Check that only one prompt can be open at a time.

## Main positives

1. **Review consent is granular.** Both switches started off. Enabling labels left optional snapshots off. Cancelling snapshot opt-out retained the setting and its open preview. Confirming it from Options closed the other window's preview and cleared its text.
2. **The normal study completion path worked.** Partial completion was rejected. Replacing a skip with an answer produced 4/4 answered and zero skipped. Before explicit reveal the normal preview omitted the assigned condition. The deletion exception is described in QA-04.
3. **Core panel controls handled narrow layouts well.** At widths of 300, 340 and 420 pixels I measured no page-level horizontal overflow. At 340 pixels, 120% zoom survived reload and Ctrl+0 restored 100%. Escape closed the glossary first, restored its trigger and then closed Settings on the next press.

## Verification notes

- In the initial per-site configuration with zero granted origins and after explicitly selecting Off, the loopback site's unique marker was absent from the local and session storage snapshots I checked. This narrow check cannot establish that no processing or traffic occurred.
- The completed walkthroughs produced no uncaught page errors through Playwright's page-error listener. The state and data-loss problems above occurred during ordinary button interactions.
- I repeated the settings and study checks in fresh temporary profiles. The walkthroughs were exploratory scripts, not an automated pass count. I corrected navigation assumptions when Discard closed the panel and when a pending Options change blocked switching sections. Those were not counted as defects.
- Relevant places to add regression coverage are [cross-window settings tests](../tests/e2e/sidepanel-settings-mode.spec.ts), [review lifecycle tests](../tests/reporting/v5i-feature-lifecycle.test.ts) and [settings tests](../tests/shared/settings.test.ts). Test the built extension with both editors open. A unit test of one form alone would miss QA-01 and QA-03.

## Original recommended repair order

1. Address QA-01 and QA-02 together. Verify actual stored settings and labels on both screens after reload.
2. Address QA-03 and QA-04 together. Make a single controller responsible for current study identity, cancellation, deletion and updates to other windows.
3. Preserve drafts, focus and status messages. Give the topmost dialog sole ownership of Escape. Resolve the counter definition before relying on study totals.
4. Repeat the visual and keyboard checks in the native sidebar. Keep the page-level findings review separate from this report.
