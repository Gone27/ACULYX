# ACULYX browser regression inventory

Playwright registers **82 cases across 28 files**. Cases 57–82 cover **13 workflows in both Normal and Hunter modes**. Earlier cases have different scopes. Each link opens the test definition, so paired cases often share a line.

## Findings addressed

| Area | Observed behavior | Regression requirement |
| --- | --- | --- |
| Site deletion | An origin with uppercase letters, default port or trailing slash could show success while its history remained. | Use the canonical HTTP or HTTPS origin. Keep other sites, schemes and non-default ports intact. Reject paths, credentials, queries and fragments without echoing them. |
| Cookie preferences | The editors accepted pasted cookie assignments. | Block the save, focus the invalid field and keep values out of storage. Preserve deduplication and the ignore-list preference. |
| Reset | Both editors treated a returned failure as success. | Require a positive reset response before reporting success. |
| Popup | Locked tabs could expose paths, suggest that scanning was underway or request fresh data on tab selection. | For a restricted URL hide the location. For a locked web tab show at most its origin. Keep protected actions idle. |
| Review download | Dismissing a preview could lose keyboard focus. | Erase the preview and return focus to the enabled trigger. |
| Report lifetime | An open HAR preview survived closing the watched background tab. | Discard the report, clear its text and disable save on navigation or closure. |
| DevTools | Opening the panel without a DevTools host threw an exception and could display a misleading listening state. | Show a paused state and keep body reads at zero while permission is missing. |
| Secondary tabs | Arrow keys skipped Activity and Surface choices. | Move focus and selection together, wrap at the ends and preserve the selected tab on return. |
| Command palette | Search had no accessible selected option or empty state. Choosing a destination could leave a settings edit behind. | Announce the selection or no matches, clear the search on dismissal and respect Stay, Discard and Save before leaving. |
| Severity | Both editors accepted an empty filter that reverted after reload. | Keep the previous saved selection, show an error and focus the first checkbox. Check changes in both directions between editors. |
| History prompt | An open confirmation showed the previous site after navigation. | Cancel it, remove the site text and send no deletion. Ignore delayed history after tab closure and surface failed clears. |
| Popup after Stop | Old coverage and leads remained in the popup. A delayed update could restore the capturing state. | Clear cached site details, disconnect the subscription and ignore outstanding results when access ends. |

## Reading the results

- The main suite uses disposable browser profiles and local fixtures. The first seven cases validate server inputs. Those checks alone do not establish detector performance.
- The popup tests supply simulated tab descriptors. The reset failure tests supply a negative worker response. The DevTools test exercises the built panel with its host missing and with a simulated denied network event. These checks do not require loading an external target.
- The HAR case uses a temporary extension copy with loopback permission and verifies downloaded bytes. The review tests seed a disposable uncertain example and exercise the actual review UI. No test results were added to the human training dataset.
- Cases 57–80 use disposable Chromium profiles. History uses real loopback tab navigation and simulated summary and deletion responses. Popup tests use a synthetic tab, browser permission events, and worker replies. The settings tests exercise extension storage and the actual editors. Neither mode performs a live site assessment in these cases.
- Cases 81–82 exercise a real loopback tab, extension storage and Chromium permission checks in unmodified builds. Both modes failed when an open popup stayed paused after switching from Off to Per-site. The popup now rechecks grants on policy changes and stays locked when access is missing.
- Firefox has a dedicated installation and fixture smoke test. Most UI journeys run in Chromium. Browser coverage does not establish parity for Brave, every browser version, a native screen reader, or all third-party integrations.
- This inventory covers the automated suite. It does not cover live targets, real credentials or external provider actions. It is separate from the deferred human usability trial and ML accuracy evaluation.

## Native checks in Normal and Hunter modes

| Surface | Result and limits |
| --- | --- |
| Chromium 153 native side panel | With the test browser in front, NVDA 2026.3.3 announced Activity once after ArrowLeft and Overview once after Home. Both had the selected state. Opening history settings announced Close settings. Escape returned to Manage history. Runs without foreground speech were inconclusive and repeated. |
| Chromium popup document | NVDA announced Leads and Hygiene once per arrow movement. Enter and Space activated the focused tab. On initial page load, NVDA generated two Hygiene announcements. Delaying initial focus did not remove the duplication. This is a document test, separate from the Firefox toolbar popup. |
| Site permission | The [local host check](../scripts/check-host-consent.mjs) requested access for the loopback host in two fresh Chromium profiles. Neither acquired a grant during the observation interval. The popup remained locked. Visual prompt contents, actual Deny and Allow decisions and live revocation through browser settings still require a tester. |

Speech checks used a portable NVDA profile and counted expected phrases for uniquely titled test windows only. Counts measure generated speech. Listening, comprehension, Firefox toolbar speech and the deferred five-person trial remain separate. The native panel run used the built extension with monitoring off. No changes to the shipping manifests were required.

To finish interactive host checks, build both packages and run `node scripts/check-host-consent.mjs`. Keep its test window in front. In each disposable profile, deny the first request, then allow the second only for 127.0.0.1. Remove that host in Chromium's extension settings while keeping the test tab open. The runner verifies each state, isolation from localhost and popup cleanup. Use `--observe` to leave both requests untouched. Grant scope is the scheme and host across all ports.

## Performance follow-up

The separate W1–W8 test completed in 5.5 minutes with the standard sampling settings (three matched runs, five warmups and 25 measured warm samples where applicable). The test checks its assertions separately from the performance warnings. W4, W5 and W8 each have only one observation per applicable build. W6 uses synthetic rows and W7 measures inference cost. These measurements do not establish model accuracy or real-world performance.

The full run overlapped other tests. The 5,000-element W2 page triggered a warning for tasks longer than 50 ms on 49 of 75 loads with the extension and 45 of 75 control loads. A separate Chromium run repeated only W2 with no concurrent suite. It used the same seeded loopback page, three pairs in alternating order, five warmups and 25 measured loads per profile. The extension profiles had no granted origins or registered content scripts. The isolated run timed navigation to DOMContentLoaded and waited two animation frames before collecting page long tasks.

| Isolated W2 | Loads with a task over 50 ms | Median to DOMContentLoaded | 95th percentile |
| --- | ---: | ---: | ---: |
| No extension | 32/75 | 43.6 ms | 79.6 ms |
| ACULYX installed | 32/75 | 56.9 ms | 83.5 ms |

### Isolated trace comparison

The earlier **13.3 ms** median difference did not reproduce. Six fresh Chromium pairs alternated which build ran first. Each profile used the seeded W2 page, five warmups and 18 timed navigations. The diagnostic collected page navigation timing and Playwright wall time independently. It waited two animation frames per load to collect long tasks. No origins were granted and no content scripts were registered.

| 108 measured loads per group | No extension | ACULYX installed |
| --- | ---: | ---: |
| Playwright median to DOMContentLoaded | 31.24 ms | 32.00 ms |
| Playwright p95 | 36.30 ms | 37.17 ms |
| Browser median to DOMContentLoaded | 27.30 ms | 28.30 ms |
| Browser median to first byte | 1.85 ms | 2.30 ms |
| Loads with a task above 50 ms | 0 | 0 |

For the first two pairs, five additional loads per profile were traced outside the timing sample with Chromium DevTools timeline, V8, loading and user timing categories. Layout accounted for 233.5 ms across ten control loads and 229.4 ms across ten extension loads. No timed events with an extension script URL appeared in those traces. These results show a small timing difference under these conditions. They cannot exclude background worker overhead or establish the cause of the earlier gap. The 50 ms warning remains enabled. No runtime optimization was applied based on these timings.

## Reproduce

Run from the project root with dependencies and Playwright browsers installed.

```powershell
npm run build:all
npx --no-install playwright test --list --reporter=list
npx --no-install playwright test --reporter=line
npm test -- --reporter=dot --maxWorkers=1
python tests/ml/test_review_dataset.py -v
npm run test:artifacts
npx --no-install playwright test --config tests/perf/playwright.perf.config.ts
```

## Case index

### Extension startup and response fixtures

1. [Local server returns the expected header set](../tests/e2e/basic.spec.ts#L42)
2. [Header-free response fixture](../tests/e2e/basic.spec.ts#L70)
3. [Header text remains inert](../tests/e2e/basic.spec.ts#L96)
4. [CSP fixture with inline script policy](../tests/e2e/basic.spec.ts#L129)
5. [Versioned response header fixture](../tests/e2e/basic.spec.ts#L153)
6. [Short HSTS lifetime fixture](../tests/e2e/basic.spec.ts#L176)
7. [Cookie response without no-store](../tests/e2e/basic.spec.ts#L199)
8. [Installed extension loads and keeps the cookie marker out of session storage](../tests/e2e/basic.spec.ts#L257)
9. [Popup tabs support keyboard switching without horizontal overflow](../tests/e2e/basic.spec.ts#L472)

### Permissions, private storage and cookies

10. [Revocation and monitoring shutdown while permission checks are pending](../tests/e2e/browser-lifecycle-matrix.spec.ts#L237)
11. [Permission changes and storage failures in a disposable installation](../tests/e2e/browser-lifecycle-matrix.spec.ts#L291)
12. [Worker restart, sibling-site isolation, and private-record cleanup](../tests/e2e/browser-lifecycle-matrix.spec.ts#L428)
13. [Cookie setter attribution versus later cookie-jar observations](../tests/e2e/cookie-provenance.spec.ts#L40)
14. [Settings toggle reaches background and invalidates stale entries](../tests/e2e/credential-settings.spec.ts#L53)
15. [Discard and unsaved navigation guard for a single checkbox](../tests/e2e/credential-settings.spec.ts#L202)

### Popup and dashboard

16. [Popup when monitoring is off](../tests/e2e/dashboard-regression.spec.ts#L16)
17. [Popup for a restricted local file](../tests/e2e/dashboard-regression.spec.ts#L16)
18. [Popup when broad access is missing and the user selects per-site mode](../tests/e2e/dashboard-regression.spec.ts#L16)
19. [Popup before permission for an individual site](../tests/e2e/dashboard-regression.spec.ts#L16)
20. [Narrow dashboard, refresh failures, and mode controls](../tests/e2e/dashboard.spec.ts#L6)
21. [Private dashboard and shortcut failures](../tests/e2e/dashboard.spec.ts#L165)

### DevTools, page lifecycle and evidence

22. [DevTools host missing or denied, Clear and navigation reset](../tests/e2e/devtools-privacy.spec.ts#L4)
23. [Pending collector approval invalidated by reset](../tests/e2e/dom-collector.spec.ts#L45)
24. [Standalone collector loads on a local document](../tests/e2e/dom-collector.spec.ts#L83)
25. [Evidence disclosure, report previews, clipboard, CSV download and triage cancellation](../tests/e2e/evidence-details.spec.ts#L39)
26. [Firefox add-on installation and local response fixtures](../tests/e2e/firefox.spec.ts#L102)

### Media, preferences, navigation and privacy

27. [Media inventory visibility, token redaction and zero extra requests](../tests/e2e/media-exposure.spec.ts#L27)
28. [Local page through background to media panel without leaking test markers](../tests/e2e/media-exposure.spec.ts#L295)
29. [Save, discard, and reload the media and experimental ML preferences](../tests/e2e/media-exposure.spec.ts#L457)
30. [Prior site records disappear after a tab changes origin](../tests/e2e/navigation-reset.spec.ts#L50)
31. [Scope profile save, reload, and refresh of an existing tab](../tests/e2e/options-scope.spec.ts#L37)
32. [Browser handling of the local Origin fixture](../tests/e2e/origin-header.spec.ts#L20)
33. [Existing local cross-origin response cases](../tests/e2e/origin-header.spec.ts#L68)
34. [Privacy notices and per-site session approvals](../tests/e2e/privacy-notices.spec.ts#L7)

### Reports and local reviews

35. [HAR eligibility, keyboard dismissal, file parity, re-import limits, navigation and closure](../tests/e2e/report-privacy-flow.spec.ts#L8)
36. [Review export bytes, fresh aliases, coarsened dates and keyboard focus](../tests/e2e/review-privacy-flow.spec.ts#L53)
37. [Snapshot consent, cancellation, removal and re-enabling without restoring vectors](../tests/e2e/review-privacy-flow.spec.ts#L90)

### Options and side panel data management

38. [Options deletes exactly one canonical site and rejects private URLs](../tests/e2e/settings-data-controls.spec.ts#L38)
39. [Options displays a failed background reset](../tests/e2e/settings-data-controls.spec.ts#L66)
40. [Options blocks pasted cookie values and normalizes names](../tests/e2e/settings-data-controls.spec.ts#L89)
41. [Side panel deletes exactly one canonical site and rejects private URLs](../tests/e2e/settings-data-controls.spec.ts#L38)
42. [Side panel displays a failed background reset](../tests/e2e/settings-data-controls.spec.ts#L66)
43. [Side panel blocks pasted cookie values and normalizes names](../tests/e2e/settings-data-controls.spec.ts#L89)
44. [Appearance preview, discard, save and reload](../tests/e2e/settings-data-controls.spec.ts#L117)
45. [History cancellation and removal across old and current keys](../tests/e2e/settings-data-controls.spec.ts#L143)

### Side panel behavior and accessibility

46. [Capture control states and wordmark visibility](../tests/e2e/sidepanel-capture-motion.spec.ts#L82)
47. [Motion limits and reduced motion](../tests/e2e/sidepanel-capture-motion.spec.ts#L328)
48. [Review opt-ins stay synchronized across editors](../tests/e2e/sidepanel-settings-mode.spec.ts#L11)
49. [In-panel glossary, keyboard use and confirmation before mode changes](../tests/e2e/sidepanel-settings-mode.spec.ts#L82)
50. [Concurrent partial saves and stale drafts after reset](../tests/e2e/sidepanel-settings-mode.spec.ts#L320)
51. [Conflicting retention edits need fresh acknowledgement](../tests/e2e/sidepanel-settings-mode.spec.ts#L422)
52. [Strict validation of retention days](../tests/e2e/sidepanel-settings-mode.spec.ts#L477)
53. [Study state, focus, navigation and modal dismissal](../tests/e2e/sidepanel-settings-mode.spec.ts#L529)
54. [Visual contrast, fonts, scrolling and settings layout](../tests/e2e/sidepanel-ui.spec.ts#L50)
55. [Unknown rule stays uncertain](../tests/e2e/sidepanel-verdict.spec.ts#L37)
56. [Pinch zoom preserves layout](../tests/e2e/sidepanel-zoom.spec.ts#L39)

### Paired cases in Normal and Hunter modes

57. [Normal · History rejects a failed clear and ignores a late reply after tab closure](../tests/e2e/mode-history.spec.ts#L76)
58. [Normal · Navigation cancels an open history deletion prompt](../tests/e2e/mode-history.spec.ts#L107)
59. [Normal · Keyboard focus and selection in Activity tabs](../tests/e2e/mode-keyboard.spec.ts#L28)
60. [Normal · Keyboard focus and selection in Surface tabs](../tests/e2e/mode-keyboard.spec.ts#L28)
61. [Normal · Severity changes sync between editors and discard restores the last save](../tests/e2e/mode-preferences.spec.ts#L57)
62. [Normal · Options rejects an empty severity filter](../tests/e2e/mode-preferences.spec.ts#L84)
63. [Normal · Side panel rejects an empty severity filter](../tests/e2e/mode-preferences.spec.ts#L84)
64. [Normal · Command search, selection announcement, arrow wrapping and activation](../tests/e2e/mode-safety.spec.ts#L37)
65. [Normal · Stay, discard or save when leaving Settings via the command palette](../tests/e2e/mode-safety.spec.ts#L69)
66. [Normal · Popup clears cached content and rejects late events after Stop](../tests/e2e/mode-safety.spec.ts#L154)
67. [Normal · Popup clears the view on browser permission removal](../tests/e2e/mode-safety.spec.ts#L161)
68. [Normal · Popup ignores a pending read after Settings turns monitoring off](../tests/e2e/mode-safety.spec.ts#L168)
69. [Hunter · History rejects a failed clear and ignores a late reply after tab closure](../tests/e2e/mode-history.spec.ts#L76)
70. [Hunter · Navigation cancels an open history deletion prompt](../tests/e2e/mode-history.spec.ts#L107)
71. [Hunter · Keyboard focus and selection in Activity tabs](../tests/e2e/mode-keyboard.spec.ts#L28)
72. [Hunter · Keyboard focus and selection in Surface tabs](../tests/e2e/mode-keyboard.spec.ts#L28)
73. [Hunter · Severity changes sync between editors and discard restores the last save](../tests/e2e/mode-preferences.spec.ts#L57)
74. [Hunter · Options rejects an empty severity filter](../tests/e2e/mode-preferences.spec.ts#L84)
75. [Hunter · Side panel rejects an empty severity filter](../tests/e2e/mode-preferences.spec.ts#L84)
76. [Hunter · Command search, selection announcement, arrow wrapping and activation](../tests/e2e/mode-safety.spec.ts#L37)
77. [Hunter · Stay, discard or save when leaving Settings via the command palette](../tests/e2e/mode-safety.spec.ts#L69)
78. [Hunter · Popup clears cached content and rejects late events after Stop](../tests/e2e/mode-safety.spec.ts#L154)
79. [Hunter · Popup clears the view on browser permission removal](../tests/e2e/mode-safety.spec.ts#L161)
80. [Hunter · Popup ignores a pending read after Settings turns monitoring off](../tests/e2e/mode-safety.spec.ts#L168)
81. [Normal · Switching monitoring policy rechecks actual browser permissions](../tests/e2e/mode-permission.spec.ts#L8)
82. [Hunter · Switching monitoring policy rechecks actual browser permissions](../tests/e2e/mode-permission.spec.ts#L8)
