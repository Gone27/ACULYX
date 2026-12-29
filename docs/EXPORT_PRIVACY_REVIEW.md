# ACULYX export privacy review

**22 December 2026 · Windows · 2.0.6**

This review covers the browser extension and the shipped CLI. It follows download links, clipboard writes, the terminal output streams and the shared formatters used to prepare reports. Tests used synthetic records and disposable profiles. No test required sending a file to another service.

**Before sharing**, inspect hostnames, ordinary paths, cookie names, text, timestamps and the filename. Removing known secrets does not make a report anonymous. Use the three-field support file for troubleshooting. A minimized case can still describe a particular system.

## Before you share

1. Start with **Preview report** on one item. Each new preview opens in minimized Markdown. Use minimized JSON if the recipient needs structured data. Switch to detailed Markdown only if the extra evidence is necessary.
2. Read the actual preview, including any embedded paths, names, project labels and dates. Bulk files, media counts and other text outputs require a second action. Cancel and regenerate if the selected site or results have changed.
3. Check who will receive the file. Review the filename and remove any identifying text from a local copy. A saved file or clipboard entry can outlive the extension. For a support request, share only the diagnostic codes and browser version.
4. CLI output goes directly to the terminal. Inspect it locally before redirecting to shared storage or attaching it to an issue. Terminal history and CI logs may retain output.

## What each output retains

| Output | Protection and evidence | Remaining personal or project information |
|---|---|---|
| Support JSON | The dashboard test checks the downloaded bytes for exactly version, refresh and session. Private transitions clear the preview and block saving. | State codes reveal which operation failed. |
| Review JSON, Options and panel | Both use the same preview and download handler. It checks the extension's private context before preview and download. A storage change clears an open preview. Versions 2 and 3 round review times to UTC days. Generated aliases replace project and session identifiers. | Day, rating, family and counts may identify a small project. Opted-in version 3 rows can contain numeric features and queue context. |
| Shared hygiene JSON, Markdown and SARIF | The report projection excludes extra object properties, cookie values and both normalized and raw header collections. It cleans setter URLs and nested API locations. The marker test checks all three outputs and input immutability. | Host, path, cookie metadata, timestamps and report text remain. |
| Full report JSON, Markdown, SARIF and copies | The shared lead projection normalizes known fields and processes text and locations. Tests cover canaries, excluded evidence and media identifiers. Copy and save check current item membership. | These formats may contain site and session identifiers, excerpts, names, dates and descriptive evidence. A minimized case embedded in SARIF does not minimize the whole file. |
| Credential result in detailed reports and session storage | Only an exact family label for the stated provider survives. Unsupported labels become `unknown` with fixed explanatory text. The sanitizer runs on insertion, restoration, session writes and report formatting. JSON and SARIF carry the projected object. Detailed Markdown uses the projected status, details and check time. | Supported provider, family, status, time, redacted details and optional live-mode flag can identify a product or activity. Recognition of the family does not establish that all prose is safe. |
| Minimized case JSON, Markdown and CSV | The case excludes direct source URLs, raw excerpts, timestamps, item and chain identifiers. It replaces explicit URLs, the origin hostname, common email addresses and DNS-like words in case prose. CSV quotes fields and guards formula prefixes including preceding whitespace. | A deterministic component alias can link repeated exports. Free text can name a person or service. Unusual or obfuscated names, numeric addresses and ordinary paths can remain. A dotted filename can also be masked. |
| Media coverage JSON | Emits counts for predefined categories, limits and a boolean for incomplete coverage. A malformed truthy object or string cannot occupy the boolean field. | Aggregate sizes and categories can still distinguish projects. |
| Navigation HAR | The preview and save path check the same current ordinary tab. Requests have synthetic locations and empty cookie, body and request-header data. Only selected response values survive. | Methods, status, start times, content classes and hop order remain. |
| Path and parameter files, collection JSON | Location checks exclude private path patterns, token-shaped segments and encoded delimiters. Regression tests reject values placed in name fields. | Ordinary paths and parameter names remain. Collection JSON also retains the observed origin. |
| Other clipboard commands and downloadable HTML | Reviewed as outbound text only. Copy and download handlers reject private or stale item context. The local command path checks the complete address. Existing formatter tests use synthetic values. No generated command or HTML was executed. | Output can identify the destination. A copied command or saved HTML file may perform network activity if someone later runs it. |
| Shared report draft JSON and Markdown | Explicitly selects report fields. Local draft IDs and unknown nested metadata are omitted. Restricts identifiers, numbers, severity and review state. | Analyst-authored text, relevant dates, case details and references remain. |
| CLI JSON, Markdown, SARIF and diff | Newly generated findings use the shared projection. Imported comparison rows are projected before output. The baseline date is normalized. Error messages exclude untrusted snippets, arguments and local paths. | The target and report text remain. Terminal history, redirected files and shell logging are outside the application. |
| CLI audit bundle | The header map retains only fixed values for two policy headers and redaction markers for recognized private headers. Arbitrary header names and values are omitted. The checksum test checks integrity after minimization. | Report fields and supported policy values remain. A checksum provides no confidentiality. |

## Field review for the current release

| Boundary | Fields requiring particular attention |
|---|---|
| Browser hygiene reports | Check page and hop URLs, request identifiers, time and status, navigation and coverage metadata, cookie names, domains, paths and setter locations. Findings include text, references, locations and limitations. SARIF can repeat them in rule descriptions, messages, properties and locations. |
| Detailed items | Review IDs, rule and family, site, URL, timestamp, tags, chains, title, evidence preview, names, context, excerpt, explanation, limitations, verdict, remediation, media metadata and credential results. SARIF properties and nested cases can preserve context even when the top-level message is brief. |
| Minimized formats | Review title, alias, observed fact, uncertainty, suggested checks, control, policy rationale and benign explanations. CSV selects a subset and retains a component alias. The alias is deterministic. |
| Project and support files | Check day, grouping and session aliases, review labels, features and ratings. Support JSON is restricted to version, refresh and session. The private cleanup warning has no field in this file. |
| Navigation, paths, collections and commands | Inspect methods, origins, ordinary path segments, names, status, content class, timestamps, and literal destinations. Review the full text before copying or saving. Opening or executing an output is a separate decision. |
| CLI reports and comparisons | Inspect the target, time, scores, breakdown, findings, evidence, references, provenance, locations, fixes, coverage, trust vectors and import flags. Diffs compare first, then project both sides. Bundles retain selected header values and integrity metadata. CLI SARIF includes location fingerprints and finding properties. |
| Clipboard and download lifecycle | The single-case copy and save actions use the current preview. Bulk and other text previews require confirmation and invalidate on page changes. The local review and navigation dialogs retain their own checks. CLI output has no browser preview. |

When adding an output, identify its exact serializer, preview and final sink. Add a test for undeclared properties, a synthetic personal identifier, stale context and any permitted identifying fields before updating this matrix.

## Regression evidence

- [Credential result tests](../tests/leads/credential-export-ui.test.ts) exercise mismatched providers, identity strings, restored rows, later mutations and report projections. [Browser preview tests](../tests/e2e/evidence-details.spec.ts) check a stub clipboard, cancellation and saved bytes for the reviewed output.

- [Dashboard](../tests/e2e/dashboard.spec.ts) checks the support file and attempts multiple downloads after switching to a private tab.
- [Shared reports](../tests/integration/canary-leak.test.ts), [draft and CLI privacy](../tests/reporting/handoff-privacy.test.ts) and [CLI](../tests/cli.test.ts) cover known token patterns, ordinary field markers, unexpected keys, checksums and error output.
- [Case export](../tests/leads/sanitized-case-export.test.ts), [CSV and HAR](../tests/leads/v5f-review-export.test.ts), [report fields](../tests/leads/canary-leak.test.ts) and [media preview](../tests/e2e/media-exposure.spec.ts) cover minimized and detailed formats.
- [Local reviews](../tests/reporting/disposition.test.ts) and [opt-in data](../tests/reporting/v5i-feature-lifecycle.test.ts) check the two schema versions.

## Limits

The inventory is complete for the reviewed application sources. Tests cover representative fields and selected browser interactions. They cannot classify every possible name, private identifier or sentence in user-authored text. The review excludes developer-only build and training scripts, files saved by another application, browser sync, operating-system clipboard history and downstream processing. The extension cannot revoke a completed download or clipboard copy. Revisit this inventory whenever a new serializer or output handler is added.
