# Privacy Policy for ACULYX: Header & Cookie Security Checker

**Effective Date:** September 25, 2026
**Last Updated:** December 22, 2026
**Author & Maintainer:** Dhyan Patel

## 1. Overview & Core Philosophy
ACULYX was engineered from the ground up on a strict **zero-telemetry, zero-exfiltration** privacy architecture. We believe security auditing tools should never compromise the privacy of the person using them.

Header, cookie, and page-signal analysis runs locally. Data leaves your device only through three explicit, user-directed request paths:
1. When you explicitly enable and confirm the optional credential liveness check to verify an in-scope credential directly with its issuing vendor (Section 5.1).
2. When you explicitly switch ACULYX to **Hunter** mode and confirm an in-scope active probe (Section 5.2).
3. When you run the developer CLI with the `--url` flag to inspect a target server from your terminal (Section 5.3).

---

## 2. Information We Do NOT Collect
- **Zero Remote Telemetry:** ACULYX does not have external tracking servers, analytics endpoints, or cloud backends. Extension pages permit `http:`/`https:` connections only for the optional confirmed credential liveness check (Section 5.1) and explicitly confirmed, scope-gated active Hunter probes when Hunter mode is enabled (Section 5.2). Content scripts make zero network requests and communicate solely through local extension runtime messaging.
- **Never Retains or Exfiltrates Cookie Values:** ACULYX inspects cookie metadata attributes (such as `Secure`, `HttpOnly`, `SameSite`, and prefix naming) for compliance. Cookie objects returned by browser APIs are accessed for metadata only (never `cookie.value`). Raw in-flight headers are automatically sanitized and query strings and fragments are stripped prior to storage.
- **No Personal Identifiers:** We do not collect names, email addresses, IP addresses, search queries, or browsing history.
- **Private windows.** ACULYX treats private tabs separately from ordinary history. Closing a tab starts cleanup of its temporary state. When the last private tab closes, the extension also requests cleanup of shared private records. The extension retries on background startup and during scheduled maintenance when no private tabs are open. It can store a single temporary boolean warning in session storage if a cleanup check fails. It excludes this flag from the diagnostic file. A storage outage can prevent removal or the warning itself. The extension cannot guarantee immediate erasure.

---

## 3. Data Handled Locally on Your Device
When you choose to monitor an origin, ACULYX temporarily processes network headers and cookie attributes locally:
- **HTTP Response Headers:** Evaluated against security standards (HSTS, CSP, X-Content-Type-Options, CORS, etc.) for top-level navigations and in-page API (`xmlhttprequest`/`fetch`) calls on permitted origins.
- **API Endpoint Capture:** In-page API requests (`xmlhttprequest` and `fetch`) to first-party and permitted third-party endpoints are captured to evaluate CORS, MIME-sniffing, and security transport configurations. API endpoint states are strictly bounded (LRU capped at 50 per tab) in session storage. Query strings, auth tokens, and credential material in API URLs are automatically redacted before local display or storage.
- **S3 Query Taint Sources:** In Deep Mode, the main-world hook transiently reads `location.search` and `location.hash` values in page memory so it can check whether those sources reach monitored DOM sinks. The forwarded event contains the source category and sink details, not the matched query value. Query values are not persisted by this hook.
- **S4 DevTools response bodies.** Only the DevTools panel can request this capture policy and submit its findings. The visible panel checks the inspected page and each eligible text response against the current policy before reading content. It skips missing or unsupported media types. A configured profile must include both origins. In All Sites mode with a complete browser grant and no profile, observations carry unknown scope. Incognito tabs, restricted URLs and unresolved profiles are blocked. The browser can deliver an entire response to panel memory. The detectors process at most 512 KiB of UTF-8 text. Evidence excerpts, free-form context and extracted name lists stay out of the submission. The worker rechecks masked findings before display. Navigation, policy changes and worker disconnection invalidate pending results. Clear removes panel rows and invalidates callbacks still pending in the panel. It does not delete findings already submitted. The panel retains up to 500 rows.
- **Clipboard and navigation reports.** The existing command copy action is blocked for private or stale tab state and for addresses containing user information, queries, fragments or recognized private paths. There is no credential override. Navigation HAR export uses synthetic URLs and a small set of permitted response fields. Review any report before sharing it. Private names can still appear in otherwise ordinary text.
- **Lead Radar & Recon Memory:** Discovered attack surface leads and parameters are stored in local session storage and bounded ReconStore (`chrome.storage.local`). Out-of-scope targets and unmonitored origins are strictly excluded from parameter harvesting and persistent recon memory. External scripts, iframes, and forms independently evaluate scope rather than inheriting page scope. The shared hygiene report formatter omits raw and normalized header contents, cookie values and undeclared fields. Reports may still contain hostnames, paths, cookie names, timestamps and descriptive text. Check each file before sharing. Other formats use separate formatters.
- **Media & Documents Passive Inventory (`mediaDetectionEnabled`):** Enabled by default and independently switchable in Options (while remaining strictly halted whenever Monitoring is Off, origin permissions are denied, URLs are restricted, targets are out-of-scope, or tabs are in Incognito). When permitted, ACULYX passively inspects selected DOM elements (`video`, `audio`, `source`, `track`, `img`/`srcset`/`poster`, media/document links, `<meta>` preview tags, JSON-LD media objects, curated `data-*` attributes, Resource Timing URLs, and observed response `Content-Type`/`Content-Disposition` header metadata) to record resource class and query/fragment/credential-sanitized locations. ACULYX **never** downloads media/document bodies, parses HLS/DASH manifests or document files, enumerates segments, or replays credentials in V1. Extracted media inventory entries live strictly in per-document in-memory background state (`MediaInventoryStore`) and are cleared on navigation, tab closure, monitoring disablement, or full reset. Only user-triggered item dismissals persist separately in `chrome.storage.local` as sanitized `(topOrigin, resourceClass, identity)` entries with a 7-day TTL (never written during Incognito sessions, and clearable on demand).
- **Authentication Posture Diffs (Auth-Diff Storage):** When logging in or out of a monitored site, ACULYX detects transitions based on metadata changes (such as sensitive cookie issuance or rotation). It records a high-level posture comparison (`AuthDiffRecord`) in `chrome.storage.local` to track how security headers and grades evolved between unauthenticated and authenticated states.
- **Attack Surface Graph Persistence:** The extension analyzes permitted navigation hops, cookies, and API endpoints to map relationships between the apex domain and affiliated subdomains (`AttackSurfaceGraph`). Persisted graphs in `chrome.storage.local` are strictly bounded (maximum 100 nodes, 150 edges) and pruned during periodic maintenance sweeps.
- **Scope Profiles:** User-configured authorized bug-bounty targets and exclusion patterns are stored in `chrome.storage.local`. Scope rules define matching criteria (`*.example.com`, `host:port`) and are never shared or transmitted off-device.
- **Researcher Triage Notes & Review States:** Triage annotations (`unreviewed`, `needs-manual-verification`, `verified-by-researcher`, `not-reproducible`, `not-a-finding`) and researcher notes are stored in `chrome.storage.local`. Triage notes undergo automated token/cookie redaction and length capping (max 5,000 characters) before persistence. In incognito sessions, triage notes are held strictly in ephemeral in-memory storage and are never written to disk.
- **Evaluation Mode:** An optional user setting ("Evaluation Mode") unlocks exploration of the full accumulated multi-session attack surface graph. Evaluation mode operates entirely locally with no external licensing servers, payment gateways, or network telemetry.
- **Sharing files and clipboard text.** Export filters remove query strings, fragments and recognized private values from supported location fields. Full reports may contain hostnames, paths, excerpts, identifiers and dates. Free text can identify a person or organization. Review each output locally before sharing it. The [export privacy review](EXPORT_PRIVACY_REVIEW.md) lists retained fields and limitations for each format.
- **Local Storage (`chrome.storage.local` & `session`):**
  - User configuration settings (e.g. per-site allowlist, severity filters, evaluation mode).
  - Scope profiles and active bug-bounty target definitions.
  - Researcher triage review states and sanitized notes.
  - Historical domain scores and auth-diff records (pruned according to retention settings).
  - Attack surface graphs (bounded and pruned).
  - Tab state cached in session storage to survive service worker idle cycles.
- **Local Export:** When you click "Export JSON" or "Copy Report", the report is compiled locally in memory and provided directly to you. No external service is contacted.

### Privacy notices

On monitored, permitted top-level web pages outside private windows, ACULYX watches for enforced Permissions Policy reports and browser resource timing entries. The toolbar shows **!** for a reported block or a request to an unapproved third-party origin. Open the popup or side panel and expand the notice to review it.

- A blocked feature means the browser reported a policy violation. Coverage depends on the browser. A permission prompt, a user denial or a report-only policy may produce no notice.
- A third-party request means the browser recorded an HTTP or HTTPS resource on a different site. A request can fail or use the cache. Neither notice establishes that personal information was collected. ACULYX uses a bundled Public Suffix List with private suffixes enabled to group hosts locally. No domain lookup leaves the browser. Shared services missing from the list can still be grouped incorrectly.
- The observer skips the page hostname and its ordinary same-site siblings before counting up to 32 distinct external origins. When additional origins appear, the panel shows partial coverage. This limit alone does not trigger a toolbar warning. The extension keeps only the top-level origin, filtered third-party origins, blocked feature names and the coverage flag in session storage for this tab. These notices omit paths, queries, fragments and bodies and stay out of reports. Hostnames themselves can be identifying. Navigating to a new document, closing the tab or disabling monitoring clears its notice.
- **Approve** silences alerts for that precise resource origin on this page origin for the browser session. **Revoke** restores them. These choices are stored separately in session storage and do not change browser permissions or block requests. Resetting all data clears them.

### Local support codes

The panel shows a diagnostic preview during a refresh or session error. ACULYX keeps the current status in memory. Selecting **Save codes as JSON** creates a local file with a format version and two fixed status codes. Neither the preview nor the file includes site names, page contents, timestamps, IDs, exception messages or review data. There is no automatic transmission. Delete downloaded copies separately in your file manager.

### Optional review data

Explicit review datasets are optional. Each row contains a selected reason, family, rule, version and review date. The local limit is 2,000 reviews. Records expire after 180 days and are cleaned up at startup and on access. The finding menu can delete an individual linked review. Earlier records that cannot be linked safely remain available through the dataset controls. Disabling the dataset removes all rows. Session history uses separate controls.

Saving numeric snapshots requires a second opt-in. Until an explicit review, snapshots stay in memory and are discarded on navigation, tab closure or opt-out. Turning off snapshots removes saved vectors and their queue context while retaining labels. Missing snapshots are never reconstructed from later reviews. Schema 2 contains labels only. Schema 3 can include numeric features, queue position, sampling group and versions. Both previews round review times to UTC days. Local retention uses the original timestamps. Each export assigns fresh aliases to the groups, queues and cases it includes. Check the preview before saving or sharing. Only confirmed and false-positive outcomes count toward the label target. See the [capability matrix](CAPABILITY_MATRIX.md).

---

## 4. Permissions Usage & Store Privacy Justifications
ACULYX operates under a strict principle of least privilege:
- **`webRequest`**: The header sensor passively reads HTTP response headers to evaluate transport security (HSTS, CSP, X-Frame-Options, CORS, Cache-Control). It does not read bodies or modify network traffic. S4 is a separate DevTools API path described above and can inspect text-like bodies only after its capture gates pass.
- **`webNavigation`**: Detects document navigation completions, redirects, and client-side SPA transitions to recompute security grades for the active tab.
- **`cookies`**: Passively inspects cookie security attributes (`HttpOnly`, `Secure`, `SameSite`, `__Host-`, `__Secure-` prefixes). Cookie values are strictly never accessed, logged, stored, or transmitted (`cookie.value` is ignored).
- **`storage`**: Used exclusively to persist user preferences, scope profiles, researcher triage notes, and bounded score history entirely on the local device.
- **`tabs`**: Queries current tab URL and ID to display per-tab grades, update toolbar action badges, and cleanly free resources when tabs close.
- **`scripting`**: Injects client-side DOM inspection sensors (S2 DOM collector and S3 Main-World hook scripts) into user-monitored tabs to analyze DOM sinks and subresource integrity.
- **`alarms`**: Triggers periodic local cache pruning and data retention cleanup without running background threads.
- **`sidePanel`**: Used in Chromium to host the interactive Attack Surface Graph directly alongside your browser session.
- **`optional_permissions` (`<all_urls>`)**: Never requested upfront. Only requested upon explicit user consent per-site or when all-sites monitoring is deliberately activated.
- **`activeTab`**: Supports interactions with the currently selected tab upon user gesture.

---

## 4.1. Special Sensor Invariants (S1 & S3)
- **Policy-Gated Parameter Harvesting (S1)**: S1 parameter harvesting is gated behind the active URL capture policy and defined bug-bounty scope. If monitoring is paused/off, an origin is not granted, or a host is out-of-scope or unknown, parameter harvesting is halted.
- **S3 Taint Analysis**: Query and fragment values may be transiently read in page memory for source-to-sink comparison. S3 emits sanitized event categories and sink details; matched query values are not included in the event.

---

## 5. Third-Party Data Sharing & Outbound Boundaries
We do not sell, rent, monetize, or share your data with advertisers or third parties. There are no third-party tracking pixels, analytics SDKs, telemetry services, or advertising networks in ACULYX.

Data leaves your browser only through three specific, transparent, user-initiated request paths:

### 5.1 Optional Third-Party Vendor Credential Check (Off by Default)
When you discover a candidate API credential (such as a GitHub token, Stripe secret key, or Slack token) during a security assessment, ACULYX can optionally verify whether that credential is valid and live by transmitting it directly to the issuing vendor's official API. This feature is **strictly disabled by default** (`credentialLivenessEnabled: false`) and does nothing unless you explicitly enable it in settings and confirm the individual check.

- **What is sent & where:** One HTTPS request transmitting the candidate credential in the `Authorization` header directly to the issuing third-party vendor endpoint (`https://api.github.com/user`, `https://api.stripe.com/v1/balance` or `https://slack.com/api/auth.test`). This sends the discovered credential to that vendor solely to test validity and permissions. This is the only scenario where a credential leaves your browser, and it is sent exclusively to the issuing vendor.
- **When:** Only after you (1) view the verification plan, (2) review and confirm the exact vendor endpoint, (3) confirm that you are authorized to test this target under its program rules, and (4) grant the browser host permission for that vendor API. The finding must be **in scope**. Unknown or out-of-scope targets are refused fail-closed.
- **How:** one request per confirmation, no cookies, redirects not followed, no cache, no referrer, 5 second timeout, response read capped at 8 KiB.
- **What is kept:** the raw credential lives only in memory for at most 5 minutes and is used once. It is never written to storage, logs, reports or exports. Only the result ("accepted", "rejected", "not checked") and a masked identity are kept.
- **Your responsibility:** use a found credential only where the program's rules allow it. Many programs forbid it.

### 5.2 Hunter Mode Active Probes (Opt-In Inside Unified Build)
ACULYX starts in **Normal** mode on fresh installs and never requests `<all_urls>` at install time. Switching to **Hunter** mode in the sidepanel requests runtime permissions only for explicitly declared scope targets (or falls back to optional broad access with user notice). Even when broad host permissions exist, active probing stays disabled while Normal mode is active.

An active probe is sent only when **Hunter** mode and `hunterConfig.enabled` are active, required site permission is held for the target origin, the user confirms the probe, and the target is explicitly `in-scope`. Unknown or out-of-scope targets are refused. Only `GET`, `HEAD`, and `OPTIONS` methods are allowed. Requests omit browser credentials and cookies, do not automatically follow redirects, and use bounded time and response-body limits. The destination is the target URL selected for the probe; ACULYX does not receive the request or its results. Any configured probe headers are sent to that target. This is a network request and may be visible to the target or its operators.

### 5.3 Standalone Developer CLI Outbound Audits (`--url`)
When developers or CI pipelines invoke the standalone ACULYX CLI (`npm run aculyx` / `src/cli.ts`) with the explicit `--url <destination>` parameter, the CLI executes an outbound HTTP/HTTPS request directly to that user-specified destination:
- **Purpose**: Fetches HTTP response headers (such as HSTS, Content-Security-Policy, X-Frame-Options, Cache-Control, and Set-Cookie attributes) to evaluate security posture from the terminal or generate SARIF reports.
- **SSRF & Address Filtering**: The CLI enforces fail-closed server-side request forgery (SSRF) protections. By default, it denies requests targeting private IP ranges (RFC 1918), link-local addresses, loopback hosts (`127.0.0.1`, `localhost`), and cloud instance metadata services (`169.254.169.254`), and pins DNS resolution to mitigate rebinding attacks.
- **Data Boundaries**: Responses and evaluation scores are processed strictly within the local CLI process. No audit data, scanned URLs, or findings are transmitted to external servers, cloud services, or telemetry endpoints.
- **Offline Inspection Alternative**: For air-gapped or zero-network environments, the CLI supports offline inspection (`--input <file.json|file.har>`) which performs no outbound network requests whatsoever.

---

## 6. Open Source Verification
ACULYX is open source under the Apache 2.0 license. You can audit the codebase directly on GitHub to verify all privacy assertions. There is no telemetry, tracking, or analytics code. The outbound request paths are the optional credential checks (Section 5.1), Hunter-only active probes (Section 5.2), and explicit developer CLI scans (Section 5.3). These requests go directly to their stated vendor or target destinations.

---

## 7. Contact
For questions regarding this privacy policy or ACULYX security practices:
- **Author & Maintainer:** Dhyan Patel
- **Email:** Dhyanpatel884@gmail.com
- **Repository:** https://github.com/Gone27/ACULYX
