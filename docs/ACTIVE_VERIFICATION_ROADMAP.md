# ACULYX active verification and bounty tooling roadmap

**Baseline:** ACULYX 2.0.6 (SHA-256 `f0b82944edc621503e59912d467ee60954e0d26ad532522dba94e19b36dbd83f`)
**Plan date:** December 13, 2026

This roadmap specifies how to add high-yield active penetration-testing workflows to ACULYX without compromising its privacy and scope guarantees. It aligns with the V4 upgrade plan and targets the needs of an elite bug bounty hunter.


> **Project integration note (2026-12-14):** This document is an implementation roadmap, not a claim that every workflow is shipped. Hunter probes retain scope, confirmation, omitted ambient credentials, manual redirects, bounded bodies and rate limits; observed ffuf wordlists already exist. A narrowly allowlisted fixed GraphQL introspection POST has been added. Account comparison is limited to two researcher-supplied Authorization headers and does not replay captured requests or prove separate browser session stores. The DevTools pre-read helper and denial tests are present, but this is not a complete browser-level proof of every S4 policy/revision race; the benchmark remains synthetic. Do not represent those prerequisites as fully certified or the manual comparison as isolated session replay.

## Baseline architecture

ACULYX is a browser extension. It sits inside the browser, observing DOM and background requests. This position provides unparalleled visibility into the *client context* (service workers, DOM state, single-page-app route handling, exact headers the browser sent, and postMessage channels), but it has inherent limits compared to a local proxy like Burp or Caido:

- **Browser Fetch constraints:** The extension's `fetch()` cannot spoof restricted headers (like `User-Agent` or `Host`), cannot reliably drop or forge TLS certificate properties, and cannot inspect raw byte framing or HTTP/2 control frames.

- **WebSocket and intercept limits:** While MV3 `webRequest` can observe traffic, it cannot natively pause, edit, and resume arbitrary application requests inline like an intercepting proxy.

- **Network execution:** The extension's network calls originate from the user's browser, carrying the user's IP and interacting with browser-enforced CORS and mixed-content blocking (which the Hunter build bypasses via `<all_urls>`).

**Strategic choice:** ACULYX should not try to be a mediocre proxy. It should be an elite **in-browser intelligence engine and targeted verifier**. It captures leads that external proxies miss (client-side context) and performs rapid, automated, *read-only* verification of common exposure patterns using the authenticated session already established in the browser.

## Implementation status

- **Implemented, bounded workflows:** the opt-in six-path same-origin exposure catalog; fixed, byte-exact GraphQL introspection with a narrow POST exception; local CORS proof-harness and credential-free Postman/cURL draft generation; sanitized structural response comparison; and a sidepanel A/B action that performs two sequential, in-scope GETs using only explicit Authorization headers. Comparison values remain transient, redirects and cookies are omitted, body samples are capped at 16 KiB, and output includes only status/content-type/size plus bounded structural paths. A per-origin cooldown applies. These are leads for researcher review, not confirmed vulnerabilities.
- **Safety prerequisite status:** `readContentIfAllowed` fails closed on deny, throw, or malformed gate results, and `tests/devtools-capture.test.ts` verifies that denied responses are not read or processed at that helper boundary. This does not establish all browser lifecycle, stale-revision, permission or navigation-race properties in the V4 S4 gate. The replay benchmark is synthetic and the live application/dated-site benchmarks remain unmeasured. Do not claim full foundation certification.
- **Still pending / intentionally narrower:** true Account A/B separate-cookie-store labeling and captured-request replay; automated exploit execution; DOM source-to-sink taint/canary injection (existing hooks are not equivalent); and tested Burp/Caido import formats. CORS harness generation does not execute an exploit. Proxy compatibility is unverified. Manual Authorization comparison is not an isolated browser-session proof; a structural difference alone is not proof of IDOR.

## The roadmap: Active bounty features

These features build on the existing `Hunter` active verifier, which already enforces scope, user confirmation, rate limiting, and safe request caps (no cookies by default, no auto-redirects, bounded bodies).

### 1. Bounded endpoint exposure catalog (The "Fast Win" suite)

A bug hunter needs to know immediately if a discovered path leads to exposed administrative interfaces, configuration files, or metrics.

- **Feature:** A curated set of highly specific GET/HEAD probes triggered by passive endpoint discovery (e.g., when the `END-001` or `END-002` rules fire).

- **Probes:**
  - **Git/VCS:** `/.git/config`, `/.git/HEAD` (Requires exact content signature, not just a 200 OK or 403 Forbidden).
  - **Environment:** `/.env`, `/.dockerenv` (Requires bounded parsing of key-value pairs).
  - **Spring/Actuator:** `/actuator/env`, `/actuator/heapdump`, `/actuator/metrics` (Requires structural JSON match).
  - **Cloud/Metadata:** Signatures for unauthenticated server-side request forgery (SSRF) reflection when testing parameter injection.

- **Execution:** Remains gated by the existing `Hunter` confirmation modal. The user approves the batch of read-only probes for an in-scope target.

- **Why it matters:** Automates the tedious "check if the obvious path is actually open" step, generating a confirmed `ActiveResult` immediately.

### 2. Intelligent GraphQL introspection and mutation mapping

GraphQL endpoints are often discovered passively, but determining their attack surface requires interaction.

- **Feature:** Explicit GraphQL capability mapping.

- **Phase A (Introspection):** When a GraphQL endpoint is suspected, offer a Hunter probe that sends a standard introspection query. The verifier parses the response (`__schema`) to identify exposed types, queries, and mutations.

- **Phase B (Query Generation):** Use the introspection data to generate a customized, sanitized `curl` command or Burp Repeater-ready snippet for the researcher to test specific queries.

- **Constraints:** ACULYX never sends mutations itself. The introspection query is a hardcoded, read-only POST that carries no user data.

### 3. Deliberate authorization (IDOR / BOLA) comparison

The most valuable bugs are often authorization failures. The current archive has tests mentioning `auth-diff` and session comparison, but lacks a full UI workflow for cross-account testing.

- **Feature:** A deliberate "Account A vs. Account B" testing workbench.

- **Workflow:**
    1. The researcher explicitly labels the current tab/session as "Account A" (e.g., standard user).
    1. The researcher opens an isolated session (Firefox Container or verified distinct cookie store) and labels it "Account B" (e.g., different standard user).
    1. The researcher browses the target in Account A, performing actions (viewing profiles, accessing documents).
    1. ACULYX observes the requests and allows the researcher to select a candidate request.
    1. **The Test:** ACULYX replays the selected Account A request *using the session context of Account B*.

- **Verification:** The verifier performs a structural diff of the responses. If Account B receives Account A's private data, it is a high-confidence IDOR.

- **Constraints:** Requires strict session isolation proofs. The requests must be explicitly selected. No automatic replay of state-changing (POST/PUT/DELETE) requests without deep confirmation.

### 4. Advanced CSRF and CORS exploitation harnesses

ACULYX already has a `COR-001` active probe that checks if arbitrary origins are reflected with `Access-Control-Allow-Credentials: true`. The next step is proving impact.

- **Feature:** One-click exploit harness generation.

- **Workflow:** When the CORS probe confirms reflection, or when a state-changing endpoint is observed without anti-CSRF tokens, provide a button to generate an HTML/JS exploit harness.

- **Output:** A snippet the researcher can save to a local file, host on a test domain, and click to verify the cross-origin action succeeds.

- **Why it matters:** Moves the finding from "likely configuration issue" to "proven exploitable vulnerability."

### 5. DOM XSS and prototype pollution source-to-sink tracing

External proxies struggle with client-side vulnerabilities because they don't execute JavaScript. ACULYX is perfectly positioned here.

- **Feature:** Tainted data tracking in the DOM.

- **Workflow:**
    1. ACULYX instruments the page (via `scripting` API or main-world hooks) to monitor common sources (e.g., `location.hash`, `URLSearchParams`) and dangerous sinks (e.g., `innerHTML`, `eval()`, `setTimeout()`).
    1. If a value read from a source reaches a sink without sanitization, it flags a high-confidence DOM XSS lead.

- **Active Validation:** Offer to inject a benign canary (e.g., `aculyx-test-xyz`) into the source (e.g., appending it to the URL) and observe if the canary reaches the sink.

- **Constraints:** Must be highly performant. Avoid breaking application functionality. Keep the canary inert (do not inject actual `<script>` tags automatically).

### 6. Seamless export and proxy handoff

Since ACULYX cannot replace a proxy's Repeater or Intruder, it must feed them perfectly.

- **Feature:** Advanced `Send to...` workflows.

- **Workflow:**
  - **Copy as Fetch/cURL:** Already common, but ACULYX should sanitize cookies/auth headers automatically unless the user overrides, preventing accidental token leakage when pasting into reports.
  - **Export as Burp XML / Caido HAR:** Generate findings in a format the proxy can import directly into its site map or issue tracker, preserving the exact request that triggered the finding.
  - **ffuf Wordlist Generation:** Extract all observed paths, API endpoints, and parameter names into a target-specific wordlist for the researcher to use with external fuzzing tools.

## Implementation sequence and safety gates

To maintain the project's "God-Tier" reliability standard (zero known false-positive confirmed findings), these features must be rolled out behind strict gates:

1. **Verify the Foundation:** The P0 S4 repair and benchmark manifest from the V4 plan must be completed first. Active probing is dangerous without flawless scope enforcement.

1. **Build the Endpoint Catalog:** Implement the GraphQL and common-file probes. They use the existing `Hunter` read-only GET/POST mechanics and provide immediate value.

1. **Enhance the Handoff:** Implement the ffuf wordlist and proxy XML exports. This bridges ACULYX to the researcher's existing toolchain.

1. **Develop the IDOR Workbench:** This is the most complex active feature. It requires UI for session selection, request selection, and structural diffing, plus rigorous testing to ensure credentials are never leaked or misused.

1. **DOM Source-to-Sink:** A longer-term research effort. Start with passive observation of canaries manually injected by the researcher before attempting automated tracking.

This roadmap transforms ACULYX from a passive observer into a precision instrument that handles the initial discovery and verification, leaving the complex, multi-step exploitation to the researcher and their proxy.
