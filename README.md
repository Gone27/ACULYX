<p align="center">
  <img src="docs/assets/aculyx-wordmark.png" alt="ACULYX: Header & Cookie Security Checker" width="700">
</p>

<p align="center">
  <strong>Passive HTTP Header &amp; Cookie Security Analysis for Chromium &amp; Firefox</strong><br>
  <em>Created and authored by Dhyan Patel</em>
</p>

<p align="center">
  <a href="#features">Features</a> &bull;
  <a href="#privacy--zero-telemetry">Privacy</a> &bull;
  <a href="#cli-usage">CLI</a> &bull;
  <a href="#development--testing">Development</a> &bull;
  <a href="#license--trademark">License</a> &bull;
  <a href="docs/README.md">Documentation</a> &bull;
  <a href="docs/PROVENANCE.md">Provenance</a>
</p>

---

## Overview

**ACULYX** is a local-first browser extension built on Manifest V3 for Chromium and Firefox. It analyzes HTTP security headers, cookie attributes, and permitted page signals locally. Fresh installs start in **Normal** mode with no telemetry; outbound requests occur only for an optional, user-confirmed credential check, a user-initiated CLI audit with `--url`, or (after switching to **Hunter** mode with runtime permission consent) an explicitly confirmed, in-scope probe to the selected target.

Because ACULYX evaluates traffic within the browser's own authenticated network context, it audits internal endpoints, dashboards, and logged-in states without requiring credential storage, active crawling, or synthetic penetration probes.

---

## Dashboard and settings

Overview shows the active site, monitoring status and one suggested next step. Expand **How coverage was measured** to check which responses were available. **Last updated** records the latest successful data update. Refresh reads the extension's data without reloading the site.

The popup and panel gears open the same settings view. Browsers without a panel launcher display that view inside the popup. The browser's extension manager retains its embedded options page. To enable Hunter mode in the panel, first select a scope profile with an included site. Opening settings runs no checks.

## Features

- **Lead Radar Multi-Sensor Surface Intelligence (v2)**:
  - **S1 (Passive Headers)**: HTTP response header extraction and policy evaluation.
  - **S2 (DOM Collector)**: Client-side DOM extraction of forms, scripts, meta tags, framework hydration state, and storage keys without values.
  - **S3 (Deep Mode Sinks & Taint Analysis)**: MAIN-world hooking of DOM sinks (`innerHTML`, `document.write`, `location.assign`), wildcard postMessage calls, and listener origin checks.
  - **S4 (DevTools Network Body Sensor)**: In-memory live network response inspection via Chrome DevTools (`src/devtools/panel.html`) for stack traces, credentials, and exposed endpoints.
  - **S5 (Worker & Cache Surface)**: Service worker registration and cache surface auditing.
- **Lead Radar Detector Families (F1–F8)**: High-precision, false-positive resilient detector suite covering Secrets (F1), Endpoints (F2), Source Maps (F3), Auth/OAuth (F4), Params (F5), Headers (F6), Response Bodies (F7), and Cloud Reconnaissance (F8).
- **The Sieve Privacy & Masking Layer**: Masks detected secrets and sanitizes findings before persistence or export. Some sensors transiently inspect response text and query values in local memory; raw findings are not retained in the lead record. Credential liveness keeps a candidate in memory briefly only for the separately confirmed vendor check.
- **Fail-Closed Scope & Resource Isolation**: Multi-sensor pipelines and background handlers independently resolve scope for external scripts, iframes, forms, and network subresources. Out-of-scope targets are strictly excluded from persistent recon memory (`ReconStore`), while S1 parameter harvesting is strictly policy-gated and in-scope gated behind active URL capture policies and incognito boundaries.
- **Content Script Sender Verification & Zero-Leakage Denials**: Strict browser-level sender verification (`sender.tab.id`, `sender.tab.url`) binds content script state queries to the calling tab, returning empty denial responses on rejected routes to prevent cross-origin state leakage.
- **MV3 Storage Session Persistence**: Seamless session recovery across background service worker idle/sleep cycles via `chrome.storage.session`.
- **Unified Hunter Active Verification Engine**: Controlled, user-confirmed active HTTP probes built into the unified extension distribution. Fresh installs start in Normal mode; switching to Hunter mode inside the sidepanel explains active probes, requests scoped runtime permissions on user gesture, and enforces exact target scope and per-probe confirmation.
- **Real-Time Passive Inspection**: Evaluates response headers and cookie configurations continuously during active navigation.
- **Two-Stage Redirect Tracking**: Observes headers at `onHeadersReceived` and `onResponseStarted` across every redirect hop to catch intermediate header stripping and internal HSTS upgrades.
- **Privacy-Safe Cookie Jar Correlation**: Cross-references `Set-Cookie` response headers with the live browser cookie jar to identify prefix compliance (`__Host-`, `__Secure-`), missing `HttpOnly`/`Secure` flags, `SameSite` misconfigurations, and CHIPS partitioning. **Cookie values are never accessed, persisted, or exported.**
- **Deep CSP Evaluation**: Leverages Google's `csp_evaluator` to detect script execution bypasses, JSONP endpoints, missing nonces/hashes, wildcard origins, and dangerous fallback directives.
- **Subdomain Trust & Escalation**: Identifies dangerous subdomain trust bridges where wildcard cookies (`domain=.example.com`) or permissive CORS configurations expose parent-domain sessions to subdomain compromise.
- **Attack Surface Graph**: Interactive, bounded D3-force graph mapping same-apex origin relationships, discovered endpoints, and cookie scoping trees.
- **Auth Posture & History Diffing**: Tracks origin security posture across sessions, highlighting newly introduced header regressions or resolved security weaknesses upon authentication state changes.
- **Bug-Bounty Scope Engine**: Declarative host, pattern, and port matching (`*.example.com`, `host:port`) with exclusion precedence, immediately classifying tabs as `in-scope`, `out-of-scope`, or `unknown`.
- **Researcher Triage & Notes**: Decoupled triage annotations (`unreviewed`, `needs-manual-verification`, `verified-by-researcher`, `not-reproducible`, `not-a-finding`) with automatic secret/cookie redaction and length caps before storage.
- **Bug-Bounty Report Generator**: One-click Markdown and JSON report drafting with deterministic reproduction steps, preconditions, impact narratives, and comprehensive secret/canary sanitization.
- **Scoped PoC Verification Sandbox**: Client-side verification sandbox strictly gated to targets confirmed `in-scope` under an active profile.
- **Developer CLI & CI/CD Pipeline**: Standalone CLI (`npm run aculyx`) supporting live URL audits with SSRF safeguards, offline JSON/HAR inspection, regression diffs, and GitHub Actions-ready SARIF 2.1.0 output with configurable exit codes (`--fail-on high`).

---

## Privacy & Zero-Telemetry Guarantee

ACULYX is built on strict fail-closed privacy invariants:

1. **Sensitive Value Handling**: Cookie values are not read. S3 may transiently read query and fragment values in the page to compare taint sources with DOM sinks; it forwards only sanitized event categories and details. S4 may transiently inspect text-like response bodies in the DevTools panel after capture policy, host permission, scope, and private-mode gates pass. Detectors may inspect candidate credentials locally. Findings are masked before they are stored or exported; URL query values are masked or stripped, and fragments are removed before persistence/export.
2. **No Telemetry; Explicit Network Paths**: Extension pages keep telemetry completely disabled while permitting explicit HTTP/HTTPS fetches for optional confirmed credential checks and user-activated Hunter verification probes. Outbound requests are limited to the optional confirmed credential check, explicit CLI `--url` audits, and (only while Hunter mode is enabled with granted permissions) explicitly confirmed probes to a declared in-scope target. No ACULYX telemetry or backend is used.
3. **100% Local Processing**: All evaluation, scoring, D3 graphing, and report generation execute locally on your device.
4. **Isolated Incognito Handling**: Incognito and private browsing events never touch persistent storage (`localStorage`), history records, or the attack-surface graph.
5. **No Telemetry**: Zero analytics, zero crash reporting, zero tracking pixels, zero remote script loading.
6. **Policy-Gated Collection**: S1 parameter harvesting follows the active URL capture policy. S4 response-body inspection additionally requires Lead Radar enabled, active monitoring, permission for both the inspected page and response origin, and an active scope profile that marks both in scope. Off mode, missing permission, restricted URLs, unknown/out-of-scope scope, and incognito tabs are denied before DevTools reads a body.

> [!NOTE]
> **Network Boundaries & Outbound Data Disclosure**: ACULYX contains zero telemetry, analytics, or tracking code. Outbound requests use these three explicit paths:
> 1. **Optional Credential Liveness Checks (Off by default)**: When a security researcher discovers an in-scope candidate API key (GitHub, Stripe, Slack) and explicitly turns on and confirms a verification probe, the extension transmits the candidate credential directly to that specific vendor's official endpoint (`api.github.com`, `api.stripe.com`, or `slack.com`) to determine validity and token permissions. No data is sent to ACULYX servers or any other party, and the raw token is held in memory for a maximum of 5 minutes before being discarded without persistence.
> 2. **Hunter Mode Active Probes**: Only when the user explicitly switches from Normal mode to **Hunter** mode (after granting runtime host permission), a user-confirmed probe may send a configured GET, HEAD, or OPTIONS request to the selected target after scope checks. Browser credentials/cookies are omitted and redirects are not followed automatically. While Normal mode is active, active Hunter probing fails closed even if optional host permissions remain granted.
> 3. **Standalone Developer CLI**: Outbound HTTP requests occur only when the developer explicitly invokes `npm run aculyx` with the `--url` flag to fetch headers for terminal security audits.
>
> Full architectural details, CSP directives, and consent flow models are documented in [`docs/PRIVACY_POLICY.md`](docs/PRIVACY_POLICY.md).

### Permissions Usage & Store Justifications
- **`cookies`**: Passively audits cookie security attributes (`HttpOnly`, `Secure`, `SameSite`, `__Host-`, `__Secure-` prefixes). Cookie values are strictly never accessed, logged, stored, or transmitted (`cookie.value` is ignored).
- **`webRequest`**: Passively reads HTTP response headers to evaluate transport security (HSTS, CSP, X-Frame-Options, CORS, Cache-Control). Does not read request/response bodies or modify network traffic.
- **DevTools panel (S4)**: Separately reads text-like response bodies through the browser DevTools API while the panel is active. It does so only when monitoring and Lead Radar are enabled, both the inspected page and response origin have effective host permission, both are explicitly in scope, and the tab is not incognito. Raw bodies are analyzed in memory; only sanitized leads are retained, with a 500-lead panel limit.
- **`webNavigation`**: Detects document navigation completions, redirects, and client-side SPA transitions to recompute security grades for the active tab.
- **`tabs`**: Queries current tab URL and ID to display per-tab grades, update toolbar action badges, and cleanly free resources when tabs close.
- **`scripting`**: Injects client-side DOM inspection sensors (S2 DOM collector and S3 Main-World hook scripts) into user-monitored tabs to analyze DOM sinks and subresource integrity.
- **`storage`**: Used exclusively to persist user preferences, scope profiles, researcher triage notes, and bounded score history entirely on the local device.
- **`alarms`**: Triggers periodic local cache pruning and data retention cleanup without running background threads.
- **`optional_permissions` / `optional_host_permissions` (`<all_urls>`)**: In both the unified Chrome (`dist/`) and Firefox (`dist-firefox/`) builds, broad access (`<all_urls>`) is **never requested at install time**. It is declared strictly as an *optional runtime permission* prompted only if the user explicitly switches monitoring to "All Sites" or activates Hunter mode without narrower active scope targets. By default, ACULYX runs in Normal + Per-Site mode.
- **Unified Mode Boundary (Normal vs. Hunter)**: Fresh installs begin in Normal mode. Even if `<all_urls>` or per-site permissions have been granted, active Hunter probes remain blocked fail-closed in the background service worker until the user explicitly switches to Hunter mode and confirms each individual probe.

### Reviewer Notes (Web Store & Mozilla AMO)

---

## Architecture & Rules Evaluated

ACULYX audits network traffic against a versioned, defensive rule engine (`src/rules/`):

- **Transport Layer**: Strict-Transport-Security (HSTS), preload readiness, `includeSubDomains`, minimum one-year `max-age` verification.
- **Content Security**: Content-Security-Policy (CSP), `default-src`, `script-src` nonces/hashes, `object-src 'none'`, `base-uri`, and `frame-ancestors`.
- **Framing & Sniffing Protection**: X-Frame-Options (XFO) and X-Content-Type-Options (`nosniff`).
- **Cookie Security**: Flags missing `Secure`, `HttpOnly`, `SameSite=Strict/Lax`, validates `__Host-` and `__Secure-` prefix requirements, and checks `Cache-Control: no-store` on responses issuing cookies.
- **CORS & Cross-Origin Policies**: Cross-Origin-Opener-Policy (COOP), Cross-Origin-Embedder-Policy (COEP), Cross-Origin-Resource-Policy (CORP), and `Access-Control-Allow-Origin` null/wildcard misuse on API responses.
- **Subresource Integrity (SRI)**: Scans HTML scripts and stylesheets for cryptographic hash integrity attributes (`sha384`/`sha512`).
- **Information Disclosure**: Detects product and server version leakage in `Server`, `X-Powered-By`, and generator headers.

---

## CLI Usage

ACULYX provides an offline-first CLI tool for local audits and CI/CD pipelines:

```bash
# Live URL audit
npm run aculyx -- --url https://example.com --format markdown

# Offline inspection of pre-captured JSON or HAR
npm run aculyx -- --input audit.json --format sarif --fail-on high
npm run aculyx -- --har capture.har --url https://example.com/api --format json

# Baseline regression diff
npm run aculyx -- --input current.json --diff baseline.json --format markdown

# Legacy compatibility alias
npm run seccheck -- --url https://example.com
```

### Exit Codes
- `0`: All checks passed below `--fail-on` threshold.
- `1`: One or more findings met or exceeded the failure threshold (default: `high`).
- `2`: Invalid CLI arguments or malformed input data.

---

## Development & Testing

The [browser test inventory](docs/PLAYWRIGHT_COVERAGE.md) links each Playwright scenario to its source and describes which checks use simulated inputs.

For opt-in review data, follow the [local dataset guide](docs/REVIEW_DATASET.md). Run `npm run dataset:audit` to measure overlap in the bundled examples without writing files. The [offline training guide](docs/REVIEW_TRAINING.md) covers validation, independent holdout reports, approval and rollback.

### Prerequisites
- Node.js ≥ 22.12.0
- npm ≥ 10

### Installation & Builds
```bash
# Install dependencies
npm install

# Build Chrome MV3 extension (outputs to dist/)
npm run build

# Build Firefox MV3 extension (outputs to dist-firefox/)
npm run build:firefox

# Development mode with HMR
npm run dev
```

### Quality & Verification Gates
ACULYX enforces a strict zero-tolerance gate policy:

```bash
# 1. Typecheck (zero TypeScript errors)
npm run typecheck

# 2. Strict Lint (zero warnings, zero errors)
npm run lint

# 3. Unit, Scope & Fuzz Tests
npm test

# 4. Built Artifact Security & Syntax Checks (scans dist/ and dist-firefox/)
npm run test:artifacts

# 5. Firefox AMO Web-Ext Linter (official Mozilla add-on validator)
npm run lint:amo

# 6. Playwright End-to-End Tests (Chromium & Firefox browser runtimes)
# Exercises unpacked MV3 extension loading in Chromium persistent contexts and live
# temporary add-on execution in Firefox via Remote Debugging Protocol (RDP).
npm run test:e2e

# 7. Dependency Audit (zero vulnerabilities at low level)
npm audit --audit-level=low

# 8. Build All Release Targets
npm run build:all       # Builds unified Chrome (dist/) and Firefox (dist-firefox/) distributions

# 9. Package and Verify Release Artifacts
npm run pack            # Generates ACULYX-full.zip, ACULYX-source.zip, ACULYX-chrome.zip, and ACULYX-firefox.zip + SHA256SUMS
npm run verify:pack     # Verifies all 4 packages satisfy RFC 1951 entry paths, manifest invariants, and clean smoke extractions
```

### Release Artifacts & Store Packaging

ACULYX provides clearly separated distribution packages for users, auditors, and browser store submissions:

1. **Full Project Package (`ACULYX-full.zip` / `ACULYX.zip`)**:
   Complete all-in-one distribution bundle containing the entire project: source code, tests, documentation, scripts, plus pre-built targets ready to load into browsers (`dist/` for unified Chromium Normal + Hunter modes and `dist-firefox/` for Firefox). Excludes `node_modules/`, `.git/`, and temporary build caches.
2. **Source Archive (`ACULYX-source.zip`)**:
   Clean source-only distribution containing complete uncompiled source files, tests, scripts, and documentation for offline building, security reviews, and compliance audits. Excludes built artifacts (`dist*`), `node_modules/`, `.git/`, `.agents/`, test fixtures, reports, and binary archives.
3. **Chrome Web Store Package (`ACULYX-chrome.zip`)**:
   Flat archive of `dist/` with `manifest.json` directly at the root (no wrapper folder). Excludes Firefox-specific Gecko settings, development source code, test suites, and internal metadata.
4. **Firefox AMO Package (`ACULYX-firefox.zip`)**:
   Flat archive of `dist-firefox/` with `manifest.json` directly at the root. Contains `browser_specific_settings.gecko` and excludes Chrome-exclusive permissions and APIs (e.g., `sidePanel`).

---

## Project Structure

```
src/
├── background/       # MV3 service worker — capture, write barrier, lifecycle
├── content/          # S2 DOM collector & S3 Main-World hook scripts
├── devtools/         # S4 DevTools panel for in-memory network body analysis
├── leads/            # Lead Radar — F1-F8 detectors, sieve, chains, ranking, hunter
├── options/          # Full-page settings & About/Copyright dashboard
├── popup/            # Extension action popup & live scoring interface
├── rules/            # Pure TypeScript rule engine, weights, registry
├── sandbox/          # Sandboxed iframe verification workspace
├── shared/           # Appearance tokens, storage write-barrier, messaging, scope
└── sidepanel/        # Attack Surface Graph & entity relationship explorer
tests/
├── background/       # Permissions, state pipeline, capture listener tests
├── e2e/              # Playwright browser integration tests
├── fuzz/             # Property fuzzing and payload mutators
├── integration/      # Write barrier races, reset drainage, canary leak suites
├── leads/            # Lead Radar detectors, sieve, hunter, ranking, scope tests
├── reporting/        # Report builder and triage store test suites
├── rules/            # Header family fixtures and evaluation assertions
├── scope/            # Scope engine, contracts, normalization, and stress tests
└── shared/           # Storage envelopes, coalescing, and migration tests
```

---

## Author & Ownership

ACULYX is developed, authored, and owned by **Dhyan Patel**.

- **Author**: Dhyan Patel
- **Official Repository**: [github.com/Gone27/ACULYX](https://github.com/Gone27/ACULYX)
- **Provenance Record**: See [`docs/PROVENANCE.md`](docs/PROVENANCE.md) for cryptographic asset checksums and build verification instructions.

---

## License & Trademark

- **Source Code**: Licensed under the **Apache License, Version 2.0** ([`LICENSE`](LICENSE)).
- **Brand & Trademark**: The name **ACULYX**, the katana wordmark, and associated graphical marks are proprietary brand assets and trademarks of **Dhyan Patel**. The Apache 2.0 software license does not grant trademark or brand rights to use the ACULYX name or logo in derivative works or distributions without prior express written permission. See [`NOTICE`](NOTICE).

See the [capability matrix](docs/CAPABILITY_MATRIX.md) for capture, export and storage details.
