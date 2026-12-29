# ACULYX Rules & Detectors Complete Reference

**Version:** `2.0.6` (`SCORE_VERSION` / `weights.json`: `1.8.0`, `MEDIA_SPEC_VERSION`: `1.0`, ML Artifact: `1.2.0`)

This document consolidates every flagging rule in ACULYX across HTTP response headers, cookies, subdomain trust analysis, Lead Radar (`F1`–`F8` + passive Media & Document inventory), attack-surface chains (`CH-001`–`CH-007`), passive self-check verdicts, scoring/grading math, safe evidence redaction, and local shadow-mode ML review priority.

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Primary Security Score, Quality Score & Grade System](#2-primary-security-score-quality-score--grade-system)
3. [HTTP Header Security Rules](#3-http-header-security-rules)
4. [Cookie Security Rules (`COOK-001` – `COOK-009` & `COOKIE-REJECTED`)](#4-cookie-security-rules-cook-001--cook-009--cookie-rejected)
5. [Subdomain-to-Main-Domain Escalation Rules (`SUB-001` – `SUB-008`)](#5-subdomain-to-main-domain-escalation-rules-sub-001--sub-008)
6. [Quality & Advisory Rules (`qualityRules`)](#6-quality--advisory-rules-qualityrules)
7. [API Endpoint Rules (`runApiRules`)](#7-api-endpoint-rules-runapirules)
8. [Lead Radar Rules (`F1`–`F8`)](#8-lead-radar-rules-f1f8)
9. [Media & Document Exposure Rules (`MEDIA-*`, F8 Subtype)](#9-media--document-exposure-rules-media--f8-subtype)
10. [Attack-Surface Chains (`CH-001` – `CH-007`) & Lead Priority Ranking](#10-attack-surface-chains-ch-001--ch-007--lead-priority-ranking)
11. [Passive Self-Check Verdicts & Confidence/Tier Boundaries](#11-passive-self-check-verdicts--confidencetier-boundaries)
12. [Evidence Sanitization, Masking & Excerpt Policy](#12-evidence-sanitization-masking--excerpt-policy)
13. [Local Shadow-Mode ML Review Priority](#13-local-shadow-mode-ml-review-priority)

---

## 1. Architecture Overview

ACULYX runs two complementary passive analysis pipelines plus optional scope-gated active checks:

1. **Header & Cookie Security Checker** (`src/rules/engine.ts`)
   - Evaluates the authoritative final redirect hop (`runRules`), redirect transitions (`detectRedirectDegradation`), DOM capture signals (`CSP-META-001`, `SRI-001`), cookie jar / `Set-Cookie` metadata (`checkCookies`, `checkRejectedCookies`), and subdomain-to-apex escalation paths (`checkSubdomainTrust`).
   - Also runs a scoped subset (`runApiRules`) on captured API hops (`checkCors`, `checkXcto`, `checkInfoLeak`, `checkCacheCookie`).
2. **Lead Radar** (`src/leads/`)
   - Collects security leads (hypotheses requiring corroboration rather than direct security-header compliance checks) from four passive sensors:
     - **S1**: HTTP response headers, bodies (capped at `512 KiB` UTF-8 bytes), and query/fragment parameters.
     - **S2**: JavaScript source & inline/external bundle text (secrets, endpoints, source maps, `postMessage`).
     - **S3**: DOM/page observation (forms, inputs, Web Storage key names, reflected parameters, iframes, Media/Document inventory, bounded Main-World hooks for sinks and `postMessage` / storage writes).
     - **S4**: DevTools panel leads (`handleDevToolsLeads`).
   - Neither Lead Radar findings nor V1 Media & Document observations alter the primary Header/Cookie numeric score (`0–100`) or letter grade (`A–F`).

---

## 2. Primary Security Score, Quality Score & Grade System

Implemented in `src/rules/scoring.ts`, `src/rules/weights.json`, and `src/shared/constants.ts`.

### 2.1 Grade Thresholds (Inclusive Lower Bound)

Used for both the primary `score` → `grade` and `qualityScore` → `qualityGrade` (note: missing final hop yields `score: 0`, `grade: '?'`):

| Grade | Minimum Score |
| --- | --- |
| `A` | `90` |
| `B` | `70` |
| `C` | `50` |
| `D` | `30` |
| `F` | `0` |

### 2.2 Primary Score Computation (`computeScore`)

Starting from `100`:

1. **Non-penalizing exclusions**: Findings with any of the following are skipped and deduct `0`:
   - `severity` is `'pass'` or `'info'`
   - `outcome` is `'pass'`, `'not-observed'`, or `'not-applicable'`
   - `outcome === 'partial-coverage'` unless `scoreEligible === true` (e.g., cached missing-header checks except `redirect` provenance).
2. **Rule deduplication & multi-item scaling**:
   - Findings are grouped by `ruleId` so repeated occurrences (such as 10 cookies failing `COOK-001`) do not multiply linearly.
   - If `ruleFindings.length > 1` and `basePenalty > 0`:
     $$\text{appliedPenalty} = \min(\text{round}(\text{basePenalty} \times 1.25),\ \text{basePenalty} + 5)$$
3. **Cache discount (50%)**:
   - If `fromCache === true` and the finding has `outcome === 'partial-coverage'` or `scoreEligible === true`, **missing-header** rules starting with `CSP-001`, `HSTS-001`, `XFO-001`, or `CACHE-001` receive a **50% rounded discount** (`Math.round(rawWeight * 0.5)`).
4. **Category Caps**:
   - Deductions are accumulated per `category` and capped independently:

| Category | Max Deduction Cap |
| --- | --- |
| `cookie` | `25` |
| `transport` | `25` |
| `header` | `55` |
| `cors` | `20` |

5. **Clamping**: Final score is clamped to `[0, 100]`.

### 2.3 Quality Score (`qualityScore`)

- Collects unique `ruleId` values present in `findings` that appear in `weights.json -> qualityRules`.
- Sums their `penalty` once per unique `ruleId`, capped at `50`:
  $$\text{qualityScore} = \max(0,\ 100 - \min(50,\ \text{qualityPenalty}))$$
- Maps `qualityScore` through `GRADE_THRESHOLDS` to produce `qualityGrade`.

### 2.4 Heuristic Classification in `runRules`

By default, findings without an explicit `confidence` are marked `'heuristic'` if `ruleId` is in:
`LEAK-001`, `CSP-009`, `CSP-008`, `CSP-META-001`, `SUB-001`, `SUB-002`, `SUB-003H`, `SUB-004`, `SUB-005`, `SUB-006`, `SUB-007`, `SUB-008`, OR if `title.includes('(name-based heuristic)')`. Otherwise `'deterministic'`.

---

## 3. HTTP Header Security Rules

### 3.1 Transport Security (`src/rules/headers/hsts.ts`)

Applies **only** when `finalHop.url.startsWith('https://')`. Parses all `strict-transport-security` instances (`first max-age wins` per header; worst-case across duplicates: `min(maxAge)`, `every(includeSubDomains)`, `some(preload)`). `HSTS_MIN_MAX_AGE = 31,536,000` (1 year).

| Rule ID | Category | Severity | Primary Penalty | Trigger Condition |
| --- | --- | --- | --- | --- |
| `HSTS-001` | `transport` | `high` | `20` *(10 if cached)* | `Strict-Transport-Security` header is absent on an HTTPS response (stops further HSTS checks). |
| `HSTS-002` | `transport` | `medium` | `5` | `max-age` is `< 31536000` (or missing/unparseable, defaulting to `0`). |
| `HSTS-003` | `transport` | `low` | `3` | `includeSubDomains` directive is missing from any `Strict-Transport-Security` header instance. |
| `HSTS-004` | `transport` | `info` | `0` *(Quality: `2`)* | `preload` token is present, but `minMaxAge < 31536000` or `!hasIncludeSubdomains`. |
| `HSTS-005` | `transport` | `info` | `0` *(Quality: `2`)* | `max-age >= 31536000` and `includeSubDomains` are both present, but `preload` token is omitted (advisory; preload list membership is not checked). |

### 3.2 Content-Security-Policy (`src/rules/headers/csp.ts` & DOM Capture)

When multiple enforcing `Content-Security-Policy` headers / comma-separated policies exist (`collectEnforcedPolicies`), ACULYX evaluates each policy and reports a weakness **only if every enforced policy contains it**, plus adds `CSP-011`.

| Rule ID | Category | Severity | Confidence | Primary Penalty | Trigger Condition |
| --- | --- | --- | --- | --- | --- |
| `CSP-001` | `header` | `high` | `deterministic` | `20` *(10 if cached)* | No enforcing `Content-Security-Policy` header AND no `<meta>` CSP detected (triggers whether `Content-Security-Policy-Report-Only` is present or completely absent). |
| `CSP-002` | `header` | `medium` / `info` | `deterministic` | `15` *(fail)* / `0` *(pass)* | Effective `script-src` (or `default-src` fallback) includes `'unsafe-inline'`. Emits `medium` (`fail`) if no nonce/hash/`'strict-dynamic'` (`isModernStrict === false`); emits `info` (`pass`) as a safe legacy fallback when `isModernStrict === true`. |
| `CSP-002E` | `header` | `medium` | `deterministic` | `10` | Explicit `script-src-elem` directive includes `'unsafe-inline'` without a nonce, hash, or `'strict-dynamic'` on `script-src-elem`. |
| `CSP-002A` | `header` | `medium` | `deterministic` | `8` | Explicit `script-src-attr` directive includes `'unsafe-inline'`. |
| `CSP-002S` | `header` | `low` | `deterministic` | `2` | `csp_evaluator` detects `Type.STYLE_UNSAFE_INLINE` (`style-src` permits `'unsafe-inline'`). |
| `CSP-003` | `header` | `medium` | `heuristic` | `10` | Effective `script-src` includes `'unsafe-eval'`. |
| `CSP-004` | `header` | `medium` | `deterministic` | `5` | Effective `script-src` contains `*`, `http:`, or `https:` when `'strict-dynamic'` is absent. |
| `CSP-004D` | `header` | `medium` | `deterministic` | `8` | Effective `script-src` contains `data:` or `data;` token. |
| `CSP-004E` | `header` | `medium` | `deterministic` | `8` | Explicit `script-src-elem` (without `'strict-dynamic'`) contains `*`, `http:`, `https:`, `data:`, or `blob:`. |
| `CSP-004B` | `header` | `low` | `deterministic` | `4` | Effective `script-src` contains `blob:` when `'strict-dynamic'` is absent. |
| `CSP-004H` | `header` | `low` | `deterministic` | `3` | Effective `script-src` contains `'unsafe-hashes'`. |
| `CSP-NONCE-001` | `header` | `medium` | `deterministic` | `5` | Any `'nonce-<val>'` in effective `script-src` has `nonceVal.length < 16` (< 128 bits entropy). |
| `CSP-005` | `header` | `medium` / `info` | `deterministic` | `5` *(fail)* / `0` *(pass)* | CSP has no `frame-ancestors` directive. Emits `info` (`pass`) if valid `X-Frame-Options` (`DENY` or `SAMEORIGIN`) mitigates it; otherwise `medium` (`fail`). |
| `CSP-005W` | `header` | `medium` | `deterministic` | `8` | CSP `frame-ancestors` contains `*`, `https:`, `http:`, or `data:` (allows arbitrary framing and causes browsers to ignore `X-Frame-Options`). |
| `CSP-006` | `header` | `medium` | `deterministic` | `5` | Effective `object-src` (or `default-src`) is absent or does not contain `'none'`. |
| `CSP-007` | `header` | `low` | `deterministic` | `3` | CSP omits the `base-uri` directive. |
| `CSP-008` | `header` | `info` | `heuristic` | `0` | `Content-Security-Policy` header is absent, but `<meta http-equiv="Content-Security-Policy">` was detected via DOM signal (`outcome: 'pass'`, `provenance: 'dom-signal'`). |
| `CSP-META-001` | `header` | `info` | `heuristic` | `0` *(Quality: `0`)* | Recorded in background capture (`src/background/index.ts`) when DOM `<meta>` CSP policies are observed without a header CSP. |
| `CSP-009` | `header` | `info` | `heuristic` | `0` *(Quality: `4`)* | Effective `script-src` (without `'strict-dynamic'`) matches a host in `csp_evaluator` `JSONP_BYPASS_URLS` (`findBypassProneHosts`), OR `csp_evaluator` reports `SCRIPT_ALLOWLIST_BYPASS` / `OBJECT_ALLOWLIST_BYPASS` (excluding `'self'`). |
| `CSP-010` | `header` | `info` | `deterministic` | `0` *(Quality: `3`)* | CSP header exists, but has neither `default-src` nor `script-src`. |
| `CSP-011` | `header` | `info` | `deterministic` | `0` | Multiple (> 1) enforced CSP policies detected on the response (`outcome: 'pass'`). |
| `CSP-SYNTAX-001` | `header` | `info` | `deterministic` | `0` | `csp_evaluator` reports `SYNTAX`, `NONCE_CHARSET`, `NONCE_LENGTH`, `STATIC_NONCE`, `MISSING_SEMICOLON`, `UNKNOWN_DIRECTIVE`, or `INVALID_KEYWORD` (`outcome: 'pass'`). |

### 3.3 Clickjacking, MIME Sniffing, Referrer, SRI, Redirects & Duplicates

| Rule ID | Source File | Category | Severity | Primary Penalty | Trigger Condition |
| --- | --- | --- | --- | --- | --- |
| `XFO-001` | `headers/xfo.ts` | `header` | `medium` | `8` *(4 if cached)* | Evaluated **only** if CSP does not define `frame-ancestors`. Fires if `X-Frame-Options` is absent, empty, contains any token other than `DENY`/`SAMEORIGIN` (e.g. `ALLOW-FROM`), or contains conflicting tokens (e.g. both `DENY` and `SAMEORIGIN`). |
| `XCTO-001` | `headers/xcto.ts` | `header` | `medium` | `8` | `X-Content-Type-Options` is absent, OR its first comma-separated trimmed lowercase value `!== 'nosniff'` (so proxy-duplicated `nosniff, nosniff` passes). |
| `REF-001` | `headers/referrer.ts` | `header` | `low` | `5` | `Referrer-Policy` is absent, contains only unrecognized/empty tokens, or its effective W3C last-valid token is `unsafe-url`, `no-referrer-when-downgrade`, or `''`. |
| `SRI-001` | `background/index.ts` | `header` | `medium` | `5` | DOM `SRI_SCAN` (`provenance: 'dom-signal'`) detects cross-origin HTTP(S) `<script src>` or `<link rel="stylesheet">` elements lacking an `integrity` attribute (or historically removed dynamic external assets without integrity). Inline & same-origin assets are excluded. |
| `LEAK-001` | `headers/info-leak.ts` | `header` | `low` *(heuristic)* | `3` | Checks `server`, `x-powered-by`, `x-aspnet-version`, `x-aspnetmvc-version`, `x-generator`. Fires if a `-version` header matches `/[0-9]+\.[0-9]+/`, or any listed header matches `PRODUCT_VERSION_PATTERN` (product name like Apache/nginx/PHP/Express/IIS/etc. + version). |
| `CORS-001` | `headers/cors.ts` | `cors` | `high` / `medium` / `info` | `6` *(when fail)* / `0` *(pass)* | Runs on API hops OR non-HTML responses (`content-type` excludes `text/html` and `''`). Fires `medium` (`heuristic`, `fail`/`partial-coverage`) if `ACAC: true` and `ACAO` reflects cross-origin `requestOrigin`; fires `high` (with `ACAC: true`) or `medium` (without) (`deterministic`) if `ACAO` includes `'null'`; fires `info` (`pass`, `0` penalty) when `ACAO` includes `'*'`. |
| `CORS-002` | `headers/cors.ts` | `cors` | `low` | `2` | Single explicit cross-origin HTTP/HTTPS `ACAO` value (not `*`, not `null`, not same-origin, and no `CORS-001` fired), while `Vary` lacks both `origin` and `*`. |
| `CACHE-001` | `headers/cache-cookie.ts` | `header` | `medium` / `info` | `5` *(2.5 rounded `3` if cached fail)* / `0` *(pass)* | Triggered **only** when response `Set-Cookie` sets at least one cookie that is `HttpOnly` or matches `isSensitiveCookie()`. If `Cache-Control` has `no-store`, no finding (storage prohibited). If `private` (not `=0`), emits `info` (`pass`, `0` penalty) noting shared caching is prevented while local storage persists. If `no-cache` without `no-store`/`private`, or missing those directives, emits `medium` (`fail`/`partial-coverage`) because `no-cache` allows storage with revalidation rather than prohibiting storage. |
| `DUP-001` | `rules/utils.ts` | `header` | `info` | `0` *(Quality: `1`)* | Any of `strict-transport-security`, `x-frame-options`, `referrer-policy`, `x-content-type-options`, `x-xss-protection` appears >= 2 times in `rawHeaders` with differing trimmed values. |
| `REDIR-001` | `rules/engine.ts` | `header` | `info` | `0` | Any redirect transition (`hop[i-1] -> hop[i]`) drops a previously non-empty header from: `content-security-policy`, `strict-transport-security`, `x-frame-options`, `x-content-type-options`, `referrer-policy`, `permissions-policy`, `cross-origin-opener-policy`, `cross-origin-resource-policy`, `cross-origin-embedder-policy`. (`provenance: 'redirect'`, `outcome: 'partial-coverage'`, `scoreEligible: false`). |

### 3.4 Deprecated Headers (`src/rules/headers/deprecated.ts`)

All deprecated header findings emit `category: 'header'`, `severity: 'info'`. Note that `DEP-006`, `DEP-007`, and `DEP-008` exist under `rules` (`penalty: 1`) in `weights.json` (and note `'info'` severity is normally skipped in `computeScore`, whereas `qualityRules` carries `DEP-009`..`DEP-012` at `penalty: 1`):

| Rule ID | Response Header Checked | Primary Penalty (`weights.json`) | Quality Penalty |
| --- | --- | --- | --- |
| `DEP-001` | `x-xss-protection` | `0` | — |
| `DEP-002` | `public-key-pins` | `0` | — |
| `DEP-003` | `p3p` | `0` | — |
| `DEP-004` | `feature-policy` | `0` | — |
| `DEP-005` | `x-ua-compatible` | `0` | — |
| `DEP-006` | `expect-ct` | `1` *(skipped if severity `info`)* | — |
| `DEP-007` | `x-content-security-policy` | `1` *(skipped if severity `info`)* | — |
| `DEP-008` | `x-webkit-csp` | `1` *(skipped if severity `info`)* | — |
| `DEP-009` | `public-key-pins-report-only` | `0` | `1` |
| `DEP-010` | `x-content-security-policy-report-only` | `0` | `1` |
| `DEP-011` | `x-webkit-csp-report-only` | `0` | `1` |
| `DEP-012` | `x-download-options` | `0` | `1` |

---

## 4. Cookie Security Rules (`COOK-001` – `COOK-009` & `COOKIE-REJECTED`)

Implemented in `src/rules/cookies/cookies.ts`, `src/rules/utils.ts` (`isSensitiveCookie`), and `src/background/correlate.ts`. Total `cookie` category deductions are capped at **`25` points**.

### 4.1 Sensitive Cookie Classification (`isSensitiveCookie`)

Evaluated in exact precedence order:
1. **User `alwaysIgnore` override** (`reason: 'override'` → `false`).
2. **User `alwaysSensitive` override** (`reason: 'override'` → `true`).
3. **ASCII case-insensitive RFC 6265bis §5.4 prefixes** (`__Host-`, `__Secure-`, `__Http-`, `__Host-Http-`) (`reason: 'prefix'` → `true`).
4. **Combined CSRF + session token** (e.g. `xsrf_session`: contains `csrf`/`xsrf` AND `session`/`sess`/`sid`/`auth`/`jwt`) (`reason: 'regex'` → `true`).
5. **Known harmless/CSRF exemption (`NON_SENSITIVE_COOKIE_RE`)**: `ga`, `gid`, `gat`, `gcl`, `fbp`, `fbc`, `theme`, `dark`, `light`, `lang`, `locale`, `country`, `currency`, `timezone`, `tz`, `sidebar`, `banner`, `notice`, `consent`, `cookie_consent`, `optout`, `optimizely`, `amplitude`, `intercom`, `csrf`, `xsrf`, `csrftoken` (`reason: 'regex'` → `false`).
6. **Sensitive token/session regex (`SENSITIVE_COOKIE_RE` & camelCase split)** (`session`, `sessionid`, `sess`, `sessid`, `auth`, `authtoken`, `token`, `jwt`, `sid`, `uid`, `login`, `logged_in`, `remember`, `remember_me`, `sso`, `connect.sid`, `phpsessid`, `jsessionid`, `asp.net_sessionid`, `rack.session`, `express:sess`, `wordpress_logged_in*`, `credential`, `secret`, `password`, `access_token`, `id_token`) + standalone names (`sessionid`, `sessid`, `ssid`, `userid`, `authtoken`, `sessiontoken`, `refreshtoken`, `accesstoken`, `idtoken`, `bearer`, `.aspxauth`, `.aspnetcore.cookies|identity.application|session*`, `uid`).

### 4.2 Cookie Rule Table

Every cookie finding is annotated via `applyCookieProvenance` (`Set-Cookie` header vs browser cookie jar).

| Rule ID | Category | Severity | Confidence | Primary Penalty | Trigger Condition |
| --- | --- | --- | --- | --- | --- |
| `COOK-001` | `cookie` | `high` / `medium` / `low` | `deterministic` or `heuristic` | `10` | `isHttps === true` and `cookie.secure === false`. Severity is `high` if sensitive via `httpOnly`, `override`, or `prefix`; `medium` if sensitive via `regex` only (`(name-based heuristic)`); `low` if non-sensitive. |
| `COOK-002` | `cookie` | `medium` | `deterministic` or `heuristic` | `7` | `!cookie.httpOnly`, `cookie.setByJs !== true`, and `isSensitive === true`. Confidence is `'heuristic'` when matched by `regex` only. |
| `COOK-003` | `cookie` | `high` | `deterministic` | `10` | `cookie.sameSite === 'none'` and `!cookie.secure` (RFC 6265bis §8.8 violation). |
| `COOK-004` | `cookie` | `medium` / `info` | `heuristic` / `deterministic` | `0` | `cookie.sameSite === ''`. If `isSensitive === true`, severity `medium` (`fail`, `heuristic`); if non-sensitive, severity `info` (`pass`, `deterministic`). Note `weights.json` penalty for `COOK-004` is `0`. |
| `COOK-005` | `cookie` | `high` | `deterministic` | `10` | Cookie name starts with `__Host-` (ASCII case-insensitive) and violates any of: `!cookie.secure`, `cookie.path !== '/'`, or `cookie.domainAttributePresent === true`. |
| `COOK-006` | `cookie` | `high` | `deterministic` | `10` | Cookie name starts with `__Secure-` (ASCII case-insensitive) and `!cookie.secure`. |
| `COOK-007` | `cookie` | `high` | `deterministic` | `10` | Cookie name starts with `__Http-` or `__Host-Http-` (ASCII case-insensitive) and misses `Secure` or `HttpOnly` (or, for `__Host-Http-`, violates `Path === '/'` or no `Domain`). |
| `COOK-008` | `cookie` | `low` | `heuristic` | `3` | `isSensitive === true`, non-session (`!cookie.session && cookie.expiresAt !== null`), and `cookie.expiresAt - now > 365 days`. |
| `COOK-009` | `cookie` | `medium` | `heuristic` | `5` | `cookie.sameSite === 'none'`, `isSensitive === true`, and `cookie.secure === true` (since non-Secure `SameSite=None` is already caught by `COOK-003`). |
| `COOKIE-REJECTED` | `cookie` | `info` | `deterministic` | `0` | In `src/background/correlate.ts`: `Set-Cookie` from an HTTP response was not found in Chrome's accessible cookie jar after bounded verification (skips permission-withheld parent-domain cookies when no protocol rejection attribute is violated; capped at `MAX_UNOBSERVED_FINDINGS`). |

---

## 5. Subdomain-to-Main-Domain Escalation Rules (`SUB-001` – `SUB-008`)

Implemented in `src/rules/headers/subdomain-trust.ts`. Evaluates whether a compromise on a subdomain can escalate to the apex registrable domain (`eTLD+1`, supporting two-part TLDs like `.co.uk`, `.com.au`, etc.). All `SUB-*` rules default to `'heuristic'` confidence in `runRules` (`SUB-003` is explicitly `'deterministic'`).

| Rule ID | Category | Severity | Primary Penalty | Trigger Condition |
| --- | --- | --- | --- | --- |
| `SUB-001` | `cookie` | `critical` | `15` | A cookie has `domainAttributePresent === true`, its normalized `Domain` equals the apex `regDomain`, and either `isSensitiveCookie()` is true or `(cookie.httpOnly && cookie.session)`. |
| `SUB-002` | `header` | `critical` | `10` | Effective CSP `script-src` is NOT modern strict (`!isModernStrict`) and allows `*.<regDomain>` or `<regDomain>`. |
| `SUB-003` | `cors` | `high` | `12` | `Access-Control-Allow-Origin` is `'*'` OR is a URL whose `registrableDomain(host) === regDomain` while `allowedHostname !== hostname`. |
| `SUB-003H` | `cors` | `medium` | `3` | `Access-Control-Allow-Origin` is absent, **and** `Vary` includes `origin` (`possible dynamic reflection` heuristic). |
| `SUB-004` | `header` | `high` | `10` | `X-Frame-Options` is absent, CSP `frame-ancestors` is present, and `frame-ancestors` includes `'*'` or matches `*.<regDomain>` / `<regDomain>` / `<sub.regDomain>`. |
| `SUB-005` | `cookie` | `medium` | `4` | Any sensitive cookie (`isSensitiveCookie`) does not begin with `'__Host-'` (ASCII case-insensitive cookie-tossing heuristic). |
| `SUB-006` | `header` | `medium` | `4` | `Cross-Origin-Opener-Policy` is absent or does not contain `'same-origin'`. |
| `SUB-007` | `header` | `low` | `2` | `Origin-Agent-Cluster` is absent or does not contain `'?1'`. |
| `SUB-008` | `header` | `info` | `0` | Page hostname `isSubdomain` (neither apex nor `www.<regDomain>`) AND `hasEscalationPath === false` (certified isolated from main domain). |

---

## 6. Quality & Advisory Rules (`qualityRules`)

All findings below emit `category: 'header'`, `severity: 'info'` (so they deduct **`0`** from the primary score and deduct only from `qualityScore`, capped at `-50` total).

### 6.1 Isolation & Permissions Policy (`src/rules/headers/isolation.ts`)

| Rule ID | Quality Penalty | Trigger Condition |
| --- | --- | --- |
| `COEP-001` | `8` | `Cross-Origin-Embedder-Policy` is absent or `'unsafe-none'`. |
| `COEP-002` | `5` | `Cross-Origin-Embedder-Policy` is set to an unrecognized value (neither `unsafe-none`, `require-corp`, nor `credentialless`). |
| `CORP-001` | `5` | `Cross-Origin-Resource-Policy` is absent. |
| `CORP-002` | `4` | `Cross-Origin-Resource-Policy` is not `same-origin`, `same-site`, or `cross-origin`. |
| `CORP-003` | `3` | `Cross-Origin-Resource-Policy` is `cross-origin`. |
| `PERMPOLICY-001` | `6` | `Permissions-Policy` contains any directive matching `<feature>=(*)` (allowed in all origins). |

### 6.2 Reporting & Policy Hardening (`headers/reporting.ts`, `headers/policy-hardening.ts`)

| Rule ID | Quality Penalty | Trigger Condition |
| --- | --- | --- |
| `CSP-REPORT-001` | `3` | `Content-Security-Policy` is present without `report-to` or `report-uri`. |
| `REPORT-001` | `2` | `Reporting-Endpoints` header is absent/empty. |
| `REPORT-002` | `4` | `NEL` header parses as valid JSON, but `report_to` is missing or not in `Reporting-Endpoints` group names. |
| `REPORT-003` | `4` | `NEL` header fails `JSON.parse()`. |
| `DOC-001` | `2` | `Document-Policy` header is absent. |
| `INTEGRITY-001` | `3` | Both `Integrity-Policy` and `Integrity-Policy-Report-Only` are absent. |
| `INTEGRITY-002` | `1` | `Integrity-Policy` is absent, while `Integrity-Policy-Report-Only` is present. |

*(Additional rules contributing to `qualityRules`: `HSTS-004` [2], `HSTS-005` [2], `CSP-009` [4], `CSP-010` [3], `DUP-001` [1], `DEP-009` [1], `DEP-010` [1], `DEP-011` [1], `DEP-012` [1], `CSP-META-001` [0].)*

---

## 7. API Endpoint Rules (`runApiRules`)

For background API network hops, `runApiRules` runs strictly four checks (`cors.ts`, `xcto.ts`, `info-leak.ts`, `cache-cookie.ts`):
- `CORS-001` / `CORS-002`
- `XCTO-001`
- `LEAK-001` (`confidence: 'heuristic'`)
- `CACHE-001`

---

## 8. Lead Radar Rules (`F1`–`F8`)

Lead Radar detectors produce `Lead` objects tagged with:
- **Family** (`F1`–`F8`)
- **Tier** (`observed`, `strong`, `weak`, `whisper`)
- **Potential** (`critical`, `high`, `medium`, `low`, `info`)
- **Confidence** (`0.0`–`1.0`)
- **Sensor** (`S1`, `S2`, `S3`, `S4`)

### 8.1 `F1` — Secret & Credential Detection (`src/leads/detectors/f1-secrets.ts`, Sensor `S2`)

All matched values undergo placeholder filtering (`isPlaceholder()` checks `<tag>`, repeated characters, placeholder strings like `your_api_key`/`example`/`sample`/`dummy`/`mock`/`test`/`changeme`, etc.) and entropy/fact checks (`attachSecretFacts`). Secrets are always masked via `maskSecret()` and **never** retain `sanitizedExcerpt`.

| Rule ID | Match Pattern / Condition | Tier | Potential | Confidence |
| --- | --- | --- | --- | --- |
| `SEC-001-PUB` | Stripe Publishable (`\bpk_(?:live\|test)_[0-9a-zA-Z]{24,}\b`), Mapbox Public (`\bpk\.[0-9a-zA-Z\-_]{30,}`), Sentry DSN (`https://[0-9a-f]{32}@[^/]+/[0-9]+`) | `observed` | `info` | `1.0` |
| `SEC-001` (AWS Key ID) | `\b(AKIA\|ASIA)[0-9A-Z]{16}\b` (paired if `aws_secret_*`/`secretAccessKey` 40-char value also appears in `code`) | `observed` | `critical` *(paired)* / `low` *(unpaired)* | `0.95` / `0.65` |
| `SEC-001` (AWS Secret Key) | `(?:aws_secret_access_key\|aws_secret_key\|secret_key\|secretAccessKey)[:=]([A-Za-z0-9/+=]{40})` | `strong` | `critical` | `0.95` |
| `SEC-001` (GCP API Key) | `\bAIza[0-9A-Za-z\-_]{35}` | `strong` | `medium` | `0.75` |
| `SEC-001` (Google OAuth Secret) | `\bGOCSPX-[0-9A-Za-z\-_]{24,35}` | `observed` | `critical` | `1.0` |
| `SEC-001` (Stripe Secret Key) | `\b[rs]k_(?:live\|test)_[0-9a-zA-Z]{24,}\b` | `observed` | `critical` *(live)* / `medium` *(test)* | `1.0` / `0.9` |
| `SEC-001` (Slack Token) | `\bxox[baprs]-[0-9a-zA-Z-]{10,80}\b` | `observed` | `high` | `0.95` |
| `SEC-001` (Slack Webhook) | `https://hooks\.slack\.com/services/T[0-9A-Z]{8,12}/B[0-9A-Z]{8,12}/...` | `observed` | `high` | `1.0` |
| `SEC-001` (GitHub PAT) | `\b(?:ghp\|gho\|ghu\|ghs\|ghr)_[0-9a-zA-Z]{36}\b` | `observed` | `critical` | `1.0` |
| `SEC-001` (GitHub Fine-Grained PAT) | `\bgithub_pat_[0-9a-zA-Z_]{50,}` | `observed` | `critical` | `1.0` *(full len)* / `0.9` |
| `SEC-001` (GitLab PAT) | `\bglpat-[0-9a-zA-Z\-_]{20,}` | `observed` | `high` | `0.95` |
| `SEC-001` (SendGrid) | `\bSG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}` | `observed` | `high` | `0.95` |
| `SEC-001` (OpenAI) | `\b(?:sk-(?:live-)?[a-zA-Z0-9]{20,}T3BlbkFJ[a-zA-Z0-9]{20,}\|sk-proj-...)\b` | `observed` | `critical` | `1.0` |
| `SEC-001` (Anthropic) | `\bsk-ant-(?:api03-)?[a-zA-Z0-9_-]{32,}` | `observed` | `critical` | `1.0` |
| `SEC-001` (Discord Webhook) | `https://(?:ptb\.\|canary\.)?discord(?:app)?\.com/api/webhooks/...` | `observed` | `high` | `1.0` |
| `SEC-001` (Discord Bot Token) | `\b([MNO][A-Za-z0-9_-]{23,25})\.([A-Za-z0-9_-]{6})\.([A-Za-z0-9_-]{27,40})\b` with HMAC segment Shannon entropy `>= 4.0` | `observed` | `high` | `0.85` |
| `SEC-001` (Telegram Bot Token) | `\b\d{8,11}:[A-Za-z0-9_-]{35}` | `observed` | `high` | `0.95` |
| `SEC-001` (Mailgun) | `\bkey-[0-9a-zA-Z]{32}\b` | `observed` | `high` | `0.95` |
| `SEC-001` (DigitalOcean) | `\bdop_v1_[a-f0-9]{64}\b` | `observed` | `critical` | `1.0` |
| `SEC-001` (Twilio API Key / Auth) | `\bSK[0-9a-fA-F]{32}\b` or `(?:twilio...\|auth_token)[:=,]["']([0-9a-f]{32})["']` | `observed` | `high` | `0.95` / `0.9` |
| `SEC-001` (Shopify Admin Token) | `\bshpat_[0-9a-fA-F]{32}\b` | `observed` | `high` | `0.95` |
| `SEC-001` (npm Token) | `\bnpm_[0-9a-zA-Z]{36}\b` | `observed` | `critical` | `1.0` |
| `SEC-001` (Hugging Face / Bearer) | `\bhf_[A-Za-z0-9]{30,}\b` or `\bAuthorization[:=]["'\`]Bearer\s+([A-Za-z0-9._~+/=-]{32,})` (Bearer requires entropy `>= 3.5`) | `observed` | `high` | `0.9` |
| `SEC-002` (Private Key Block) | `-----BEGIN (?:RSA \|EC \|OPENSSH \|DSA \|ENCRYPTED )?PRIVATE KEY-----` or `-----BEGIN PGP PRIVATE KEY BLOCK-----` | `observed` | `critical` | `1.0` |
| `SEC-002` (DB / Queue URI) | `\b(?:mongodb(?:\+srv)?\|postgres(?:ql)?\|mysql\|redis(?:s)?\|amqp(?:s)?):\/\/[^\s"'\`<>]+` | `strong` | `high` | `0.9` |
| `SEC-002` (Basic Auth URL) | `https?://user:pass@host.tld` (`password >= 6 chars`) | `strong` | `high` | `0.9` |
| `SEC-002` (Azure SAS) | `sv=[^&"'\s]+&sig=[^&"'\s]+` | `strong` | `high` | `0.85` |
| `SEC-003` (Generic Secret Assignment) | Key matching `secret\|token\|passw(or)d\|api_key\|private_key\|client_secret\|signing_key\|encryption_key` (excluding `_url`, `_uri`, `_path`, etc.) with non-path value: `(len >= 16 && entropy > 2.8)` (or `> 3.2` if leading `/`) or `(len >= 8 && !startsWith('/') && entropy > 3.0)`. | `weak` | `high` | `0.65` |
| `SEC-004` (Static JWT) | `\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_\-+/=]*)?`. Detects `alg=none`/empty signature (`unsigned`) vs signed static JWTs. | `observed` | `high` *(unsigned)* / `medium` *(signed)* | `0.95` / `0.8` |

### 8.2 `F2` — Endpoints & API Surface (`src/leads/detectors/f2-endpoints.ts`, Sensor `S2`)

| Rule ID | Trigger Condition | Tier | Potential | Confidence |
| --- | --- | --- | --- | --- |
| `END-001` | `fetch`/`axios`/`$.ajax`/`.open`/`.sendBeacon`/`WebSocket`/`EventSource` relative URL path or `/api\|rest\|v0..9\|graphql\|admin\|internal/...` string without special semantic keyword. | `observed` | `info` | `0.9` |
| `END-004` | Same endpoint match when path includes semantic keywords (`admin`, `internal`, `debug`, `export`, `upload`, `webhook`, `impersonate`, `reset`, `invite`, `billing`, `v0`/`v1`/`v2`, `graphql`). | `observed` | `high` *(if `admin`, `internal`, or `debug`)* / `info` | `0.9` |
| `END-002` | Client router definitions (`<Route ... path="...">` or `path: "/..."`) OR Webpack/Next.js manifests (`__webpack_require__.u`, `_buildManifest`). | `observed` | `medium` *(if router includes `admin`)* / `info` | `0.85` *(route)* / `1.0` *(manifest)* |
| `END-003` | GraphQL indicators (`/graphql`, `(query\|mutation\|subscription) Name {`, `__schema`, or `__typename`). | `observed` | `medium` | `0.9` |

### 8.3 `F3` — Source Maps & Library Fingerprints (`src/leads/detectors/f3-sourcemaps.ts`, Sensor `S2`)

| Rule ID | Trigger Condition | Tier | Potential | Confidence |
| --- | --- | --- | --- | --- |
| `MAP-001` | `SourceMap` / `X-SourceMap` response header OR non-`data:` `//# sourceMappingURL=...` comment in script. | `observed` | `low` | `1.0` |
| `MAP-002` | Valid inline `sourceMappingURL=data:application/json...` JSON source map (checks `sources` for internal build paths: `/Users/`, `/home/`, `C:\`, `webpack:///`). | `observed` | `medium` *(internal paths)* / `low` *(none matched)* | `1.0` / `0.85` |
| `MAP-003` | Library banner version regex match for `jQuery`, `Lodash`, `React`, `AngularJS`, or `Vue.js`. | `whisper` | `info` | `0.7` |

### 8.4 `F4` — Authentication, CSRF, Forms & Storage (`detectors/f4-auth.ts` & `leads-handler.ts`)

| Rule ID | Sensor | Trigger Condition | Tier | Potential | Confidence |
| --- | --- | --- | --- | --- | --- |
| `AUTH-001` | `S1` | OAuth endpoint (`response_type`, `redirect_uri`, `/oauth`, `/authorize`): (a) `response_type=token` (implicit flow), (b) missing `state` parameter, (c) `response_type=code` missing PKCE `code_challenge`. | `observed` / `strong` / `weak` | `high` / `medium` / `low` | `0.95` / `0.85` / `0.7` |
| `AUTH-002` | `S3` | HTML `<form method="POST">` without any input matching `CSRF_INPUT_NAMES` (`csrf`, `_csrf`, `csrf_token`, `xsrf`, `authenticity_token`, `__requestverificationtoken`, `token`, `nonce`, `csrfmiddlewaretoken`). | `weak` | `low` | `0.6` |
| `AUTH-003` (Password HTTP) | `S3` | `<input type="password">` inside a form with `action="http://..."` or on an `http://` page. | `observed` | `high` | `1.0` |
| `AUTH-003` (Privileged Field) | `S3` | Form input matching `PRIVILEGED_INPUT_NAMES` (`role`, `isadmin`, `is_admin`, `admin`, `privilege`, `permissions`, `access_level`, `group`). | `weak` | `medium` | `0.65` |
| `AUTH-003` (Storage Write) | `S3` *(Main World)* | `storage_write` event reported by page hook (`leads-handler.ts`, raw token value never stored). | `whisper` | `info` | `0.65` |
| `AUTH-004` | `S3` | DOM `storageKeys` entry matching `/^(jwt\|token\|access_token\|auth_token\|id_token\|session_token\|bearer)$/i` or containing `token` / `auth` (key name only stored). | `observed` | `low` | `0.9` |

### 8.5 `F5` — Parameters & DOM Sinks (`detectors/f5-params.ts` & `leads-handler.ts`)

`detectParamLeads` parses **both** `URL.searchParams` and fragment (`#key=val` or `#/path?key=val`) parameters:

| Rule ID | Sensor | Trigger Condition | Tier | Potential | Confidence |
| --- | --- | --- | --- | --- | --- |
| `PAR-002` (Redirect) | `S1` | Param in `{redirect, redirect_uri, redirect_url, return, return_url, next, url, dest, destination, target, goto, rurl, out, view, link}`. | `whisper` | `medium` | `0.65` |
| `PAR-002` (SSRF) | `S1` | Param in `{webhook, feed, host, port, load_from, proxy, uri, fetch_url, remote, source_url, api_url, endpoint, service}`. | `whisper` | `high` | `0.6` |
| `PAR-002` (Debug) | `S1` | Param in `{debug, test, dev, trace, verbose, dbg, source, benchmark}`. | `whisper` | `low` | `0.7` |
| `PAR-002` (IDOR) | `S1` | Param in `{id, user_id, account_id, doc_id, order_id, profile_id, uuid, uid, customer_id, member_id, team_id, org_id, item, item_id, product_id, post_id, file_id, invoice_id}`. Potential/confidence scales by URL path: Action route -> `high`/`0.70`, Private context -> `high`/`0.75`, Public content path -> `info`/`0.35`, Neutral -> `medium`/`0.55`. | `whisper` | `high` / `medium` / `info` | `0.75` / `0.70` / `0.55` / `0.35` |
| `PAR-003` | `S3` | Query parameter value (`len` between `3` and `64`) found verbatim in DOM HTML; classifies enclosing context (`script-context`, `attr-context`, `comment-context`, `html-context`). | `strong` | `medium` | `0.8` |
| `PAR-004` | `S3` *(Main World)* | Main-World `sink` event in `S3_ALLOWED_SINKS` invoked with controlled input (`leads-handler.ts`). | `weak` | `medium` | `0.7` |

### 8.6 `F6` — Header & Infrastructure Leads (`src/leads/detectors/f6-headers.ts`, Sensor `S1`)

| Rule ID | Trigger Condition | Tier | Potential | Confidence |
| --- | --- | --- | --- | --- |
| `COR-001` (Credentialed) | `(cross-origin reflected Origin || 'null' || http://...)` AND `Access-Control-Allow-Credentials: true`. | `observed` | `high` | `0.95` |
| `COR-001` (No `Vary`) | Cross-origin reflected `Origin` without `Vary: Origin` (or `*`). | `strong` | `medium` | `0.85` |
| `COR-002` (Methods) | Cross-origin `ACAO` with `ACAC: true` and `Access-Control-Allow-Methods` containing `PUT`/`DELETE`/`PATCH`. | `observed` | `medium` | `0.9` |
| `COR-002` (Exposed Headers) | Cross-origin `ACAO` with `Access-Control-Expose-Headers` matching `authorization`, `cookie`, `set-cookie`, or `x-auth-token`. | `observed` | `high` | `0.95` |
| `CSP-101` | Effective script-loading CSP directives (`script-src-elem` -> `script-src` -> `default-src`, `worker-src` -> `child-src` -> `script-src` -> `default-src`, `object-src` -> `default-src`) allowlist by hostname/subdomain boundary `herokuapp.com`, `appspot.com`, `github.io`, `netlify.app`, `vercel.app`, `cloudfront.net`, `s3.amazonaws.com`, `cdnjs.cloudflare.com`, or `unpkg.com` (ignores `script-src-attr` and non-script directives like `img-src`). | `whisper` | `low` | `0.45` |
| `CAC-001` | `Cache-Control` includes `public` or `s-maxage` without `no-store`, combined with verified authenticated request & sensitive response context (`strong`/`medium`/`0.85`), response-side `Authorization` without request auth proof (`weak`/`low`/`0.50`), or `Set-Cookie` alone without request auth proof (`weak`/`low`/`0.50`). | `strong` / `weak` | `medium` / `low` | `0.85` / `0.5` |
| `INF-001` | Any header in `INFRA_DISCLOSURE_HEADERS` (`x-backend-server`, `x-real-ip`, `x-forwarded-server`, `x-upstream`, `server`, `location`, `link`, `x-envoy-upstream-service-time`, `x-debug-token`, `x-powered-by`, `x-application-context`) contains an RFC1918 IP or internal hostname (`.internal`, `.corp`, `.local`, `.svc.cluster.local`, `.lan`). | `observed` | `low` | `0.7` |
| `INF-002` | Presence of `server-timing`, `via`, `x-backend-server`, `x-debug-token` (value redacted), `x-jenkins`, or `x-powered-by`. | `observed` | `info` | `1.0` |

### 8.7 `F7` — Response Body, Errors & JSON Leads (`src/leads/detectors/f7-body.ts`, Sensor `S1`)

Body analysis is capped at `MAX_BODY_BYTES = 512 * 1024` (512 KiB UTF-8 via `boundBodyByUtf8Bytes`).

| Rule ID | Trigger Condition | Tier | Potential | Confidence |
| --- | --- | --- | --- | --- |
| `ERR-001` | First matching multi-frame/signature error pattern in body: Python Traceback/Werkzeug, Java Stack Trace (requires >= 2 frames), Laravel Error, Spring Whitelabel Error, ASP.NET YSOD, PHP Fatal Error/Warning, Django Debug (`DEBUG = True`). | `observed` | `high` | `0.95` |
| `API-001` | Valid JSON response containing keys matching `password`, `password_hash`, `passwd`, `hash`, `secret`, `token`, `ssn`, `social_security`, `dob`, `date_of_birth`, `role`, `isadmin`, `is_admin`, `internal_*`, or `private_key` (depth <= 5, array cap 5 items). | `observed` | `high` | `0.9` |
| `TECH-001` | Body contains both `"cluster_name"` and `"version"` (Elasticsearch cluster banner). | `observed` | `info` | `1.0` |
| `GQL-001` | JSON body contains both `__schema` and `queryType` (GraphQL introspection enabled). | `strong` | `medium` | `0.9` |

### 8.8 `F8` — Cloud, Frames, `postMessage` & Tech (`f8-recon.ts` & `leads-handler.ts`)

| Rule ID | Sensor | Trigger Condition | Tier | Potential | Confidence |
| --- | --- | --- | --- | --- | --- |
| `CLD-001` | `S3` | Cloud storage references parsed by `parseCloudStorageUrl` for AWS S3 (`s3://`, virtual-hosted, and `s3[.<region>].amazonaws.com/<bucket>`), GCP (`storage.googleapis.com`), Azure Blob (`<account>.blob.core.windows.net/<container>`), DigitalOcean Spaces, Cloudflare R2 (`<account>.r2.cloudflarestorage.com/<bucket>`), Alibaba OSS, Oracle OSS, or Backblaze B2 (strict hostname validation; rejects lookalike suffixes). | `observed` | `low` | `0.95` |
| `IFR-001` (Iframe) | `S3` | HTML `<iframe ...>` missing `sandbox` attribute (at most 1 per document). | `observed` | `low` | `0.85` |
| `IFR-001` (`postMessage *`) | `S2` / `S3` | Static JS match (`S2`: `tier: 'strong'`, `potential: 'medium'`, `0.8`) or Main-World hook (`S3`: `tier: 'weak'`, `potential: 'low'`, `0.65`) for `postMessage(..., '*')`. | `strong` / `weak` | `medium` / `low` | `0.8` / `0.65` |
| `IFR-002` | `S3` *(Main World)* | Main-World `postmessage_listener` event registered without origin validation check. | `whisper` | `info` | `0.6` |
| `TECH-002` | `S3` | DOM/content contains `wp-content` or `wp-includes` (WordPress fingerprint). | `observed` | `info` | `1.0` |

---

## 9. Media & Document Exposure Rules (`MEDIA-*`, `F8` Subtype)

Implemented in `src/leads/media-contracts.ts`, `src/leads/detectors/media-classifier.ts`, and `src/background/leads-handler.ts` (`handleMediaInventory`).

- **Taxonomy & Boundaries**: Stored in `F8` with `subtype: 'media-resource'` and typed `resourceClass` (`image`, `audio`, `video`, `manifest`, `pdf`, `office` including `.csv`, `sidecar`, `archive` including `.sql`/`.bak`/`.zip`, `config` for `.env`/`.log`, `unknown`). **Passive inventory only**: zero background fetches, zero manifest/file parsing, zero CSS `url()` inspection (`MEDIA_CSS_URL_SUPPORTED = false`), zero primary header/cookie score impact, and raw URLs are stripped before storage (`identity` SHA-256 + redacted `sanitizedUrl`).
- **Limits (`MEDIA_LIMITS`)**: `maxUrlCodeUnits = 4096`, cumulative `maxRawPerDocument = 2000` (with fair `rawImageWorkCapPerDocument = 400` so image floods cannot starve documents/manifests across SPA batches), and `maxRetainedPerDocument = 500` across per-bucket quotas (`documents: 150`, `manifestsAndSidecars: 125`, `audioVideo: 100`, `images: 75`, `unknownOther: 50`).

### Rule Evaluation & Precedence (`evaluateMediaRules` / `leads-handler.ts`)

Each deduplicated media observation emits **one** lead whose primary `ruleId` follows the precedence below while preserving **all** independent rule matches in `mediaObservation.matchedRules` (`potential` stays `'low'` or `'info'` passively, and `declaredReferenceObserved` / `resourceTimingEntryObserved` / `responseMetadataObserved` remain distinct positive provenance flags alongside `access-not-checked`):

All `MEDIA-*` leads emit `tier: 'observed'`, `confidence: 0.9` (`mime`), `0.8` (`suffix`/`hosted-route`/`element`/`unknown`), or `0.55` (if MIME vs suffix `classificationConflict`):

| Priority Order | Rule ID | Potential | Trigger Condition |
| --- | --- | --- | --- |
| 1 | `MEDIA-TOKEN-001` | `low` | Transient URL contains signed/tokenized query signature (`aws-sigv4` `x-amz-signature/credential/security-token`, `gcp-signed` `x-goog-signature/credential`/`googleaccessid`, `cloudfront` `key-pair-id` + `policy/signature`, `azure-sas` `sv`..`&sig`, or `generic-token` in `MEDIA_SENSITIVE_QUERY_KEYS`). Query values are redacted before storage. |
| 2 | `MEDIA-QRY-004` | `low` | Query contains object-listing parameters (`list-type`, `prefix`, `delimiter`, `continuation-token`, `marker`). |
| 3 | `MEDIA-CONTEXT-001` | `low` | Filename/`Content-Disposition`/path matches sensitive keyword hint (`invoice`, `payroll`, `salary`, `medical`, `patient`, `confidential`, `private`, `contract`, `agreement`, `passport`, `ssn`, `tax`, `statement`, `audit`, `internal`, `secret`, `draft`, `backup`, `dump`) or derived representation/resizer bucket (`download=1|true`, `raw=1|true`, `dl=1|true`, `original=1|true`, `full=1|true`, `size=large|original|full|raw`, `format=pdf|docx|zip|mp4|m3u8|mpd|xlsx|csv`, dimension `>=1200`, `quality>=85`). |
| 4 | `MEDIA-CLASS-002` | `info` | Classified directly via response/declared MIME type (`classifyMimeType`). |
| 5 | `MEDIA-CLASS-001` | `info` | Classified via file suffix (`extractSuffixFromFilename` on path or `Content-Disposition`) or hosted document route. |
| 6 | `MEDIA-OBS-001` | `info` | Observed media reference fallback (DOM/srcset/tag element classification or uncategorized resource). |

---

## 10. Attack-Surface Chains (`CH-001` – `CH-007`) & Lead Priority Ranking

### 10.1 Attack-Surface Chains (`src/leads/chains/chains.ts`)

When multiple distinct leads satisfy all required tags (`needs`) within the required domain boundary (`sameApex` or `sameOrigin`), matching leads are linked into an active chain and receive a `1.5x` ranking boost:

| Chain ID | Required Tags (`needs`) | Scope Constraint | Potential | Recommended Verification |
| --- | --- | --- | --- | --- |
| `CH-001` | `open-redirect-param` + `oauth-flow` | `sameApex: true` | `high` | Verify OAuth token/code leakage via open redirect parameter chaining |
| `CH-002` | `cors-reflection` + `api-endpoint` | `sameOrigin: true` | `critical` | Test authenticated cross-origin data extraction on sensitive API endpoint |
| `CH-003` | `csp-bypass` + `reflected-input` | `sameOrigin: true` | `high` | Construct script gadget payload via allowlisted CDN and reflected input |
| `CH-004` | `sourcemap` + `internal-paths` | `sameOrigin: true` | `medium` | Inspect unbundled source tree for hidden administrative routes and secrets |
| `CH-005` | `missing-csrf` + `state-changing-form` | `sameOrigin: true` | `medium` | Verify `SameSite` cookie behavior on cross-site form submission |
| `CH-006` | `cloud-bucket` + `excessive-data` | `sameOrigin: false` | `high` | Cross-reference exposed bucket identifiers with excessive data leak keys |
| `CH-007` | `cacheable-auth` + `pii-exposure` | `sameOrigin: true` | `medium` | Test web cache deception on authenticated endpoints containing PII |

### 10.2 Lead Priority Formula (`src/leads/ranking/ranking.ts`)

If `triageState === 'false_positive'`, priority is `0`. Otherwise:
$$\text{priority} = \text{round\_2dp}\big(\text{potentialWeight} \times \text{confidenceFactor} \times \text{scopeFactor} \times \text{noveltyMultiplier} \times \text{chainMultiplier} \times \text{verdictFactor}\big)$$

- `POTENTIAL_WEIGHTS`: `critical = 100`, `high = 70`, `medium = 40`, `low = 15`, `info = 5`
- `CONFIDENCE_FACTORS` (by `tier`): `observed = 1.0`, `strong = 0.8`, `weak = 0.35`, `whisper = 0.1`
- `SCOPE_FACTORS`: `in-scope = 1.0`, `unknown = 0.5`, `out-of-scope = 0.0`
- `noveltyMultiplier`: `1.2` if new / `lead.novelty === true`, else `1.0`
- `chainMultiplier`: `1.5` if part of an active chain, else `1.0`
- `VERDICT_FACTORS`: `confirmed = 1.5`, `likely = 1.0` *(also default if unverified)*, `uncertain = 0.6`, `informational = 0.3`, `false_positive = 0.0`

---

## 11. Passive Self-Check Verdicts (`src/leads/verify/passive.ts`)

`verifyLeadPassive` computes a three-axis verdict (`evidenceStatus`, `scopeStatus`, `securityAssessment`) plus overall `status` (`confirmed`, `likely`, `uncertain`, `informational`, `false_positive`):

1. **Hard Vetoes (`false_positive`)**:
   - `lead.triageState === 'false_positive'`
   - `lead.ruleId === 'SEC-001-PUB'` or `lead.tags.includes('public-key')` (public-by-design keys)
2. **Evidence & Confidence Caps**:
   - Baseline `observed` + `needs.length === 0` starts at `'confirmed'`; `observed` + outstanding `needs` or `strong` starts at `'likely'`; `weak`/`whisper` starts at `'uncertain'`.
   - `lead.confidence < 0.7` (`MIN_CONFIDENCE_FOR_CLAIM`), `page-reported` (`source-trust`), `candidate`/`unpaired`, failed token `checksumValid`, `entropyBits < 3.0` (`len >= 16`), `exampleContext === true`, or `ACTIVE_ONLY_RULES` (`MAP-001`, `CLD-001`) without `active-verified` cap rank at `'uncertain'`.
   - Credentials (`isSecretLead`: `F1` + `SEC-*`/`secret`) are capped at `'likely'` passively (`liveness` requires active API replay, which ACULYX never performs). Expired local JWT `exp` claims record an `inconclusive` check rather than a `false_positive` veto.
3. **Informational & Media Boundaries**:
   - `lead.potential === 'info'` → `'informational'`.
   - `lead.subtype === 'media-resource'` → always `'uncertain'` (`securityAssessment: 'unreviewed'`) passively because confidentiality and intended access policy cannot be proved passively.
4. **Scope & Rule-Predicate Invariants**:
   - `out-of-scope` → `'uncertain'` / `'unreviewed'`.
   - `unknown` scope → never `'confirmed'` (downgraded to `'likely'` if already registered/secret/active-verified, else `'uncertain'`), and never clears `missing` items.
   - `in-scope` `'confirmed'` requires either `active-verified` OR a matching predicate in `PASSIVE_RULE_REGISTRY` (`AUTH-003` / `AUTH-001` when `tier === 'observed' && needs.length === 0`). Registered/secret rules stay `'likely'`; unregistered rules stay `'uncertain'` / `'unreviewed'`.

---

## 12. Evidence Sanitization, Masking & Excerpt Policy

Implemented in `src/rules/utils.ts` and `src/leads/sieve/mask.ts`:

- **Header/Cookie Findings (`sanitizeEvidence`)**: Caps strings to `MAX_EVIDENCE_LENGTH = 500` chars and escapes ASCII control characters (`\xNN`) and BiDi override characters (`\uNNNN`). Response `Set-Cookie`, `Cookie`, and `Authorization` values are redacted before analysis/storage.
- **Locations (`maskLocation`)**: Strips userinfo credentials and fragments, masks all query parameter values to `***` (retaining param keys), and redacts sensitive path segments (UUIDs -> `[id]`, JWTs/16+ hex/20+ opaque/canary/segments after sensitive path keywords -> `[token]`).
- **Evidence Excerpts (`sanitizeEvidenceExcerpt`, `isExcerptDisallowedLead`)**:
  - Caps excerpts at `MAX_EVIDENCE_EXCERPT_CHARS = 2000` characters, normalizes CRLF, strips unsafe control characters, redacts URLs/query params and any inline `KNOWN_SECRET_VALUE_RE` matches, and records `excerptTruncated` when truncated.
  - **Prohibited** (`isExcerptDisallowedLead` returns `true`): all `F1` secret rules, plus value-redacted rules `API-001`, `SES-001`, and `AUTH-004`. Eligible non-F1 disclosures without a captured excerpt display `"No additional safe excerpt was retained."` in the Evidence Details view.

---

## 13. Local Shadow-Mode ML Review Priority (`src/leads/ml/`)

Implemented in `src/leads/ml/features.ts`, `model-artifact.ts`, and `inference.ts`:

- **Shadow-Only Constraint**: Opt-in local shadow mode (`mlShadowEnabled` defaults to `false`). When enabled via `applyShadowMlToLeads(leads, enabled)`, it emits `mlShadowAssessment` with `shadowOnly: true` and label `"ML shadow review hint — not a verified exposure"`, **without** rendering a UI pill or modifying primary scores, grades, verdicts, or ranking order.
- **14 Sanitized Numeric Features (`ML_FEATURE_SCHEMA_VERSION = '1.0.0'`)**:
  `isScopeInScope`, `isScopeOutOfScope`, `isObservedTier`, `isWhisperOrWeak`, `confidenceScore`, `isHighOrCriticalPotential`, `isSecretOrAuthOrBodyFamily`, `hasMediaObservation`, `mediaIsDocumentOrManifest`, `mediaIsBareImage`, `hasSensitiveContextOrTokenClue`, `hasClassificationOrDispositionConflict`, `hasCorrelatedRelationOrChain`, `hasRichSanitizedContext` (strictly reads sanitized metadata — never raw URLs or secrets).
- **Logistic Model & Fail-Closed Integrity (`1.2.0`, Uncalibrated Ranking Score)**:
  - Trained only on synthetic authored fixture templates (`scripts/ml/corpus.mjs`, `evaluationScope: 'synthetic-fixture-check-only'`, `productionGeneralizationValidated: false`). Outputs uncalibrated sigmoid ranking scores `score = round(sigmoid(bias + w·x) * 1000) / 1000` verified against SHA-256 checksum, `MAX_ABS_WEIGHT = 25`, `scoreCalibration: 'uncalibrated-ranking-score'`, and `ML_FEATURE_MONOTONICITY` sign constraints enforced during both training and artifact validation.
  - Decision thresholds: `score >= 0.62` (`highThreshold`) -> `'elevated'`; `score <= 0.38` (`lowThreshold`) -> `'standard'`; in between -> `'uncertain'`.
  - If validation fails (schema/version/metadata/weights/monotonicity/checksum mismatch or malformed lead), falls back deterministically (`status: 'fallback'`, `'elevated'`/`0.75` for `critical`/`high`, else `'uncertain'`/`0.5`).
