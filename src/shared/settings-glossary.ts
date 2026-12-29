/**
 * Single authoritative registry of beginner-friendly explanations for technical settings terms.
 * Keep concise: 1-2 plain sentences + a practical effect or safe example.
 */
export interface GlossaryEntry {
  id: GlossaryTermId;
  term: string;
  explanation: string;
  effectOrExample: string;
}

export type GlossaryTermId =
  | 'site-grade'
  | 'cache'
  | 'worker'
  | 'operating-mode'
  | 'origin'
  | 'host-permission'
  | 'per-site-opt-in'
  | 'all-sites'
  | 'scope-profile'
  | 'active-hunter-probe'
  | 'rate-limit'
  | 'program-headers'
  | 'credential-liveness'
  | 'deep-parameter-analysis'
  | 'reconnaissance-memory'
  | 'data-retention'
  | 'severity-filter'
  | 'cookie-sensitivity-rules'
  | 'lead-radar'
  | 'media-passive-inventory'
  | 'ml-shadow-scoring'
  | 'review-dataset'
  | 'evaluation-mode'
  | 'researcher-triage'
  | 'incognito-isolation';

export const SETTINGS_GLOSSARY: Record<GlossaryTermId, GlossaryEntry> = {
  'site-grade': {
    id: 'site-grade',
    term: 'site grade',
    explanation: 'The letter and score summarize browser protections observed on this page. A question mark means the grade is unavailable.',
    effectOrExample: 'Even a high grade cannot guarantee safety. Check coverage to see which responses were available.',
  },
  cache: {
    id: 'cache',
    term: 'browser cache',
    explanation: 'The browser can reuse a saved copy instead of downloading a page again.',
    effectOrExample: 'The saved copy may be missing recent changes to the site.',
  },
  worker: {
    id: 'worker',
    term: 'service worker',
    explanation: 'A service worker is a script that can answer page requests on behalf of a website.',
    effectOrExample: 'For example, it can show an offline copy, so ACULYX may see only part of the network activity.',
  },
  'operating-mode': {
    id: 'operating-mode',
    term: 'Normal and Hunter modes',
    explanation:
      'Normal mode analyzes only what you already browse and blocks all active target probes. Hunter mode unlocks opt-in active verification and A/B comparisons inside the same extension.',
    effectOrExample:
      'Switching to Hunter requests browser site access and saves your choice, while each probe still asks for separate confirmation.',
  },
  origin: {
    id: 'origin',
    term: 'origin',
    explanation:
      'An origin is the combination of a website\'s scheme (such as https://), hostname, and port number.',
    effectOrExample:
      'Example: https://example.com and https://api.example.com are two different origins, so granting permission to one does not include the other.',
  },
  'host-permission': {
    id: 'host-permission',
    term: 'host permission',
    explanation:
      'Browser host permission lets ACULYX inspect responses or send approved probes to a specific website.',
    effectOrExample:
      'Grant access only for sites you intend to inspect or are authorized to test, and remove any origin from the allowlist at any time.',
  },
  'per-site-opt-in': {
    id: 'per-site-opt-in',
    term: 'per-site opt-in',
    explanation:
      'ACULYX stays quiet by default and only captures HTTP headers, cookies, and DOM signals on sites you explicitly add to your allowlist.',
    effectOrExample:
      'Ideal for focused testing without touching unrelated personal browsing tabs.',
  },
  'all-sites': {
    id: 'all-sites',
    term: 'monitor all sites',
    explanation:
      'Monitors HTTP response headers, cookie flags, and page signals across every regular web tab automatically instead of waiting for per-site approval.',
    effectOrExample:
      'Requires broad browser site access (<all_urls>). Incognito tabs still never write persistent history, graphs, or dismissals to disk.',
  },
  'scope-profile': {
    id: 'scope-profile',
    term: 'scope profile',
    explanation:
      'A scope profile is your saved list of allowed target domains/paths and explicit exclusions for a bug-bounty program or audit.',
    effectOrExample:
      'Example: include *.example.com while excluding billing.example.com. Active Hunter checks are blocked on any host outside the active scope.',
  },
  'active-hunter-probe': {
    id: 'active-hunter-probe',
    term: 'active Hunter probe',
    explanation:
      'An active Hunter probe sends a bounded, read-only network request from the extension to verify a candidate finding (such as CORS reflection or an exposed source map).',
    effectOrExample:
      'Requires Hunter mode, granted site permission, an in-scope target, and your explicit confirmation for each probe.',
  },
  'rate-limit': {
    id: 'rate-limit',
    term: 'rate limit',
    explanation:
      'A cap on how many active Hunter requests ACULYX may send per second.',
    effectOrExample:
      'Example: 1 request/sec paces probes cleanly so you respect bug-bounty rules and avoid overloading or getting blocked by a target server.',
  },
  'program-headers': {
    id: 'program-headers',
    term: 'program verification headers',
    explanation:
      'Optional custom User-Agent or identification headers (like X-Bug-Bounty) attached to Hunter GET/HEAD/OPTIONS probes so defenders recognize authorized testing traffic.',
    effectOrExample:
      'Check your bounty program policy before setting custom researcher handles.',
  },
  'credential-liveness': {
    id: 'credential-liveness',
    term: 'credential liveness',
    explanation:
      'A gated check that sends one request carrying a selected API token to its issuing provider (GitHub, Stripe, or Slack) to test whether the key is active.',
    effectOrExample:
      'Off by default. Because it transmits the detected credential to the vendor, it always requires multi-step confirmation first.',
  },
  'deep-parameter-analysis': {
    id: 'deep-parameter-analysis',
    term: 'deep parameter analysis',
    explanation:
      'Attaches lightweight in-memory page hooks to observe unsafe DOM sinks (such as innerHTML), postMessage calls, and Web Storage key writes looking like tokens.',
    effectOrExample:
      'Structures are inspected in memory only; raw secret values and full payloads are masked before leaving the page.',
  },
  'reconnaissance-memory': {
    id: 'reconnaissance-memory',
    term: 'reconnaissance memory',
    explanation:
      'The local list of unique in-scope hostnames, API paths, and parameter names ACULYX discovers while you browse.',
    effectOrExample:
      'Stored locally in browser storage to export wordlists (such as ffuf paths/params) and cleared via Reset Recon Memory.',
  },
  'data-retention': {
    id: 'data-retention',
    term: 'data retention',
    explanation:
      'Controls how many days and snapshots ACULYX keeps in local per-origin history before automatically pruning older records.',
    effectOrExample:
      'Lower values keep browser storage small; setting 0 days keeps history until you manually delete it.',
  },
  'severity-filter': {
    id: 'severity-filter',
    term: 'severity display filter',
    explanation:
      'Controls which severity badges (Critical down to Pass) appear in the findings lists without disabling background security rules.',
    effectOrExample:
      'All header and cookie rules still run and contribute to the site grade even if Info or Low items are hidden.',
  },
  'cookie-sensitivity-rules': {
    id: 'cookie-sensitivity-rules',
    term: 'cookie sensitivity rules',
    explanation:
      'Lets you override which cookie names are treated as session/auth-sensitive (requiring HttpOnly, Secure, and SameSite protections) or always ignored.',
    effectOrExample:
      'Enter cookie names only, never values. If a name appears in both lists, the ignored list wins.',
  },
  'lead-radar': {
    id: 'lead-radar',
    term: 'Lead Radar',
    explanation:
      'Each dot represents a lead for review. Dots closer to the center indicate higher potential severity.',
    effectOrExample:
      'Leads are starting points for review and never prove exploitability on their own.',
  },
  'media-passive-inventory': {
    id: 'media-passive-inventory',
    term: 'media passive inventory',
    explanation:
      'Catalogs document, archive, manifest, and media URLs already visible in DOM tags or resource timing without downloading files or following links.',
    effectOrExample:
      'Marks access as "not checked" because seeing a link does not prove a file is confidential or public.',
  },
  'ml-shadow-scoring': {
    id: 'ml-shadow-scoring',
    term: 'local ML review priority',
    explanation:
      'When enabled, runs an experimental local scoring helper and offers an optional alternate review order in the findings queue.',
    effectOrExample:
      'Advisory only: it does not alter grades, severity labels, scope, verdicts, or Hunter permissions and requests.',
  },
  'review-dataset': {
    id: 'review-dataset',
    term: 'local review dataset',
    explanation:
      'Opt-in local storage for sanitized confirmed/false-positive triage examples you explicitly record.',
    effectOrExample:
      'Expires after 180 days, stays on your device, and turning it off immediately deletes saved rows.',
  },
  'evaluation-mode': {
    id: 'evaluation-mode',
    term: 'evaluation mode',
    explanation:
      'Enables cross-host Attack Surface Graph accumulation across subdomains and linked origins for broader architectural mapping.',
    effectOrExample:
      'Affects graph accumulation only and does not change security grading or send external data.',
  },
  'researcher-triage': {
    id: 'researcher-triage',
    term: 'researcher triage',
    explanation:
      'Local review labels and notes (for example, marking a finding resolved or false positive) stored separately from automated scan rules.',
    effectOrExample:
      'You can clear all persistent triage annotations at once without deleting history or settings.',
  },
  'incognito-isolation': {
    id: 'incognito-isolation',
    term: 'private records',
    explanation:
      'Incognito and private window data stay strictly in volatile memory during your private session and are never written to disk.',
    effectOrExample:
      'Clearing private records wipes in-memory leads, triage notes, and media dismissals from private tabs immediately.',
  },
};
