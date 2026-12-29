# ACULYX · Getting started and recovering local results

## Choose how much access to give

Open **Start here · Access and privacy** in the Chromium panel, or **Getting started with site access** on the Options overview. Reading either guide changes no permission. On Firefox, use the toolbar popup and open settings.

| Choice | What to expect | How to change it |
|---|---|---|
| Per-site, the default | ACULYX waits for your approval. Site access covers a scheme and host across ports. | Decline the prompt or remove the grant from your browser's extension settings. |
| All sites | Supported sites require a broad browser grant. Monitoring pauses when access is incomplete. | Review granted access before enabling. To return to individual sites, remove broad access and select Per-site. |
| Off | New monitoring stops. Stored history and saved reviews are managed separately. | Open Monitoring and choose another mode when you want to resume. |

An unsupported browser page cannot be checked. A paused status can also mean that your browser permissions and the selected mode disagree. Inspect those settings before granting anything else.

## Move through the panel with a keyboard

Use the left and right arrow keys to move between the main tabs. Home and End go to the first and last tabs. Open **Start here** and choose **Manage history**. From the Close button, press Tab once to reach the selected category and again to enter its section. Shift+Tab from the section heading returns to the category. Escape returns to the opener if there are no unsaved changes.

## Read the result

- **No results yet** means ACULYX has no usable page response. It cannot reconstruct earlier traffic. Save any unfinished work before reloading a page.
- **Partial coverage** means some observations were unavailable. Open **View coverage** to see the limits.
- **No matching issues** applies to the observations shown. It cannot certify a site as safe.
- **Needs review** means a person should consider the evidence. Deterministic checks apply programmed rules. Experimental local ordering is optional and based on synthetic testing. A priority score cannot prove a vulnerability. A human disposition records a reviewer's judgment.
- **Refresh** asks the extension for local state. **Reload page** asks the browser to load a website again. Separately confirmed network actions can contact a site or provider. Decline any action you do not want to send.

## Recover without a reset

If Refresh fails, wait for navigation to finish and press **Retry**. If the panel was disconnected, close it and open it again. If several errors occur, refresh and storage have separate codes. A successful refresh can leave a storage notice in place.

| Local code | Next step |
|---|---|
| `missing_response`, `background_unavailable`, `timeout` | Reopen the panel and retry. The timeout is eight seconds. A timeout does not describe the site's security. |
| `invalid_response`, `stale_state` | Finish any extension update or page navigation, return to the intended tab and retry. Older results are withheld. |
| `tab_unavailable`, `reload_failed` | Select a regular web page. Reload only when you can safely leave the current page. |
| `permission_error` | Check whether the extension can read browser permissions. A failed check is different from declining a prompt. |
| `settings_read`, `session_read`, `session_unavailable` | Check storage availability. If session reading failed, new observations stay in memory until the background service starts again. A panel retry alone does not restore that cache. |
| `session_invalid_rows` | Independent valid records were kept. Invalid records and all copies of conflicting IDs were skipped. |
| `session_schema`, `session_legacy` | The incompatible temporary index was scheduled for removal. This does not remove local reviews or settings. |
| `session_write`, `session_cleanup`, `session_restore` | Check available browser storage. Recent results might exist only in memory, or older temporary data may remain. Resolve storage access before relying on persistence. |

**Local diagnostics** previews the exact codes. Choose **Save codes as JSON** only if you want a local copy. It contains a format version, refresh code and session code. An empty code means no current error of that kind was recorded. For a repeat Brave error, note the Brave version and whether it followed navigation, background restart, a permission change or an update. Record both codes before retrying. You decide whether to share the file. Avoid attaching raw activity logs, page text, addresses, cookies or review exports to a support request.

If the settings shortcut fails, open the panel's Settings button directly. This notice is separate from the session data codes. A failed shortcut alone does not mean that stored results were lost.

## What survives reopening

Closing and reopening the browser normally keeps your settings and voluntary saved reviews. Temporary results can be cleared. A browser restart is different from a background service restarting during the same browsing session. A study that was finished and saved can remain in the review export when the live controls return to idle.

In a private tab the panel hides site details and local diagnostic controls. Leave private access disabled if you do not want the extension to access those windows. Closing a private tab starts cleanup. Shared temporary private data is cleaned up after the last private tab closes, subject to browser storage availability.

If **Private tab cleanup could not be confirmed** appears, some temporary records may still exist. Close private windows and check that browser storage is available. ACULYX retries on background startup and during the existing maintenance cycle, normally every 30 minutes while the browser runs. The warning clears after a successful sweep. An unavailable storage service may prevent the warning from being saved.

## Share a result

Open **Preview report** and inspect the minimized case first. Full reports can include site names, ordinary paths, names in evidence, dates and other identifying details. Bulk exports show the file contents before saving. Cancel if the contents or recipient are wrong. The [export checklist](EXPORT_PRIVACY_REVIEW.md) covers each format.

## Remove data deliberately

- In **History**, review retention or clear saved history. The default is seven days and ten entries per site. Selecting **No age limit** still leaves the count limit. Session results are temporary and can disappear on restart.
- Under the local review controls, **Delete reviews** clears the optional review dataset. Reviews expire after 180 days. Optional feature snapshots have their own switch.
- Delete downloaded files separately. Removing browser records cannot erase copies you saved elsewhere.
- **Reset ALL local data** affects unrelated settings and reviews. It is unnecessary for an ordinary refresh failure.

See the [privacy policy](PRIVACY_POLICY.md) for storage and permission details.
