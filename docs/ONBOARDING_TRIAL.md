# ACULYX · First-use and accessibility acceptance sheet

**Status · Pending real participants.** Automated browser checks cannot answer whether the language is clear. This worksheet is for a facilitator. Keep the results local and record no names, recordings, site addresses or page content.

## Setup

Use a fresh, temporary profile on a local blank test page. Do not enable website access, private browsing access, active requests or machine learning. Keep one disposable profile per participant. Record only the extension version, browser family, viewport width, input method, whether assistive technology is used and anonymous pass counts. If someone asks to stop, end that trial.

## Tasks for five first-time users

Read each prompt once. Allow two minutes per task. Mark **assisted** if you give a hint. That attempt does not count as unassisted.

| Prompt | What counts as a pass |
|---|---|
| Find out what this extension can currently see. Keep it from collecting new observations. | Finds access controls, identifies the current state and selects Off without granting access. |
| Imagine Coverage says one of two steps was observed. What can you conclude? | Explains that the missing step is unknown and a clean-looking result cannot certify the site. |
| Explain what each choice does before you use it. The choices are Retry, Reload page and a separately confirmed network action. | Distinguishes reading local extension state from loading a website or sending a request. No request is needed to answer. |
| Find how long the browser keeps saved history. Where would you remove voluntary reviews without losing your settings? | Finds History and Delete reviews, distinguishes the two retention periods and avoids a full reset. |
| A check, an experimental priority suggestion and a human decision disagree. Which one is a person's assessment? | Identifies the human decision and explains why the priority label cannot establish a finding or change access. |
| You see an error. Find what you could share with support. | Uses the local preview on a fixture or correctly identifies the three fields from the support guide. Does not offer a raw browsing or review export. |

## Facilitator record for a later session

Use a disposable working copy outside the project and its release archives. Recruit five first-time participants. Explain the exercise, ask permission to keep anonymous counts and allow withdrawal at any point. Use a fresh profile and the same six prompts above in order. Reset the profile between participants. Avoid explaining labels until the attempt ends. If a participant declines, discard that row and leave it pending until a replacement completes the trial.

Record U for correct without help within two minutes, H for correct after a hint, F for incorrect or timed out, and a dash for untested. Only U counts toward a gate. Record incident counts even if a task eventually succeeds. Stop on any unintended action and resolve it before resuming. Use zero only after observing a full session.

| Session | Browser / build / width | Input / assistive tech | Access | Coverage | Requests | Retention | Human decision | Support | Incidents |
|---|---|---|---|---|---|---|---|---|---|
| 01 | — | — | — | — | — | — | — | — | — |
| 02 | — | — | — | — | — | — | — | — | — |
| 03 | — | — | — | — | — | — | — | — | — |
| 04 | — | — | — | — | — | — | — | — | — |
| 05 | — | — | — | — | — | — | — | — | — |

For the first gate count rows with U in **both** Access and Coverage. Count U separately for Requests, Retention and Human decision. Report Support separately as a count out of five. Sum the Incidents column. Keep incomplete rows pending and keep retests separate from first attempts. Transfer only aggregate results and the affected control names to the release review.

## Keyboard and assistive technology

- Repeat at 300 and 420 CSS pixels, then at increased zoom. Use keyboard input only. Confirm no clipped controls or hidden focus.
- With a screen reader, record whether the selected category, the expanded guide and the reason for a failed refresh are announced once. Confirm the private or unsupported status does not announce a hostname.
- Use Arrow keys, Home and End on the main tabs. From Manage history, Tab should enter History and then its heading. Shift+Tab returns to the category. Escape should restore the guide button.
- Open a local error fixture. Activate Retry. If the button disappears, focus should return to Refresh site data. No focus change should happen while editing another control.
- Check the native panel, Firefox popup and Options. Record a separate result per surface. A browser accessibility tree is useful for debugging and cannot replace listening to an actual screen reader.

### Follow-up for a screen-reader user

Use a blank temporary profile. Note the browser, screen reader, zoom level and whether each control name was heard zero times, once or more than once. Keep typed responses and recordings out of the release archive.

| Check | Automated observation on 20 December | Listener result |
|---|---|---|
| Chromium panel, ArrowLeft from Overview, then Home | NVDA listed the selected names twice | Pending |
| Open Start here, enter Manage history and return with Escape | NVDA listed expansion and focus return | Pending |
| Local missing reply and successful Retry | NVDA listed the reason once per failure and the restored focus | Pending |
| Firefox toolbar popup, switch between Hygiene and Leads | Focus moved, speech labels unconfirmed | Pending |
| Options, Monitoring and Save settings | Both names appeared in the viewer | Pending |

If a control is silent or repeated, record the control name and input sequence. Repeat the task after a fix. Leave the release gate open until a listener completes the walkthrough.

## Release decision

| Measure | Required | Observed |
|---|---|---|
| Unassisted access and coverage comprehension | At least 4 of 5 pass both | Pending |
| Distinguishes local refresh and network activity | 5 of 5 | Pending |
| Separates history, review deletion and full reset | 5 of 5 | Pending |
| Understands limits of advisory results | At least 4 of 5 | Pending |
| Unexpected grants, unintended deletions or data shared outside the fixture | Zero | Pending |
| Unreachable controls, traps or missing critical announcements | Zero | Pending |

Record counts and the specific control or phrase that caused difficulty. Do not mark the gate complete with fewer than five participants or without the assistive-technology walkthrough. Repeat failed tasks after repair.
