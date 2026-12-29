# ACULYX capability matrix

The standard and Hunter extensions share the same passive sensors. The CLI reads files or runs a user-selected URL audit. Settings and host grants control what the extension observes.

| Capability | Available in | Destination and authorization | Cookie and body handling | Retention and export |
| --- | --- | --- | --- | --- |
| Response headers and cookie attributes | Standard, Hunter | Browser events on monitored origins with host access | Reads attributes and selected headers | Local tab state and configured history. Select a report to export. |
| DevTools S4 | Standard, Hunter | Visible panel, granted page and response, policy checked locally and again by worker on submission | Reads eligible text in panel memory. Private and restricted tabs are blocked. | Worker accepts masked findings. Panel keeps up to 500 rows. |
| Media inventory | Standard, Hunter | Passive DOM, performance and response metadata on permitted pages | Records references and classification. Access is unchecked. | Document inventory in memory, separate seven-day dismissal records. Save coverage JSON exports aggregate counts and limits. Markdown and SARIF reports include document-wide coverage even when filters hide rows. The lead JSON export retains its array format. |
| Navigation HAR | Standard, Hunter | Local preview and Save HAR in Findings | Exports selected header vocabulary, timestamps, observed methods and status. Replaces resource locations with synthetic URLs. | File selected by the user. Entries without recorded methods are omitted. |
| Analyst dispositions | Standard, Hunter | Enable in Options and explicitly record a reason per finding | Stores categorical data, detector/version and review time | Local dataset, 180-day expiry, preview/export/delete. Up to 2,000 distinct reviewed items. |
| ML shadow ranking | Standard, Hunter | Opt-in local inference | Uses numeric features of sanitized leads | Advisory output. Dataset recording does not invoke training. |
| Hunter target verification | Hunter | Researcher-confirmed request to scoped target. Hunter manifest grants broad access. | Fetch omits browser credentials, uses manual redirects and bounded body sampling when needed. | Session ledger and lead verdict. |
| Provider credential check | Supported extension builds | Separate confirmation and provider host grant for supported issuer | Explicitly selected credential goes to its issuer. | Sanitized check result. |
| CLI HAR or JSON | CLI | Local file and selected capture | HAR importer removes credential header values | Report written to standard output. Imported HAR carries source metadata. |
| CLI URL audit | CLI | User-selected HTTP(S) target | Standalone HTTP client | Report written to standard output. |

Direct page eval calls are outside Deep Mode coverage. Wrapping native eval changes JavaScript's lexical scope semantics. The artifact regression checks that installation preserves the native binding.

### Validation limits

The offline CLI replay covers five seeded header findings and two synthetic benign inputs, including one informational observation. Named-app recall and live benign-page rates require separately pinned, labelled captures. No production precision or recall estimate follows from this fixture. The snapshot model remains experimental. Its review threshold is 500 explicit adjudications, including at least 100 positives and 100 negatives across multiple families.
