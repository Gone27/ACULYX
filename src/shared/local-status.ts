/** The support format accepts only fixed codes. It never serializes errors or browser state. */
export const sessionMessages = {
  session_unavailable: 'This browser has no session storage. Temporary results stay in memory.',
  session_read: 'Could not read session storage. Saved records were left in place. Reopen the extension after checking browser storage access.',
  session_legacy: 'Older session results could not be linked to a page. Only the old temporary index was selected for removal.',
  session_schema: 'The temporary results format was invalid. Only that cache was selected for removal. Settings and local reviews are unchanged.',
  session_invalid_rows: 'Some temporary records were invalid or had conflicting IDs. They were skipped. Settings and local reviews are unchanged.',
  session_write: 'Session storage is unavailable. New results are held in memory only. Check browser storage space.',
  session_cleanup: 'Temporary data cleanup failed. Older results may still be stored. Check browser storage access before continuing.',
  session_restore: 'Temporary results could not be restored. Reopen the extension. Keep your settings and local reviews.',
} as const;

export type SessionIssue = keyof typeof sessionMessages;

export const refreshMessages = {
  timeout: 'The background service took longer than 8 seconds. Retry when the browser is responsive.',
  missing_response: 'The extension did not return a reply. Retry or reopen the panel.',
  invalid_response: 'The reply was incomplete or incompatible. Reopen the panel after the extension finishes updating.',
  stale_state: 'The reply belonged to a different page or an older update. Wait for navigation to finish and retry.',
  background_unavailable: 'The background service is unavailable. Reopen the panel to reconnect.',
  permission_error: 'Browser access could not be checked. Review extension permissions in your browser and retry.',
  settings_read: 'Saved settings could not be read. Check browser storage access and retry.',
  tab_unavailable: 'The browser could not identify the current tab. Select a regular web page and retry.',
  reload_failed: 'The browser did not reload the tab. Check the tab before reloading it yourself.',
} as const;
export type RefreshIssue = keyof typeof refreshMessages;

export function safeSessionIssue(value: unknown): SessionIssue | null {
  return typeof value === 'string' && Object.hasOwn(sessionMessages, value) ? value as SessionIssue : null;
}

export function supportPreview(refresh: unknown, session: unknown): string {
  const code = typeof refresh === 'string' && Object.hasOwn(refreshMessages, refresh) ? refresh : null;
  return JSON.stringify({ version: 1, refresh: code, session: safeSessionIssue(session) }, null, 2);
}
