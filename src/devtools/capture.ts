export const MAX_DEVTOOLS_PANEL_LEADS = 500;

export interface DevToolsRequestContent {
  getContent(callback: (content: string) => void): void;
}

/** Do not read DevTools response content until the background grants the capture gate. */
export async function readContentIfAllowed(
  isAllowed: () => Promise<boolean>,
  request: DevToolsRequestContent,
  onContent: (content: string) => void,
): Promise<boolean> {
  try {
    if (await isAllowed() !== true) return false;
  } catch {
    return false;
  }
  request.getContent(onContent);
  return true;
}

/** Add a panel lead and evict the oldest row when the bounded panel history is full. */
export function appendBoundedLead<T>(
  leads: T[],
  lead: T,
  onEvict: (oldest: T) => void,
  limit = MAX_DEVTOOLS_PANEL_LEADS,
): void {
  leads.push(lead);
  while (leads.length > Math.max(0, limit)) {
    const oldest = leads.shift();
    if (oldest !== undefined) onEvict(oldest);
  }
}

export function clearPanelLeads<T>(leads: T[], onClear: () => void): void {
  leads.length = 0;
  onClear();
}
