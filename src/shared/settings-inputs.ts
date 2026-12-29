/** Validate text before it reaches extension storage or user-visible status messages. */
const cookieName = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/;

export function cookieListHasValues(text: string): boolean {
  return text.split(',').some(raw => raw.trim().length > 0 && !cookieName.test(raw.trim()));
}

export function normalizeCookieList(names: unknown): string[] {
  if (!Array.isArray(names)) return [];
  const result = new Set<string>();
  for (const item of names) {
    if (typeof item !== 'string') continue;
    const name = item.trim();
    if (cookieName.test(name)) result.add(name.toLowerCase());
  }
  return [...result];
}

/** Only an explicit web origin may select site data for deletion. */
export function parseDeletionOrigin(raw: string): string | null {
  const text = raw.trim();
  if (!/^https?:\/\/[^/?#@\\\s]+\/?$/i.test(text)) return null;
  try {
    const url = new URL(text);
    return url.hostname && !url.username && !url.password ? url.origin : null;
  } catch {
    return null;
  }
}
