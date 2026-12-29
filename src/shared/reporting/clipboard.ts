import { sanitizeUrlForStorage } from '../../rules/utils';
import { redactAllSecrets } from './report-builder';

/** A location that would require redaction must never reach the command clipboard. */
export function isCleanClipboardLocation(value: unknown): boolean {
  if (typeof value !== 'string' || value.length > 2048 || !/^https?:\/\//i.test(value) ||
      /[\s?#@'"\\\x00-\x1f\x7f]/.test(value)) return false;
  try {
    const url = new URL(value);
    if (url.username || url.password || sanitizeUrlForStorage(value) !== url.href ||
        (value !== url.href && value !== url.origin)) return false;
    const decoded = decodeURIComponent(url.pathname);
    return !/[\s%?#@'"\\\x00-\x1f\x7f\[\]{}*]/.test(decoded) && redactAllSecrets(decoded) === decoded &&
      sanitizeUrlForStorage(url.origin + decoded) === url.origin + decoded;
  } catch { return false; }
}
