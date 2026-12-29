export const ALERT_PREFIX = 'privacy.notice.';
export const TRUST_PREFIX = 'privacy.allowed.';
export const MAX_SOURCES = 32;

export const featureNames = {
  camera: 'Camera',
  microphone: 'Microphone',
  geolocation: 'Location',
  'display-capture': 'Screen sharing',
  'clipboard-read': 'Clipboard reading',
  'local-fonts': 'Local fonts',
  'window-management': 'Window management',
  'accelerometer': 'Accelerometer',
  'gyroscope': 'Gyroscope',
  'magnetometer': 'Magnetometer',
} as const;

export interface PrivacyNotice {
  site: string;
  blocked: string[];
  sources: string[];
  limited: boolean;
}

export function approvals(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string').slice(0, 100) : [];
}

export function needsReview(notice: PrivacyNotice, trusted: string[]): boolean {
  return notice.blocked.length > 0 || notice.sources.some(origin => !trusted.includes(origin));
}
