import { describe, expect, it } from 'vitest';
import { refreshMessages, sessionMessages, supportPreview } from '../../src/shared/local-status';

describe('local diagnostic export', () => {
  it('drops arbitrary values, inherited names, arrays, and browser errors', () => {
    const marker = 'https://private.invalid/?token=PRIVATE-CANARY';
    for (const value of [marker, new Error(marker), ['session_read'], { url: marker }, '__proto__', 'constructor', 'toString']) {
      expect(JSON.parse(supportPreview(value, value))).toEqual({ version: 1, refresh: null, session: null });
    }
  });

  it('exports only bounded codes from their respective namespaces', () => {
    for (const refresh of Object.keys(refreshMessages)) {
      for (const session of Object.keys(sessionMessages)) {
        const preview = supportPreview(refresh, session);
        expect(preview.length).toBeLessThan(128);
        expect(JSON.parse(preview)).toEqual({ version: 1, refresh, session });
        expect(JSON.parse(supportPreview(session, refresh))).toEqual({ version: 1, refresh: null, session: null });
      }
    }
  });
});
