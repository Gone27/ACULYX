import { describe, expect, it, vi } from 'vitest';
import {
  appendBoundedLead,
  clearPanelLeads,
  MAX_DEVTOOLS_PANEL_LEADS,
  readContentIfAllowed,
} from '../src/devtools/capture';

describe('DevTools panel capture gate and bounded history', () => {
  it('does not read, process, or forward response content when the gate denies capture', async () => {
    const getContent = vi.fn<(callback: (content: string) => void) => void>();
    const processContent = vi.fn();
    const allowed = await readContentIfAllowed(() => Promise.resolve(false), { getContent }, processContent);

    expect(allowed).toBe(false);
    expect(getContent).not.toHaveBeenCalled();
    expect(processContent).not.toHaveBeenCalled();
  });

  it('fails closed when the background gate rejects or throws', async () => {
    const getContent = vi.fn<(callback: (content: string) => void) => void>();
    const processContent = vi.fn();

    expect(await readContentIfAllowed(() => Promise.reject(new Error('gate unavailable')), { getContent }, processContent)).toBe(false);
    expect(await readContentIfAllowed(() => Promise.resolve(undefined as unknown as boolean), { getContent }, processContent)).toBe(false);
    expect(getContent).not.toHaveBeenCalled();
    expect(processContent).not.toHaveBeenCalled();
  });

  it('reads and processes response content after an allow decision', async () => {
    const processContent = vi.fn();
    const getContent = vi.fn((callback: (content: string) => void) => callback('bounded fixture'));

    const allowed = await readContentIfAllowed(() => Promise.resolve(true), { getContent }, processContent);

    expect(allowed).toBe(true);
    expect(getContent).toHaveBeenCalledOnce();
    expect(processContent).toHaveBeenCalledWith('bounded fixture');
  });

  it('evicts the oldest finding and table row at the cap, then clears both stores', () => {
    const leads: number[] = [];
    const rows: number[] = [];
    for (let id = 0; id <= MAX_DEVTOOLS_PANEL_LEADS; id++) {
      appendBoundedLead(leads, id, (oldest) => {
        expect(rows.shift()).toBe(oldest);
      });
      rows.push(id);
    }

    expect(leads).toHaveLength(MAX_DEVTOOLS_PANEL_LEADS);
    expect(rows).toHaveLength(MAX_DEVTOOLS_PANEL_LEADS);
    expect(leads[0]).toBe(1);
    expect(rows[0]).toBe(1);
    expect(leads.at(-1)).toBe(MAX_DEVTOOLS_PANEL_LEADS);

    clearPanelLeads(leads, () => { rows.length = 0; });
    expect(leads).toEqual([]);
    expect(rows).toEqual([]);
  });
});
