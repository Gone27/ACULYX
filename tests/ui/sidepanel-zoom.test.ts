import { describe, it, expect } from 'vitest';
import {
  DEFAULT_SIDEPANEL_ZOOM,
  MIN_SIDEPANEL_ZOOM,
  MAX_SIDEPANEL_ZOOM,
  clampSidepanelZoom,
  computeWheelZoom,
  computePinchZoom,
  stepSidepanelZoom,
  formatZoomPercent,
  applyRootZoomStyles,
} from '../../src/shared/zoom';

describe('Sidepanel Lossless Pinch & Mouse Zoom Utilities', () => {
  it('clamps zoom levels cleanly between MIN and MAX bounds', () => {
    expect(clampSidepanelZoom(Number.NaN)).toBe(DEFAULT_SIDEPANEL_ZOOM);
    expect(clampSidepanelZoom(0.1)).toBe(MIN_SIDEPANEL_ZOOM);
    expect(clampSidepanelZoom(5.0)).toBe(MAX_SIDEPANEL_ZOOM);
    expect(clampSidepanelZoom(1.23456)).toBe(1.235);
  });

  it('zooms in on pinch-out (negative deltaY) and out on pinch-in (positive deltaY)', () => {
    const zoomedIn = computeWheelZoom(1, -120, 0);
    expect(zoomedIn).toBeGreaterThan(1);

    const zoomedOut = computeWheelZoom(1, 120, 0);
    expect(zoomedOut).toBeLessThan(1);

    // Smooth micro-deltas from Windows/macOS trackpad pinch do not stall at 1.0
    let z = 1;
    for (let i = 0; i < 10; i++) {
      z = computeWheelZoom(z, -4, 0);
    }
    expect(z).toBeGreaterThan(1.05);

    // Zero delta leaves zoom unchanged
    expect(computeWheelZoom(1.25, 0, 0)).toBe(1.25);

    // Line-mode delta scales properly
    expect(computeWheelZoom(1, -3, 1)).toBeGreaterThan(computeWheelZoom(1, -3, 0));
  });

  it('computes touchscreen multi-touch pinch ratios accurately', () => {
    // Spreading fingers apart (pinch out -> zoom in)
    expect(computePinchZoom(1, 100, 150)).toBe(1.5);
    // Pinching fingers closer together (pinch in -> zoom out)
    expect(computePinchZoom(1.5, 150, 100)).toBe(1);
    // Invalid distances fail closed to clamped start zoom
    expect(computePinchZoom(1.2, 0, 100)).toBe(1.2);
    expect(computePinchZoom(1.2, 100, -10)).toBe(1.2);
  });

  it('steps zoom deterministically and formats percentage badges', () => {
    expect(stepSidepanelZoom(1, 1)).toBe(1.1);
    expect(stepSidepanelZoom(1.1, 1)).toBe(1.2);
    expect(stepSidepanelZoom(1, -1)).toBe(0.9);
    expect(formatZoomPercent(1)).toBe('100%');
    expect(formatZoomPercent(1.234)).toBe('123%');
  });

  it('applies layout-level CSS zoom and --sp-zoom without transform: scale', () => {
    const props = new Map<string, string>();
    const mockEl = {
      style: {
        setProperty: (k: string, v: string) => {
          props.set(k, v);
        },
      },
    } as unknown as HTMLElement;

    const applied = applyRootZoomStyles(mockEl, 1.45);
    expect(applied).toBe(1.45);
    expect(props.get('--sp-zoom')).toBe('1.45');
    expect(props.get('zoom')).toBe('1.45');
    expect(props.has('transform')).toBe(false);
  });
});
