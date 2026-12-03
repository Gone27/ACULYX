/**
 * Crisp layout-level zoom utilities for the ACULYX Sidepanel UI.
 *
 * Uses standardized CSS `zoom` (layout & vector re-rasterization) rather than
 * CSS `transform: scale(...)` so text, borders, SVGs, and high-DPI assets
 * render at maximum sharpness without compositor bitmap upscaling.
 */

export const DEFAULT_SIDEPANEL_ZOOM = 1;
export const MIN_SIDEPANEL_ZOOM = 0.65;
export const MAX_SIDEPANEL_ZOOM = 2.5;
export const ZOOM_BUTTON_STEP = 0.1;
export const SIDEPANEL_ZOOM_STORAGE_KEY = 'aculyx_sidepanel_zoom';

const MAX_WHEEL_DELTA_PX = 160;
const WHEEL_ZOOM_SENSITIVITY = 0.002;

/**
 * Clamps and normalizes a zoom factor to [0.65, 2.5] with 0.001 precision
 * so smooth trackpad pinch increments never stall on rounding.
 */
export function clampSidepanelZoom(value: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return DEFAULT_SIDEPANEL_ZOOM;
  }
  const bounded = Math.max(MIN_SIDEPANEL_ZOOM, Math.min(MAX_SIDEPANEL_ZOOM, value));
  return Math.round(bounded * 1000) / 1000;
}

/**
 * Computes the next zoom factor from a `WheelEvent` (`ctrlKey === true` from
 * trackpad two-finger pinch or Ctrl+mouse wheel).
 * Negative `deltaY` (pinch out / wheel up) zooms in; positive `deltaY` zooms out.
 */
export function computeWheelZoom(
  currentZoom: number,
  deltaY: number,
  deltaMode: number = 0,
): number {
  const base = clampSidepanelZoom(currentZoom);
  if (typeof deltaY !== 'number' || !Number.isFinite(deltaY) || deltaY === 0) {
    return base;
  }

  let pxDelta = deltaY;
  if (deltaMode === 1) {
    pxDelta *= 16;
  } else if (deltaMode === 2) {
    pxDelta *= 120;
  }

  const clampedDelta = Math.max(-MAX_WHEEL_DELTA_PX, Math.min(MAX_WHEEL_DELTA_PX, pxDelta));
  const factor = Math.exp(-clampedDelta * WHEEL_ZOOM_SENSITIVITY);
  return clampSidepanelZoom(base * factor);
}

/**
 * Computes the next zoom factor for a two-finger touchscreen pinch gesture.
 * Increasing finger distance zooms in; decreasing finger distance zooms out.
 */
export function computePinchZoom(
  startZoom: number,
  startDistance: number,
  currentDistance: number,
): number {
  const base = clampSidepanelZoom(startZoom);
  if (
    !Number.isFinite(startDistance) ||
    !Number.isFinite(currentDistance) ||
    startDistance <= 0 ||
    currentDistance <= 0
  ) {
    return base;
  }
  return clampSidepanelZoom(base * (currentDistance / startDistance));
}

/**
 * Computes the next stepped zoom level (+10% or -10%) rounded cleanly to 0.05/0.1 steps.
 */
export function stepSidepanelZoom(currentZoom: number, deltaSteps: number): number {
  const base = clampSidepanelZoom(currentZoom);
  const raw = Math.round((base + deltaSteps * ZOOM_BUTTON_STEP) * 100) / 100;
  return clampSidepanelZoom(raw);
}

export function formatZoomPercent(zoom: number): string {
  return `${Math.round(clampSidepanelZoom(zoom) * 100)}%`;
}

/**
 * Applies layout-level vector zoom to the document root (`--sp-zoom` + CSS `zoom`)
 * without bitmap-blurring `transform: scale()`.
 */
export function applyRootZoomStyles(rootEl: HTMLElement, zoom: number): number {
  const normalized = clampSidepanelZoom(zoom);
  rootEl.style.setProperty('--sp-zoom', String(normalized));
  rootEl.style.setProperty('zoom', String(normalized));
  return normalized;
}
