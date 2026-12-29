/**
 * tests/sidepanel-ui-fixes.test.ts — Unit tests for ACULYX UI Fix Plan
 *
 * Verifies:
 *  - Radar legibility fixes (CSS ring fill:none, axis strokes, axis labels)
 *  - Radar defensive paint attributes and keyboard accessibility
 *  - In-panel Settings overlay structure, controls, and appearance preview
 *  - Sidepanel header wordmark branding
 *  - Overview recent findings card and flexible scrolling
 *  - Design token font hierarchy and motion system
 */

import { describe, it, expect } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { SETTINGS_GLOSSARY } from '../src/shared/settings-glossary';

describe('ACULYX UI Fix Plan — Sidepanel Verification', () => {
  const htmlPath = path.resolve(__dirname, '../src/sidepanel/sidepanel.html');
  const cssPath = path.resolve(__dirname, '../src/sidepanel/sidepanel.css');
  const tsPath = path.resolve(__dirname, '../src/sidepanel/sidepanel.ts');
  const fullSettingsPath = path.resolve(__dirname, '../src/sidepanel/settings-full.ts');
  const tokensPath = path.resolve(__dirname, '../src/shared/design-tokens.css');

  const html = fs.readFileSync(htmlPath, 'utf-8');
  const css = fs.readFileSync(cssPath, 'utf-8');
  const ts = fs.readFileSync(tsPath, 'utf-8');
  const fullSettingsTs = fs.readFileSync(fullSettingsPath, 'utf-8');
  const tokens = fs.readFileSync(tokensPath, 'utf-8');

  describe('1. Vulnerability Radar Legibility & Accessibility', () => {
    it('defines .radar-ring with fill: none in sidepanel.css', () => {
      expect(css).toMatch(/\.radar-ring\s*\{[^}]*fill:\s*none/);
      expect(css).toMatch(/\.radar-ring\s*\{[^}]*stroke:/);
    });

    it('defines .radar-axis and .radar-axis-label in sidepanel.css', () => {
      expect(css).toMatch(/\.radar-axis\s*\{[^}]*stroke:/);
      expect(css).toMatch(/\.radar-axis-label\s*\{[^}]*fill:/);
    });

    it('sets defensive SVG paint attributes in renderSidepanelRadar', () => {
      expect(ts).toContain("circle.setAttribute('fill', 'none')");
      expect(ts).toContain("circle.setAttribute('stroke', '#232038')");
      expect(ts).toContain("line.setAttribute('stroke', '#232038')");
      expect(ts).toContain("text.setAttribute('fill', '#7e9ab0')");
    });

    it('makes radar blips keyboard-focusable with role and aria-label', () => {
      expect(ts).toContain("blip.setAttribute('tabindex', '0')");
      expect(ts).toContain("blip.setAttribute('role', 'button')");
      expect(ts).toContain("blip.setAttribute('aria-label',");
      expect(ts).toContain("e.key === 'Enter' || e.key === ' '");
    });

    it('includes radar empty-state container and handling', () => {
      expect(css).toContain('.radar-empty-state');
      expect(ts).toContain('radar-empty-state');
      expect(ts).toContain('radar-empty-icon');
      expect(ts).toContain('radar-empty-text');
    });

    it('pauses radar sweep animation when hidden or inactive', () => {
      expect(ts).toContain("document.addEventListener('visibilitychange'");
      expect(ts).toContain('radarSweepEl.style.animationPlayState');
    });

    it('includes info option in radar severity filter matching all five displayed severities', () => {
      expect(html).toContain('<option value="info">Info</option>');
    });
  });

  describe('1a. Findings queue ordering', () => {
    it('uses a session-local ID checkpoint for New Only while preserving worker priority and pin independence', () => {
      const queueViewTs = fs.readFileSync(path.resolve(__dirname, '../src/leads/ranking/queue-view.ts'), 'utf8');
      expect(html).toContain('id="leads-set-checkpoint"');
      expect(html).toContain('id="leads-checkpoint-status"');
      expect(ts).toContain('sessionStorage.setItem(`aculyx-novelty-checkpoint:${scope}`');
      expect(queueViewTs).toContain("if (newOnly) {\n        const kind = classifyLeadNovelty(lead, checkpoint);");
      expect(queueViewTs).toContain('if (a.pinned === true && b.pinned !== true) return -1;');
      expect(queueViewTs).toContain('const priorityDelta = (b.priority ?? 0) - (a.priority ?? 0);');
      expect(queueViewTs).toContain('return b.timestamp - a.timestamp || a.id.localeCompare(b.id);');
      expect(queueViewTs).not.toContain('if (newOnly && lead.pinned === true) return false;');
    });
  });

  describe('2. In-Panel Settings Overlay', () => {
    it('has #view-settings overlay inside sidepanel.html', () => {
      expect(html).toContain('id="view-settings"');
      expect(html).toContain('class="settings-panel-overlay"');
      expect(html).toContain('id="settings-close-btn"');
    });

    it('provides monitoring mode radio controls', () => {
      expect(html).toContain('name="sp-monitoring-mode"');
      expect(html).toContain('id="sp-mode-per-site"');
      expect(html).toContain('id="sp-mode-all-sites"');
      expect(html).toContain('id="sp-mode-off"');
    });

    it('provides investigation feature toggles', () => {
      expect(html).toContain('id="sp-setting-leads"');
      expect(html).toContain('id="sp-setting-deep"');
      expect(html).toContain('id="sp-setting-cred"');
      expect(html).toContain('id="sp-setting-hunter"');
    });

    it('provides appearance selection controls', () => {
      expect(html).toContain('id="sp-setting-theme"');
      expect(html).toContain('id="sp-setting-density"');
      expect(html).toContain('id="sp-setting-motion"');
    });

    it('provides Save, Discard, Stay, and in-panel Scope navigation without calling openOptionsPage', () => {
      const popupTs = fs.readFileSync(path.resolve(__dirname, '../src/popup/popup.ts'), 'utf-8');
      expect(html).toContain('id="sp-settings-save-btn"');
      expect(html).toContain('id="sp-settings-discard-btn"');
      expect(html).toContain('id="sp-open-full-options-btn"');
      expect(html).toContain('id="confirm-modal-save-btn"');
      expect(ts).not.toMatch(/openOptionsPage\s*\(/);
      expect(fullSettingsTs).not.toMatch(/openOptionsPage\s*\(/);
      expect(popupTs).not.toMatch(/openOptionsPage\s*\(/);
    });

    it('renders every SETTINGS_GLOSSARY term ID in sidepanel.html and wires matching glossary slots in options.html', () => {
      const optionsHtml = fs.readFileSync(path.resolve(__dirname, '../src/options/options.html'), 'utf-8');
      const optionsTs = fs.readFileSync(path.resolve(__dirname, '../src/options/options.ts'), 'utf-8');

      for (const termId of Object.keys(SETTINGS_GLOSSARY)) {
        expect(
          html.includes(`data-glossary-slot="${termId}"`),
          `Expected data-glossary-slot="${termId}" in sidepanel.html`,
        ).toBe(true);
      }

      const requiredOptionsTerms = [
        'per-site-opt-in',
        'all-sites',
        'host-permission',
        'origin',
        'severity-filter',
        'site-grade',
        'researcher-triage',
        'cookie-sensitivity-rules',
        'data-retention',
        'incognito-isolation',
        'scope-profile',
        'lead-radar',
        'deep-parameter-analysis',
        'reconnaissance-memory',
        'operating-mode',
        'active-hunter-probe',
        'rate-limit',
        'program-headers',
        'credential-liveness',
        'media-passive-inventory',
        'ml-shadow-scoring',
        'review-dataset',
        'evaluation-mode',
      ];
      for (const termId of requiredOptionsTerms) {
        expect(
          optionsHtml.includes(`data-glossary-slot="${termId}"`),
          `Expected data-glossary-slot="${termId}" in options.html`,
        ).toBe(true);
      }
      expect(optionsHtml).toContain('id="options-compat-banner"');
      expect(optionsTs).toContain('mountGlossaryButtons(document)');
    });

    it('implements dirty-state, appearance preview, glossary popovers, and Hunter transition in sidepanel controllers', () => {
      expect(ts).toContain('initFullSidepanelSettings');
      expect(ts).toContain('openFullSettings');
      expect(ts).toContain('promptUnsavedSettings');
      expect(fullSettingsTs).toContain('closeIfCleanOrPrompt');
      expect(fullSettingsTs).toContain('isDirty');
      expect(fullSettingsTs).toContain('previewAppearance');
      expect(fullSettingsTs).toContain('playNinjaTransition');
    });
  });

  describe('3. Header Branding & Typography', () => {
    it('embeds original brand wordmark PNG in the sidepanel header', () => {
      expect(html).toMatch(/<img class="header-wordmark"\s+src="\.\.\/assets\/aculyx-wordmark\.png"\s+alt="ACULYX — Header &amp; Cookie Security Checker"/);
    });

    it('defines .header-wordmark styles in sidepanel.css', () => {
      expect(css).toMatch(/\.header-wordmark\s*\{[^}]*max-height:/);
      expect(css).toMatch(/\.header-wordmark\s*\{[^}]*object-fit:\s*contain/);
    });

    it('configures Space Grotesk and IBM Plex Mono font stacks in design-tokens.css', () => {
      expect(tokens).toContain("'Space Grotesk'");
      expect(tokens).toContain("'IBM Plex Mono'");
    });

    it('bundles @font-face declarations and OFL documentation', () => {
      expect(tokens).toContain("@font-face");
      const fontsDocPath = path.resolve(__dirname, '../src/assets/fonts/FONTS.md');
      expect(fs.existsSync(fontsDocPath)).toBe(true);
      const doc = fs.readFileSync(fontsDocPath, 'utf-8');
      expect(doc).toContain('Space Grotesk');
      expect(doc).toContain('IBM Plex Mono');
      expect(doc).toContain('OFL-1.1');
    });
  });

  describe('4. Overview Content & Flexible Scrolling', () => {
    it('sets min-height: 0 on views-container and panel-view for flex scrolling', () => {
      expect(css).toMatch(/\.views-container\s*\{[^}]*min-height:\s*0/);
      expect(css).toMatch(/\.panel-view\s*\{[^}]*min-height:\s*0/);
      expect(css).toContain('overscroll-behavior: contain');
      expect(css).toContain('.panel-view::-webkit-scrollbar');
    });

    it('includes recent findings card in sidepanel.html', () => {
      expect(html).toContain('class="overview-card recent-findings-card"');
      expect(html).toContain('id="overview-recent-list"');
      expect(html).toContain('id="overview-recent-count"');
    });

    it('renders recent findings safely in sidepanel.ts with safe DOM APIs', () => {
      expect(ts).toContain('renderRecentFindings');
      expect(ts).toContain('recent-finding-item');
      expect(ts).toContain('recent-finding-title');
      // Must not use innerHTML
      expect(ts).not.toContain('.innerHTML');
    });
  });

  describe('5. Motion & Interaction Feedback', () => {
    it('defines sliding active tab indicator via ::after', () => {
      expect(css).toContain('.nav-tab::after');
      expect(css).toContain('.nav-tab.active::after');
    });

    it('provides view fade-in animation', () => {
      expect(css).toContain('@keyframes viewFadeIn');
      expect(css).toContain('animation: viewFadeIn');
    });

    it('provides card elevation and button press feedback', () => {
      expect(css).toMatch(/\.lead-card:hover\s*\{[^}]*transform:\s*translateY\(-1px\)/);
      expect(css).toMatch(/\.btn-primary:active[^\{]*\{[^}]*transform:\s*scale\(0\.97\)/);
    });

    it('provides radar blip entrance animation', () => {
      expect(css).toContain('@keyframes blipEntrance');
      expect(css).toMatch(/\.radar-blip\s*\{[^}]*animation:\s*blipEntrance/);
    });
  });

  describe('6. Account comparison privacy controls', () => {
    it('uses password inputs, explicit authorization consent, and a labelled result region', () => {
      expect(html).toContain('id="auth-compare-a" type="password" autocomplete="new-password"');
      expect(html).toContain('id="auth-compare-b" type="password" autocomplete="new-password"');
      expect(html).toContain('id="auth-compare-confirm" type="checkbox"');
      expect(html).toContain('id="auth-compare-result" aria-live="polite"');
    });

    it('requires consent before enabling the request action and clears both header fields after use and close', () => {
      expect(html).toContain('id="auth-compare-run" disabled');
      expect(ts).toContain('!confirm.checked');
      expect(ts).toContain('authA.value = \'\'');
      expect(ts).toContain('authB.value = \'\'');
      expect(ts).toContain("type: 'HUNTER_AUTH_COMPARE'");
    });

    it('renders only the structural result via textContent rather than HTML interpretation', () => {
      expect(ts).toContain('result.textContent = JSON.stringify(response?.result');
      expect(ts).not.toContain('result.innerHTML');
    });
  });
});
