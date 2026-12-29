/**
 * Accessible keyboard- and touch-friendly inline glossary popover controller.
 * Never uses hover-only tooltips or innerHTML.
 */
import { SETTINGS_GLOSSARY, type GlossaryTermId } from './settings-glossary';

let activeButton: HTMLButtonElement | null = null;
let activePopover: HTMLElement | null = null;
let listenersBound = false;

export function closeActiveGlossaryPopover(restoreFocus = false): boolean {
  if (!activePopover || !activeButton) return false;
  const btn = activeButton;
  activePopover.remove();
  btn.setAttribute('aria-expanded', 'false');
  btn.removeAttribute('aria-controls');
  activePopover = null;
  activeButton = null;
  if (restoreFocus && btn.isConnected) {
    btn.focus();
  }
  return true;
}

function createPopoverElement(termId: GlossaryTermId, buttonEl: HTMLButtonElement, popoverId: string): HTMLElement {
  const entry = SETTINGS_GLOSSARY[termId];
  const card = document.createElement('div');
  card.className = 'glossary-popover';
  card.id = popoverId;
  card.setAttribute('role', 'region');
  card.setAttribute('aria-label', `Explanation: ${entry.term}`);

  const header = document.createElement('div');
  header.className = 'glossary-popover-header';

  const title = document.createElement('strong');
  title.className = 'glossary-popover-title';
  title.textContent = entry.term;

  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'glossary-popover-close';
  closeBtn.setAttribute('aria-label', `Close ${entry.term} explanation`);
  closeBtn.textContent = '×';
  closeBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    closeActiveGlossaryPopover(true);
  });

  header.appendChild(title);
  header.appendChild(closeBtn);

  const summary = document.createElement('p');
  summary.className = 'glossary-popover-text';
  summary.textContent = entry.explanation;

  const effect = document.createElement('p');
  effect.className = 'glossary-popover-effect';
  effect.textContent = entry.effectOrExample;

  card.appendChild(header);
  card.appendChild(summary);
  card.appendChild(effect);

  // Stop clicks inside card from collapsing via document listener
  card.addEventListener('click', (e) => e.stopPropagation());
  // Support Escape from inside the popover itself (e.g., close button focused)
  card.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      closeActiveGlossaryPopover(true);
    }
  });
  buttonEl.setAttribute('aria-controls', popoverId);
  return card;
}

function toggleGlossaryPopover(btn: HTMLButtonElement, termId: GlossaryTermId): void {
  if (activeButton === btn && activePopover !== null) {
    closeActiveGlossaryPopover(false);
    return;
  }
  closeActiveGlossaryPopover(false);

  const popoverId = `glossary-popover-${termId}-${Math.random().toString(36).slice(2, 7)}`;
  const card = createPopoverElement(termId, btn, popoverId);
  const host = btn.closest('.settings-field-block, .settings-panel-section, .settings-section, .field-row, fieldset') ?? btn.parentElement;
  const row = btn.closest('#view-overview [data-help-row], #view-overview .posture-top-row, #view-overview .card-header-row');
  if (row) {
    row.insertAdjacentElement('afterend', card);
  } else if (host !== null) {
    const anchorRow = btn.closest('.settings-label-with-info, .settings-field-row, .settings-radio-option, label, legend, h2, h3');
    if (anchorRow !== null && anchorRow.parentElement === host && anchorRow.nextSibling !== null) {
      host.insertBefore(card, anchorRow.nextSibling);
    } else {
      host.appendChild(card);
    }
  } else {
    btn.insertAdjacentElement('afterend', card);
  }
  btn.setAttribute('aria-expanded', 'true');
  activeButton = btn;
  activePopover = card;
}

export function createGlossaryInfoButton(termId: GlossaryTermId): HTMLButtonElement {
  const entry = SETTINGS_GLOSSARY[termId];
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'glossary-info-btn';
  btn.textContent = 'i';
  btn.setAttribute('aria-label', `Explain ${entry.term}`);
  btn.setAttribute('aria-expanded', 'false');
  btn.setAttribute('data-glossary-term', termId);
  btn.addEventListener('click', (e) => {
    e.preventDefault();
    e.stopPropagation();
    toggleGlossaryPopover(btn, termId);
  });
  btn.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && activeButton === btn) {
      e.preventDefault();
      e.stopPropagation();
      closeActiveGlossaryPopover(true);
    }
  });
  return btn;
}

/**
 * Populates every `[data-glossary-slot="<termId>"]` placeholder inside `root`
 * with an accessible `(i)` button, and attaches document-level dismiss handlers once.
 */
export function mountGlossaryButtons(root: ParentNode): void {
  const slots = root.querySelectorAll<HTMLElement>('[data-glossary-slot]');
  slots.forEach((slot) => {
    if (slot.childElementCount > 0) return;
    const rawTerm = slot.getAttribute('data-glossary-slot') as GlossaryTermId | null;
    if (rawTerm === null || !(rawTerm in SETTINGS_GLOSSARY)) return;
    slot.appendChild(createGlossaryInfoButton(rawTerm));
  });

  if (!listenersBound && typeof document !== 'undefined') {
    listenersBound = true;
    document.addEventListener('click', (e) => {
      if (!activePopover || !activeButton) return;
      const target = e.target as Node | null;
      if (target !== null && (activePopover.contains(target) || activeButton.contains(target))) {
        return;
      }
      closeActiveGlossaryPopover(false);
    });
    document.addEventListener('focusin', (e) => {
      if (!activePopover || !activeButton) return;
      const target = e.target as Node | null;
      if (target !== null && (activePopover.contains(target) || activeButton.contains(target))) {
        return;
      }
      closeActiveGlossaryPopover(false);
    });
  }
}
