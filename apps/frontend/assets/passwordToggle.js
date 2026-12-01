/**
 * Shared accessible password visibility toggle controller across login, signup,
 * account linking, and password-management forms without clearing entered values.
 */
(function () {
  'use strict';

  function bindToggleButton(btn) {
    if (!btn || btn.dataset.pwBound === '1') return;
    btn.dataset.pwBound = '1';

    const targetId = btn.getAttribute('aria-controls') || btn.dataset.target;
    const input = targetId
      ? document.getElementById(targetId)
      : btn.closest('.password-field-wrap')?.querySelector('input');

    if (!input) return;

    const updateVisual = (isVisible) => {
      btn.setAttribute('aria-label', isVisible ? 'Hide password' : 'Show password');
      btn.setAttribute('aria-pressed', String(isVisible));
      btn.classList.toggle('visible', isVisible);
      const eyeOpen = btn.querySelector('.icon-eye-open');
      const eyeOff = btn.querySelector('.icon-eye-off');
      if (eyeOpen) eyeOpen.style.display = isVisible ? 'none' : 'block';
      if (eyeOff) eyeOff.style.display = isVisible ? 'block' : 'none';
    };

    updateVisual(input.type === 'text');

    btn.addEventListener('click', () => {
      const selStart = input.selectionStart;
      const selEnd = input.selectionEnd;
      const isCurrentlyHidden = input.type === 'password';
      input.type = isCurrentlyHidden ? 'text' : 'password';
      updateVisual(isCurrentlyHidden);
      if (typeof selStart === 'number' && typeof selEnd === 'number') {
        try {
          input.setSelectionRange(selStart, selEnd);
        } catch {
          // ignore selection restoration errors on unsupported input types
        }
      }
    });
  }

  function initPasswordToggles(root = document) {
    if (!root || typeof root.querySelectorAll !== 'function') return;
    root.querySelectorAll('[data-password-toggle]').forEach(bindToggleButton);
  }

  function resetPasswordVisibility(root = document) {
    if (!root || typeof root.querySelectorAll !== 'function') return;
    root.querySelectorAll('[data-password-toggle]').forEach((btn) => {
      const targetId = btn.getAttribute('aria-controls') || btn.dataset.target;
      const input = targetId
        ? document.getElementById(targetId)
        : btn.closest('.password-field-wrap')?.querySelector('input');
      if (input) input.type = 'password';
      btn.setAttribute('aria-label', 'Show password');
      btn.setAttribute('aria-pressed', 'false');
      btn.classList.remove('visible');
      const eyeOpen = btn.querySelector('.icon-eye-open');
      const eyeOff = btn.querySelector('.icon-eye-off');
      if (eyeOpen) eyeOpen.style.display = 'block';
      if (eyeOff) eyeOff.style.display = 'none';
    });
  }

  window.AgenticPasswordToggle = {
    initPasswordToggles,
    resetPasswordVisibility,
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => initPasswordToggles(document));
  } else {
    initPasswordToggles(document);
  }
})();
