// ==UserScript==
// @name         Teams Lazy Reply (iPhone)
// @namespace    gresium
// @version      0.2
// @description  Double-tap any chat message in Teams (Safari, desktop mode) to reply to it.
// @match        https://teams.microsoft.com/*
// @match        https://teams.cloud.microsoft/*
// @grant        none
// @run-at       document-idle
// ==/UserScript==

(function () {
  'use strict';

  // What the "Reply" menu entry is called, depending on your Teams language
  const REPLY_WORDS = ['reply', 'antworten', 'répondre', 'rispondi', 'antwoorden', 'përgjigju'];
  const TIMEOUT_MS = 1500;
  const DOUBLE_TAP_MS = 350; // max time between the two taps
  const MAX_GAP_PX = 30;     // max distance between the two taps
  const MAX_DRAG_PX = 10;    // more movement than this = scrolling, not tapping

  // Stop Safari from zooming on double-tap (pinch-zoom still works)
  const style = document.createElement('style');
  style.textContent = 'html, body { touch-action: manipulation; }';
  document.documentElement.appendChild(style);

  function isReplyItem(el) {
    const label = (el.getAttribute('aria-label') || el.textContent || '').trim().toLowerCase();
    return REPLY_WORDS.some(w => label === w || label.startsWith(w));
  }

  // Poll until Teams has rendered its context menu, then grab the Reply entry
  function waitForReplyItem() {
    return new Promise(resolve => {
      const start = Date.now();
      (function check() {
        const item = [...document.querySelectorAll('[role="menuitem"]')].find(isReplyItem);
        if (item) return resolve(item);
        if (Date.now() - start > TIMEOUT_MS) return resolve(null);
        setTimeout(check, 50);
      })();
    });
  }

  function closeMenu() {
    const target = document.activeElement || document.body;
    target.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true }));
  }

  // Places where a double-tap should keep doing its normal thing
  function shouldIgnore(el) {
    return !!el.closest(
      '[contenteditable="true"], input, textarea, [role="textbox"], ' +
      'nav, [role="navigation"], [role="tree"], [role="toolbar"], ' +
      '[role="menu"], [role="menuitem"], a[href], button'
    );
  }

  async function replyTo(target, x, y) {
    window.getSelection()?.removeAllRanges();

    // Open the same menu you get when you right-click a message on desktop
    target.dispatchEvent(new MouseEvent('contextmenu', {
      bubbles: true, cancelable: true, view: window,
      button: 2, clientX: x, clientY: y,
    }));

    const item = await waitForReplyItem();
    if (item) item.click(); // quote lands in the compose box, keyboard opens
    else closeMenu();       // it wasn't a message
  }

  // Home-made double-tap detection (iOS Safari doesn't fire dblclick reliably)
  let touchStart = null;
  let lastTap = null;

  document.addEventListener('touchstart', e => {
    if (e.touches.length !== 1) { touchStart = null; lastTap = null; return; }
    const p = e.touches[0];
    touchStart = { x: p.clientX, y: p.clientY };
  }, { capture: true, passive: true });

  document.addEventListener('touchend', e => {
    if (!touchStart || e.touches.length > 0 || e.changedTouches.length !== 1) return;
    const p = e.changedTouches[0];
    const t = e.target;

    // Finger moved = scroll, not a tap
    if (Math.hypot(p.clientX - touchStart.x, p.clientY - touchStart.y) > MAX_DRAG_PX) {
      lastTap = null;
      return;
    }
    if (!(t instanceof Element) || shouldIgnore(t)) { lastTap = null; return; }

    const now = Date.now();
    const isDouble = lastTap &&
      now - lastTap.time < DOUBLE_TAP_MS &&
      Math.hypot(p.clientX - lastTap.x, p.clientY - lastTap.y) < MAX_GAP_PX;

    if (isDouble) {
      e.preventDefault(); // swallow the second tap so nothing else reacts to it
      lastTap = null;
      replyTo(t, p.clientX, p.clientY);
    } else {
      lastTap = { time: now, x: p.clientX, y: p.clientY };
    }
  }, { capture: true, passive: false });
})();
