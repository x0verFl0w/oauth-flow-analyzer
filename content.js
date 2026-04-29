// content.js — isolated-world bridge.
// Listens for window.postMessage from page-hook.js (running in MAIN world)
// and forwards relevant events to the background service worker.

(function () {
  'use strict';
  const MAGIC = 'OAE_BRIDGE_v1';

  window.addEventListener('message', (ev) => {
    // Only trust messages from this same window/frame.
    if (ev.source !== window) return;
    const data = ev.data;
    if (!data || data.__oae__ !== MAGIC) return;

    const { kind, payload } = data;
    switch (kind) {
      case 'TOKEN_RESPONSE':
        chrome.runtime.sendMessage({ type: 'CONTENT_TOKEN_RESPONSE', payload }).catch(() => {});
        break;
      case 'POSTMESSAGE':
        chrome.runtime.sendMessage({ type: 'CONTENT_POSTMESSAGE', payload }).catch(() => {});
        break;
      case 'FRAGMENT':
        chrome.runtime.sendMessage({ type: 'CONTENT_FRAGMENT', payload }).catch(() => {});
        break;
    }
  }, false);
})();
