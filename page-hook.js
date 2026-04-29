// page-hook.js — runs in the page's MAIN world (so it can monkey-patch
// fetch / XMLHttpRequest / postMessage). It cannot use chrome.* APIs;
// instead it sends data to the isolated content script via window.postMessage
// using a magic source string.

(function () {
  'use strict';
  if (window.__OAE_HOOKED__) return;
  window.__OAE_HOOKED__ = true;

  const MAGIC = 'OAE_BRIDGE_v1';
  const TOKEN_PATH_RE = /\/(?:oauth2?|connect)\/token\b|\/token(?:[/?]|$)|\/oauth\/token\b/i;
  const MAX_BODY = 64 * 1024;

  function send(kind, payload) {
    try {
      window.postMessage({ __oae__: MAGIC, kind, payload }, '*');
    } catch (e) { /* ignore */ }
  }

  function isTokenURL(u) {
    try { return TOKEN_PATH_RE.test(new URL(u, location.href).pathname); }
    catch (e) { return false; }
  }

  // ---- fetch hook ----
  const origFetch = window.fetch;
  if (typeof origFetch === 'function') {
    window.fetch = function (input, init) {
      const url = typeof input === 'string' ? input : (input && input.url) || '';
      const tokenLike = isTokenURL(url);
      return origFetch.apply(this, arguments).then(async (resp) => {
        if (!tokenLike) return resp;
        try {
          const cloned = resp.clone();
          let body = '';
          try { body = await cloned.text(); } catch (e) { body = ''; }
          if (body.length > MAX_BODY) body = body.slice(0, MAX_BODY) + '…';
          send('TOKEN_RESPONSE', {
            url: resp.url || url,
            status: resp.status,
            body,
            method: (init && init.method) || 'GET',
          });
        } catch (e) { /* ignore */ }
        return resp;
      });
    };
  }

  // ---- XHR hook ----
  const XHR = window.XMLHttpRequest;
  if (XHR && XHR.prototype) {
    const origOpen = XHR.prototype.open;
    const origSend = XHR.prototype.send;

    XHR.prototype.open = function (method, url) {
      this.__oae_url = url;
      this.__oae_method = method;
      this.__oae_token = isTokenURL(url || '');
      return origOpen.apply(this, arguments);
    };

    XHR.prototype.send = function (body) {
      if (this.__oae_token) {
        const xhr = this;
        this.addEventListener('loadend', function () {
          try {
            let respBody = '';
            try { respBody = xhr.responseType === '' || xhr.responseType === 'text' ? xhr.responseText : ''; }
            catch (e) { respBody = ''; }
            if (respBody && respBody.length > MAX_BODY) respBody = respBody.slice(0, MAX_BODY) + '…';
            send('TOKEN_RESPONSE', {
              url: xhr.responseURL || xhr.__oae_url,
              status: xhr.status,
              body: respBody,
              method: xhr.__oae_method || 'GET',
            });
          } catch (e) { /* ignore */ }
        });
      }
      return origSend.apply(this, arguments);
    };
  }

  // ---- postMessage hook ----
  // Tap window.postMessage on every window/frame so we see token-like
  // payloads sent to wildcard origins.
  const origPostMessage = window.postMessage;
  window.postMessage = function (message, targetOrigin /*, transfer */) {
    try {
      let preview = '';
      if (typeof message === 'string') preview = message;
      else {
        try { preview = JSON.stringify(message); }
        catch (e) { preview = '[unserializable]'; }
      }
      if (preview.length > 4096) preview = preview.slice(0, 4096) + '…';
      // Don't recurse on our own bridge messages.
      if (!preview.includes(MAGIC)) {
        send('POSTMESSAGE', {
          targetOrigin: typeof targetOrigin === 'string' ? targetOrigin : '',
          pageOrigin: location.origin,
          preview,
        });
      }
    } catch (e) { /* ignore */ }
    return origPostMessage.apply(this, arguments);
  };

  // Fragment scrape on first load (implicit-flow callback handler).
  if (location.hash) {
    send('FRAGMENT', { url: location.href });
  }
  // And on hashchange.
  window.addEventListener('hashchange', () => {
    if (location.hash) send('FRAGMENT', { url: location.href });
  });
})();
