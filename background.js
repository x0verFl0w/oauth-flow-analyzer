// background.js — service worker
// Wires together: webRequest interceptor → FlowTracker → analysis modules → IDB → side panel.

importScripts(
  'modules/entropy.js',
  'modules/pkce.js',
  'modules/redirect.js',
  'modules/token-leak.js',
  'modules/jwt.js',
  'modules/flow-tracker.js'
);

const tracker = new self.OAE_FlowTracker.FlowTracker();
const seenAuthorizationCodes = new Set();
const inflightRequests = new Map();   // requestId -> { url, method, requestHeaders, body, t0 }

// --------- Settings ---------
const DEFAULT_SETTINGS = {
  enabled: true,
  modules: {
    entropy: true,
    pkce: true,
    redirect: true,
    tokenLeak: true,
    implicit: true,
    nonce: true,
    jwt: true,
  },
  entropyMinBits: 3.0,
  persist: true,
  retainHours: 72,
};

let settings = Object.assign({}, DEFAULT_SETTINGS);

chrome.storage.local.get('settings').then(({ settings: stored }) => {
  if (stored) settings = Object.assign({}, DEFAULT_SETTINGS, stored);
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.settings) {
    settings = Object.assign({}, DEFAULT_SETTINGS, changes.settings.newValue || {});
  }
});

// --------- Side-panel wiring ---------
chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});

function broadcast(type, payload) {
  chrome.runtime.sendMessage({ type, payload }).catch(() => {
    // No receivers (panel closed); fine.
  });
}

// --------- IndexedDB persistence ---------
const IDB_NAME = 'oauth-analyzer';
const IDB_VERSION = 1;
let _dbPromise = null;
function openDB() {
  if (_dbPromise) return _dbPromise;
  _dbPromise = new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_NAME, IDB_VERSION);
    req.onupgradeneeded = (e) => {
      const db = e.target.result;
      if (!db.objectStoreNames.contains('flows')) {
        const store = db.createObjectStore('flows', { keyPath: 'id' });
        store.createIndex('startTime', 'startTime');
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  return _dbPromise;
}

async function persistFlow(flow) {
  if (!settings.persist) return;
  try {
    const db = await openDB();
    await new Promise((resolve, reject) => {
      const tx = db.transaction('flows', 'readwrite');
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
      tx.objectStore('flows').put(JSON.parse(JSON.stringify(flow)));
    });
  } catch (e) { /* swallow */ }
}

async function loadAllFlows() {
  try {
    const db = await openDB();
    return await new Promise((resolve, reject) => {
      const tx = db.transaction('flows', 'readonly');
      const req = tx.objectStore('flows').getAll();
      req.onsuccess = () => resolve(req.result || []);
      req.onerror = () => reject(req.error);
    });
  } catch (e) { return []; }
}

async function purgeOldFlows() {
  try {
    const cutoff = Date.now() - settings.retainHours * 3600 * 1000;
    const db = await openDB();
    await new Promise((resolve, reject) => {
      const tx = db.transaction('flows', 'readwrite');
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
      const store = tx.objectStore('flows');
      const idx = store.index('startTime');
      const range = IDBKeyRange.upperBound(cutoff);
      idx.openCursor(range).onsuccess = (e) => {
        const cursor = e.target.result;
        if (cursor) { cursor.delete(); cursor.continue(); }
      };
    });
  } catch (e) { /* swallow */ }
}

async function deleteFlowFromIDB(flowId) {
  try {
    const db = await openDB();
    await new Promise((resolve, reject) => {
      const tx = db.transaction('flows', 'readwrite');
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
      tx.objectStore('flows').delete(flowId);
    });
  } catch (e) {}
}

async function clearIDB() {
  try {
    const db = await openDB();
    await new Promise((resolve, reject) => {
      const tx = db.transaction('flows', 'readwrite');
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
      tx.objectStore('flows').clear();
    });
  } catch (e) {}
}

// Hydrate previous session into the in-memory tracker on startup.
(async function hydrate() {
  await purgeOldFlows();
  const flows = await loadAllFlows();
  for (const f of flows) {
    tracker.flows.set(f.id, f);
    if (f.state) tracker.byState.set(f.state, f.id);
    if (f.authorizationCode) tracker.byCode.set(f.authorizationCode, f.id);
  }
  broadcast('FLOWS_HYDRATED', { flows: tracker.list() });
})();

// --------- Helpers ---------
function searchParamsFromURL(urlString) {
  try { return new URL(urlString).searchParams; } catch (e) { return new URLSearchParams(); }
}

function paramsObject(searchParams) {
  const out = {};
  for (const [k, v] of searchParams) out[k] = v;
  return out;
}

function parseRequestBody(details) {
  // Returns { params, raw }
  if (!details.requestBody) return { params: {}, raw: null };
  if (details.requestBody.formData) {
    const out = {};
    for (const k in details.requestBody.formData) {
      out[k] = details.requestBody.formData[k][0];
    }
    return { params: out, raw: null };
  }
  if (details.requestBody.raw && details.requestBody.raw[0] && details.requestBody.raw[0].bytes) {
    try {
      const text = new TextDecoder().decode(details.requestBody.raw[0].bytes);
      const sp = new URLSearchParams(text);
      const params = {};
      for (const [k, v] of sp) params[k] = v;
      return { params, raw: text };
    } catch (e) {
      return { params: {}, raw: '<binary body>' };
    }
  }
  return { params: {}, raw: null };
}

function classify(urlString) {
  return self.OAE_FlowTracker.classifyOAuthURL(urlString);
}

function isOAuthURL(urlString) {
  return classify(urlString) != null;
}

function emitFlow(flow) {
  broadcast('FLOW_UPDATED', { flow });
  persistFlow(flow);
}

// --------- onBeforeRequest: capture auth + token + callback requests ---------
chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (!settings.enabled) return;
    if (!isOAuthURL(details.url)) return;

    const phase = classify(details.url);
    const url = (() => { try { return new URL(details.url); } catch (e) { return null; } })();
    if (!url) return;
    const queryParams = paramsObject(url.searchParams);
    const body = parseRequestBody(details);

    inflightRequests.set(details.requestId, {
      url: details.url,
      method: details.method,
      tabId: details.tabId,
      type: details.type,
      phase,
      t0: Date.now(),
      bodyParams: body.params,
      bodyRaw: body.raw,
    });

    if (phase === 'authorize') handleAuthorize(details, url, queryParams);
    else if (phase === 'token') handleToken(details, url, queryParams, body.params);
    else if (phase === 'callback') handleCallback(details, url, queryParams);
  },
  { urls: ['<all_urls>'] },
  ['requestBody']
);

// --------- onSendHeaders: enrich with request headers ---------
chrome.webRequest.onSendHeaders.addListener(
  (details) => {
    const meta = inflightRequests.get(details.requestId);
    if (!meta) return;
    meta.requestHeaders = details.requestHeaders;

    // Referer leak check on any captured OAuth-adjacent request.
    if (settings.modules.tokenLeak) {
      const hit = self.OAE_TokenLeak.analyzeRefererLeak(details.requestHeaders, details.url);
      if (hit.findings.length) {
        const link = tracker.findByRequestId(details.requestId);
        if (link && link.flow) {
          tracker.addFindings(link.flow.id, hit.findings, link.meta.phase);
          emitFlow(link.flow);
        }
      }
    }
  },
  { urls: ['<all_urls>'] },
  ['requestHeaders', 'extraHeaders']
);

// --------- onHeadersReceived: capture response headers + Location for redirects ---------
chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    const meta = inflightRequests.get(details.requestId);
    if (!meta) return;
    meta.statusCode = details.statusCode;
    meta.responseHeaders = details.responseHeaders;

    // Capture 3xx Location to track the redirect chain.
    if (details.statusCode >= 300 && details.statusCode < 400) {
      const loc = headerValue(details.responseHeaders, 'location');
      if (loc) {
        const absLoc = absoluteURL(loc, details.url);
        const link = tracker.findByRequestId(details.requestId);
        if (link && link.flow) {
          tracker.addStep(link.flow.id, {
            phase: 'redirect',
            method: 'GET',
            url: absLoc,
            from: details.url,
            statusCode: details.statusCode,
          });
          // Pre-classify the destination for later correlation.
          if (classify(absLoc) === 'callback') {
            inspectCallbackURL(absLoc, link.flow);
          }
          emitFlow(link.flow);
        }
      }
    }
  },
  { urls: ['<all_urls>'] },
  ['responseHeaders', 'extraHeaders']
);

// --------- onBeforeRedirect: alternative redirect capture ---------
chrome.webRequest.onBeforeRedirect.addListener(
  (details) => {
    const link = tracker.findByRequestId(details.requestId);
    if (!link || !link.flow) return;
    tracker.addStep(link.flow.id, {
      phase: 'redirect',
      method: 'GET',
      url: details.redirectUrl,
      from: details.url,
      statusCode: details.statusCode,
    });
    if (classify(details.redirectUrl) === 'callback') {
      inspectCallbackURL(details.redirectUrl, link.flow);
    }
    emitFlow(link.flow);
  },
  { urls: ['<all_urls>'] }
);

chrome.webRequest.onCompleted.addListener(
  (details) => {
    const meta = inflightRequests.get(details.requestId);
    if (!meta) return;
    meta.endTime = Date.now();
    meta.statusCode = details.statusCode;
    inflightRequests.delete(details.requestId);
  },
  { urls: ['<all_urls>'] }
);

chrome.webRequest.onErrorOccurred.addListener(
  (details) => { inflightRequests.delete(details.requestId); },
  { urls: ['<all_urls>'] }
);

// --------- Phase handlers ---------
function handleAuthorize(details, url, params) {
  const responseType = params.response_type || '';
  const provider = self.OAE_FlowTracker.detectProvider(url.hostname);
  let flow = tracker.findByState(params.state);
  if (!flow) {
    flow = tracker.startFlow({
      state: params.state || null,
      nonce: params.nonce || null,
      tabId: details.tabId,
      provider,
      responseType,
      scope: params.scope || null,
      clientId: params.client_id || null,
      redirectUri: params.redirect_uri || null,
      authParams: params,
    });
  } else {
    tracker.update(flow.id, { authParams: params, provider, responseType });
  }
  tracker.linkRequest(details.requestId, flow.id, 'authorize');

  tracker.addStep(flow.id, {
    phase: 'authorize',
    method: details.method,
    url: details.url,
    queryParams: params,
    initiator: details.initiator,
    tabId: details.tabId,
  });

  // ---- run analyzers ----
  const findings = [];

  // 1. State entropy
  if (settings.modules.entropy) {
    const stateAnalysis = self.OAE_Entropy.analyzeState(params.state, { minBits: settings.entropyMinBits });
    flow.stateAnalysis = stateAnalysis;
    findings.push(...stateAnalysis.findings);
  }

  // 2. PKCE
  if (settings.modules.pkce) {
    const pkceA = self.OAE_PKCE.analyzeAuth(params);
    flow.pkce = pkceA;
    findings.push(...pkceA.findings);
  }

  // 3. Redirect URI
  if (settings.modules.redirect) {
    const redA = self.OAE_Redirect.analyzeRedirect(params.redirect_uri, details.url);
    findings.push(...redA.findings);
  }

  // 4. Token leakage in query (some IdPs erroneously echo tokens here)
  if (settings.modules.tokenLeak) {
    findings.push(...self.OAE_TokenLeak.analyzeQueryStringTokens(details.url).findings);
  }

  // 5. Implicit/hybrid flow detection
  if (settings.modules.implicit) {
    findings.push(...detectImplicit(responseType));
  }

  // 6. Nonce expectation
  if (settings.modules.nonce && /id_token/.test(responseType) && !params.nonce) {
    findings.push({
      severity: 'high',
      code: 'NONCE_MISSING',
      message: 'OIDC flow requesting id_token but no nonce parameter — replay protection cannot be enforced.',
    });
  }
  if (settings.modules.nonce && params.nonce) {
    const nonceAnalysis = self.OAE_Entropy.analyzeState(params.nonce, { minBits: settings.entropyMinBits });
    for (const f of nonceAnalysis.findings) {
      findings.push(Object.assign({}, f, {
        code: 'NONCE_' + f.code.replace(/^STATE_/, ''),
        message: f.message.replace(/state/g, 'nonce'),
      }));
    }
  }

  // Provider-detected info finding.
  if (provider) {
    findings.push({
      severity: 'info',
      code: 'PROVIDER_DETECTED',
      message: 'OAuth provider identified: ' + provider,
    });
  }
  findings.push({
    severity: 'info',
    code: 'FLOW_TYPE',
    message: 'Authorization request response_type=' + (responseType || '(missing)'),
  });

  tracker.addFindings(flow.id, findings, 'authorize');
  emitFlow(flow);
}

function handleToken(details, url, queryParams, bodyParams) {
  const code = bodyParams.code || queryParams.code;
  let flow = code ? tracker.findByCode(code) : null;
  if (!flow && details.tabId != null) flow = tracker.findByTab(details.tabId);
  if (!flow) {
    // Orphan token request — start a synthetic flow so we don't drop it.
    flow = tracker.startFlow({
      state: null,
      tabId: details.tabId,
      provider: self.OAE_FlowTracker.detectProvider(url.hostname),
      authParams: {},
    });
  }
  tracker.linkRequest(details.requestId, flow.id, 'token');
  tracker.update(flow.id, { tokenParams: bodyParams });

  tracker.addStep(flow.id, {
    phase: 'token',
    method: details.method,
    url: details.url,
    bodyParams,
    initiator: details.initiator,
    tabId: details.tabId,
  });

  const findings = [];

  // PKCE token-side analysis (async)
  if (settings.modules.pkce) {
    self.OAE_PKCE.analyzeToken(flow.pkce, bodyParams).then((pkceT) => {
      if (pkceT.findings.length) {
        tracker.addFindings(flow.id, pkceT.findings, 'token');
        emitFlow(flow);
      }
    }).catch(() => {});
  }

  // Code-reuse detection
  if (settings.modules.tokenLeak) {
    const cr = self.OAE_TokenLeak.analyzeCodeReuse(code, seenAuthorizationCodes);
    findings.push(...cr.findings);
  }

  // Token leakage in URL of the token request itself (rare but happens)
  if (settings.modules.tokenLeak) {
    findings.push(...self.OAE_TokenLeak.analyzeQueryStringTokens(details.url).findings);
  }

  // grant_type sanity
  const grant = (bodyParams.grant_type || '').toLowerCase();
  if (grant === 'password') {
    findings.push({
      severity: 'high',
      code: 'GRANT_PASSWORD',
      message: 'Token request uses Resource Owner Password grant — deprecated in OAuth 2.1; do not use for new clients.',
    });
  }
  if (grant === 'implicit') {
    findings.push({
      severity: 'high',
      code: 'GRANT_IMPLICIT',
      message: 'Token request uses implicit grant — removed in OAuth 2.1.',
    });
  }
  if (!grant) {
    findings.push({
      severity: 'medium',
      code: 'GRANT_MISSING',
      message: 'Token request has no grant_type parameter.',
    });
  }

  // client_secret in body of public-client flow is dubious
  if (bodyParams.client_secret && flow.pkce && flow.pkce.hasPKCE) {
    findings.push({
      severity: 'info',
      code: 'CLIENT_SECRET_WITH_PKCE',
      message: 'Token request supplies both client_secret and PKCE — likely a confidential client; ensure secret is never embedded in a public app.',
    });
  }

  tracker.addFindings(flow.id, findings, 'token');
  if (code) tracker.linkCode(flow.id, code);
  tracker.update(flow.id, { authorizationCode: code || flow.authorizationCode });
  emitFlow(flow);
}

function handleCallback(details, url, params) {
  let flow = tracker.findByState(params.state);
  if (!flow && details.tabId != null) flow = tracker.findByTab(details.tabId);
  if (!flow) {
    flow = tracker.startFlow({
      state: params.state || null,
      tabId: details.tabId,
      provider: self.OAE_FlowTracker.detectProvider(url.hostname),
      authParams: {},
    });
  }
  tracker.linkRequest(details.requestId, flow.id, 'callback');
  tracker.update(flow.id, { callbackParams: params });

  tracker.addStep(flow.id, {
    phase: 'callback',
    method: details.method,
    url: details.url,
    queryParams: params,
    tabId: details.tabId,
  });

  inspectCallbackURL(details.url, flow);
  emitFlow(flow);
}

function inspectCallbackURL(urlString, flow) {
  const findings = [];
  let url;
  try { url = new URL(urlString); } catch (e) { return; }

  // State validation
  if (settings.modules.entropy) {
    const cbState = url.searchParams.get('state') ||
      (url.hash ? new URLSearchParams(url.hash.slice(1)).get('state') : null);
    const v = self.OAE_Entropy.validateStateCallback(flow.state, cbState);
    findings.push(...v.findings);
  }

  // Authorization code in URL
  const code = url.searchParams.get('code');
  if (code) {
    flow.authorizationCode = code;
    tracker.linkCode(flow.id, code);
  }

  // Token leakage in fragment / query
  if (settings.modules.tokenLeak) {
    const frag = self.OAE_TokenLeak.analyzeFragmentTokens(urlString);
    findings.push(...frag.findings);
    findings.push(...self.OAE_TokenLeak.analyzeQueryStringTokens(urlString).findings);

    // capture access_token / id_token if delivered via fragment (implicit flow)
    if (frag.fragmentTokens) {
      for (const t of frag.fragmentTokens) {
        if (t.name === 'id_token') flow.idToken = t.value;
        if (t.name === 'access_token') flow.accessToken = t.value;
      }
    }
  }

  // Decode id_token if we have it
  if (settings.modules.jwt && flow.idToken) {
    runJWTAnalysis(flow, flow.idToken, findings);
  }

  tracker.addFindings(flow.id, findings, 'callback');
}

function runJWTAnalysis(flow, token, findings) {
  const decoded = self.OAE_JWT.decode(token);
  if (!decoded) {
    findings.push({
      severity: 'medium',
      code: 'JWT_UNDECODABLE',
      message: 'id_token does not parse as a JWT.',
    });
    return;
  }
  flow.idTokenDecoded = decoded;
  const analysis = self.OAE_JWT.analyze(decoded, {
    expectedNonce: flow.nonce,
    contextLooksPublic: true,
  });
  findings.push(...analysis.findings);
}

function detectImplicit(responseType) {
  const findings = [];
  if (!responseType) return findings;
  const types = responseType.split(/\s+/).filter(Boolean);
  if (types.includes('token')) {
    findings.push({
      severity: 'critical',
      code: 'IMPLICIT_FLOW',
      message: 'response_type=token (implicit flow) — deprecated by OAuth 2.0 BCP / OAuth 2.1 (tokens delivered in URL fragment, exposed to XSS, history, scripts).',
    });
  }
  if (types.includes('id_token') && !types.includes('code')) {
    findings.push({
      severity: 'high',
      code: 'OIDC_IMPLICIT',
      message: 'OIDC implicit flow (id_token without code) — superseded by Authorization Code + PKCE.',
    });
  }
  if (types.includes('token') && types.includes('code')) {
    findings.push({
      severity: 'high',
      code: 'HYBRID_FLOW_TOKEN',
      message: 'Hybrid flow includes "token" — access_token returned in fragment alongside the code.',
    });
  }
  return findings;
}

// --------- Helpers for headers/URLs ---------
function headerValue(headers, name) {
  if (!headers) return null;
  name = name.toLowerCase();
  for (const h of headers) {
    if (h && h.name && h.name.toLowerCase() === name) return h.value;
  }
  return null;
}

function absoluteURL(loc, base) {
  try { return new URL(loc, base).href; } catch (e) { return loc; }
}

// --------- webNavigation: catch fragment-only callbacks (implicit flow) ---------
chrome.webNavigation.onCommitted.addListener((details) => {
  if (!settings.enabled) return;
  if (!details.url) return;
  // If URL has fragment-borne tokens, attribute to flow by tabId.
  const hashIdx = details.url.indexOf('#');
  if (hashIdx < 0) return;
  const flow = tracker.findByTab(details.tabId);
  if (!flow) return;
  inspectCallbackURL(details.url, flow);
  emitFlow(flow);
});

// --------- Messages from content script + side panel ---------
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || !msg.type) return false;

  switch (msg.type) {
    case 'CONTENT_TOKEN_RESPONSE': {
      // payload: { url, status, body, tabId }
      handleContentTokenResponse(msg.payload, sender);
      sendResponse({ ok: true });
      return false;
    }
    case 'CONTENT_POSTMESSAGE': {
      handleContentPostMessage(msg.payload, sender);
      sendResponse({ ok: true });
      return false;
    }
    case 'CONTENT_FRAGMENT': {
      const flow = tracker.findByTab(sender.tab && sender.tab.id);
      if (flow) {
        inspectCallbackURL(msg.payload.url, flow);
        emitFlow(flow);
      }
      sendResponse({ ok: true });
      return false;
    }
    case 'PANEL_LIST_FLOWS': {
      sendResponse({ flows: tracker.list() });
      return false;
    }
    case 'PANEL_GET_FLOW': {
      sendResponse({ flow: tracker.flows.get(msg.payload.id) || null });
      return false;
    }
    case 'PANEL_CLEAR_ALL': {
      tracker.clear();
      seenAuthorizationCodes.clear();
      clearIDB().finally(() => {
        broadcast('FLOWS_CLEARED', {});
        sendResponse({ ok: true });
      });
      return true; // async
    }
    case 'PANEL_DELETE_FLOW': {
      tracker.deleteFlow(msg.payload.id);
      deleteFlowFromIDB(msg.payload.id).finally(() => {
        broadcast('FLOW_DELETED', { id: msg.payload.id });
        sendResponse({ ok: true });
      });
      return true;
    }
    case 'PANEL_DECODE_JWT': {
      const dec = self.OAE_JWT.decode(msg.payload.token);
      let analysis = { findings: [] };
      if (dec) analysis = self.OAE_JWT.analyze(dec, { contextLooksPublic: true });
      sendResponse({ decoded: dec, findings: analysis.findings });
      return false;
    }
    case 'PANEL_GET_SETTINGS': {
      sendResponse({ settings });
      return false;
    }
    case 'PANEL_SET_SETTINGS': {
      settings = Object.assign({}, DEFAULT_SETTINGS, msg.payload || {});
      chrome.storage.local.set({ settings });
      sendResponse({ ok: true, settings });
      return false;
    }
  }
  return false;
});

function handleContentTokenResponse(payload, sender) {
  const tabId = sender && sender.tab && sender.tab.id;
  const flow = tracker.findByTab(tabId) ||
    (payload.code ? tracker.findByCode(payload.code) : null);
  if (!flow) return;

  let parsed = null;
  try { parsed = JSON.parse(payload.body); } catch (e) { /* not JSON */ }

  const findings = [];
  if (parsed && typeof parsed === 'object') {
    if (parsed.id_token) {
      flow.idToken = parsed.id_token;
      if (settings.modules.jwt) runJWTAnalysis(flow, parsed.id_token, findings);
    }
    if (parsed.access_token) flow.accessToken = parsed.access_token;
    if (parsed.token_type && parsed.token_type.toLowerCase() !== 'bearer' &&
        parsed.token_type.toLowerCase() !== 'mac' && parsed.token_type.toLowerCase() !== 'dpop') {
      findings.push({
        severity: 'medium',
        code: 'TOKEN_TYPE_UNUSUAL',
        message: 'Unusual token_type returned: ' + parsed.token_type,
      });
    }
    if (parsed.refresh_token && self.OAE_JWT.looksLikeJWT(parsed.refresh_token)) {
      // Some servers return refresh as JWT; analyze opportunistically.
      const rt = self.OAE_JWT.decode(parsed.refresh_token);
      if (rt) {
        const a = self.OAE_JWT.analyze(rt, {});
        for (const f of a.findings) {
          findings.push(Object.assign({}, f, { code: 'REFRESH_' + f.code, message: f.message + ' [refresh_token]' }));
        }
      }
    }
  } else if (typeof payload.body === 'string') {
    // x-www-form-urlencoded fallback
    try {
      const sp = new URLSearchParams(payload.body);
      if (sp.get('id_token')) {
        flow.idToken = sp.get('id_token');
        if (settings.modules.jwt) runJWTAnalysis(flow, sp.get('id_token'), findings);
      }
      if (sp.get('access_token')) flow.accessToken = sp.get('access_token');
    } catch (e) {}
  }

  tracker.addStep(flow.id, {
    phase: 'token-response',
    url: payload.url,
    statusCode: payload.status,
    bodyPreview: typeof payload.body === 'string' ? payload.body.slice(0, 4096) : '',
  });

  tracker.addFindings(flow.id, findings, 'token-response');
  tracker.complete(flow.id);
  emitFlow(flow);
}

function handleContentPostMessage(payload, sender) {
  const tabId = sender && sender.tab && sender.tab.id;
  const flow = tracker.findByTab(tabId);
  if (!flow) return;
  const cls = self.OAE_TokenLeak.classifyPostMessageLeak(payload.targetOrigin, payload.preview);
  if (!cls.findings.length) return;
  tracker.addStep(flow.id, {
    phase: 'postMessage',
    targetOrigin: payload.targetOrigin,
    preview: payload.preview,
    pageOrigin: payload.pageOrigin,
  });
  tracker.addFindings(flow.id, cls.findings, 'postMessage');
  emitFlow(flow);
}

// --------- Periodic maintenance ---------
chrome.alarms?.create?.('oae-purge', { periodInMinutes: 60 });
chrome.alarms?.onAlarm?.addListener?.((alarm) => {
  if (alarm.name === 'oae-purge') purgeOldFlows();
});

// On click of toolbar icon, ensure side panel opens for active tab.
chrome.action.onClicked.addListener(async (tab) => {
  try { await chrome.sidePanel.open({ tabId: tab.id }); } catch (e) {}
});
