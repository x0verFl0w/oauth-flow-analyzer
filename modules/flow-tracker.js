// modules/flow-tracker.js
// Correlates the multi-step OAuth dance into a single "flow" object using the
// state parameter (and falls back to tab-id when state is absent).

(function (root) {
  'use strict';

  function FlowTracker() {
    this.flows = new Map();      // flowId -> flow
    this.byState = new Map();    // state -> flowId
    this.byTab = new Map();      // tabId -> flowId (current)
    this.byCode = new Map();     // authorization code -> flowId
    this.requests = new Map();   // requestId -> { flowId, phase }
    this.maxFlows = 200;
  }

  FlowTracker.prototype._newId = function () {
    return 'f_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 8);
  };

  FlowTracker.prototype._evictIfNeeded = function () {
    if (this.flows.size <= this.maxFlows) return;
    // remove oldest
    const oldest = [...this.flows.values()].sort((a, b) => a.startTime - b.startTime)[0];
    if (oldest) this.deleteFlow(oldest.id);
  };

  FlowTracker.prototype.startFlow = function (init) {
    const id = this._newId();
    const flow = {
      id,
      state: init.state || null,
      nonce: init.nonce || null,
      tabId: init.tabId,
      provider: init.provider || null,
      responseType: init.responseType || null,
      scope: init.scope || null,
      clientId: init.clientId || null,
      redirectUri: init.redirectUri || null,
      pkce: init.pkce || null,
      authParams: init.authParams || {},
      tokenParams: null,
      callbackParams: null,
      idToken: null,
      accessToken: null,
      authorizationCode: null,
      startTime: Date.now(),
      endTime: null,
      steps: [],
      findings: [],
    };
    this.flows.set(id, flow);
    if (flow.state) this.byState.set(flow.state, id);
    if (flow.tabId != null) this.byTab.set(flow.tabId, id);
    this._evictIfNeeded();
    return flow;
  };

  FlowTracker.prototype.findByState = function (state) {
    if (!state) return null;
    const id = this.byState.get(state);
    return id ? this.flows.get(id) : null;
  };

  FlowTracker.prototype.findByTab = function (tabId) {
    if (tabId == null) return null;
    const id = this.byTab.get(tabId);
    return id ? this.flows.get(id) : null;
  };

  FlowTracker.prototype.findByCode = function (code) {
    if (!code) return null;
    const id = this.byCode.get(code);
    return id ? this.flows.get(id) : null;
  };

  FlowTracker.prototype.linkCode = function (flowId, code) {
    if (!code) return;
    this.byCode.set(code, flowId);
  };

  FlowTracker.prototype.linkRequest = function (requestId, flowId, phase) {
    this.requests.set(requestId, { flowId, phase });
  };

  FlowTracker.prototype.findByRequestId = function (requestId) {
    const meta = this.requests.get(requestId);
    if (!meta) return null;
    return { meta, flow: this.flows.get(meta.flowId) || null };
  };

  FlowTracker.prototype.addStep = function (flowId, step) {
    const f = this.flows.get(flowId);
    if (!f) return;
    step.t = step.t || Date.now();
    step.id = step.id || (f.steps.length + 1);
    f.steps.push(step);
  };

  FlowTracker.prototype.addFindings = function (flowId, findings, stepId) {
    const f = this.flows.get(flowId);
    if (!f || !findings || !findings.length) return;
    for (const finding of findings) {
      if (!finding) continue;
      const enriched = Object.assign({}, finding, {
        t: Date.now(),
        flowId,
        stepId: stepId || null,
      });
      f.findings.push(enriched);
    }
  };

  FlowTracker.prototype.update = function (flowId, patch) {
    const f = this.flows.get(flowId);
    if (!f) return;
    Object.assign(f, patch);
  };

  FlowTracker.prototype.complete = function (flowId) {
    const f = this.flows.get(flowId);
    if (!f) return;
    f.endTime = Date.now();
  };

  FlowTracker.prototype.deleteFlow = function (flowId) {
    const f = this.flows.get(flowId);
    if (!f) return;
    if (f.state) this.byState.delete(f.state);
    if (f.tabId != null && this.byTab.get(f.tabId) === flowId) this.byTab.delete(f.tabId);
    if (f.authorizationCode) this.byCode.delete(f.authorizationCode);
    for (const [rid, meta] of this.requests) {
      if (meta.flowId === flowId) this.requests.delete(rid);
    }
    this.flows.delete(flowId);
  };

  FlowTracker.prototype.list = function () {
    return [...this.flows.values()].sort((a, b) => b.startTime - a.startTime);
  };

  FlowTracker.prototype.clear = function () {
    this.flows.clear();
    this.byState.clear();
    this.byTab.clear();
    this.byCode.clear();
    this.requests.clear();
  };

  // OAuth-URL classification & param extraction utilities the tracker needs.
  const OAUTH_URL_PATTERNS = [
    { kind: 'authorize', re: /\/(?:oauth2?|connect|login\/oauth)\/(?:authorize|auth)\b/i },
    { kind: 'authorize', re: /\/authorize(?:[/?]|$)/i },
    { kind: 'token',     re: /\/(?:oauth2?|connect)\/token\b/i },
    { kind: 'token',     re: /\/token(?:[/?]|$)/i },
    { kind: 'userinfo',  re: /\/userinfo\b/i },
    { kind: 'callback',  re: /\/(?:callback|redirect_uri|auth\/callback|oauth\/callback|oidc\/callback|signin-oidc)\b/i },
  ];

  function classifyOAuthURL(urlString) {
    if (!urlString) return null;
    const lower = urlString.toLowerCase();
    // token endpoints first (more specific)
    for (const p of OAUTH_URL_PATTERNS) {
      if (p.re.test(lower)) return p.kind;
    }
    return null;
  }

  function detectProvider(host) {
    if (!host) return null;
    host = host.toLowerCase();
    if (host.includes('accounts.google.com') || host.endsWith('googleapis.com')) return 'Google';
    if (host.includes('login.microsoftonline.com') || host.includes('live.com')) return 'Microsoft';
    if (host.includes('github.com')) return 'GitHub';
    if (host.includes('gitlab.com')) return 'GitLab';
    if (host.includes('facebook.com')) return 'Facebook';
    if (host.includes('appleid.apple.com')) return 'Apple';
    if (host.includes('okta.com')) return 'Okta';
    if (host.includes('auth0.com')) return 'Auth0';
    if (host.includes('login.salesforce.com') || host.includes('my.salesforce.com')) return 'Salesforce';
    if (host.includes('cognito-idp')) return 'AWS Cognito';
    if (host.includes('ping') || host.includes('pingidentity')) return 'PingIdentity';
    return null;
  }

  root.OAE_FlowTracker = { FlowTracker, classifyOAuthURL, detectProvider };
})(typeof self !== 'undefined' ? self : this);
