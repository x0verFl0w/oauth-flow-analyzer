// sidepanel.js — UI controller for the side panel.
(function () {
  'use strict';

  const els = {
    flowList:   document.getElementById('flow-list'),
    flowCount:  document.getElementById('flow-count'),
    tabs:       document.querySelectorAll('.tab'),
    panels:     document.querySelectorAll('.tab-panel'),
    diagram:    document.getElementById('diagram'),
    flowMeta:   document.getElementById('flow-meta'),
    stepDetail: document.getElementById('step-detail'),
    stepDetailBody: document.getElementById('step-detail-body'),
    findingsList: document.getElementById('findings-list'),
    badgeFindings: document.getElementById('badge-findings'),
    requestsList: document.getElementById('requests-list'),
    requestDetail: document.getElementById('request-detail'),
    tokenInput: document.getElementById('token-input'),
    tokenPicker: document.getElementById('token-picker'),
    tokenOutput: document.getElementById('token-output'),
    btnDecode:  document.getElementById('btn-decode'),
    btnClear:   document.getElementById('btn-clear'),
    btnExport:  document.getElementById('btn-export'),
    settingsModules: document.getElementById('settings-modules'),
    setEntropy: document.getElementById('set-entropy'),
    setRetain:  document.getElementById('set-retain'),
    setPersist: document.getElementById('set-persist'),
    setEnabled: document.getElementById('set-enabled'),
    btnSaveSettings: document.getElementById('btn-save-settings'),
    btnResetSettings: document.getElementById('btn-reset-settings'),
    severityFilters: document.querySelectorAll('.severity-filter input[type="checkbox"]'),
  };

  // ---- in-memory state ----
  const state = {
    flows: new Map(),     // id -> flow
    selectedId: null,
    selectedStepIndex: null,
    activeTab: 'diagram',
    severityFilter: { critical: true, high: true, medium: true, low: true, info: true },
  };

  // ===========================================================
  // 1. Initial load + live update wiring
  // ===========================================================
  function init() {
    bindTabs();
    bindButtons();
    bindSeverityFilters();
    requestFlows();
    loadSettings();
    chrome.runtime.onMessage.addListener(onMessage);
  }

  function requestFlows() {
    chrome.runtime.sendMessage({ type: 'PANEL_LIST_FLOWS' }, (res) => {
      if (!res || !res.flows) return;
      state.flows.clear();
      for (const f of res.flows) state.flows.set(f.id, f);
      renderFlowList();
      if (!state.selectedId && res.flows.length) {
        selectFlow(res.flows[0].id);
      } else if (state.selectedId) {
        renderSelected();
      }
    });
  }

  function onMessage(msg) {
    if (!msg || !msg.type) return;
    if (msg.type === 'FLOW_UPDATED') {
      const f = msg.payload.flow;
      state.flows.set(f.id, f);
      renderFlowList();
      if (!state.selectedId) selectFlow(f.id);
      else if (state.selectedId === f.id) renderSelected();
    } else if (msg.type === 'FLOWS_HYDRATED') {
      state.flows.clear();
      for (const f of msg.payload.flows) state.flows.set(f.id, f);
      renderFlowList();
    } else if (msg.type === 'FLOW_DELETED') {
      state.flows.delete(msg.payload.id);
      if (state.selectedId === msg.payload.id) state.selectedId = null;
      renderFlowList();
      renderSelected();
    } else if (msg.type === 'FLOWS_CLEARED') {
      state.flows.clear();
      state.selectedId = null;
      renderFlowList();
      renderSelected();
    }
  }

  // ===========================================================
  // 2. Tabs
  // ===========================================================
  function bindTabs() {
    els.tabs.forEach((t) => t.addEventListener('click', () => {
      const name = t.dataset.tab;
      state.activeTab = name;
      els.tabs.forEach(x => x.classList.toggle('active', x === t));
      els.panels.forEach(p => p.classList.toggle('active', p.dataset.panel === name));
      renderSelected();
    }));
  }

  // ===========================================================
  // 3. Flow list rendering
  // ===========================================================
  function renderFlowList() {
    const flows = [...state.flows.values()].sort((a, b) => b.startTime - a.startTime);
    els.flowCount.textContent = String(flows.length);
    els.flowList.innerHTML = '';
    if (!flows.length) {
      const li = document.createElement('li');
      li.className = 'muted';
      li.style.cursor = 'default';
      li.textContent = 'No OAuth flows captured yet. Trigger a sign-in.';
      els.flowList.appendChild(li);
      return;
    }
    for (const f of flows) {
      const li = document.createElement('li');
      li.dataset.id = f.id;
      if (f.id === state.selectedId) li.classList.add('active');

      const left = document.createElement('div');
      left.innerHTML =
        '<div class="flow-title">' + escapeHTML(f.provider || hostFromAuth(f) || 'Unknown') +
        ' · ' + escapeHTML(f.responseType || '?') + '</div>' +
        '<div class="flow-sub">' +
          escapeHTML(formatTime(f.startTime)) + ' · ' +
          (f.steps || []).length + ' steps · client ' +
          escapeHTML(f.clientId || '?') +
        '</div>';

      const right = document.createElement('div');
      right.className = 'flow-sev';
      right.appendChild(severityPills(f));
      const actions = document.createElement('span');
      actions.className = 'flow-actions';
      const del = document.createElement('button');
      del.title = 'Delete';
      del.textContent = '×';
      del.addEventListener('click', (ev) => {
        ev.stopPropagation();
        chrome.runtime.sendMessage({ type: 'PANEL_DELETE_FLOW', payload: { id: f.id } });
      });
      actions.appendChild(del);
      right.appendChild(actions);

      li.appendChild(left);
      li.appendChild(right);
      li.addEventListener('click', () => selectFlow(f.id));
      els.flowList.appendChild(li);
    }
  }

  function severityPills(flow) {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of (flow.findings || [])) {
      if (counts[f.severity] != null) counts[f.severity]++;
    }
    const wrap = document.createElement('span');
    for (const sev of ['critical', 'high', 'medium', 'low', 'info']) {
      if (counts[sev] === 0) continue;
      const p = document.createElement('span');
      p.className = 'sev-pill sev-' + sev;
      p.textContent = sev[0].toUpperCase() + counts[sev];
      wrap.appendChild(p);
    }
    return wrap;
  }

  function hostFromAuth(flow) {
    const step = (flow.steps || []).find(s => s.phase === 'authorize');
    if (!step) return null;
    try { return new URL(step.url).host; } catch (e) { return null; }
  }

  // ===========================================================
  // 4. Selection / panel rendering dispatcher
  // ===========================================================
  function selectFlow(id) {
    state.selectedId = id;
    state.selectedStepIndex = null;
    renderFlowList();
    renderSelected();
  }

  function selectedFlow() {
    return state.selectedId ? state.flows.get(state.selectedId) : null;
  }

  function renderSelected() {
    const flow = selectedFlow();
    renderMeta(flow);
    if (state.activeTab === 'diagram') renderDiagram(flow);
    else if (state.activeTab === 'findings') renderFindings(flow);
    else if (state.activeTab === 'requests') renderRequests(flow);
    else if (state.activeTab === 'tokens') renderTokens(flow);
    updateBadges(flow);
  }

  function updateBadges(flow) {
    const n = flow ? (flow.findings || []).filter(f =>
      f.severity === 'critical' || f.severity === 'high' || f.severity === 'medium'
    ).length : 0;
    els.badgeFindings.textContent = String(n);
  }

  function renderMeta(flow) {
    if (!flow) { els.flowMeta.innerHTML = '<span class="muted">No flow selected.</span>'; return; }
    const rows = [
      ['Provider', flow.provider || '-'],
      ['Client ID', flow.clientId || '-'],
      ['Response type', flow.responseType || '-'],
      ['Scope', flow.scope || '-'],
      ['Redirect URI', flow.redirectUri || '-'],
      ['State', flow.state || '-'],
      ['Nonce', flow.nonce || '-'],
      ['Started', formatTime(flow.startTime)],
      ['Steps', String((flow.steps || []).length)],
      ['Findings', String((flow.findings || []).length)],
    ];
    els.flowMeta.innerHTML = rows.map(([k, v]) =>
      '<div class="kv"><span class="k">' + escapeHTML(k) + '</span><span class="v">' + escapeHTML(v) + '</span></div>'
    ).join('');
  }

  // ===========================================================
  // 5. Diagram tab
  // ===========================================================
  function renderDiagram(flow) {
    if (!flow) {
      window.OAE_Diagram.render(els.diagram, null);
      els.stepDetail.hidden = true;
      return;
    }
    window.OAE_Diagram.render(els.diagram, flow, {
      selectedStepIndex: state.selectedStepIndex,
      onSelect: (idx, step) => {
        state.selectedStepIndex = idx;
        showStepDetail(flow, idx, step);
        renderDiagram(flow);
      },
    });
  }

  function showStepDetail(flow, idx, step) {
    els.stepDetail.hidden = false;
    const findings = (flow.findings || []).filter(f => f && f.stepId === step.phase);
    const out = {
      step: '#' + (idx + 1) + ' (' + step.phase + ')',
      url: step.url || step.targetOrigin || null,
      method: step.method || null,
      statusCode: step.statusCode || null,
      queryParams: step.queryParams || null,
      bodyParams: step.bodyParams || null,
      bodyPreview: step.bodyPreview || null,
      from: step.from || null,
      tabId: step.tabId,
      timestamp: formatTime(step.t),
      findings: findings.map(f => ({ severity: f.severity, code: f.code, message: f.message })),
    };
    els.stepDetailBody.textContent = JSON.stringify(redact(out), null, 2);
  }

  // ===========================================================
  // 6. Findings tab
  // ===========================================================
  function bindSeverityFilters() {
    els.severityFilters.forEach(c => c.addEventListener('change', () => {
      const sev = c.dataset.sev;
      state.severityFilter[sev] = c.checked;
      renderFindings(selectedFlow());
    }));
  }

  function renderFindings(flow) {
    els.findingsList.innerHTML = '';
    if (!flow) return;
    const items = (flow.findings || []).filter(f => state.severityFilter[f.severity]);
    if (!items.length) {
      const li = document.createElement('li');
      li.className = 'muted';
      li.textContent = 'No findings match the current filters.';
      els.findingsList.appendChild(li);
      return;
    }
    // ordering: severity rank, then time
    const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    items.sort((a, b) => (rank[a.severity] - rank[b.severity]) || ((a.t || 0) - (b.t || 0)));
    for (const f of items) {
      const li = document.createElement('li');
      li.className = 'sev-' + f.severity;
      li.innerHTML =
        '<span class="sev-icon">' + sevIcon(f.severity) + '</span>' +
        '<div>' +
          '<div class="finding-title">[' + escapeHTML((f.severity || '').toUpperCase()) + '] ' + escapeHTML(f.code || '') + '</div>' +
          '<div class="finding-msg">' + escapeHTML(f.message || '') + '</div>' +
          (f.evidence ? '<div class="finding-evidence">' + escapeHTML(f.evidence) + '</div>' : '') +
          '<div class="muted small">step: ' + escapeHTML(f.stepId || '-') + ' · ' + formatTime(f.t) + '</div>' +
        '</div>';
      els.findingsList.appendChild(li);
    }
  }

  function sevIcon(s) {
    return s === 'critical' ? '🔴'
         : s === 'high'     ? '🟠'
         : s === 'medium'   ? '🟡'
         : s === 'low'      ? '🟤'
         :                    '🔵';
  }

  // ===========================================================
  // 7. Requests tab
  // ===========================================================
  function renderRequests(flow) {
    els.requestsList.innerHTML = '';
    els.requestDetail.hidden = true;
    if (!flow) return;
    (flow.steps || []).forEach((step, i) => {
      const li = document.createElement('li');
      const phase = step.phase || 'unknown';
      li.innerHTML =
        '<span class="phase phase-' + escapeHTML(phase) + '">' + escapeHTML(phase) + '</span>' +
        '<span>' + (step.method ? escapeHTML(step.method) + ' ' : '') +
        escapeHTML(ellipsize(step.url || step.targetOrigin || '', 80)) + '</span>';
      li.addEventListener('click', () => showRequestDetail(flow, i, step));
      els.requestsList.appendChild(li);
    });
  }

  function showRequestDetail(flow, idx, step) {
    els.requestDetail.hidden = false;
    const html = [];
    html.push('<h4>Phase</h4><pre>' + escapeHTML(step.phase) + '</pre>');
    if (step.url) html.push('<h4>URL</h4><pre>' + escapeHTML(step.url) + '</pre>');
    if (step.method) html.push('<h4>Method</h4><pre>' + escapeHTML(step.method) + '</pre>');
    if (step.statusCode) html.push('<h4>Status</h4><pre>' + escapeHTML(String(step.statusCode)) + '</pre>');
    if (step.queryParams) html.push('<h4>Query parameters</h4><pre>' + escapeHTML(JSON.stringify(redact(step.queryParams), null, 2)) + '</pre>');
    if (step.bodyParams) html.push('<h4>Body parameters</h4><pre>' + escapeHTML(JSON.stringify(redact(step.bodyParams), null, 2)) + '</pre>');
    if (step.bodyPreview) html.push('<h4>Body preview</h4><pre>' + escapeHTML(step.bodyPreview) + '</pre>');
    if (step.from) html.push('<h4>Redirected from</h4><pre>' + escapeHTML(step.from) + '</pre>');
    if (step.targetOrigin) html.push('<h4>Target origin</h4><pre>' + escapeHTML(step.targetOrigin) + '</pre>');
    if (step.preview) html.push('<h4>Payload preview</h4><pre>' + escapeHTML(step.preview) + '</pre>');
    const matched = (flow.findings || []).filter(f => f && f.stepId === step.phase);
    if (matched.length) {
      html.push('<h4>Findings on this step</h4>');
      for (const f of matched) {
        html.push('<pre>[' + escapeHTML((f.severity || '').toUpperCase()) + '] ' +
          escapeHTML(f.code) + ' — ' + escapeHTML(f.message) +
          (f.evidence ? '\nevidence: ' + escapeHTML(f.evidence) : '') + '</pre>');
      }
    }
    els.requestDetail.innerHTML = html.join('');
  }

  // ===========================================================
  // 8. Token Inspector tab
  // ===========================================================
  function renderTokens(flow) {
    els.tokenPicker.innerHTML = '<option value="">— captured tokens in current flow —</option>';
    if (!flow) return;
    const opts = [];
    if (flow.idToken) opts.push({ label: 'id_token', value: flow.idToken });
    if (flow.accessToken && /^[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\./.test(flow.accessToken)) {
      opts.push({ label: 'access_token (JWT)', value: flow.accessToken });
    }
    for (const o of opts) {
      const opt = document.createElement('option');
      opt.value = o.value;
      opt.textContent = o.label;
      els.tokenPicker.appendChild(opt);
    }
    els.tokenPicker.onchange = () => {
      els.tokenInput.value = els.tokenPicker.value;
      decodeAndShow(els.tokenInput.value);
    };
  }

  els.btnDecode && els.btnDecode.addEventListener('click', () => {
    decodeAndShow(els.tokenInput.value.trim());
  });

  function decodeAndShow(token) {
    els.tokenOutput.innerHTML = '';
    if (!token) return;
    chrome.runtime.sendMessage({ type: 'PANEL_DECODE_JWT', payload: { token } }, (res) => {
      if (!res) return;
      if (!res.decoded) {
        els.tokenOutput.innerHTML = '<div class="jwt-segment"><pre>Could not decode as JWT.</pre></div>';
        return;
      }
      const flow = selectedFlow();
      const ctx = flow ? { expectedNonce: flow.nonce, contextLooksPublic: true } : { contextLooksPublic: true };
      const local = window.OAE_JWT.analyze(res.decoded, ctx);
      const findings = (res.findings || []).concat(local.findings || []);

      const html = [];
      html.push('<div class="jwt-segment"><h4>Header</h4><pre>' +
        escapeHTML(JSON.stringify(res.decoded.header, null, 2)) + '</pre></div>');
      html.push('<div class="jwt-segment"><h4>Payload (claims)</h4><pre>' +
        escapeHTML(JSON.stringify(res.decoded.payload, null, 2)) + '</pre></div>');
      html.push('<div class="jwt-segment"><h4>Signature</h4><pre>' +
        escapeHTML(res.decoded.signature || '(empty)') +
        '\nlength: ' + res.decoded.signatureBytes + ' chars (base64url)</pre></div>');
      if (findings.length) {
        const items = findings.map(f =>
          '[' + escapeHTML((f.severity || '').toUpperCase()) + '] ' +
          escapeHTML(f.code) + ' — ' + escapeHTML(f.message)
        ).join('\n');
        html.push('<div class="jwt-segment"><h4>Findings</h4><pre>' + items + '</pre></div>');
      }
      // Helpful enrichment: claim explanations
      const claims = res.decoded.payload || {};
      const expl = [];
      if (claims.exp) expl.push('exp = ' + new Date(claims.exp * 1000).toISOString());
      if (claims.iat) expl.push('iat = ' + new Date(claims.iat * 1000).toISOString());
      if (claims.nbf) expl.push('nbf = ' + new Date(claims.nbf * 1000).toISOString());
      if (claims.iss) expl.push('iss = ' + claims.iss);
      if (claims.aud) expl.push('aud = ' + (Array.isArray(claims.aud) ? claims.aud.join(', ') : claims.aud));
      if (expl.length) {
        html.push('<div class="jwt-segment"><h4>Claim summary</h4><pre>' + escapeHTML(expl.join('\n')) + '</pre></div>');
      }
      els.tokenOutput.innerHTML = html.join('');
    });
  }

  // ===========================================================
  // 9. Settings
  // ===========================================================
  const MODULE_KEYS = ['entropy', 'pkce', 'redirect', 'tokenLeak', 'implicit', 'nonce', 'jwt'];

  function loadSettings() {
    chrome.runtime.sendMessage({ type: 'PANEL_GET_SETTINGS' }, (res) => {
      if (!res) return;
      paintSettings(res.settings);
    });
  }

  function paintSettings(s) {
    els.settingsModules.innerHTML = '';
    for (const key of MODULE_KEYS) {
      const li = document.createElement('li');
      li.innerHTML = '<span>' + escapeHTML(key) + '</span>' +
        '<label class="checkbox-label"><input type="checkbox" data-mod="' + key + '" ' +
        (s.modules[key] ? 'checked' : '') + '/></label>';
      els.settingsModules.appendChild(li);
    }
    els.setEntropy.value = s.entropyMinBits;
    els.setRetain.value = s.retainHours;
    els.setPersist.checked = !!s.persist;
    els.setEnabled.checked = !!s.enabled;
  }

  els.btnSaveSettings && els.btnSaveSettings.addEventListener('click', () => {
    const modules = {};
    els.settingsModules.querySelectorAll('input[type="checkbox"]').forEach(cb => {
      modules[cb.dataset.mod] = cb.checked;
    });
    const next = {
      enabled: els.setEnabled.checked,
      modules,
      entropyMinBits: parseFloat(els.setEntropy.value) || 3.0,
      retainHours: parseInt(els.setRetain.value, 10) || 72,
      persist: els.setPersist.checked,
    };
    chrome.runtime.sendMessage({ type: 'PANEL_SET_SETTINGS', payload: next }, (res) => {
      if (res && res.settings) paintSettings(res.settings);
    });
  });

  els.btnResetSettings && els.btnResetSettings.addEventListener('click', () => {
    chrome.runtime.sendMessage({
      type: 'PANEL_SET_SETTINGS',
      payload: {
        enabled: true,
        modules: { entropy: true, pkce: true, redirect: true, tokenLeak: true, implicit: true, nonce: true, jwt: true },
        entropyMinBits: 3.0,
        retainHours: 72,
        persist: true,
      },
    }, (res) => { if (res && res.settings) paintSettings(res.settings); });
  });

  // ===========================================================
  // 10. Buttons (clear, export)
  // ===========================================================
  function bindButtons() {
    els.btnClear && els.btnClear.addEventListener('click', () => {
      if (!confirm('Delete all captured flows?')) return;
      chrome.runtime.sendMessage({ type: 'PANEL_CLEAR_ALL' });
    });
    els.btnExport && els.btnExport.addEventListener('click', () => {
      const flow = selectedFlow();
      if (!flow) return;
      const md = exportMarkdown(flow);
      downloadText('oauth-flow-' + flow.id + '.md', md);
    });
  }

  // ===========================================================
  // 11. Markdown report
  // ===========================================================
  function exportMarkdown(flow) {
    const lines = [];
    lines.push('# OAuth Flow Analyzer — Pentest Report');
    lines.push('');
    lines.push('- **Generated**: ' + new Date().toISOString());
    lines.push('- **Provider**: ' + (flow.provider || 'Unknown'));
    lines.push('- **Client ID**: ' + (flow.clientId || '-'));
    lines.push('- **Response type**: ' + (flow.responseType || '-'));
    lines.push('- **Scope**: ' + (flow.scope || '-'));
    lines.push('- **Redirect URI**: ' + (flow.redirectUri || '-'));
    lines.push('- **State**: `' + (flow.state || '') + '`');
    if (flow.stateAnalysis) {
      lines.push('  - Entropy: `' + flow.stateAnalysis.entropy.toFixed(2) + '` bits/char (' +
        flow.stateAnalysis.length + ' chars, total ~' + flow.stateAnalysis.totalBits.toFixed(1) + ' bits)');
    }
    lines.push('- **Nonce**: `' + (flow.nonce || '') + '`');
    lines.push('- **PKCE**: ' + (flow.pkce && flow.pkce.hasPKCE ? flow.pkce.method : 'absent'));
    lines.push('- **Captured steps**: ' + (flow.steps || []).length);
    lines.push('');

    lines.push('## Findings');
    lines.push('');
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of (flow.findings || [])) if (counts[f.severity] != null) counts[f.severity]++;
    lines.push('| Severity | Count |');
    lines.push('|---|---|');
    for (const sev of ['critical', 'high', 'medium', 'low', 'info']) {
      lines.push('| ' + sev + ' | ' + counts[sev] + ' |');
    }
    lines.push('');
    const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const findings = [...(flow.findings || [])].sort((a, b) => rank[a.severity] - rank[b.severity]);
    for (const f of findings) {
      lines.push('### [' + (f.severity || '').toUpperCase() + '] ' + (f.code || ''));
      lines.push('');
      lines.push(f.message || '');
      if (f.evidence) {
        lines.push('');
        lines.push('**Evidence:**');
        lines.push('```');
        lines.push(String(f.evidence));
        lines.push('```');
      }
      if (f.stepId) lines.push('_Step: ' + f.stepId + ' · ' + new Date(f.t || flow.startTime).toISOString() + '_');
      lines.push('');
    }

    lines.push('## Flow timeline');
    lines.push('');
    (flow.steps || []).forEach((s, i) => {
      lines.push('**Step ' + (i + 1) + '** — `' + s.phase + '`');
      if (s.url) lines.push('- URL: `' + s.url + '`');
      if (s.method) lines.push('- Method: ' + s.method);
      if (s.statusCode) lines.push('- Status: ' + s.statusCode);
      if (s.queryParams) lines.push('- Query params: `' + JSON.stringify(redact(s.queryParams)) + '`');
      if (s.bodyParams) lines.push('- Body params: `' + JSON.stringify(redact(s.bodyParams)) + '`');
      if (s.targetOrigin) lines.push('- targetOrigin: `' + s.targetOrigin + '`');
      lines.push('');
    });

    if (flow.idTokenDecoded) {
      lines.push('## Decoded id_token');
      lines.push('');
      lines.push('### Header');
      lines.push('```json');
      lines.push(JSON.stringify(flow.idTokenDecoded.header, null, 2));
      lines.push('```');
      lines.push('### Payload');
      lines.push('```json');
      lines.push(JSON.stringify(flow.idTokenDecoded.payload, null, 2));
      lines.push('```');
      lines.push('');
    }

    return lines.join('\n');
  }

  function downloadText(filename, body) {
    const blob = new Blob([body], { type: 'text/markdown' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => {
      URL.revokeObjectURL(a.href);
      a.remove();
    }, 0);
  }

  // ===========================================================
  // 12. Helpers
  // ===========================================================
  function redact(obj) {
    if (obj == null) return obj;
    if (typeof obj !== 'object') return obj;
    if (Array.isArray(obj)) return obj.map(redact);
    const out = {};
    for (const k in obj) {
      const v = obj[k];
      if (/^(client_secret|password)$/i.test(k)) {
        out[k] = '<redacted>';
      } else if (typeof v === 'string' && v.length > 64 && /token|code|secret|verifier|challenge/.test(k)) {
        out[k] = v.slice(0, 12) + '…(' + v.length + ' chars)';
      } else {
        out[k] = redact(v);
      }
    }
    return out;
  }

  function escapeHTML(s) {
    if (s == null) return '';
    return String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function ellipsize(s, n) {
    if (!s) return '';
    s = String(s);
    return s.length > n ? s.slice(0, n - 1) + '…' : s;
  }

  function formatTime(t) {
    if (!t) return '-';
    const d = new Date(t);
    return d.toLocaleTimeString() + '.' + String(d.getMilliseconds()).padStart(3, '0');
  }

  init();
})();
