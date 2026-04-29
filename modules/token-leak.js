// modules/token-leak.js
// Detects token exposure: query strings, Referer headers, fragment leakage,
// authorization-code reuse.

(function (root) {
  'use strict';

  const TOKEN_PARAM_NAMES = [
    'access_token', 'id_token', 'refresh_token', 'token', 'bearer'
  ];

  function findTokenParams(searchParams) {
    const hits = [];
    for (const name of TOKEN_PARAM_NAMES) {
      if (searchParams.has(name)) hits.push({ name, value: searchParams.get(name) });
    }
    return hits;
  }

  function analyzeQueryStringTokens(urlString) {
    const findings = [];
    let url;
    try { url = new URL(urlString); } catch (e) { return { findings }; }
    const inQuery = findTokenParams(url.searchParams);
    for (const t of inQuery) {
      findings.push({
        severity: 'high',
        code: 'TOKEN_IN_QUERY',
        message: t.name + ' present in URL query string — leaks via Referer header, browser history, server logs.',
        evidence: t.name + '=' + truncate(t.value, 24),
      });
    }
    return { findings };
  }

  function analyzeFragmentTokens(urlString) {
    const findings = [];
    const hashIdx = urlString.indexOf('#');
    if (hashIdx < 0) return { findings };
    const frag = urlString.slice(hashIdx + 1);
    if (!frag) return { findings };
    let params;
    try { params = new URLSearchParams(frag); } catch (e) { return { findings }; }
    const hits = findTokenParams(params);
    for (const t of hits) {
      findings.push({
        severity: 'high',
        code: 'TOKEN_IN_FRAGMENT',
        message: t.name + ' delivered in URL fragment — characteristic of implicit/hybrid flow; recoverable from history & exposed to in-page scripts.',
        evidence: t.name + '=' + truncate(t.value, 24),
      });
    }
    return { findings, fragmentTokens: hits };
  }

  function analyzeRefererLeak(headers, url) {
    const findings = [];
    const referer = headerValue(headers, 'referer');
    if (!referer) return { findings };

    const sensitivePatterns = [
      { re: /[?&#]access_token=/i, what: 'access_token' },
      { re: /[?&#]id_token=/i,     what: 'id_token' },
      { re: /[?&#]code=/i,         what: 'authorization code' },
      { re: /[?&#]refresh_token=/i, what: 'refresh_token' },
    ];
    for (const p of sensitivePatterns) {
      if (p.re.test(referer)) {
        findings.push({
          severity: 'high',
          code: 'TOKEN_IN_REFERER',
          message: p.what + ' present in Referer header — credential leaked to third-party origin "' + safeOrigin(url) + '".',
          evidence: 'Referer=' + truncate(referer, 120),
        });
      }
    }
    return { findings };
  }

  // Authorization-code reuse: same code seen in >1 token exchange.
  // The caller maintains the seenCodes set.
  function analyzeCodeReuse(code, seenCodes) {
    const findings = [];
    if (!code) return { findings };
    if (seenCodes.has(code)) {
      findings.push({
        severity: 'critical',
        code: 'CODE_REUSE',
        message: 'Authorization code presented to /token endpoint more than once — server MUST reject reuse (RFC 6749 §4.1.2).',
        evidence: 'code=' + truncate(code, 24),
      });
    } else {
      seenCodes.add(code);
    }
    return { findings };
  }

  // postMessage to wildcard origin. This runs in the page context (content.js)
  // and reports back here for severity classification.
  function classifyPostMessageLeak(targetOrigin, payloadStr) {
    const findings = [];
    if (targetOrigin === '*' || targetOrigin === '' || targetOrigin == null) {
      // Look for token-like content
      if (/access_token|id_token|refresh_token|bearer\s|\beyJ[A-Za-z0-9_\-]+\.eyJ/.test(payloadStr || '')) {
        findings.push({
          severity: 'critical',
          code: 'POSTMESSAGE_WILDCARD_TOKEN',
          message: 'Token sent via postMessage with targetOrigin="*" — any embedded frame can read it.',
          evidence: truncate(payloadStr || '', 200),
        });
      } else {
        findings.push({
          severity: 'medium',
          code: 'POSTMESSAGE_WILDCARD',
          message: 'postMessage uses wildcard target origin.',
          evidence: truncate(payloadStr || '', 200),
        });
      }
    }
    return { findings };
  }

  function headerValue(headers, name) {
    if (!headers) return null;
    name = name.toLowerCase();
    for (const h of headers) {
      if (h && h.name && h.name.toLowerCase() === name) return h.value;
    }
    return null;
  }

  function safeOrigin(u) {
    try { return new URL(u).origin; } catch (e) { return u || ''; }
  }

  function truncate(s, n) {
    if (s == null) return '';
    s = String(s);
    return s.length > n ? s.slice(0, n) + '…' : s;
  }

  root.OAE_TokenLeak = {
    analyzeQueryStringTokens,
    analyzeFragmentTokens,
    analyzeRefererLeak,
    analyzeCodeReuse,
    classifyPostMessageLeak,
  };
})(typeof self !== 'undefined' ? self : this);
