// modules/redirect.js
// Redirect URI analyzer: open redirects, parameter pollution, scheme/host issues.

(function (root) {
  'use strict';

  const PRIVATE_HOST_RE = /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0|\[::1\])/;

  function safeURL(s) {
    try { return new URL(s); } catch (e) { return null; }
  }

  function decodeNested(value) {
    let s = value;
    try {
      for (let i = 0; i < 3; i++) {
        const dec = decodeURIComponent(s);
        if (dec === s) break;
        s = dec;
      }
    } catch (e) { /* leave as-is */ }
    return s;
  }

  // Detect redirect_uri appearing more than once (parameter pollution).
  function countParam(rawQuery, name) {
    if (!rawQuery) return 0;
    const re = new RegExp('(^|[?&])' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '=', 'g');
    return (rawQuery.match(re) || []).length;
  }

  function analyzeRedirect(redirectUri, fullAuthURL) {
    const findings = [];

    if (redirectUri == null || redirectUri === '') {
      findings.push({
        severity: 'medium',
        code: 'REDIRECT_MISSING',
        message: 'No redirect_uri parameter in authorization request — relying on server-registered default.',
      });
      return { findings };
    }

    // Pollution check on the parent authorization URL
    if (fullAuthURL) {
      const qIdx = fullAuthURL.indexOf('?');
      const rawQuery = qIdx >= 0 ? fullAuthURL.slice(qIdx + 1) : '';
      const occurrences = countParam(rawQuery, 'redirect_uri');
      if (occurrences > 1) {
        findings.push({
          severity: 'high',
          code: 'REDIRECT_POLLUTION',
          message: 'redirect_uri parameter appears ' + occurrences + ' times — parameter pollution may bypass server validation.',
          evidence: rawQuery,
        });
      }
    }

    const decoded = decodeNested(redirectUri);
    const url = safeURL(decoded);
    if (!url) {
      findings.push({
        severity: 'medium',
        code: 'REDIRECT_INVALID',
        message: 'redirect_uri is not a valid absolute URL.',
        evidence: redirectUri,
      });
      return { findings };
    }

    // Scheme issues
    if (url.protocol === 'http:') {
      findings.push({
        severity: 'medium',
        code: 'REDIRECT_HTTP',
        message: 'redirect_uri uses http:// — authorization codes/tokens transmitted in plaintext. Use https://.',
        evidence: decoded,
      });
    }
    if (!/^(https?|app|[a-z][a-z0-9+\-.]*):/i.test(url.protocol)) {
      findings.push({
        severity: 'medium',
        code: 'REDIRECT_UNUSUAL_SCHEME',
        message: 'redirect_uri uses unusual scheme: ' + url.protocol,
        evidence: decoded,
      });
    }

    // Wildcard / userinfo / IP literal
    if (/[*]/.test(url.hostname)) {
      findings.push({
        severity: 'high',
        code: 'REDIRECT_WILDCARD',
        message: 'redirect_uri contains wildcard host — should never be registered.',
        evidence: decoded,
      });
    }
    if (url.username || url.password) {
      findings.push({
        severity: 'high',
        code: 'REDIRECT_USERINFO',
        message: 'redirect_uri contains userinfo (user@host) — used in URL parser confusion attacks.',
        evidence: decoded,
      });
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(url.hostname)) {
      findings.push({
        severity: 'medium',
        code: 'REDIRECT_IP_LITERAL',
        message: 'redirect_uri host is a raw IP literal.',
        evidence: url.hostname,
      });
    }

    // Path traversal / dot-segments
    if (/(^|\/)\.\.(\/|$)/.test(url.pathname) || /%2e%2e/i.test(decoded)) {
      findings.push({
        severity: 'high',
        code: 'REDIRECT_TRAVERSAL',
        message: 'redirect_uri contains "../" path traversal sequences.',
        evidence: decoded,
      });
    }

    // Nested URLs in query/fragment indicate open-redirect chaining
    const nestedSources = [];
    for (const [k, v] of url.searchParams) {
      if (/^https?:\/\//i.test(v)) nestedSources.push({ where: 'query[' + k + ']', value: v });
    }
    if (url.hash) {
      const inner = url.hash.slice(1);
      try {
        const innerParams = new URLSearchParams(inner);
        for (const [k, v] of innerParams) {
          if (/^https?:\/\//i.test(v)) nestedSources.push({ where: 'fragment[' + k + ']', value: v });
        }
      } catch (e) { /* ignore */ }
    }
    if (nestedSources.length) {
      findings.push({
        severity: 'high',
        code: 'REDIRECT_NESTED_URL',
        message: 'redirect_uri carries another absolute URL — possible open redirect chain to attacker.',
        evidence: nestedSources.map(n => n.where + '=' + n.value).join(' ; '),
      });
    }

    // Localhost / loopback
    if (PRIVATE_HOST_RE.test(url.hostname)) {
      findings.push({
        severity: 'info',
        code: 'REDIRECT_LOOPBACK',
        message: 'redirect_uri targets loopback/private host — acceptable for native clients per RFC 8252, suspicious in production.',
        evidence: url.hostname,
      });
    }

    // Path matches risky open-redirect signatures, e.g. /redirect?to=, /go?url=
    if (/(redirect|return|next|continue|goto|forward)/i.test(url.pathname) ||
        /(redirect|return|next|continue|goto|forward|target|url)/i.test([...url.searchParams.keys()].join(','))) {
      findings.push({
        severity: 'medium',
        code: 'REDIRECT_OPEN_REDIRECT_SHAPE',
        message: 'redirect_uri shape matches typical open-redirect endpoints (redirect/next/url params).',
        evidence: decoded,
      });
    }

    return { findings, parsed: { host: url.hostname, scheme: url.protocol, path: url.pathname } };
  }

  root.OAE_Redirect = { analyzeRedirect };
})(typeof self !== 'undefined' ? self : this);
