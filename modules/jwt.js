// modules/jwt.js
// Hand-rolled JWT decoder + claim-level analysis. No verification — we just
// inspect the token. Loaded by both background and side panel.

(function (root) {
  'use strict';

  function base64UrlDecode(s) {
    if (typeof s !== 'string') return null;
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    const pad = s.length % 4;
    if (pad === 2) s += '==';
    else if (pad === 3) s += '=';
    else if (pad === 1) return null;
    try {
      // atob -> binary string of UTF-8 bytes; convert to a real JS string
      const bin = atob(s);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new TextDecoder('utf-8').decode(bytes);
    } catch (e) {
      return null;
    }
  }

  function looksLikeJWT(s) {
    return typeof s === 'string' && /^[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*$/.test(s);
  }

  function decode(token) {
    if (!looksLikeJWT(token)) return null;
    const parts = token.split('.');
    const headerStr = base64UrlDecode(parts[0]);
    const payloadStr = base64UrlDecode(parts[1]);
    if (!headerStr || !payloadStr) return null;
    let header, payload;
    try { header = JSON.parse(headerStr); } catch (e) { return null; }
    try { payload = JSON.parse(payloadStr); } catch (e) { return null; }
    return {
      header,
      payload,
      signature: parts[2] || '',
      signatureBytes: parts[2] ? parts[2].length : 0,
      raw: token,
    };
  }

  function analyze(jwt, ctx) {
    const findings = [];
    if (!jwt) return { findings };
    ctx = ctx || {};
    const { header, payload, signature } = jwt;
    const now = Math.floor(Date.now() / 1000);

    // --- header checks ---
    const alg = (header.alg || '').toString();
    if (!alg) {
      findings.push({
        severity: 'high',
        code: 'JWT_NO_ALG',
        message: 'JWT header is missing the alg field.',
      });
    } else if (alg.toLowerCase() === 'none') {
      findings.push({
        severity: 'critical',
        code: 'JWT_ALG_NONE',
        message: 'JWT alg="none" — token is unsigned, signature verification disabled (CVE-2015-9235 family).',
      });
    } else if (/^HS\d+$/i.test(alg) && ctx.contextLooksPublic) {
      findings.push({
        severity: 'medium',
        code: 'JWT_HS_ON_PUBLIC',
        message: 'JWT uses ' + alg + ' on what appears to be a public/OIDC endpoint — enables algorithm-confusion attacks where the public RSA key is used as the HMAC secret.',
      });
    }

    if (!signature) {
      findings.push({
        severity: 'high',
        code: 'JWT_NO_SIGNATURE',
        message: 'JWT has empty signature segment.',
      });
    }

    if (header.kid && /[\.\/]/.test(header.kid)) {
      findings.push({
        severity: 'medium',
        code: 'JWT_KID_PATH',
        message: 'kid header contains path-like characters — historical SQLi/path-traversal sink.',
        evidence: 'kid=' + header.kid,
      });
    }
    if (header.jku || header.x5u) {
      findings.push({
        severity: 'high',
        code: 'JWT_REMOTE_KEY_HEADER',
        message: 'JWT header contains ' + (header.jku ? 'jku' : 'x5u') + ' — server-side fetching of attacker-controlled key material is a known sink.',
        evidence: header.jku || header.x5u,
      });
    }

    // --- payload checks ---
    if (payload.exp != null) {
      if (typeof payload.exp !== 'number') {
        findings.push({
          severity: 'medium',
          code: 'JWT_EXP_NOT_NUMERIC',
          message: 'exp claim is not a numeric timestamp.',
        });
      } else if (payload.exp < now) {
        findings.push({
          severity: 'high',
          code: 'JWT_EXPIRED',
          message: 'JWT expired ' + (now - payload.exp) + 's ago — if RP accepts, clock-skew tolerance is excessive or unchecked.',
          evidence: 'exp=' + payload.exp + ' now=' + now,
        });
      } else if (payload.exp - now > 60 * 60 * 24 * 365) {
        findings.push({
          severity: 'medium',
          code: 'JWT_LONG_LIFETIME',
          message: 'JWT lifetime > 1 year (' + Math.round((payload.exp - now) / 86400) + ' days).',
        });
      }
    } else {
      findings.push({
        severity: 'medium',
        code: 'JWT_NO_EXP',
        message: 'JWT missing exp claim — token does not expire.',
      });
    }

    if (payload.iat != null && typeof payload.iat === 'number' && payload.iat > now + 60) {
      findings.push({
        severity: 'medium',
        code: 'JWT_IAT_FUTURE',
        message: 'iat claim is in the future.',
        evidence: 'iat=' + payload.iat + ' now=' + now,
      });
    }

    if (payload.nbf != null && typeof payload.nbf === 'number' && payload.nbf > now + 60) {
      findings.push({
        severity: 'info',
        code: 'JWT_NBF_FUTURE',
        message: 'Token is not-yet-valid (nbf in future) — informational.',
      });
    }

    if (!payload.iss) {
      findings.push({
        severity: 'medium',
        code: 'JWT_NO_ISS',
        message: 'JWT missing iss claim.',
      });
    }
    if (!payload.aud) {
      findings.push({
        severity: 'medium',
        code: 'JWT_NO_AUD',
        message: 'JWT missing aud claim — RPs cannot enforce audience restriction (RFC 7519 §4.1.3).',
      });
    }
    if (!payload.sub && !payload.client_id) {
      findings.push({
        severity: 'low',
        code: 'JWT_NO_SUB',
        message: 'JWT missing both sub and client_id.',
      });
    }

    // Nonce correlation for OIDC
    if (ctx.expectedNonce) {
      if (!payload.nonce) {
        findings.push({
          severity: 'high',
          code: 'JWT_NONCE_MISSING',
          message: 'OIDC authorization sent nonce but id_token has no nonce claim — replay-protection broken.',
        });
      } else if (payload.nonce !== ctx.expectedNonce) {
        findings.push({
          severity: 'critical',
          code: 'JWT_NONCE_MISMATCH',
          message: 'id_token nonce does not match the nonce sent in /authorize.',
          evidence: 'sent=' + ctx.expectedNonce + ' got=' + payload.nonce,
        });
      }
    }

    return { findings };
  }

  root.OAE_JWT = { decode, analyze, looksLikeJWT, base64UrlDecode };
})(typeof self !== 'undefined' ? self : this);
