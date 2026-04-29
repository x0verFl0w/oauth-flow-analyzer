// modules/pkce.js
// PKCE analysis: presence, method, downgrade, verifier/challenge correlation.

(function (root) {
  'use strict';

  function b64UrlEncode(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  // Hash a verifier with SHA-256 and return base64url. Matches RFC 7636.
  async function deriveS256(verifier) {
    if (!root.crypto || !root.crypto.subtle) return null;
    const data = new TextEncoder().encode(verifier);
    const digest = await root.crypto.subtle.digest('SHA-256', data);
    return b64UrlEncode(new Uint8Array(digest));
  }

  function analyzeAuth(authParams) {
    const findings = [];
    const challenge = authParams.code_challenge;
    const method = (authParams.code_challenge_method || '').trim();

    const isPublicClientHint =
      !!(authParams.response_type && /code/.test(authParams.response_type));

    if (!challenge) {
      findings.push({
        severity: isPublicClientHint ? 'high' : 'medium',
        code: 'PKCE_MISSING',
        message: 'No code_challenge in authorization request — public clients vulnerable to authorization-code interception (RFC 7636).',
      });
      return { hasPKCE: false, method: null, findings };
    }

    const m = method ? method.toUpperCase() : '';
    if (m === 'PLAIN' || m === '') {
      findings.push({
        severity: 'high',
        code: 'PKCE_PLAIN',
        message: 'PKCE code_challenge_method is "plain" — RFC 7636 §4.2 requires S256 unless client cannot compute SHA-256.',
        evidence: 'method=' + (method || '(omitted, defaults to plain)'),
      });
    } else if (m !== 'S256') {
      findings.push({
        severity: 'medium',
        code: 'PKCE_UNKNOWN_METHOD',
        message: 'Unknown code_challenge_method: ' + method,
        evidence: 'method=' + method,
      });
    }

    // Challenge length sanity
    if (m === 'S256' && challenge.length !== 43) {
      findings.push({
        severity: 'medium',
        code: 'PKCE_CHALLENGE_LENGTH',
        message: 'S256 code_challenge should be exactly 43 base64url chars (256-bit hash). Got ' + challenge.length + '.',
      });
    }
    if (m === 'PLAIN' && (challenge.length < 43 || challenge.length > 128)) {
      findings.push({
        severity: 'medium',
        code: 'PKCE_VERIFIER_LENGTH',
        message: 'plain code_challenge length (' + challenge.length + ') outside 43–128 char range required by RFC 7636.',
      });
    }

    return { hasPKCE: true, method: m || 'PLAIN', challenge, findings };
  }

  // Token request analysis with the prior auth-step PKCE info.
  async function analyzeToken(authPkce, tokenParams) {
    const findings = [];
    const verifier = tokenParams && tokenParams.code_verifier;

    if (authPkce && authPkce.hasPKCE && !verifier) {
      findings.push({
        severity: 'high',
        code: 'PKCE_VERIFIER_MISSING',
        message: 'Authorization request used PKCE but token request omitted code_verifier — server may not be enforcing.',
      });
      return { findings };
    }

    if (verifier && !authPkce) {
      findings.push({
        severity: 'info',
        code: 'PKCE_VERIFIER_ORPHAN',
        message: 'Token request includes code_verifier but no prior code_challenge was captured (auth step may have been outside this session).',
      });
      return { findings };
    }

    if (verifier && authPkce && authPkce.hasPKCE) {
      // length sanity per RFC 7636
      if (verifier.length < 43 || verifier.length > 128) {
        findings.push({
          severity: 'medium',
          code: 'PKCE_VERIFIER_LENGTH',
          message: 'code_verifier length (' + verifier.length + ') outside 43–128 chars (RFC 7636 §4.1).',
        });
      }
      if (!/^[A-Za-z0-9\-._~]+$/.test(verifier)) {
        findings.push({
          severity: 'medium',
          code: 'PKCE_VERIFIER_CHARS',
          message: 'code_verifier contains characters outside the allowed unreserved set.',
        });
      }
      // method-specific cryptographic match
      if (authPkce.method === 'S256') {
        const computed = await deriveS256(verifier);
        if (computed && computed !== authPkce.challenge) {
          findings.push({
            severity: 'critical',
            code: 'PKCE_MISMATCH_S256',
            message: 'S256 hash of code_verifier does not match code_challenge — flow tampered or mis-correlated.',
            evidence: 'expected=' + authPkce.challenge + ' got=' + computed,
          });
        }
      } else if (authPkce.method === 'PLAIN') {
        if (verifier !== authPkce.challenge) {
          findings.push({
            severity: 'critical',
            code: 'PKCE_MISMATCH_PLAIN',
            message: 'plain code_verifier does not equal code_challenge.',
          });
        }
        findings.push({
          severity: 'high',
          code: 'PKCE_DOWNGRADE',
          message: 'Server accepted plain PKCE — verify this client truly cannot perform S256.',
        });
      }
    }

    return { findings };
  }

  root.OAE_PKCE = { analyzeAuth, analyzeToken, deriveS256 };
})(typeof self !== 'undefined' ? self : this);
