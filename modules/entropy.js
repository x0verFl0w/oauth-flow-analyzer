// modules/entropy.js
// State parameter entropy + predictability checks.
// Loaded both in the service worker (importScripts) and in the side panel (<script src>).
// All public symbols hang off `self.OAE_Entropy` to avoid global pollution.

(function (root) {
  'use strict';

  function shannonEntropy(str) {
    if (!str || str.length === 0) return 0;
    const freq = Object.create(null);
    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      freq[ch] = (freq[ch] || 0) + 1;
    }
    let H = 0;
    const len = str.length;
    for (const k in freq) {
      const p = freq[k] / len;
      H -= p * Math.log2(p);
    }
    return H;
  }

  // total bits = entropy-per-symbol * length. Useful for short strings.
  function totalBits(str) {
    return shannonEntropy(str) * (str ? str.length : 0);
  }

  function isAllNumeric(str) {
    return /^\d+$/.test(str);
  }

  function isHex(str) {
    return /^[0-9a-fA-F]+$/.test(str) && str.length % 2 === 0;
  }

  function isBase64ish(str) {
    return /^[A-Za-z0-9_\-+/=]+$/.test(str);
  }

  function isSequential(str) {
    if (!str || str.length < 4) return false;
    let asc = true, desc = true;
    for (let i = 1; i < str.length; i++) {
      const d = str.charCodeAt(i) - str.charCodeAt(i - 1);
      if (d !== 1) asc = false;
      if (d !== -1) desc = false;
      if (!asc && !desc) return false;
    }
    return asc || desc;
  }

  function looksLikeTimestamp(str) {
    if (!/^\d{10,13}$/.test(str)) return false;
    const n = parseInt(str, 10);
    const now = Date.now();
    // 10-digit unix seconds
    if (str.length === 10) {
      const ms = n * 1000;
      if (Math.abs(ms - now) < 5 * 365 * 24 * 3600 * 1000) return true;
    }
    // 13-digit ms
    if (str.length === 13) {
      if (Math.abs(n - now) < 5 * 365 * 24 * 3600 * 1000) return true;
    }
    return false;
  }

  // Repetition: count of repeated short substrings ("aaaa", "abab", etc.)
  function hasObviousRepetition(str) {
    if (!str || str.length < 6) return false;
    // single-char run >= 4
    if (/(.)\1{3,}/.test(str)) return true;
    // 2- or 3-char period repeated >= 3 times
    if (/^(.{2,3})\1\1+$/.test(str)) return true;
    return false;
  }

  // Main analyzer used by the flow tracker.
  function analyzeState(state, opts) {
    opts = opts || {};
    const minBits = typeof opts.minBits === 'number' ? opts.minBits : 3.0;
    const findings = [];

    if (state == null || state === '') {
      findings.push({
        severity: 'critical',
        code: 'STATE_MISSING',
        message: 'Authorization request has no state parameter — vulnerable to CSRF.',
      });
      return { entropy: 0, totalBits: 0, length: 0, findings };
    }

    const H = shannonEntropy(state);
    const total = H * state.length;

    if (H < minBits) {
      findings.push({
        severity: 'high',
        code: 'STATE_LOW_ENTROPY',
        message: 'state has low Shannon entropy (' + H.toFixed(2) + ' bits/char, threshold ' + minBits.toFixed(1) + ') — likely predictable.',
        evidence: state,
      });
    }
    if (state.length < 8) {
      findings.push({
        severity: 'high',
        code: 'STATE_TOO_SHORT',
        message: 'state value is only ' + state.length + ' characters — insufficient for unguessable CSRF token.',
        evidence: state,
      });
    }
    if (isSequential(state)) {
      findings.push({
        severity: 'high',
        code: 'STATE_SEQUENTIAL',
        message: 'state value is sequential characters — trivially predictable.',
        evidence: state,
      });
    }
    if (isAllNumeric(state) && state.length <= 12) {
      findings.push({
        severity: 'high',
        code: 'STATE_NUMERIC',
        message: 'state value is purely numeric and short — predictable counter.',
        evidence: state,
      });
    }
    if (looksLikeTimestamp(state)) {
      findings.push({
        severity: 'high',
        code: 'STATE_TIMESTAMP',
        message: 'state value resembles a unix timestamp — attacker can guess by clock.',
        evidence: state,
      });
    }
    if (hasObviousRepetition(state)) {
      findings.push({
        severity: 'medium',
        code: 'STATE_REPETITION',
        message: 'state value contains obvious repetition — reduced effective entropy.',
        evidence: state,
      });
    }

    return {
      entropy: H,
      totalBits: total,
      length: state.length,
      isHex: isHex(state),
      isBase64ish: isBase64ish(state),
      findings,
    };
  }

  // Validation against callback: state should be echoed back unchanged.
  function validateStateCallback(authState, callbackState) {
    const findings = [];
    if (authState && !callbackState) {
      findings.push({
        severity: 'critical',
        code: 'STATE_NOT_ECHOED',
        message: 'Authorization sent state but callback omitted it — server is not validating CSRF token.',
      });
    } else if (authState && callbackState && authState !== callbackState) {
      findings.push({
        severity: 'critical',
        code: 'STATE_MISMATCH',
        message: 'Callback state does not match authorization state.',
        evidence: 'sent="' + authState + '" got="' + callbackState + '"',
      });
    }
    return { findings };
  }

  root.OAE_Entropy = {
    shannonEntropy,
    totalBits,
    analyzeState,
    validateStateCallback,
    isSequential,
    looksLikeTimestamp,
  };
})(typeof self !== 'undefined' ? self : this);
