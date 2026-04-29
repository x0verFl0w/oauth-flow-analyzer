# OAuth Flow Analyzer

A professional Chrome extension for analyzing OAuth 2.0 and OIDC authentication flows during authorized penetration testing engagements.

---

## What It Does

Intercepts, dissects, and visualizes OAuth flows in real time — detecting misconfigurations and vulnerabilities using 100% locally written logic. No external APIs. No data leaves your browser.

---

## Detection Modules

| Module | What It Catches |
|---|---|
| **Entropy Checker** | Weak/missing state parameters, numeric/sequential states |
| **PKCE Validator** | Missing PKCE, plain method, verifier↔challenge mismatch |
| **Redirect URI Engine** | Open redirects, parameter pollution, path traversal, HTTP scheme |
| **Token Leak Detector** | Tokens in URLs, Referer headers, fragments, postMessage, code reuse |
| **Implicit Flow Detector** | response_type=token/id_token (deprecated, high risk) |
| **Nonce Validator** | Missing nonce in OIDC, weak nonce, id_token nonce mismatch |
| **JWT Analyzer** | alg:none, HS256 confusion, expired tokens, missing aud claim |
| **Flow Tracker** | State-correlated multi-step flow reconstruction across redirects |

---

## Severity Levels

| Level | Examples |
|---|---|
| 🔴 Critical | Implicit flow, alg:none, missing state |
| 🟠 High | Missing PKCE, token in URL, weak entropy |
| 🟡 Medium | HTTP redirect_uri, missing nonce |
| 🔵 Info | Flow type detected, provider identified |

---

## Installation

1. Clone this repo
```bash
git clone https://github.com/x0verFl0w/oauth-flow-analyzer.git
```
2. Open Chrome → `chrome://extensions/`
3. Enable **Developer Mode**
4. Click **Load unpacked** → select the cloned folder
5. Click the toolbar icon to open the side panel

---

## File Structure

```
oauth-flow-analyzer/
├── manifest.json
├── background.js          # Service worker: webRequest + IDB + analyzers
├── content.js             # Isolated-world bridge
├── page-hook.js           # MAIN-world hooks: fetch/XHR/postMessage/fragment
├── sidepanel.html
├── sidepanel.js
├── styles.css
├── renderer/
│   └── diagram.js         # SVG flow diagram, no libraries
└── modules/
    ├── entropy.js         # Shannon entropy + state validation
    ├── pkce.js            # Async S256 verifier→challenge match
    ├── redirect.js        # Open redirect, pollution, traversal, scheme
    ├── token-leak.js      # Query/fragment/Referer/code-reuse/postMessage
    ├── jwt.js             # Hand-rolled base64url + JWT analyzer
    └── flow-tracker.js    # State-correlated multi-step flow object
```

---

## Quick Verification Tests

| Test | Expected Finding |
|---|---|
| Login with `response_type=token` | 🔴 IMPLICIT_FLOW |
| Flow with `state=12345` | 🟠 STATE_LOW_ENTROPY + STATE_NUMERIC |
| `code_challenge_method=plain` | 🟠 PKCE_PLAIN |
| `id_token` with `alg:none` | 🔴 JWT_ALG_NONE |
| Missing `state` parameter | 🔴 STATE_MISSING (CSRF) |
| `postMessage` to wildcard origin | 🟡 POSTMESSAGE_WILDCARD |

---

## Design Notes

- All 8 modules written from scratch — zero dependencies
- Token response bodies captured via MAIN-world fetch/XHR monkey-patch
  (webRequest alone cannot see response bodies in MV3)
- PKCE verification is cryptographic via `crypto.subtle` SHA-256
- Flows persisted in IndexedDB, auto-purged via `chrome.alarms`
- SVG diagram renderer with color-coded nodes and click handlers
- Markdown export generates a full pentest report with severity matrix
- All processing happens locally — no data leaves the browser

---

## Disclaimer

This tool is intended for **authorized security testing only**.  
Only use against systems you own or have explicit written permission to test.  
Unauthorized use may violate laws including the Computer Fraud and Abuse Act.

---

## Author

[@x0verFl0w](https://github.com/x0verFl0w)
