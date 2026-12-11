# Altiora Testudo Browser Protection (modified build of Check by CyberDrain)

This is a modified version of [Check by CyberDrain](https://github.com/CyberDrain/Check), licensed under **AGPL-3.0** (see `LICENSE`).
Source for every published build is in this repository: branch `main`, one GitHub Release per build.

- **Upstream:** CyberDrain/Check commit `6e4f041` (version 1.3.0).
- **Detection:** upstream detection logic and rules are unchanged.
- **Extension ID:** `congdhhoabelnjdjpfdgifhnokfeledl` (fixed by the signing key, which is not in this repository).
- **Update URL:** `https://github.com/IAPW-NoZeroDay/guardian-browser-protection/releases/latest/download/updates.xml`

## Changes from upstream

| Change | Files |
|---|---|
| Generic webhook: optional managed `headers` (e.g. a shared-secret auth header; protocol headers can't be overridden) and `staticFields`, sent as `payload.fields` | `scripts/modules/webhook-manager.js`, `config/managed_schema.json` |
| Block page: optional "Where did this link come from?" form (email sender and subject, shared file, chat, text message, website) and "Did you type your password?", with a call-us box using `customBranding.supportPhone`. Sent as a new `user_report` webhook event (known fields only, length-capped). Shown only when the managed `genericWebhook.events` includes `user_report`, and only on a block page this extension opened: just before redirecting, the content script gets a report token bound to its tab and to the page address the browser reports, and the background takes the address, reason and rule from that token, not from the block page's URL (which any site can open) | `blocked.html`, `scripts/source-report.js`, `scripts/content.js`, `scripts/background.js`, `scripts/modules/report-frame.js`, `scripts/modules/webhook-manager.js`, `config/managed_schema.json`, `manifest.json` |
| Warning banner redesign: plain-language titles, solid high-contrast colours, no emoji, rendered in a closed shadow root (page CSS and scripts can't touch it). Report-first: "Report it to <company>" opens the report form inside the banner (email sender/subject, who shared a file, or which website), and "Leave this page" becomes the main action only after reporting. The form runs in an extension frame (`report-frame.html`), so the page can't read or fill it; if the frame doesn't open, the banner says how to contact the company instead and never builds the form in the page. Company name and phone come from managed `customBranding` | `scripts/banner-ui.js` (new), `report-frame.html`, `scripts/report-frame.js`, `scripts/modules/report-frame.js`, `styles/report-frame.css`, `scripts/content.js`, `manifest.json` |
| Bug fix: detections reach the generic webhook when CIPP reporting is off. Upstream returns early in `sendCippReport` unless `enableCippReporting` and `cippServerUrl` are set | `scripts/content.js` |
| Webhook hardening: content scripts may send only the messages listed in `scripts/modules/message-policy.js`, so they can't read the managed policy, change settings or read stored data; they get the generic webhook as `{ enabled, configured, events }` without its URL or headers; `user_report` is rate-limited (5 per 10 minutes), tagged `reportedFrom`, and its `url` comes from the browser, never from the page; generic webhook calls send no cookies or referrer, don't follow redirects and time out after 15 s; logs omit the URL's query string | `scripts/background.js`, `scripts/modules/message-policy.js`, `scripts/modules/webhook-manager.js` |
| Name: "Altiora Testudo Browser Protection" (based on Check by CyberDrain). Extension name, store description (under 132 characters, keeps "Based on Check by CyberDrain (AGPL-3.0)"), `homepage_url` pointing at this source repository, and toolbar title in both manifests. User-visible product text in the popup, options page, block page and in-page "Blocked by" line says "Altiora Testudo" (titles, headings, "About Altiora Testudo", logo alt text); popup footer default company "Altiora"; built-in default branding (`config/branding.json`, fallbacks and the dev-only mock policy) uses Altiora Testudo with the bundled icon instead of an external favicon. Unchanged: internal ids, storage keys, message names, managed policy keys, log prefixes, webhook `source`/User-Agent, the custom-rules placeholder (upstream rules URL), and the "Created by CyberDrain" panel and links | `manifest.json`, `manifest.firefox.json`, `config/branding.json`, `popup/popup.html`, `popup/popup.js`, `options/options.html`, `options/options.js`, `blocked.html`, `scripts/blocked.js`, `scripts/content.js`, `scripts/background.js`, `scripts/modules/config-manager.js` |
| Toolbar, store and in-page icons replaced with the Altiora Testudo icon (16, 32, 48, 128 px; same file names, so no code or manifest changes). Based on Check by CyberDrain; the options page keeps its "Created by CyberDrain" panel and logo | `images/icon16.png`, `images/icon32.png`, `images/icon48.png`, `images/icon128.png` |
| CI: CyberDrain's store-publishing, release and issue-bot workflows removed; one read-only `ci.yml` (syntax check, JSON check, and every `tests/**/*.test.js` suite). `tests/config-persistence.test.js` fixed (it installed a new chrome mock per suite, which the already-imported modules never saw; it now shares one mock and resets it) and added to CI | `.github/workflows/ci.yml`, `tests/webhook-manager.test.js`, `tests/config-persistence.test.js` |
| Build tools: dependency-free CRX3 packer and build script (stages the store files, stamps `1.3.0.<build>`, writes `updates.xml`). The signing key is only accepted encrypted (PKCS#8, PBKDF2-HMAC-SHA256 600,000 iterations, AES-256-CBC); the passphrase is asked for at build time and passed to Node on standard input | `fork-build/`, `tests/fork-build-crx3.test.js` |

## Building

```powershell
.\fork-build\Build-Extension.ps1 -NewKey                          # once: creates the encrypted signing key, prints the extension ID
.\fork-build\Build-Extension.ps1 -Build 2 -UpdateBaseUrl 'https://github.com/IAPW-NoZeroDay/guardian-browser-protection/releases/download/v1.3.0.2'
.\fork-build\Build-Extension.ps1 -CheckKey                        # checks the key and passphrase, compares the ID with this file
```
Requires Node.js and PowerShell 7. Both key commands and the build ask for the key's passphrase.
How the key is kept, encrypting an older unencrypted key, and what to do if it is lost or leaks: `fork-build/KEY-CEREMONY.md`.

## Test locally

`chrome://extensions` (or `edge://extensions`) → Developer mode → **Load unpacked** → this folder.
