# Contributing to BooByte Studio Companion

Thank you for helping make **BooByte Studio Companion** the cleanest local-first AI cockpit for **VS Code**, **Cursor**, **Windsurf**, **Antigravity**, and **Open VSX / VSCodium**!

---

## Quick Local Setup

```bash
git clone https://github.com/BooByteStudio/boobyte-studio-companion.git
cd boobyte-studio-companion
npm run build
npm test
npm run verify
```

Requires **Node.js 18+** (`node --test` built-in) with **zero runtime or dev npm dependencies** (`"dependencies": {}`, `"devDependencies": {}`).

To debug interactively in an Extension Development Host:
1. Open this folder in VS Code, Cursor, Windsurf, or Antigravity.
2. Press `F5` (**Run Extension**) to launch an isolated Extension Development Host window.
3. Open the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`) and run **`BooByte: Open Studio Companion Panel`** or press `Ctrl+Alt+W` (`Cmd+Alt+W`) for **Gritty AI Tech Wire**.

---

## Architecture & Security Guardrails (Enforced by `scripts/build.js --strict`)

`npm run verify` runs static analysis across every source and documentation file before packaging:

1. **Zero Runtime Dependencies:** `"dependencies": {}` in `package.json` must remain empty.
2. **Strict Network Boundary:**
   - Only `src/loopback.js` (pinned strictly to `127.0.0.1` for local BooByte hosts `:8490`, `:8690`, `:8765`, `:8590`, `:8791`) and `src/tech-wire.js` (pinned strictly to `https://boobyte.com/api/v1/news?limit=30` on explicit user command, zero background polling, zero redirects) may import networking primitives.
   - Importing `http`, `https`, `net`, `fetch`, `WebSocket`, or `XMLHttpRequest` in any other `src/` module fails `npm run verify`.
3. **Opt-In Local Polling Only:** `boobyte.cockpit.enableLiveStatusBar` and `boobyte.firefly.flashOnTaskEnd` must default to `false` so zero loopback or task hooks fire without explicit user consent.
4. **Precision Instrument Webview Standard (Pure `#000000` OLED + `#FF4F17` Signal Orange):**
   - Webviews (`src/panel.js`, `src/tech-wire.js`) use native VS Code Light/Dark CSS variables (`--vscode-editor-background`, `--vscode-editor-foreground`, `--vscode-panel-border`) with a pure `#000000` OLED dark override (`body.vscode-dark`), `#050505` surface panels, `1px` `#1F1F1F` hairline borders, `0px` to `2px` crisp corners, `font-variant-numeric: tabular-nums`, and surgical **Signal Orange (`#FF4F17`)** accents.
   - Never use dark-navy (`#080C14`) rounded `14px` bento cards, inline `style="..."` attributes, inline `on*=` event handlers, or `'unsafe-inline'` CSP directives. Every webview enforces a per-render cryptographic nonce CSP (`default-src 'none'; connect-src 'none'; img-src 'none'`).
5. **Defense-in-Depth Secret & OTP Scrubbing (`OTP_LEAK_COUNT=0`):**
   - Every ThreadDrift snippet/excerpt, Vox transcript, Tech Wire item, and local RAM MCP audit finding passes through `src/scrubber.js` before display, and `beamFileToPhone()` hard-blocks `.env`, `.pem`, `.key`, `id_rsa`, credential stores, UNC paths, and system directories.

---

## Pull Request Checklist

- [ ] `npm run build`, `npm test`, and `npm run verify` all pass with `0` errors
- [ ] `"dependencies": {}` and `"devDependencies": {}` remain empty
- [ ] Webviews keep strict nonce CSP, zero inline handlers/styles, and Pure `#000000` OLED + `#FF4F17` Signal Orange styling
- [ ] Zero raw secret literals and zero em dashes (`U+2014`) or en dashes (`U+2013`) anywhere in source, tests, or docs
