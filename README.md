# BooByte Studio Companion

[![License: MIT](https://img.shields.io/badge/License-MIT-FF4F17.svg)](./LICENSE)
[![Zero Runtime Dependencies](https://img.shields.io/badge/runtime%20deps-0-22E58A.svg)](./package.json)
[![CI](https://github.com/BooByteStudio/boobyte-studio-companion/actions/workflows/ci.yml/badge.svg)](https://github.com/BooByteStudio/boobyte-studio-companion/actions/workflows/ci.yml)

**Your local-first AI cockpit inside VS Code, Cursor, Windsurf, Antigravity, and VSCodium.**

BooByte Studio Companion brings BooByte's zero-telemetry local tools straight into your editor with **zero runtime dependencies**, **strict `127.0.0.1` loopback networking**, **native Light and Pure `#000000` OLED Dark theme support**, and **zero silent config overwrites**.

---

## Install in 10 Seconds (VS Code, Cursor, Windsurf, Antigravity & Open VSX)

| Editor | Installation Method |
| :--- | :--- |
| **VS Code** | Extensions view (`Ctrl+Shift+X` / `Cmd+Shift+X`) -> search **`BooByteStudio.boobyte-studio-companion`** (or `code --install-extension BooByteStudio.boobyte-studio-companion`) |
| **Cursor / Windsurf / Antigravity / VSCodium** | Built on Open VSX (`BooByteStudio.boobyte-studio-companion`) -> search **`BooByte Studio Companion`** in Extensions, or run `Extensions: Install from VSIX...` with the signed release `.vsix` from [GitHub Releases](https://github.com/BooByteStudio/boobyte-studio-companion/releases) |

### Keyboard Shortcuts Out of the Box

| Shortcut (Windows / Linux) | Shortcut (macOS) | Command |
| :--- | :--- | :--- |
| `Ctrl+Alt+F` | `Cmd+Alt+F` | **BooByte: Search Local AI Threads (ThreadDrift)** (`OTP_LEAK_COUNT=0`) |
| `Ctrl+Alt+W` | `Cmd+Alt+W` | **BooByte: Browse Gritty AI Tech Wire (2x Daily)** (Pure `#000000` OLED + `#FF4F17`) |

---

## 2-Minute Plain-English Video Walkthrough

[![Watch BooByte Studio Companion 2-Minute Plain-English How-To](https://i.ytimg.com/vi/z-rtRKa1eHM/maxresdefault.jpg)](https://youtu.be/z-rtRKa1eHM)

Watch on YouTube: [How to Wire Local MCP Tools in VS Code & Cursor in 1 Click (BooByte Studio Companion)](https://youtu.be/z-rtRKa1eHM)

- **Step 01:** Install the zero-dependency extension inside VS Code, Cursor, Windsurf, or Antigravity in 2 clicks.
- **Step 02:** Run the 3-step MCP wizard to safely merge all 7 local BooByte MCP servers (45 tools) without silently overwriting existing configs.
- **Step 03:** Press `Ctrl+Alt+F` (`Cmd+Alt+F`) for instant ThreadDrift read-only AI chat search (`OTP_LEAK_COUNT=0`).
- **Step 04:** Use the native Light/Dark theme-adaptive local cockpit (`127.0.0.1` only) for Vox dictation, FireFly build pass/fail flashes, and blocklisted Beam phone drops, or press `Ctrl+Alt+W` (`Cmd+Alt+W`) for the 2x-daily Gritty AI Tech Wire.

---

## Features

### 1. Search Local AI Threads (ThreadDrift) (`Ctrl+Alt+F` / `Cmd+Alt+F`)
- Opens an instant, strictly read-only VS Code QuickPick backed by the [`threaddrift`](https://github.com/BooByteStudio/ThreadDrift) CLI (`npx -y threaddrift@1.0.1` or a configured local path).
- Respects ThreadDrift's **default-deny explicit opt-in privacy model**: never mutates policy or silently scans disk chats.
- Preserves **defense-in-depth OTP/secret redaction (`OTP_LEAK_COUNT=0`)** across every displayed chapter title, snippet, and excerpt.
- Includes a 1-click safe offline Demo Mode (`--demo`, zero user files touched) so you can inspect chaptered recall immediately.

### 2. Wire Local MCP Servers (7 Servers, 45 Local Tools)
- Guided 3-step generator and safe non-destructive merger for all 7 zero-telemetry local BooByte MCP servers:
  - `boobyte-pulse` (`npx -y boobyte-pulse@1.1.1 --mcp`, 6 read-only tools)
  - `threaddrift` (`npx -y threaddrift@1.0.1 --mcp`, 4 read-only tools)
  - `boobyte-mcp-audit` (`npx -y boobyte-mcp-audit@1.0.1 --mcp`, 3 read-only 64-probe MCP security tools)
  - `boobyte-joat` (`Joat.Host.exe --mcp` or standalone `npx -y joat-mcp@1.0.0`, 7 local hardware & mixer tools)
  - `boobyte-firefly` (`python -m govee_sync.mcp_server`, 10 room lighting & build aura tools)
  - `boobyte-beam` (`Beam.Host.exe --mcp`, 8 blocklisted LAN PC-to-phone tools)
  - `boobyte-vox` (`Vox.Host.exe --mcp`, 7 offline 99-language Whisper & local LLM tools)
- Outputs native schemas for:
  - **VS Code** (`.vscode/mcp.json` using `"servers"`)
  - **Cursor** (`.cursor/mcp.json` using `"mcpServers"`)
  - **Claude Code** (`.mcp.json` + copyable `claude mcp add` CLI commands)
  - **OpenCode / SAI** (`opencode.json` using `"mcp"`)
- **Zero silent overwrites:** Always lets you copy to clipboard, preview in an unsaved tab, or perform a strictly user-confirmed non-destructive merge that preserves all existing non-BooByte entries.

### 3. Audit Workspace MCP Config (Local RAM, Zero Bytes Uploaded)
- Run **BooByte: Audit Workspace MCP Config (Local RAM)** (or press `[A]` inside the Companion panel) to scan `.cursor/mcp.json`, `.vscode/mcp.json`, `.mcp.json`, `mcp.json`, and `opencode.json` (including UTF-8 BOM and JSONC comments) strictly in local RAM.
- Flags hardcoded API keys/tokens (auto-redacted before display), `0.0.0.0` wildcard binds, non-loopback HTTP/WS endpoints, shell wrappers/injection args, and unpinned `@latest` package runners with an `A+` to `F` scorecard and remediation steps.

### 4. Gritty AI Tech Wire (`Ctrl+Alt+W` / `Cmd+Alt+W`, 2x Daily)
- Run **BooByte: Browse Gritty AI Tech Wire (2x Daily)** (`boobyte.openTechWire`, `Ctrl+Alt+W` / `Cmd+Alt+W`, status bar `Wire` item, or `[W]` inside the Studio Companion panel) to open a Pure `#000000` OLED + Signal Orange `#FF4F17` Webview Panel (strict nonce CSP, zero inline handlers, `tabular-nums`), or run **BooByte: QuickPick AI Tech Wire (2x Daily)** (`boobyte.quickPickTechWire`) for keyboard-only QuickPick browsing.
- Fetches `https://boobyte.com/api/v1/news?limit=30` **strictly on explicit user command** (zero startup or background polling, 8-second timeout, 15-minute in-memory cache, calm offline fallback).
- Filter instantaneously across **`ALL`**, **`BENCHMARKS`**, **`CODING AGENTS`**, **`LOCAL AI`**, **`MODELS`**, and **`HARDWARE`** (`[1]`-`[6]` keys, `[D]` dense mode, `[R]` force refresh) with Signal Score, `▲` upvotes, `💬` comments, `Why It Matters`, and 1-click **`Upvote & Discuss on boobyte.com/news`**, **`Open Primary Source`** (strict `https://` public-domain validator), and **`Copy JSON`**.

### 5. Opt-In Live Local Cockpit Status Bar (`127.0.0.1` Only)
- Disabled by default (`boobyte.cockpit.enableLiveStatusBar: false`) so zero loopback requests run until you opt in.
- When enabled, polls strictly `127.0.0.1` with zero outbound internet calls:
  - `:8490` **JOAT**: GPU temperature, VRAM used/total, and NVIDIA `pState` / `p2ComputeDownclockDetected` sleep clamping warnings
  - `:8690` **Vox**: Offline Whisper readiness and active recording indicator
  - `:8765` **FireFly**: Ambient screen-sync / idle state
  - `:8590` **Beam**: Paired phone count
  - `:8791` **Pulse**: New activity / delta badge
- Degrades gracefully whenever any local host is offline with a 1-click **Install via Scoop / boobyte.com** link.

### 6. Theme-Adaptive Studio Companion Panel
- Built strictly with native VS Code Light and Dark theme CSS variables (`--vscode-editor-background`, `--vscode-editor-foreground`, `--vscode-panel-border`), pure `#000000` OLED dark override, and BooByte's surgical **Signal Orange (`#FF4F17`)** accent.
- Live 5-host loopback status grid, tabular-nums telemetry, keyboard shortcuts (`[R]`, `[F]`, `[M]`, `[A]`, `[W]`, `[V]`, `[B]`, `[1]`, `[2]`, `[?]`), and quick actions:
  - **Dictate with Vox (`:8690`):** Start/stop local offline Whisper dictation and insert scrubbed text right at your editor cursor.
  - **Flash FireFly on Build Pass/Fail (`:8765`):** Manual pass/fail aura flashes plus an opt-in VS Code `onDidEndTaskProcess` hook (`boobyte.firefly.flashOnTaskEnd`).
  - **Beam Active File to Phone (`:8590`):** Sends your active saved file over pinned local LAN while hard-blocking `.env`, `.pem`, `.key`, `id_rsa`, credential vaults, UNC paths, and Windows system folders.

---

## Security & Privacy Guarantees

- **Strict `127.0.0.1` Loopback & Pinned HTTPS Boundary:** All local host calls are validated by `assertLoopbackUrl()` to allow exact `127.0.0.1` only. User-invoked AI Tech Wire fetches are pinned exclusively to `https://boobyte.com/api/v1/news?limit=30` (TLS-verified, zero redirects, 15-minute RAM cache), and external browser links are gated by strict `https://` allowlist validation blocking `javascript:`, `file:`, `data:`, `http:`, credentials, and private/metadata IPs.
- **Zero Telemetry & Zero Startup Phone-Home:** Makes zero startup or background internet requests. External pages and the 2x-daily Tech Wire load only when you explicitly invoke them.
- **Zero Runtime Dependencies:** `"dependencies": {}` keeps the extension fast, auditable, and lightweight.
- **Defense-In-Depth Scrubbing:** Redacts API tokens, JWTs, PEM keys, magic verification links, and OTP/2FA codes (`OTP_LEAK_COUNT=0`) before surfacing transcripts or thread excerpts.

---

## Installing Local BooByte Hosts

Need JOAT, FireFly, Beam, Vox, or Pulse on your workstation? Install via Scoop or download directly from [boobyte.com](https://boobyte.com):

```powershell
scoop bucket add boobyte https://github.com/BooByteStudio/scoop-boobyte
scoop install boobyte/boobyte-joat boobyte/boobyte-firefly boobyte/boobyte-beam boobyte/boobyte-vox boobyte/boobyte-pulse
```

- **Local LLM VRAM Lab:** [boobyte.com/vram-lab](https://boobyte.com/vram-lab) (or Command Palette: **BooByte: Open Local LLM VRAM Lab**)
- **Gritty AI Tech Wire (2x Daily):** [boobyte.com/news](https://boobyte.com/news) (or Command Palette: **BooByte: Open AI Tech Wire**)
- **Local MCP Docs:** [boobyte.com/mcp](https://boobyte.com/mcp)
- **Pulse Pocket for Android:** [boobyte.com/pulse#android-pocket](https://boobyte.com/pulse#android-pocket) (also via **BooByte: Open Pulse Pocket for Android**)
- **Founding Studio Pass:** [boobyte.com/pricing](https://boobyte.com/pricing)
- **Open-Source Repos:** [github.com/BooByteStudio](https://github.com/BooByteStudio)

---

## Development, Verification & Contributing

Requires Node.js 18+ (built-in `node --test`, zero external packages). See [CONTRIBUTING.md](./CONTRIBUTING.md) for architecture, Pure `#000000` OLED + Signal Orange `#FF4F17` webview rules, and strict network boundary verification:

```powershell
npm run build
npm test
npm run verify
```

---

*BooByte: programming, apps, tech news, and reviews that's scary good!*
Copyright (c) 2026-2027 **BOOBYTE LLC** - MIT Licensed.
