# Changelog

All notable changes to **BooByte Studio Companion** are documented in this file.

## [Unreleased]

### Added
- **Pinned Supply-Chain-Safe `npx` Runners & BOM Config Merge:** Pinned generated MCP configs and ThreadDrift CLI invocations to immutable semver (`boobyte-pulse@1.1.1`, `threaddrift@1.0.1`) so generated configs score `100/100 Grade A+` on `boobyte-mcp-audit`, and stripped leading UTF-8 BOM in `planSafeConfigMerge`.
- **VRAM Lab & AI Tech Wire Browser Quick-Open Commands:** Added read-only Command Palette actions **BooByte: Open Local LLM VRAM Lab** (`boobyte.openVramLab` -> `https://boobyte.com/vram-lab`) and **BooByte: Open AI Tech Wire** (`boobyte.openAiTechWire` -> `https://boobyte.com/news`), Studio Companion panel footer quick-open buttons, and pinned HTTPS URL validation unit tests (`src/quick-links.js`, `test/quick-links.test.js`).
- **SSOT 42-Tool Local MCP Parity & Anti-Bento Verifier:** Synced `boobyte-pulse` tool count to `6` (`42` total local MCP tools across 6 servers), added static Pure `#000000` OLED + `#FF4F17` Signal Orange anti-bento enforcement in `scripts/build.js`, added `CONTRIBUTING.md` + GitHub issue/PR templates, expanded VS Code Marketplace & Open VSX installation docs, and updated 2026-2027 copyright headers.
- **Gritty AI Tech Wire (2x Daily) (`boobyte.openTechWire` / `Ctrl+Alt+W` & `boobyte.quickPickTechWire`):** User-invoked Pure `#000000` OLED + Signal Orange `#FF4F17` Webview Panel (strict nonce CSP, zero inline `on*=`, `tabular-nums`), QuickPick browser, status bar `Wire` item, and Cockpit `[W]` shortcut backed by `https://boobyte.com/api/v1/news?limit=30` (8s timeout, 15-minute RAM cache, clean offline fallback, dash/secret sanitization, category filter tabs `ALL`, `BENCHMARKS`, `CODING AGENTS`, `LOCAL AI`, `MODELS`, `HARDWARE`, and validated `https://` `Upvote & Discuss on boobyte.com/news`, `Open Primary Source`, and `Copy JSON` actions).
- **Local RAM Workspace MCP Config Audit (`boobyte.auditWorkspaceMcpConfig`):** 1-click command and panel button (`[A]`) scanning `.cursor/mcp.json`, `.vscode/mcp.json`, `.mcp.json`, `mcp.json`, and `opencode.json` strictly read-only in RAM (zero bytes uploaded, zero secrets printed), flagging hardcoded API keys/tokens, `0.0.0.0` wildcard binds, non-loopback URLs, shell wrappers/injection args, and unpinned `@latest` runners.
- **JOAT NVIDIA P2 Sleep Downclock Warning:** Parses `pState`, `memoryClockMhz`, `memoryClockMaxMhz`, `memoryClockRatioPct`, `throttleReasonsHex`, `p2ComputeDownclockDetected`, and `p2DiagnosticHint` across all GPUs on `:8490`, surfacing Signal Orange GPU sleep warnings in the Companion panel, status bar (`P2!`), and tooltip.
- **Cold-Install Quick Setup & Strict Nonce CSP:** Replaced raw `ECONNREFUSED` noise with calm `Not running` states, added pure `#000000` OLED dark-theme override, added clipboard-only 1-click installer/demo commands, and tightened CSP with zero `'unsafe-inline'`.

## [1.0.0] - 2026-12-30

### Added
- **ThreadDrift Local AI Thread Search (`Ctrl+Alt+F`):** Read-only VS Code QuickPick backed by `threaddrift` CLI (`npx -y threaddrift@latest` or a configured local path), respecting default-deny explicit opt-in consent and enforcing defense-in-depth OTP/secret redaction (`OTP_LEAK_COUNT=0`).
- **Guided Local MCP Server Wiring:** 1-click config generator and non-destructive user-confirmed merger for all 6 local BooByte MCP servers (`boobyte-pulse`, `threaddrift`, `boobyte-joat`, `boobyte-firefly`, `boobyte-beam`, `boobyte-vox`) targeting VS Code `.vscode/mcp.json`, Cursor `.cursor/mcp.json`, Claude Code `.mcp.json`, and OpenCode `opencode.json`.
- **Opt-In Live Local Cockpit Status Bar:** Strict `127.0.0.1` loopback-only poller (zero outbound internet calls, zero telemetry) for JOAT (`:8490`), Vox (`:8690`), FireFly (`:8765`), Beam (`:8590`), and Pulse (`:8791`) with graceful offline degradation and Scoop / `boobyte.com` install links.
- **Theme-Adaptive Studio Companion Webview Panel:** Native VS Code Light and Dark theme variables paired with BooByte Signal Orange (`#FF4F17`), tabular-nums live host telemetry, Vox local dictation toggle, sensitive-file-guarded Beam active file handoff, manual and opt-in `onDidEndTaskProcess` FireFly build pass/fail aura flashes, GitHub star link, and Founding Studio Pass link (`https://boobyte.com/pricing`).
- **Zero-Dependency Packaging & Automated Verification:** `dependencies: {}`, built-in `node --test` unit test suite, and static security/manifest/hygiene verification script.
