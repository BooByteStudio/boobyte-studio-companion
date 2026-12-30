# Changelog

All notable changes to **BooByte Studio Companion** are documented in this file.

## [1.0.0] - 2026-12-30

### Added
- **ThreadDrift Local AI Thread Search (`Ctrl+Alt+F`):** Read-only VS Code QuickPick backed by `threaddrift` CLI (`npx -y threaddrift@latest` or a configured local path), respecting default-deny explicit opt-in consent and enforcing defense-in-depth OTP/secret redaction (`OTP_LEAK_COUNT=0`).
- **Guided Local MCP Server Wiring:** 1-click config generator and non-destructive user-confirmed merger for all 6 local BooByte MCP servers (`boobyte-pulse`, `threaddrift`, `boobyte-joat`, `boobyte-firefly`, `boobyte-beam`, `boobyte-vox`) targeting VS Code `.vscode/mcp.json`, Cursor `.cursor/mcp.json`, Claude Code `.mcp.json`, and OpenCode `opencode.json`.
- **Opt-In Live Local Cockpit Status Bar:** Strict `127.0.0.1` loopback-only poller (zero outbound internet calls, zero telemetry) for JOAT (`:8490`), Vox (`:8690`), FireFly (`:8765`), Beam (`:8590`), and Pulse (`:8791`) with graceful offline degradation and Scoop / `boobyte.com` install links.
- **Theme-Adaptive Studio Companion Webview Panel:** Native VS Code Light and Dark theme variables paired with BooByte Signal Orange (`#FF4F17`), tabular-nums live host telemetry, Vox local dictation toggle, sensitive-file-guarded Beam active file handoff, manual and opt-in `onDidEndTaskProcess` FireFly build pass/fail aura flashes, GitHub star link, and Founding Studio Pass link (`https://boobyte.com/pricing`).
- **Zero-Dependency Packaging & Automated Verification:** `dependencies: {}`, built-in `node --test` unit test suite, and static security/manifest/hygiene verification script.
