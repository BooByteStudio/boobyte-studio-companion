'use strict';

// Theme-adaptive VS Code Webview renderer for BooByte Studio Companion.
// Native VS Code Light CSS variables plus pure #000000 OLED dark override (.vscode-dark / .vscode-high-contrast)
// paired with BooByte Signal Orange (#FF4F17) surgical accent.
// Strict nonce CSP (zero unsafe-inline), zero inline event handlers or style attrs, zero external network requests.

const crypto = require('node:crypto');

const INSTALL_PS1_COMMAND = 'irm https://boobyte.com/install.ps1 | iex';
const PULSE_DEMO_COMMAND = 'npx -y boobyte-pulse --demo';
const THREADDRIFT_DEMO_COMMAND = 'npx -y threaddrift --demo';
const SCOOP_BUCKET_COMMAND = 'scoop bucket add boobyte https://github.com/BooByteStudio/scoop-boobyte';

function createNonce() {
  return crypto.randomBytes(16).toString('base64');
}

function escapeHtml(raw) {
  return String(raw === null || raw === undefined ? '' : raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderHostCard(host, installLabel) {
  const online = Boolean(host && host.online);
  const statusClass = online ? 'status-online' : 'status-offline';
  const statusText = online ? 'ONLINE' : 'NOT RUNNING';
  const portLabel = `127.0.0.1:${host ? host.port : 0}`;
  const latency = online ? `${host.latencyMs || 0} ms` : 'idle';
  const detail = online
    ? escapeHtml(host.summary || 'Ready')
    : 'Not running';

  let extraMeta = '';
  if (online && host.id === 'joat' && host.gpu) {
    const gpuName = escapeHtml(host.gpu.name || 'GPU');
    const load = Number.isFinite(host.gpu.loadPct) ? `${Math.round(host.gpu.loadPct)}% load` : '';
    const watts = Number.isFinite(host.gpu.powerW) ? `${Math.round(host.gpu.powerW)} W` : '';
    const pStateLabel = host.gpu.pState ? escapeHtml(host.gpu.pState) : '';
    extraMeta = `<div class="host-sub">${[gpuName, load, watts, pStateLabel].filter(Boolean).join(' | ')}</div>`;
    const p2List = Array.isArray(host.p2DownclockGpus) && host.p2DownclockGpus.length > 0
      ? host.p2DownclockGpus
      : (host.p2ComputeDownclockDetected || host.gpu.p2ComputeDownclockDetected
          ? [{
              name: host.gpu.name || 'GPU',
              pState: host.gpu.pState || 'P2',
              memoryClockMhz: host.gpu.memoryClockMhz,
              memoryClockMaxMhz: host.gpu.memoryClockMaxMhz,
              p2DiagnosticHint: host.gpu.p2DiagnosticHint,
            }]
          : []);
    if (p2List.length > 0) {
      const clamped = p2List[0];
      const pTag = escapeHtml(clamped.pState || 'P2');
      const vramClk = Number.isFinite(clamped.memoryClockMhz) && Number.isFinite(clamped.memoryClockMaxMhz)
        ? ` (VRAM ${Math.round(clamped.memoryClockMhz)}/${Math.round(clamped.memoryClockMaxMhz)} MHz)`
        : '';
      const hint = clamped.p2DiagnosticHint
        ? escapeHtml(clamped.p2DiagnosticHint)
        : 'Set NVIDIA Power management mode to Prefer maximum performance or disable CUDA - Force P2 State.';
      extraMeta += `<div class="gpu-warn" role="alert"><div class="gpu-warn-title mono">GPU SLEEP WARNING: ${escapeHtml(clamped.name || 'GPU')} LOCKED IN ${pTag}${escapeHtml(vramClk)}</div><div class="gpu-warn-hint">${hint}</div></div>`;
    }
  } else if (online && host.id === 'vox') {
    extraMeta = `<div class="host-sub">Offline Whisper | ${host.micCount || 0} mic(s) | ${host.recording ? 'Dictating now' : 'Idle'}</div>`;
  } else if (online && host.id === 'firefly') {
    extraMeta = `<div class="host-sub">${escapeHtml(host.stateLabel || 'LAN Sync Ready')}</div>`;
  } else if (online && host.id === 'beam') {
    extraMeta = `<div class="host-sub">Pinned LAN Bridge | ${host.pairedCount || 0} paired device(s)</div>`;
  } else if (online && host.id === 'pulse') {
    extraMeta = `<div class="host-sub">${host.views || 0} views | ${host.githubStars || 0} stars</div>`;
  } else if (!online) {
    extraMeta = `<div class="host-offline-cta"><button type="button" class="link-btn" data-action="openInstall">${escapeHtml(installLabel)}</button></div>`;
  }

  return `
    <article class="host-card ${statusClass}" data-host="${escapeHtml(host.id)}">
      <div class="host-head">
        <div class="host-title-wrap">
          <span class="signal-dot ${statusClass}" aria-hidden="true"></span>
          <span class="host-name">${escapeHtml(host.name)}</span>
        </div>
        <span class="host-badge ${statusClass}">${statusText}</span>
      </div>
      <div class="host-metric">${detail}</div>
      ${extraMeta}
      <div class="host-foot">
        <span class="mono">${escapeHtml(portLabel)}</span>
        <span class="mono">${escapeHtml(latency)}</span>
      </div>
    </article>`;
}

function renderSetupCard({ coldInstall }) {
  const heading = coldInstall
    ? 'Cold-Install Quick Setup (0/5 Local Hosts Running)'
    : 'Setup & Zero-Setup Demo Commands';
  const lead = coldInstall
    ? 'No local BooByte hosts are running yet. Copy a command below to install locally or try zero-setup demos in your terminal. Nothing executes automatically.'
    : 'Missing a local BooByte host or want a zero-setup demo? Copy a command below (strictly user-initiated, zero auto-execution).';

  const cardHtml = `
  <section class="setup-card${coldInstall ? ' setup-card-primary' : ''}" aria-label="Install local BooByte hosts and demo commands">
    <div class="setup-head">
      <h2 class="setup-title">${escapeHtml(heading)}</h2>
      <span class="mono setup-pill">${coldInstall ? 'COLD INSTALL' : 'SETUP'}</span>
    </div>
    <p class="setup-desc">${escapeHtml(lead)}</p>
    <div class="setup-cmd-list">
      <div class="setup-cmd-row">
        <div class="setup-cmd-meta">
          <span class="setup-cmd-label">Windows 1-line installer</span>
          <code class="mono setup-code">${escapeHtml(INSTALL_PS1_COMMAND)}</code>
        </div>
        <button type="button" class="btn btn-accent" data-action="copyInstaller">Copy Installer</button>
      </div>
      <div class="setup-cmd-row">
        <div class="setup-cmd-meta">
          <span class="setup-cmd-label">Try Pulse with 0 setup</span>
          <code class="mono setup-code">${escapeHtml(PULSE_DEMO_COMMAND)}</code>
        </div>
        <button type="button" class="btn" data-action="copyPulseDemo">Copy Demo</button>
      </div>
      <div class="setup-cmd-row">
        <div class="setup-cmd-meta">
          <span class="setup-cmd-label">Try ThreadDrift with 0 setup</span>
          <code class="mono setup-code">${escapeHtml(THREADDRIFT_DEMO_COMMAND)}</code>
        </div>
        <button type="button" class="btn" data-action="copyThreadDriftDemo">Copy Demo</button>
      </div>
      <div class="setup-cmd-row">
        <div class="setup-cmd-meta">
          <span class="setup-cmd-label">Scoop bucket (alternative)</span>
          <code class="mono setup-code">${escapeHtml(SCOOP_BUCKET_COMMAND)}</code>
        </div>
        <div class="setup-actions">
          <button type="button" class="btn" data-action="copyScoop">Copy Scoop</button>
          <button type="button" class="btn" data-action="openInstall">Install via Scoop / boobyte.com</button>
        </div>
      </div>
    </div>
  </section>`;

  return cardHtml;
}

/**
 * Render the complete theme-adaptive Studio Companion Webview HTML.
 * @param {{
 *   snapshot: any,
 *   liveStatusBarEnabled: boolean,
 *   flashOnTaskEnd: boolean,
 *   activeFileName: string,
 *   voxRecording: boolean,
 *   lastMessage?: string,
 *   cspSource?: string
 * }} state
 * @param {{ nonce?: string }} [options]
 */
function renderStudioPanelHtml(state, options = {}) {
  const nonce = options.nonce || createNonce();
  const snapshot = state.snapshot || {
    onlineCount: 0,
    totalCount: 5,
    pollDurationMs: 0,
    hosts: {
      joat: { id: 'joat', name: 'JOAT', port: 8490, online: false, summary: 'Offline' },
      vox: { id: 'vox', name: 'Vox', port: 8690, online: false, summary: 'Offline' },
      firefly: { id: 'firefly', name: 'FireFly', port: 8765, online: false, summary: 'Offline' },
      beam: { id: 'beam', name: 'Beam', port: 8590, online: false, summary: 'Offline' },
      pulse: { id: 'pulse', name: 'Pulse', port: 8791, online: false, summary: 'Offline' },
    },
  };

  const hosts = snapshot.hosts || {};
  const hostOrder = [hosts.joat, hosts.vox, hosts.firefly, hosts.beam, hosts.pulse].filter(Boolean);
  const onlineCount = Number(snapshot.onlineCount || 0);
  const totalCount = Number(snapshot.totalCount || 5);
  const pollMs = Number(snapshot.pollDurationMs || 0);
  const anyOffline = onlineCount < totalCount;
  const coldInstall = onlineCount === 0;
  const voxRecording = Boolean(state.voxRecording || (hosts.vox && hosts.vox.recording));
  const activeFileName = state.activeFileName ? escapeHtml(state.activeFileName) : 'No active saved file';
  const lastMessage = state.lastMessage
    ? escapeHtml(state.lastMessage)
    : (coldInstall
        ? '0/5 local hosts running. Copy a setup command or demo above. Strictly 127.0.0.1 loopback only.'
        : '127.0.0.1 loopback only. Zero cloud calls. Zero telemetry.');

  const safeNonce = String(nonce || '').replace(/[^A-Za-z0-9+/=_-]/g, '');

  const csp = [
    "default-src 'none'",
    "img-src 'none'",
    `style-src 'nonce-${safeNonce}'`,
    `script-src 'nonce-${safeNonce}'`,
    "base-uri 'none'",
    "form-action 'none'",
    "connect-src 'none'",
  ].join('; ');

  const cardsHtml = hostOrder.map((h) => renderHostCard(h, 'Install via Scoop / boobyte.com')).join('\n');
  const setupCardHtml = renderSetupCard({ coldInstall });
  const hostsNote = coldInstall
    ? 'Cold-install mode: zero hosts running yet'
    : (anyOffline ? 'Offline hosts degrade cleanly' : 'All 5 local hosts online');

  const setupSectionBottom = coldInstall
    ? ''
    : (anyOffline
        ? setupCardHtml
        : `<details class="setup-details"><summary class="setup-summary mono">Setup &amp; Zero-Setup Demo Commands</summary>${setupCardHtml}</details>`);

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="${csp}" />
  <title>BooByte Studio Companion</title>
  <style nonce="${safeNonce}">
    :root {
      --bb-accent: #FF4F17;
      --bb-accent-soft: rgba(255, 79, 23, 0.14);
      --bb-bg: var(--vscode-editor-background);
      --bb-surface: var(--vscode-sideBar-background, var(--vscode-editorWidget-background, var(--vscode-editor-background)));
      --bb-fg: var(--vscode-editor-foreground, var(--vscode-foreground));
      --bb-muted: var(--vscode-descriptionForeground);
      --bb-border: var(--vscode-panel-border, var(--vscode-widget-border, rgba(128, 128, 128, 0.28)));
      --bb-input-bg: var(--vscode-input-background);
      --bb-input-fg: var(--vscode-input-foreground);
      --bb-input-border: var(--vscode-input-border, var(--bb-border));
      --bb-btn-sec-bg: var(--vscode-button-secondaryBackground);
      --bb-btn-sec-fg: var(--vscode-button-secondaryForeground);
      --bb-focus: var(--vscode-focusBorder, #FF4F17);
      --bb-font-ui: var(--vscode-font-family, system-ui, -apple-system, sans-serif);
      --bb-font-mono: var(--vscode-editor-font-family, ui-monospace, Consolas, monospace);
    }

    body.vscode-dark,
    body.vscode-high-contrast {
      --bb-bg: #000000;
      --bb-surface: #050505;
      --bb-fg: #FFFFFF;
      --bb-muted: #A1A1AA;
      --bb-border: #1F1F1F;
      --bb-input-bg: #050505;
      --bb-input-fg: #FFFFFF;
      --bb-input-border: #262626;
      --bb-btn-sec-bg: #0B0B0B;
      --bb-btn-sec-fg: #E4E4E7;
    }

    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      padding: 16px;
      background: var(--bb-bg);
      color: var(--bb-fg);
      font-family: var(--bb-font-ui);
      font-size: 13px;
      line-height: 1.45;
    }

    .mono {
      font-family: var(--bb-font-mono);
      font-variant-numeric: tabular-nums;
    }

    .instrument-rail {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 10px 12px;
      border: 1px solid var(--bb-border);
      border-left: 3px solid var(--bb-accent);
      background: var(--bb-surface);
      border-radius: 2px;
      margin-bottom: 14px;
    }

    .brand-block {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .brand-mark {
      width: 10px;
      height: 10px;
      background: var(--bb-accent);
      display: inline-block;
      border-radius: 0;
    }

    .brand-title {
      font-weight: 700;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      font-size: 12px;
    }

    .rail-sub {
      font-size: 11px;
      color: var(--bb-muted);
    }

    .rail-telemetry {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
      font-size: 11px;
      color: var(--bb-muted);
    }

    .rail-pill {
      padding: 2px 6px;
      border: 1px solid var(--bb-border);
      border-radius: 2px;
    }

    .rail-pill.accent {
      border-color: var(--bb-accent);
      color: var(--bb-fg);
      background: var(--bb-accent-soft);
    }

    .section-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin: 16px 0 8px;
      padding-bottom: 6px;
      border-bottom: 1px solid var(--bb-border);
    }

    .section-title {
      margin: 0;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--bb-muted);
    }

    .section-note {
      font-size: 11px;
      color: var(--bb-muted);
    }

    .host-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(205px, 1fr));
      gap: 10px;
    }

    .host-card {
      border: 1px solid var(--bb-border);
      border-radius: 2px;
      background: var(--bb-surface);
      padding: 10px 12px;
      display: flex;
      flex-direction: column;
      gap: 6px;
      transition: box-shadow 120ms ease, border-color 120ms ease;
    }

    .host-card:hover {
      box-shadow: inset 2px 0 0 var(--bb-accent);
    }

    .host-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }

    .host-title-wrap {
      display: flex;
      align-items: center;
      gap: 6px;
    }

    .signal-dot {
      width: 7px;
      height: 7px;
      border-radius: 0;
      display: inline-block;
    }

    .signal-dot.status-online {
      background: var(--bb-accent);
    }

    .signal-dot.status-offline {
      background: var(--bb-muted);
      opacity: 0.45;
    }

    .host-name {
      font-weight: 700;
      font-size: 13px;
    }

    .host-badge {
      font-family: var(--bb-font-mono);
      font-size: 10px;
      letter-spacing: 0.06em;
      padding: 1px 5px;
      border: 1px solid var(--bb-border);
      border-radius: 2px;
    }

    .host-badge.status-online {
      border-color: var(--bb-accent);
      color: var(--bb-fg);
    }

    .host-badge.status-offline {
      color: var(--bb-muted);
    }

    .host-metric {
      font-family: var(--bb-font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 14px;
      font-weight: 600;
    }

    .host-sub {
      font-size: 11px;
      color: var(--bb-muted);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .gpu-warn {
      padding: 6px 8px;
      border: 1px solid var(--bb-accent);
      border-left: 3px solid var(--bb-accent);
      background: var(--bb-accent-soft);
      border-radius: 2px;
      font-size: 11px;
      line-height: 1.35;
    }

    .gpu-warn-title {
      font-weight: 700;
      color: var(--bb-accent);
      font-size: 10px;
      letter-spacing: 0.04em;
    }

    .gpu-warn-hint {
      color: var(--bb-fg);
      margin-top: 2px;
    }

    .host-foot {
      margin-top: auto;
      padding-top: 6px;
      border-top: 1px solid var(--bb-border);
      display: flex;
      justify-content: space-between;
      font-size: 11px;
      color: var(--bb-muted);
    }

    .actions-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 8px;
    }

    .action-btn {
      display: flex;
      flex-direction: column;
      align-items: flex-start;
      gap: 3px;
      width: 100%;
      text-align: left;
      padding: 10px 12px;
      border: 1px solid var(--bb-border);
      border-radius: 2px;
      background: var(--bb-surface);
      color: var(--bb-fg);
      cursor: pointer;
      font-family: var(--bb-font-ui);
    }

    .action-btn:hover {
      border-color: var(--bb-accent);
    }

    .action-btn:focus-visible,
    .btn:focus-visible,
    .link-btn:focus-visible,
    .setup-summary:focus-visible {
      outline: 2px solid var(--bb-focus);
      outline-offset: 1px;
    }

    .action-btn.primary {
      border-left: 3px solid var(--bb-accent);
    }

    .action-title {
      font-weight: 600;
      font-size: 12px;
      display: flex;
      width: 100%;
      justify-content: space-between;
      align-items: center;
      gap: 6px;
    }

    .action-sub {
      font-size: 11px;
      color: var(--bb-muted);
    }

    .kbd {
      font-family: var(--bb-font-mono);
      font-size: 10px;
      padding: 1px 4px;
      border: 1px solid var(--bb-border);
      border-radius: 2px;
      color: var(--bb-muted);
    }

    .toggle-row {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
      gap: 8px;
      margin-top: 8px;
    }

    .toggle-card {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 10px 12px;
      border: 1px solid var(--bb-border);
      border-radius: 2px;
      background: var(--bb-surface);
    }

    .toggle-title {
      font-weight: 600;
      font-size: 12px;
    }

    .toggle-sub {
      font-size: 11px;
      color: var(--bb-muted);
    }

    .btn {
      padding: 5px 10px;
      border-radius: 2px;
      border: 1px solid var(--bb-border);
      background: var(--bb-btn-sec-bg);
      color: var(--bb-btn-sec-fg);
      cursor: pointer;
      font-family: var(--bb-font-ui);
      font-size: 12px;
      font-weight: 600;
      white-space: nowrap;
    }

    .btn.btn-accent {
      background: var(--bb-accent);
      color: #FFFFFF;
      border-color: var(--bb-accent);
    }

    .btn:hover {
      opacity: 0.92;
    }

    .link-btn {
      background: none;
      border: none;
      padding: 0;
      color: var(--bb-accent);
      cursor: pointer;
      font-size: 11px;
      font-weight: 600;
      text-decoration: underline;
    }

    .setup-card {
      margin-top: 12px;
      padding: 12px;
      border: 1px solid var(--bb-border);
      border-radius: 2px;
      background: var(--bb-surface);
    }

    .setup-card-primary {
      margin-top: 0;
      margin-bottom: 14px;
      border-color: var(--bb-accent);
      border-left: 3px solid var(--bb-accent);
    }

    .setup-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 6px;
    }

    .setup-title {
      margin: 0;
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.04em;
      text-transform: uppercase;
    }

    .setup-pill {
      font-size: 10px;
      padding: 1px 6px;
      border: 1px solid var(--bb-accent);
      border-radius: 2px;
      color: var(--bb-fg);
      background: var(--bb-accent-soft);
    }

    .setup-desc {
      margin: 0 0 10px;
      font-size: 11px;
      color: var(--bb-muted);
    }

    .setup-cmd-list {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .setup-cmd-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 8px 10px;
      border: 1px solid var(--bb-border);
      border-radius: 2px;
      background: var(--bb-input-bg);
      color: var(--bb-input-fg);
    }

    .setup-cmd-meta {
      display: flex;
      flex-direction: column;
      gap: 2px;
      min-width: 220px;
      flex: 1;
    }

    .setup-cmd-label {
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--bb-muted);
    }

    .setup-code {
      font-size: 11px;
      word-break: break-all;
    }

    .setup-actions {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }

    .setup-details {
      margin-top: 12px;
    }

    .setup-summary {
      cursor: pointer;
      font-size: 11px;
      color: var(--bb-muted);
      padding: 6px 0;
    }

    .status-banner {
      margin-top: 12px;
      padding: 8px 10px;
      border: 1px solid var(--bb-border);
      border-radius: 2px;
      font-size: 11px;
      color: var(--bb-muted);
      background: var(--bb-surface);
    }

    .footer-bar {
      margin-top: 16px;
      padding-top: 10px;
      border-top: 1px solid var(--bb-border);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      font-size: 11px;
      color: var(--bb-muted);
    }

    .footer-links {
      display: flex;
      flex-wrap: wrap;
      gap: 14px;
    }

    .shortcuts-overlay {
      display: none;
      margin-top: 10px;
      padding: 10px 12px;
      border: 1px solid var(--bb-accent);
      border-radius: 2px;
      background: var(--bb-surface);
      font-size: 11px;
    }

    .shortcuts-overlay.visible {
      display: block;
    }
  </style>
</head>
<body>
  <header class="instrument-rail">
    <div class="brand-block">
      <span class="brand-mark" aria-hidden="true"></span>
      <div>
        <div class="brand-title">BooByte Studio Companion</div>
        <div class="mono rail-sub">127.0.0.1 LOOPBACK ONLY | ZERO TELEMETRY</div>
      </div>
    </div>
    <div class="rail-telemetry mono">
      <span class="rail-pill accent">${onlineCount}/${totalCount} HOSTS</span>
      <span class="rail-pill">${pollMs} ms</span>
      <button type="button" class="btn" data-action="refresh">Refresh [R]</button>
    </div>
  </header>

  ${coldInstall ? setupCardHtml : ''}

  <section aria-labelledby="hosts-heading">
    <div class="section-head">
      <h2 id="hosts-heading" class="section-title">Detected Local BooByte Hosts (127.0.0.1)</h2>
      <span class="mono section-note">${escapeHtml(hostsNote)}</span>
    </div>
    <div class="host-grid">
      ${cardsHtml}
    </div>
  </section>

  <section aria-labelledby="actions-heading">
    <div class="section-head">
      <h2 id="actions-heading" class="section-title">Quick Actions</h2>
      <button type="button" class="link-btn" id="toggle-shortcuts-btn">Keyboard Shortcuts [?]</button>
    </div>

    <div class="actions-grid">
      <button type="button" class="action-btn primary" data-action="searchThreads">
        <span class="action-title">Search Local AI Threads (ThreadDrift) <span class="kbd">Ctrl+Alt+F</span></span>
        <span class="action-sub">Read-only FTS5 chapters, default-deny opt-in, OTP-redacted.</span>
      </button>

      <button type="button" class="action-btn primary" data-action="wireMcp">
        <span class="action-title">Wire Local MCP Servers (7 Servers / 45 Tools) <span class="kbd">M</span></span>
        <span class="action-sub">VS Code, Cursor, Claude Code, OpenCode (user-confirmed merge).</span>
      </button>

      <button type="button" class="action-btn primary" data-action="auditMcp">
        <span class="action-title">Audit Workspace MCP Config (Local RAM) <span class="kbd">A</span></span>
        <span class="action-sub">Zero-upload scan for secrets, 0.0.0.0 binds, remote URLs, and shell args.</span>
      </button>

      <button type="button" class="action-btn primary" data-action="openTechWire">
        <span class="action-title">Browse Gritty AI Tech Wire (2x Daily) <span class="kbd">Ctrl+Alt+W</span></span>
        <span class="action-sub">Signal Score, upvotes, comments, and Why It Matters across 6 AI categories.</span>
      </button>

      <button type="button" class="action-btn" data-action="dictateVox">
        <span class="action-title">${voxRecording ? 'Stop Vox Dictation & Insert' : 'Dictate with Vox (:8690)'} <span class="kbd">V</span></span>
        <span class="action-sub">100% offline Whisper dictation inserted at editor cursor.</span>
      </button>

      <button type="button" class="action-btn" data-action="beamFile">
        <span class="action-title">Beam Active File to Phone (:8590) <span class="kbd">B</span></span>
        <span class="action-sub">Active: ${activeFileName} (.env and keys hard-blocked).</span>
      </button>

      <button type="button" class="action-btn" data-action="flashPass">
        <span class="action-title">Flash FireFly Pass Aura (:8765) <span class="kbd">1</span></span>
        <span class="action-sub">Trigger emerald room confirmation pulse on local desk lights.</span>
      </button>

      <button type="button" class="action-btn" data-action="flashFail">
        <span class="action-title">Flash FireFly Fail Aura (:8765) <span class="kbd">2</span></span>
        <span class="action-sub">Trigger crimson build alert pulse on local desk lights.</span>
      </button>
    </div>

    <div class="toggle-row">
      <div class="toggle-card">
        <div>
          <div class="toggle-title">Live Cockpit Status Bar (Opt-In)</div>
          <div class="toggle-sub">Poll 127.0.0.1 hosts in the VS Code status bar.</div>
        </div>
        <button type="button" class="btn ${state.liveStatusBarEnabled ? 'btn-accent' : ''}" data-action="toggleStatusBar">
          ${state.liveStatusBarEnabled ? 'Enabled' : 'Paused'}
        </button>
      </div>

      <div class="toggle-card">
        <div>
          <div class="toggle-title">FireFly Build Pass/Fail Hook (Opt-In)</div>
          <div class="toggle-sub">Flash lights automatically on VS Code task completion.</div>
        </div>
        <button type="button" class="btn ${state.flashOnTaskEnd ? 'btn-accent' : ''}" data-action="toggleTaskAura">
          ${state.flashOnTaskEnd ? 'Enabled' : 'Off'}
        </button>
      </div>
    </div>

    <div id="shortcuts-overlay" class="shortcuts-overlay mono">
      Shortcuts inside panel: [R] Refresh loopback hosts | [F] Search ThreadDrift | [M] Wire MCP | [A] Audit MCP Config | [W] AI Tech Wire | [V] Toggle Vox Dictation | [B] Beam Active File | [1] Flash Pass | [2] Flash Fail | [?] Toggle this legend
    </div>
  </section>

  ${setupSectionBottom}

  <div class="status-banner mono" role="status" aria-live="polite">${lastMessage}</div>

  <footer class="footer-bar">
    <span>BooByte: programming, apps, tech news, and reviews that's scary good!</span>
    <div class="footer-links">
      <button type="button" class="link-btn" data-action="openPulsePocket">Pulse Pocket Android (boobyte.com/pulse#android-pocket)</button>
      <button type="button" class="link-btn" data-action="openVramLab">Local LLM VRAM Lab (boobyte.com/vram-lab)</button>
      <button type="button" class="link-btn" data-action="openNews">AI Tech Wire (boobyte.com/news)</button>
      <button type="button" class="link-btn" data-action="openGithub">Star BooByte on GitHub</button>
      <button type="button" class="link-btn" data-action="openPricing">Founding Studio Pass (boobyte.com/pricing)</button>
      <button type="button" class="link-btn" data-action="openMcpDocs">Local MCP Docs</button>
    </div>
  </footer>

  <script nonce="${safeNonce}">
    (function () {
      'use strict';
      const vscode = acquireVsCodeApi();

      function send(action) {
        vscode.postMessage({ type: action });
      }

      document.querySelectorAll('[data-action]').forEach(function (el) {
        el.addEventListener('click', function () {
          const action = el.getAttribute('data-action');
          if (action) send(action);
        });
      });

      const shortcutsBtn = document.getElementById('toggle-shortcuts-btn');
      const shortcutsOverlay = document.getElementById('shortcuts-overlay');
      if (shortcutsBtn && shortcutsOverlay) {
        shortcutsBtn.addEventListener('click', function () {
          shortcutsOverlay.classList.toggle('visible');
        });
      }

      window.addEventListener('keydown', function (ev) {
        if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
        const tag = (ev.target && ev.target.tagName) ? ev.target.tagName.toLowerCase() : '';
        if (tag === 'input' || tag === 'textarea') return;
        const k = String(ev.key || '').toLowerCase();
        if (k === 'r') send('refresh');
        else if (k === 'f') send('searchThreads');
        else if (k === 'm') send('wireMcp');
        else if (k === 'a') send('auditMcp');
        else if (k === 'w') send('openTechWire');
        else if (k === 'v') send('dictateVox');
        else if (k === 'b') send('beamFile');
        else if (k === '1') send('flashPass');
        else if (k === '2') send('flashFail');
        else if (k === '?' && shortcutsOverlay) shortcutsOverlay.classList.toggle('visible');
      });
    })();
  </script>
</body>
</html>`;
}

module.exports = {
  INSTALL_PS1_COMMAND,
  PULSE_DEMO_COMMAND,
  THREADDRIFT_DEMO_COMMAND,
  SCOOP_BUCKET_COMMAND,
  createNonce,
  escapeHtml,
  renderStudioPanelHtml,
};
