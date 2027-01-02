'use strict';

// BooByte Studio Companion VS Code & Open VSX extension entrypoint.
// Strict 127.0.0.1 loopback for local hosts + user-invoked boobyte.com/api/v1/news wire only. Zero telemetry.

const fs = require('node:fs');
const path = require('node:path');
const vscode = require('vscode');
const {
  DEFAULT_PORTS,
  normalizePorts,
  pollAllHosts,
  triggerFireFlyAura,
  resolveTaskEndAura,
  toggleVoxDictation,
  beamFileToPhone,
} = require('./host-client');
const {
  MCP_SERVERS,
  CLIENT_FORMATS,
  generateMcpConfig,
  planSafeConfigMerge,
  generateClaudeCliCommands,
} = require('./mcp-config');
const { formatStatusBarSnapshot } = require('./status-bar');
const {
  runThreadDriftReadOnly,
  formatExcerptMarkdown,
} = require('./threaddrift');
const {
  INSTALL_PS1_COMMAND,
  PULSE_DEMO_COMMAND,
  THREADDRIFT_DEMO_COMMAND,
  SCOOP_BUCKET_COMMAND,
  renderStudioPanelHtml,
} = require('./panel');
const {
  auditWorkspaceMcpFiles,
  formatWorkspaceAuditMarkdown,
} = require('./mcp-audit');
const {
  TECH_WIRE_NEWS_HOME_URL,
  TECH_WIRE_CURL_COMMAND,
  validateDiscussionHttpsUrl,
  validatePrimarySourceHttpsUrl,
  serializeWireItemJson,
  fetchTechWireFeed,
  isValidTechWireMessage,
  renderTechWirePanelHtml,
} = require('./tech-wire');
const {
  EXTERNAL_LINKS,
  ALLOWED_PANEL_MESSAGES,
  isValidPanelMessage,
  resolveExternalQuickLink,
} = require('./quick-links');

function readSettings() {
  const cfg = vscode.workspace.getConfiguration('boobyte');
  const ports = normalizePorts({
    joat: cfg.get('cockpit.ports.joat', DEFAULT_PORTS.joat),
    vox: cfg.get('cockpit.ports.vox', DEFAULT_PORTS.vox),
    firefly: cfg.get('cockpit.ports.firefly', DEFAULT_PORTS.firefly),
    beam: cfg.get('cockpit.ports.beam', DEFAULT_PORTS.beam),
    pulse: cfg.get('cockpit.ports.pulse', DEFAULT_PORTS.pulse),
  });
  return {
    enableLiveStatusBar: Boolean(cfg.get('cockpit.enableLiveStatusBar', false)),
    pollIntervalMs: Math.max(2000, Math.min(60000, Number(cfg.get('cockpit.pollIntervalMs', 5000)) || 5000)),
    ports,
    flashOnTaskEnd: Boolean(cfg.get('firefly.flashOnTaskEnd', false)),
    passEffect: String(cfg.get('firefly.passEffect', 'emerald_success')),
    failEffect: String(cfg.get('firefly.failEffect', 'crimson_heartbeat')),
    auraDurationSeconds: Number(cfg.get('firefly.auraDurationSeconds', 1.8)) || 1.8,
    threadDriftExe: String(cfg.get('threaddrift.executablePath', '') || ''),
    threadDriftDataDir: String(cfg.get('threaddrift.dataDir', '') || ''),
    threadDriftLimit: Number(cfg.get('threaddrift.resultLimit', 12)) || 12,
  };
}

function getActiveSavedFilePath() {
  const editor = vscode.window.activeTextEditor;
  if (!editor || !editor.document || editor.document.isUntitled || editor.document.uri.scheme !== 'file') {
    return '';
  }
  return editor.document.uri.fsPath;
}

function openExternalUrl(key) {
  const target = resolveExternalQuickLink(key);
  if (!target) return false;
  const uri = vscode.Uri.parse(target, true);
  if (!uri || uri.scheme !== 'https') return false;
  vscode.env.openExternal(uri);
  return true;
}

function openValidatedHttpsExternal(rawUrl, validatorFn) {
  const safeUrl = validatorFn(rawUrl);
  if (!safeUrl) {
    vscode.window.showWarningMessage('Blocked non-HTTPS or untrusted external URL.');
    return false;
  }
  const uri = vscode.Uri.parse(safeUrl, true);
  if (!uri || uri.scheme !== 'https') {
    vscode.window.showWarningMessage('Blocked non-HTTPS URI scheme.');
    return false;
  }
  vscode.env.openExternal(uri);
  return true;
}

function activate(context) {
  let lastSnapshot = null;
  let pollTimer = null;
  let pollingInFlight = false;
  let voxRecording = false;
  let studioPanel = null;
  let panelStatusMessage = '';
  let techWirePanel = null;
  let lastTechWireFeed = null;
  let techWireStatusMessage = '';

  const statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 95);
  statusBarItem.command = 'boobyte.toggleCockpitStatusBar';
  context.subscriptions.push(statusBarItem);

  const techWireStatusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 94);
  techWireStatusBarItem.command = 'boobyte.openTechWire';
  techWireStatusBarItem.text = '$(radio-tower) Wire';
  techWireStatusBarItem.tooltip = [
    'BooByte: Browse Gritty AI Tech Wire (2x Daily, Ctrl+Alt+W)',
    'Signal Score, upvotes, comments, and Why It Matters.',
    'Zero background polling - fetches boobyte.com/api/v1/news only on click.',
  ].join('\n');
  techWireStatusBarItem.show();
  context.subscriptions.push(techWireStatusBarItem);

  function renderStatusBar() {
    const settings = readSettings();
    const formatted = formatStatusBarSnapshot(lastSnapshot, {
      enabled: settings.enableLiveStatusBar,
    });
    statusBarItem.text = formatted.text;
    statusBarItem.tooltip = formatted.tooltipLines.join('\n');
    statusBarItem.show();
  }

  function renderPanelIfOpen() {
    if (!studioPanel) return;
    const settings = readSettings();
    const activePath = getActiveSavedFilePath();
    studioPanel.webview.html = renderStudioPanelHtml({
      snapshot: lastSnapshot,
      liveStatusBarEnabled: settings.enableLiveStatusBar,
      flashOnTaskEnd: settings.flashOnTaskEnd,
      activeFileName: activePath ? path.basename(activePath) : '',
      voxRecording,
      lastMessage: panelStatusMessage,
      cspSource: studioPanel.webview.cspSource,
    });
  }

  async function refreshLoopbackHosts() {
    if (pollingInFlight) return lastSnapshot;
    pollingInFlight = true;
    try {
      const settings = readSettings();
      lastSnapshot = await pollAllHosts(settings.ports);
      if (lastSnapshot && lastSnapshot.hosts && lastSnapshot.hosts.vox && lastSnapshot.hosts.vox.online) {
        voxRecording = Boolean(lastSnapshot.hosts.vox.recording);
      }
      renderStatusBar();
      renderPanelIfOpen();
      return lastSnapshot;
    } finally {
      pollingInFlight = false;
    }
  }

  function syncPollerLifecycle() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    const settings = readSettings();
    renderStatusBar();
    if (settings.enableLiveStatusBar) {
      refreshLoopbackHosts();
      pollTimer = setInterval(() => {
        refreshLoopbackHosts();
      }, settings.pollIntervalMs);
    }
  }

  async function openMarkdownPreview(content) {
    const doc = await vscode.workspace.openTextDocument({
      language: 'markdown',
      content,
    });
    await vscode.window.showTextDocument(doc, { preview: true });
  }

  // Command 1: BooByte: Search Local AI Threads (ThreadDrift)
  async function handleSearchThreads() {
    const settings = readSettings();
    const qp = vscode.window.createQuickPick();
    qp.title = 'BooByte ThreadDrift: Search Local AI Threads (Read-Only, OTP-Safe)';
    qp.placeholder = 'Type a topic, file, or error to search archived chapters (e.g. cloudflare d1)...';
    qp.matchOnDescription = true;
    qp.matchOnDetail = true;
    qp.busy = true;
    let disposed = false;
    qp.show();

    const baseItems = [
      {
        label: '$(beaker) Preview ThreadDrift Safe Demo Mode (0 user files touched)',
        description: 'npx -y threaddrift --demo',
        detail: 'Inspect sample drifted chapters and OTP redaction without reading any local chat history.',
        kindAction: 'demo',
      },
      {
        label: '$(shield) Copy Explicit Opt-In Commands (Default-Deny Privacy)',
        description: 'preview -> allow -> sync',
        detail: 'ThreadDrift never scans chats silently. Copy preview and allow commands to opt in explicitly.',
        kindAction: 'copyOptIn',
      },
    ];

    const statusRes = await runThreadDriftReadOnly('status', {
      executablePath: settings.threadDriftExe,
      dataDir: settings.threadDriftDataDir,
    });
    if (disposed) return;

    qp.busy = false;
    if (!statusRes.ok || statusRes.consentRequired) {
      qp.items = [
        {
          label: '$(lock) ThreadDrift Default-Deny Active (Zero Sources Opted In Yet)',
          description: 'Read-only privacy guardrail',
          detail: statusRes.error || 'Run "npx -y threaddrift preview --source claude-code" then "allow" to opt in.',
          kindAction: 'copyOptIn',
        },
        ...baseItems,
      ];
    } else {
      const data = statusRes.data || {};
      const recent = Array.isArray(data.recentThreads) ? data.recentThreads : [];
      const recentItems = recent.slice(0, 8).map((t) => ({
        label: `$(history) ${t.originalTitle || t.sessionId}`,
        description: `[${t.source || 'local'}] ${t.chapterCount || 0} chapters`,
        detail: `Session: ${t.sessionId}${t.rescuedDeleted ? ' | RESCUED DELETED THREAD' : ''}`,
        threadHit: { sessionId: t.sessionId, originalTitle: t.originalTitle, source: t.source },
      }));
      qp.items = [
        ...recentItems,
        ...baseItems,
      ];
    }

    let debounceTimer = null;
    let requestCounter = 0;

    qp.onDidChangeValue((val) => {
      const query = String(val || '').trim();
      if (debounceTimer) clearTimeout(debounceTimer);
      if (query.length < 2) return;

      debounceTimer = setTimeout(async () => {
        if (disposed) return;
        const token = ++requestCounter;
        qp.busy = true;
        const searchRes = await runThreadDriftReadOnly('search', {
          query,
          limit: settings.threadDriftLimit,
          executablePath: settings.threadDriftExe,
          dataDir: settings.threadDriftDataDir,
        });
        if (disposed || token !== requestCounter) return;
        qp.busy = false;

        if (!searchRes.ok || !searchRes.data) {
          qp.items = [
            {
              label: '$(info) No indexed archive results yet',
              description: 'Default-deny opt-in',
              detail: searchRes.error || 'Opt in a source first or preview Safe Demo Mode below.',
              kindAction: 'copyOptIn',
              alwaysShow: true,
            },
            ...baseItems.map((item) => ({ ...item, alwaysShow: true })),
          ];
          return;
        }

        const hits = Array.isArray(searchRes.data.hits) ? searchRes.data.hits : [];
        if (hits.length === 0) {
          qp.items = [
            {
              label: `$(search) No chapter hits for "${query}"`,
              description: `${searchRes.data.latencyMs || 0} ms`,
              detail: 'Try a broader keyword or preview Demo Mode.',
              kindAction: 'demo',
              alwaysShow: true,
            },
            ...baseItems.map((item) => ({ ...item, alwaysShow: true })),
          ];
          return;
        }

        qp.items = hits.map((h) => ({
          label: `$(book) [Ch.${h.chapterNum}] ${h.chapterTitle || h.originalTitle}`,
          description: `[${h.source}] ${h.turnRange || ''} (${h.date || ''})${h.rescuedDeleted ? ' [RESCUED]' : ''}`,
          detail: `${h.snippet || ''}${h.topPaths && h.topPaths.length ? ` | Files: ${h.topPaths.join(', ')}` : ''}`,
          alwaysShow: true,
          chapterHit: h,
        }));
      }, 280);
    });

    qp.onDidAccept(async () => {
      const picked = qp.selectedItems[0];
      if (!picked) return;
      qp.hide();

      if (picked.kindAction === 'copyOptIn') {
        const snippet = [
          'npx -y threaddrift preview --source claude-code',
          'npx -y threaddrift allow --source claude-code',
          'npx -y threaddrift sync',
        ].join('\n');
        await vscode.env.clipboard.writeText(snippet);
        vscode.window.showInformationMessage('Copied ThreadDrift explicit opt-in commands (preview, allow, sync) to clipboard.');
        return;
      }

      if (picked.kindAction === 'demo') {
        const demoRes = await runThreadDriftReadOnly('--demo', {
          executablePath: settings.threadDriftExe,
        });
        if (!demoRes.ok || !demoRes.data) {
          vscode.window.showWarningMessage(`ThreadDrift demo failed: ${demoRes.error || 'Ensure Node.js >= 22.13 is available.'}`);
          return;
        }
        const threads = Array.isArray(demoRes.data.demoThreads) ? demoRes.data.demoThreads : [];
        const md = [
          '# BooByte ThreadDrift Offline Demo (0 User Files Read)',
          '',
          `Indexed ${threads.length} sample threads | OTP/Secrets scrubbed: ${demoRes.data.syncInfo ? demoRes.data.syncInfo.secretsScrubbed : 0}`,
          '',
          ...threads.flatMap((t) => [
            `## [${t.source}] ${t.originalTitle}${t.rescuedDeleted ? ' [RESCUED DELETED]' : ''}`,
            ...((t.chapters || []).map((c) => `- **Ch.${c.chapterNum}** (${c.turnRange}, ${c.date}): ${c.title}`)),
            '',
          ]),
        ].join('\n');
        await openMarkdownPreview(md);
        return;
      }

      if (picked.chapterHit) {
        const h = picked.chapterHit;
        const excerptRes = await runThreadDriftReadOnly('excerpt', {
          session: h.sessionId,
          chapter: Math.max(1, Math.floor(Number(h.chapterNum) || 1)),
          executablePath: settings.threadDriftExe,
          dataDir: settings.threadDriftDataDir,
        });
        if (excerptRes.ok && excerptRes.data) {
          await openMarkdownPreview(formatExcerptMarkdown(excerptRes.data));
        } else {
          const fallbackMd = [
            `# ${h.chapterTitle || h.originalTitle}`,
            '',
            `- **Source:** ${h.source}`,
            `- **Session:** \`${h.sessionId}\``,
            `- **Chapter:** Ch.${h.chapterNum} (${h.turnRange || ''})`,
            h.resumeCommand ? `- **Resume:** \`${h.resumeCommand}\`` : '',
            '',
            '## Scrubbed Snippet',
            '',
            h.snippet || '_No snippet available._',
          ].filter(Boolean).join('\n');
          await openMarkdownPreview(fallbackMd);
        }
        return;
      }

      if (picked.threadHit) {
        const chRes = await runThreadDriftReadOnly('chapters', {
          session: picked.threadHit.sessionId,
          executablePath: settings.threadDriftExe,
          dataDir: settings.threadDriftDataDir,
        });
        if (!chRes.ok || !chRes.data) {
          vscode.window.showWarningMessage(`Could not load chapters: ${chRes.error}`);
          return;
        }
        const chapters = Array.isArray(chRes.data.chapters) ? chRes.data.chapters : [];
        const pickedCh = await vscode.window.showQuickPick(
          chapters.map((c) => ({
            label: `Ch.${c.chapterNum}: ${c.title}`,
            description: `${c.turnRange} (${c.date})`,
            detail: c.startPrompt || '',
            chapterNum: c.chapterNum,
          })),
          { title: `Chapters: ${chRes.data.originalTitle}` }
        );
        if (!pickedCh) return;
        const exRes = await runThreadDriftReadOnly('excerpt', {
          session: chRes.data.sessionId,
          chapter: pickedCh.chapterNum,
          executablePath: settings.threadDriftExe,
          dataDir: settings.threadDriftDataDir,
        });
        if (exRes.ok && exRes.data) {
          await openMarkdownPreview(formatExcerptMarkdown(exRes.data));
        }
      }
    });

    qp.onDidHide(() => {
      disposed = true;
      if (debounceTimer) clearTimeout(debounceTimer);
      qp.dispose();
    });
  }

  // Command 2: BooByte: Wire Local MCP Servers
  async function handleWireMcpServers() {
    const formatPick = await vscode.window.showQuickPick(
      Object.values(CLIENT_FORMATS).map((fmt) => ({
        label: fmt.label,
        description: fmt.relativePath,
        detail: fmt.description,
        formatId: fmt.id,
      })),
      { title: 'Step 1/3: Select MCP Client Format (Zero Telemetry, Local Stdio)' }
    );
    if (!formatPick) return;

    const serverPicks = await vscode.window.showQuickPick(
      MCP_SERVERS.map((srv) => ({
        label: `${srv.name} (${srv.id})`,
        description: `${srv.toolCount} tools${srv.readOnly ? ' | Read-Only' : ''}`,
        detail: `${srv.command} ${srv.args.join(' ')} - ${srv.summary}`,
        picked: true,
        serverId: srv.id,
      })),
      {
        title: 'Step 2/3: Select BooByte Local MCP Servers to Include',
        canPickMany: true,
      }
    );
    if (!serverPicks || serverPicks.length === 0) return;

    const selectedIds = serverPicks.map((s) => s.serverId);
    const generated = generateMcpConfig(formatPick.formatId, selectedIds);

    const workspaceFolder = vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders[0];
    const actionItems = [
      {
        label: '$(copy) Copy JSON to Clipboard',
        description: `${selectedIds.length} servers (${generated.totalTools} tools)`,
        detail: `Copies ${generated.format.relativePath} JSON without modifying any files.`,
        action: 'copy',
      },
      {
        label: '$(file-code) Preview in Unsaved Editor Tab',
        description: 'Review before saving',
        detail: 'Opens formatted JSON in an unsaved tab so you can inspect or diff manually.',
        action: 'preview',
      },
    ];

    if (formatPick.formatId === 'claude-code') {
      actionItems.push({
        label: '$(terminal) Copy "claude mcp add" CLI Commands',
        description: `${selectedIds.length} commands`,
        detail: 'Copies ready-to-run Claude Code CLI commands to clipboard.',
        action: 'claudeCli',
      });
    }

    if (workspaceFolder) {
      actionItems.push({
        label: `$(save) Merge into ${generated.format.relativePath} (User-Confirmed)`,
        description: workspaceFolder.name,
        detail: 'Non-destructively merges selected BooByte servers after explicit confirmation. Never silently overwrites.',
        action: 'write',
      });
    }

    const actionPick = await vscode.window.showQuickPick(actionItems, {
      title: `Step 3/3: Apply ${generated.format.label}`,
    });
    if (!actionPick) return;

    if (actionPick.action === 'copy') {
      await vscode.env.clipboard.writeText(generated.json);
      vscode.window.showInformationMessage(`Copied ${generated.format.label} JSON (${selectedIds.length} servers, ${generated.totalTools} tools).`);
      return;
    }

    if (actionPick.action === 'claudeCli') {
      const cmds = generateClaudeCliCommands(selectedIds).join('\n');
      await vscode.env.clipboard.writeText(cmds);
      vscode.window.showInformationMessage(`Copied ${selectedIds.length} "claude mcp add" commands to clipboard.`);
      return;
    }

    if (actionPick.action === 'preview') {
      const doc = await vscode.workspace.openTextDocument({
        language: 'json',
        content: generated.json,
      });
      await vscode.window.showTextDocument(doc, { preview: false });
      return;
    }

    if (actionPick.action === 'write' && workspaceFolder) {
      const targetPath = path.join(workspaceFolder.uri.fsPath, generated.format.relativePath);
      const existingRaw = fs.existsSync(targetPath) ? fs.readFileSync(targetPath, 'utf8') : null;
      const plan = planSafeConfigMerge(existingRaw, formatPick.formatId, selectedIds);

      if (!plan.ok) {
        const fallbackChoice = await vscode.window.showWarningMessage(
          plan.error,
          'Copy JSON Instead',
          'Open Preview'
        );
        if (fallbackChoice === 'Copy JSON Instead') {
          await vscode.env.clipboard.writeText(generated.json);
        } else if (fallbackChoice === 'Open Preview') {
          const doc = await vscode.workspace.openTextDocument({ language: 'json', content: generated.json });
          await vscode.window.showTextDocument(doc, { preview: false });
        }
        return;
      }

      const summary = plan.isNewFile
        ? `Create new ${generated.format.relativePath} with ${plan.addedKeys.length} BooByte server(s): ${plan.addedKeys.join(', ')}?`
        : `Safely merge into existing ${generated.format.relativePath}?\nAdded: ${plan.addedKeys.join(', ') || 'none'}\nUpdated: ${plan.updatedKeys.join(', ') || 'none'}\nPreserved untouched: ${plan.preservedKeys.join(', ') || 'none'}`;

      const confirm = await vscode.window.showInformationMessage(
        summary,
        { modal: true },
        'Write / Merge Config'
      );
      if (confirm !== 'Write / Merge Config') {
        return;
      }

      try {
        const st = fs.lstatSync(targetPath);
        if (st.isSymbolicLink()) {
          vscode.window.showWarningMessage(`Refusing to overwrite symlinked config file: ${generated.format.relativePath}`);
          return;
        }
      } catch (err) {
        if (!err || err.code !== 'ENOENT') throw err;
      }

      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      const tmpPath = `${targetPath}.${process.pid}.${Date.now()}.tmp`;
      try {
        fs.writeFileSync(tmpPath, plan.mergedJson, 'utf8');
        fs.renameSync(tmpPath, targetPath);
      } catch (err) {
        try {
          if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
        } catch {}
        throw err;
      }
      const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(targetPath));
      await vscode.window.showTextDocument(doc, { preview: false });
      vscode.window.showInformationMessage(`Updated ${generated.format.relativePath} safely.`);
    }
  }

  // Command: BooByte: Audit Workspace MCP Config (Local RAM)
  async function handleAuditWorkspaceMcpConfig() {
    const folders = Array.isArray(vscode.workspace.workspaceFolders)
      ? vscode.workspace.workspaceFolders.map((f) => f.uri.fsPath)
      : [];
    const report = auditWorkspaceMcpFiles(folders);
    const md = formatWorkspaceAuditMarkdown(report);
    await openMarkdownPreview(md);

    if (report.filesScanned === 0) {
      panelStatusMessage = 'No workspace MCP config files found (0 bytes uploaded).';
      renderPanelIfOpen();
      vscode.window.showInformationMessage('BooByte MCP Audit (Local RAM): No workspace MCP config files found.');
      return;
    }

    const totalFindings = report.findings.length;
    panelStatusMessage = `Workspace MCP Audit: ${report.grade} (${report.score}/100), ${totalFindings} finding(s), 0 bytes uploaded.`;
    renderPanelIfOpen();
    if (report.counts.critical > 0 || report.counts.high > 0) {
      vscode.window.showWarningMessage(
        `BooByte MCP Audit (Local RAM): Grade ${report.grade} (${report.score}/100) - ${totalFindings} finding(s) across ${report.filesScanned} file(s). 0 bytes uploaded.`
      );
    } else {
      vscode.window.showInformationMessage(
        `BooByte MCP Audit (Local RAM): Grade ${report.grade} (${report.score}/100) across ${report.filesScanned} file(s). 0 bytes uploaded.`
      );
    }
  }

  // Command 3: BooByte: Live Local Cockpit Status Bar
  async function handleCockpitStatusBarMenu() {
    const settings = readSettings();
    const isEnabled = settings.enableLiveStatusBar;
    const onlineText = lastSnapshot
      ? `${lastSnapshot.onlineCount}/${lastSnapshot.totalCount} local hosts detected on 127.0.0.1`
      : 'No loopback probe run yet';

    const items = [
      {
        label: isEnabled
          ? '$(debug-pause) Pause Live Loopback Status Bar Polling'
          : '$(play) Enable Live Loopback Status Bar Polling (127.0.0.1 Only)',
        description: isEnabled ? 'Currently active' : 'Opt-in (currently paused)',
        detail: 'Strictly 127.0.0.1 loopback only. Zero outbound internet requests.',
        action: 'toggle',
      },
      {
        label: '$(dashboard) Open BooByte Studio Companion Panel',
        description: onlineText,
        detail: 'Inspect JOAT, Vox, FireFly, Beam, Pulse, and run quick actions.',
        action: 'panel',
      },
      {
        label: '$(radio-tower) Browse Gritty AI Tech Wire (2x Daily)',
        description: 'Ctrl+Alt+W',
        detail: 'Open Pure #000000 OLED Signal Score wire from boobyte.com/api/v1/news (15m RAM cache).',
        action: 'techWire',
      },
      {
        label: '$(refresh) Probe Local 127.0.0.1 Hosts Now',
        description: 'Single loopback check',
        detail: 'Checks :8490, :8690, :8765, :8590, and :8791 once on 127.0.0.1.',
        action: 'probe',
      },
      {
        label: '$(cloud-download) Install via Scoop / boobyte.com',
        description: 'boobyte.com',
        detail: `Install missing local BooByte desktop hosts (${SCOOP_BUCKET_COMMAND}).`,
        action: 'install',
      },
    ];

    const pick = await vscode.window.showQuickPick(items, {
      title: 'BooByte Live Local Cockpit Status Bar (127.0.0.1 Only)',
    });
    if (!pick) return;

    if (pick.action === 'toggle') {
      const cfg = vscode.workspace.getConfiguration('boobyte');
      await cfg.update('cockpit.enableLiveStatusBar', !isEnabled, vscode.ConfigurationTarget.Global);
      syncPollerLifecycle();
      vscode.window.showInformationMessage(
        !isEnabled
          ? 'BooByte Live Local Cockpit Status Bar enabled (strictly 127.0.0.1 loopback only).'
          : 'BooByte Live Local Cockpit Status Bar paused.'
      );
      return;
    }
    if (pick.action === 'panel') {
      await handleOpenStudioPanel();
      return;
    }
    if (pick.action === 'techWire') {
      await handleOpenTechWire();
      return;
    }
    if (pick.action === 'probe') {
      const snap = await refreshLoopbackHosts();
      if (snap && snap.onlineCount < snap.totalCount) {
        const probeMsg = snap.onlineCount === 0
          ? `No local BooByte hosts running on 127.0.0.1 yet (0/${snap.totalCount}). Open Studio Panel for 1-line setup or zero-setup demos.`
          : `BooByte Local Cockpit: ${snap.onlineCount}/${snap.totalCount} hosts online on 127.0.0.1.`;
        const choice = await vscode.window.showInformationMessage(
          probeMsg,
          'Open Studio Panel',
          'Install via Scoop / boobyte.com'
        );
        if (choice === 'Open Studio Panel') await handleOpenStudioPanel();
        else if (choice === 'Install via Scoop / boobyte.com') openExternalUrl('install');
      } else {
        vscode.window.showInformationMessage('BooByte Local Cockpit: All 5 local hosts online on 127.0.0.1.');
      }
      return;
    }
    if (pick.action === 'install') {
      openExternalUrl('install');
    }
  }

  // Action: Toggle Vox Local Dictation
  async function handleDictateWithVox() {
    const settings = readSettings();
    const res = await toggleVoxDictation(voxRecording, settings.ports.vox);
    if (!res.ok) {
      panelStatusMessage = res.error || 'Vox dictation failed.';
      renderPanelIfOpen();
      const choice = await vscode.window.showWarningMessage(
        res.error || 'BooByte Vox (:8690) is offline.',
        'Install via Scoop / boobyte.com'
      );
      if (choice === 'Install via Scoop / boobyte.com') openExternalUrl('install');
      return;
    }

    voxRecording = Boolean(res.recording);
    if (voxRecording) {
      panelStatusMessage = 'Vox microphone recording started on 127.0.0.1. Run command again to stop and insert.';
      vscode.window.showInformationMessage('BooByte Vox dictation started. Trigger again to stop and insert transcript.');
    } else if (res.transcript) {
      const editor = vscode.window.activeTextEditor;
      if (editor) {
        await editor.edit((eb) => {
          eb.insert(editor.selection.active, res.transcript);
        });
        panelStatusMessage = `Inserted Vox transcript (${res.transcript.length} chars) into editor.`;
        vscode.window.showInformationMessage('Inserted offline Vox transcript at cursor.');
      } else {
        await vscode.env.clipboard.writeText(res.transcript);
        panelStatusMessage = 'Copied offline Vox transcript to clipboard (no active text editor).';
        vscode.window.showInformationMessage('Copied offline Vox transcript to clipboard.');
      }
    } else {
      panelStatusMessage = 'Vox dictation stopped (no speech captured).';
    }
    renderPanelIfOpen();
  }

  // Action: Beam Active File to Phone
  async function handleBeamActiveFile() {
    const filePath = getActiveSavedFilePath();
    if (!filePath) {
      vscode.window.showWarningMessage('Save and focus a local file in the editor first to beam it to your phone.');
      return;
    }
    const settings = readSettings();
    const res = await beamFileToPhone(filePath, settings.ports.beam);
    if (!res.ok) {
      panelStatusMessage = res.error || 'Beam failed.';
      renderPanelIfOpen();
      if (res.offline) {
        const choice = await vscode.window.showWarningMessage(res.error, 'Install via Scoop / boobyte.com');
        if (choice === 'Install via Scoop / boobyte.com') openExternalUrl('install');
      } else {
        vscode.window.showWarningMessage(res.error || 'Failed to beam active file.');
      }
      return;
    }
    panelStatusMessage = `Beamed ${res.fileName} to BooByte Beam (127.0.0.1:${settings.ports.beam}).`;
    renderPanelIfOpen();
    vscode.window.showInformationMessage(`Beamed "${res.fileName}" via local BooByte Beam.`);
  }

  // Action: Flash FireFly Pass/Fail Aura
  async function handleFlashFireFly(kind) {
    const settings = readSettings();
    const effect = kind === 'fail' ? settings.failEffect : settings.passEffect;
    const res = await triggerFireFlyAura(effect, settings.auraDurationSeconds, settings.ports.firefly);
    if (!res.ok) {
      panelStatusMessage = res.error || 'FireFly aura failed.';
      renderPanelIfOpen();
      const choice = await vscode.window.showWarningMessage(
        res.error || 'BooByte FireFly (:8765) is offline.',
        'Install via Scoop / boobyte.com'
      );
      if (choice === 'Install via Scoop / boobyte.com') openExternalUrl('install');
      return;
    }
    panelStatusMessage = res.ignored
      ? `FireFly (:8765) reached, but sync mode is currently Off (${effect}).`
      : `Flashed FireFly ${effect} aura for ${res.durationSeconds}s on 127.0.0.1.`;
    renderPanelIfOpen();
  }

  // Command: BooByte: Browse Gritty AI Tech Wire (2x Daily)
  function renderTechWireIfOpen() {
    if (!techWirePanel) return;
    techWirePanel.webview.html = renderTechWirePanelHtml({
      feed: lastTechWireFeed,
      statusMessage: techWireStatusMessage,
    });
  }

  function findTechWireItemBySlug(slug) {
    if (!lastTechWireFeed || !Array.isArray(lastTechWireFeed.items)) return null;
    return lastTechWireFeed.items.find((item) => item && item.slug === slug) || null;
  }

  async function loadAndRenderTechWire({ forceRefresh = false } = {}) {
    lastTechWireFeed = await fetchTechWireFeed({ forceRefresh });
    if (!lastTechWireFeed.ok) {
      techWireStatusMessage = lastTechWireFeed.error || 'Offline: Unable to reach boobyte.com/api/v1/news.';
    } else if (forceRefresh && !lastTechWireFeed.staleCache) {
      techWireStatusMessage = `Refreshed ${lastTechWireFeed.items.length} live signals (${lastTechWireFeed.latencyMs || 0} ms).`;
    } else {
      techWireStatusMessage = '';
    }
    renderTechWireIfOpen();
    return lastTechWireFeed;
  }

  async function handleOpenTechWire() {
    if (techWirePanel) {
      techWirePanel.reveal(vscode.ViewColumn.Beside);
      await loadAndRenderTechWire({ forceRefresh: false });
      return;
    }

    techWirePanel = vscode.window.createWebviewPanel(
      'boobyteTechWire',
      'BooByte AI Tech Wire (2x Daily)',
      vscode.ViewColumn.Beside,
      {
        enableScripts: true,
        retainContextWhenHidden: true,
        localResourceRoots: [],
      }
    );

    techWirePanel.onDidDispose(() => {
      techWirePanel = null;
    });

    techWirePanel.webview.onDidReceiveMessage(async (msg) => {
      if (!isValidTechWireMessage(msg)) {
        return;
      }
      switch (msg.type) {
        case 'refresh':
          await loadAndRenderTechWire({ forceRefresh: true });
          break;
        case 'openDiscuss': {
          const item = findTechWireItemBySlug(msg.slug);
          if (!item) return;
          openValidatedHttpsExternal(item.discussUrl, validateDiscussionHttpsUrl);
          break;
        }
        case 'openSource': {
          const item = findTechWireItemBySlug(msg.slug);
          if (!item || !item.primarySourceUrl) {
            vscode.window.showWarningMessage('No valid HTTPS primary source URL for this signal.');
            return;
          }
          openValidatedHttpsExternal(item.primarySourceUrl, validatePrimarySourceHttpsUrl);
          break;
        }
        case 'copyItemJson': {
          const item = findTechWireItemBySlug(msg.slug);
          if (!item) return;
          await vscode.env.clipboard.writeText(serializeWireItemJson(item));
          techWireStatusMessage = `Copied clean JSON for "${item.slug}" to clipboard.`;
          renderTechWireIfOpen();
          vscode.window.showInformationMessage(`Copied signal JSON (${item.slug}) to clipboard.`);
          break;
        }
        case 'copyFeedJson': {
          const items = lastTechWireFeed && Array.isArray(lastTechWireFeed.items) ? lastTechWireFeed.items : [];
          await vscode.env.clipboard.writeText(JSON.stringify(items, null, 2));
          techWireStatusMessage = `Copied ${items.length} Tech Wire signal items as JSON to clipboard.`;
          renderTechWireIfOpen();
          vscode.window.showInformationMessage(`Copied ${items.length} Tech Wire signals as JSON.`);
          break;
        }
        case 'copyCurl':
          await vscode.env.clipboard.writeText(TECH_WIRE_CURL_COMMAND);
          techWireStatusMessage = 'Copied Tech Wire curl command to clipboard.';
          renderTechWireIfOpen();
          vscode.window.showInformationMessage('Copied Tech Wire curl command to clipboard.');
          break;
        case 'openNewsHome':
          openValidatedHttpsExternal(TECH_WIRE_NEWS_HOME_URL, validateDiscussionHttpsUrl);
          break;
        case 'openQuickPick':
          await handleQuickPickTechWire();
          break;
        default:
          break;
      }
    });

    await loadAndRenderTechWire({ forceRefresh: false });
  }

  // Command: BooByte: QuickPick AI Tech Wire (2x Daily)
  async function handleQuickPickTechWire() {
    const qp = vscode.window.createQuickPick();
    qp.title = 'BooByte Gritty AI Tech Wire (2x Daily - 06:00 & 18:00 CST)';
    qp.placeholder = 'Filter signals by model, harness, benchmark, category, or hardware...';
    qp.matchOnDescription = true;
    qp.matchOnDetail = true;
    qp.busy = true;
    let disposed = false;
    qp.show();

    const feed = await fetchTechWireFeed({ forceRefresh: false });
    if (disposed) return;
    lastTechWireFeed = feed;
    qp.busy = false;

    if (!feed.ok || !Array.isArray(feed.items) || feed.items.length === 0) {
      qp.items = [
        {
          label: '$(cloud-offline) Tech Wire Offline',
          description: 'boobyte.com/api/v1/news unreachable',
          detail: feed.error || 'Check your internet connection and select to open the Tech Wire panel.',
          wireAction: 'openPanel',
          alwaysShow: true,
        },
        {
          label: '$(globe) Open boobyte.com/news in Browser',
          description: 'https://boobyte.com/news',
          detail: 'Open the web AI Tech Wire directly in your external browser.',
          wireAction: 'openNewsHome',
          alwaysShow: true,
        },
      ];
    } else {
      qp.items = [
        {
          label: '$(layout-panel) Open Full AI Tech Wire OLED Panel (Category Tabs + Why It Matters)',
          description: `${feed.items.length} signals${feed.fromCache ? ' | RAM cache' : ` | ${feed.latencyMs || 0} ms`}`,
          detail: 'Filter across ALL, BENCHMARKS, CODING AGENTS, LOCAL AI, MODELS, and HARDWARE.',
          wireAction: 'openPanel',
        },
        ...feed.items.map((item) => ({
          label: `[${item.score}] ${item.title}`,
          description: `[${item.categoryLabel}] \u25B2 ${item.upvotes} | \uD83D\uDCAC ${item.comments} | ${item.source}`,
          detail: item.whyItMatters ? `Why it matters: ${item.whyItMatters}` : (item.summary || ''),
          wireItem: item,
        })),
      ];
    }

    qp.onDidAccept(async () => {
      const picked = qp.selectedItems[0];
      if (!picked) return;
      qp.hide();

      if (picked.wireAction === 'openPanel') {
        await handleOpenTechWire();
        return;
      }
      if (picked.wireAction === 'openNewsHome') {
        openValidatedHttpsExternal(TECH_WIRE_NEWS_HOME_URL, validateDiscussionHttpsUrl);
        return;
      }
      if (picked.wireItem) {
        const item = picked.wireItem;
        const actions = [
          {
            label: '$(comment-discussion) Upvote & Discuss on boobyte.com/news',
            description: item.discussUrl,
            detail: `Signal ${item.score} | \u25B2 ${item.upvotes} upvotes | \uD83D\uDCAC ${item.comments} comments`,
            act: 'discuss',
          },
        ];
        if (item.primarySourceUrl) {
          actions.push({
            label: '$(link-external) Open Primary Source',
            description: item.primarySourceUrl,
            detail: item.source,
            act: 'source',
          });
        }
        actions.push({
          label: '$(copy) Copy JSON',
          description: item.slug,
          detail: 'Copy sanitized signal item JSON to clipboard.',
          act: 'copy',
        });

        const next = await vscode.window.showQuickPick(actions, {
          title: item.title,
        });
        if (!next) return;
        if (next.act === 'discuss') {
          openValidatedHttpsExternal(item.discussUrl, validateDiscussionHttpsUrl);
        } else if (next.act === 'source' && item.primarySourceUrl) {
          openValidatedHttpsExternal(item.primarySourceUrl, validatePrimarySourceHttpsUrl);
        } else if (next.act === 'copy') {
          await vscode.env.clipboard.writeText(serializeWireItemJson(item));
          vscode.window.showInformationMessage(`Copied signal JSON (${item.slug}) to clipboard.`);
        }
      }
    });

    qp.onDidHide(() => {
      disposed = true;
      qp.dispose();
    });
  }

  // Command 4: BooByte: Open Studio Companion Panel
  async function handleOpenStudioPanel() {
    if (studioPanel) {
      studioPanel.reveal(vscode.ViewColumn.Beside);
      await refreshLoopbackHosts();
      return;
    }

    studioPanel = vscode.window.createWebviewPanel(
      'boobyteStudioCompanion',
      'BooByte Studio Companion',
      vscode.ViewColumn.Beside,
      {
        enableScripts: true,
        retainContextWhenHidden: true,
        localResourceRoots: [],
      }
    );

    studioPanel.onDidDispose(() => {
      studioPanel = null;
    });

    studioPanel.webview.onDidReceiveMessage(async (msg) => {
      if (!isValidPanelMessage(msg)) {
        return;
      }
      switch (msg.type) {
        case 'refresh':
          panelStatusMessage = 'Refreshed 127.0.0.1 loopback hosts.';
          await refreshLoopbackHosts();
          break;
        case 'searchThreads':
          await handleSearchThreads();
          break;
        case 'wireMcp':
          await handleWireMcpServers();
          break;
        case 'auditMcp':
          await handleAuditWorkspaceMcpConfig();
          break;
        case 'openTechWire':
          await handleOpenTechWire();
          break;
        case 'dictateVox':
          await handleDictateWithVox();
          break;
        case 'beamFile':
          await handleBeamActiveFile();
          break;
        case 'flashPass':
          await handleFlashFireFly('pass');
          break;
        case 'flashFail':
          await handleFlashFireFly('fail');
          break;
        case 'toggleStatusBar': {
          const cfg = vscode.workspace.getConfiguration('boobyte');
          const cur = Boolean(cfg.get('cockpit.enableLiveStatusBar', false));
          await cfg.update('cockpit.enableLiveStatusBar', !cur, vscode.ConfigurationTarget.Global);
          panelStatusMessage = !cur ? 'Live Cockpit Status Bar enabled (127.0.0.1 only).' : 'Live Cockpit Status Bar paused.';
          syncPollerLifecycle();
          renderPanelIfOpen();
          break;
        }
        case 'toggleTaskAura': {
          const cfg = vscode.workspace.getConfiguration('boobyte');
          const cur = Boolean(cfg.get('firefly.flashOnTaskEnd', false));
          await cfg.update('firefly.flashOnTaskEnd', !cur, vscode.ConfigurationTarget.Global);
          panelStatusMessage = !cur ? 'FireFly build pass/fail task hook enabled.' : 'FireFly build pass/fail task hook disabled.';
          renderPanelIfOpen();
          break;
        }
        case 'copyInstaller':
          await vscode.env.clipboard.writeText(INSTALL_PS1_COMMAND);
          panelStatusMessage = 'Copied Windows 1-line installer command to clipboard (zero auto-execution).';
          renderPanelIfOpen();
          vscode.window.showInformationMessage('Copied BooByte Windows 1-line installer command to clipboard.');
          break;
        case 'copyPulseDemo':
          await vscode.env.clipboard.writeText(PULSE_DEMO_COMMAND);
          panelStatusMessage = 'Copied Pulse zero-setup demo command to clipboard.';
          renderPanelIfOpen();
          vscode.window.showInformationMessage('Copied "npx -y boobyte-pulse --demo" to clipboard.');
          break;
        case 'copyThreadDriftDemo':
          await vscode.env.clipboard.writeText(THREADDRIFT_DEMO_COMMAND);
          panelStatusMessage = 'Copied ThreadDrift zero-setup demo command to clipboard.';
          renderPanelIfOpen();
          vscode.window.showInformationMessage('Copied "npx -y threaddrift --demo" to clipboard.');
          break;
        case 'copyScoop':
          await vscode.env.clipboard.writeText(SCOOP_BUCKET_COMMAND);
          panelStatusMessage = 'Copied Scoop bucket command to clipboard.';
          renderPanelIfOpen();
          vscode.window.showInformationMessage('Copied Scoop bucket command to clipboard.');
          break;
        case 'openInstall':
          openExternalUrl('install');
          break;
        case 'openGithub':
          openExternalUrl('github');
          break;
        case 'openPricing':
          openExternalUrl('pricing');
          break;
        case 'openMcpDocs':
          openExternalUrl('mcpDocs');
          break;
        case 'openVramLab':
          openExternalUrl('vramLab');
          break;
        case 'openNews':
          openExternalUrl('news');
          break;
        case 'openPulsePocket':
          openExternalUrl('pulsePocket');
          break;
        default:
          break;
      }
    });

    renderPanelIfOpen();
    await refreshLoopbackHosts();
  }

  // Register all commands
  context.subscriptions.push(
    vscode.commands.registerCommand('boobyte.searchThreads', handleSearchThreads),
    vscode.commands.registerCommand('boobyte.wireMcpServers', handleWireMcpServers),
    vscode.commands.registerCommand('boobyte.auditWorkspaceMcpConfig', handleAuditWorkspaceMcpConfig),
    vscode.commands.registerCommand('boobyte.openTechWire', handleOpenTechWire),
    vscode.commands.registerCommand('boobyte.quickPickTechWire', handleQuickPickTechWire),
    vscode.commands.registerCommand('boobyte.openAiTechWire', () => openExternalUrl('news')),
    vscode.commands.registerCommand('boobyte.openVramLab', () => openExternalUrl('vramLab')),
    vscode.commands.registerCommand('boobyte.openPulsePocket', () => openExternalUrl('pulsePocket')),
    vscode.commands.registerCommand('boobyte.toggleCockpitStatusBar', handleCockpitStatusBarMenu),
    vscode.commands.registerCommand('boobyte.openStudioPanel', handleOpenStudioPanel),
    vscode.commands.registerCommand('boobyte.dictateWithVox', handleDictateWithVox),
    vscode.commands.registerCommand('boobyte.beamActiveFile', handleBeamActiveFile),
    vscode.commands.registerCommand('boobyte.flashFireFlyPass', () => handleFlashFireFly('pass')),
    vscode.commands.registerCommand('boobyte.flashFireFlyFail', () => handleFlashFireFly('fail')),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration('boobyte')) {
        syncPollerLifecycle();
        renderPanelIfOpen();
      }
    }),
    vscode.window.onDidChangeActiveTextEditor(() => {
      renderPanelIfOpen();
    }),
    // Opt-in FireFly Build Pass/Fail Aura on VS Code task completion
    vscode.tasks.onDidEndTaskProcess(async (ev) => {
      const settings = readSettings();
      const decision = resolveTaskEndAura(ev.exitCode, {
        enabled: settings.flashOnTaskEnd,
        passEffect: settings.passEffect,
        failEffect: settings.failEffect,
        durationSeconds: settings.auraDurationSeconds,
      });
      if (!decision.shouldFlash) return;
      await triggerFireFlyAura(decision.effect, decision.durationSeconds, settings.ports.firefly);
    }),
    {
      dispose: () => {
        if (pollTimer) {
          clearInterval(pollTimer);
          pollTimer = null;
        }
      },
    }
  );

  // Initialize status bar (strictly idle with zero network requests unless user opted in)
  syncPollerLifecycle();
}

function deactivate() {
  // All subscriptions and timers are cleaned up via context.subscriptions.
}

module.exports = {
  activate,
  deactivate,
  EXTERNAL_LINKS,
  ALLOWED_PANEL_MESSAGES,
  isValidPanelMessage,
};
