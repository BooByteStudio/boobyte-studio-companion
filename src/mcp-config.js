'use strict';

// Guided local MCP configuration generator & non-destructive merger for BooByte's 7 local MCP servers (45 tools).
// Strictly zero telemetry, zero silent overwrites.

const MCP_SERVERS = [
  {
    id: 'boobyte-pulse',
    name: 'BooByte Pulse',
    app: 'Pulse',
    port: 8791,
    toolCount: 6,
    readOnly: true,
    command: 'npx',
    args: ['-y', 'boobyte-pulse@1.1.1', '--mcp'],
    registryName: 'io.github.BooByteStudio/boobyte-pulse',
    summary: '6 read-only OTP-scrubbed analytics, GitHub traffic, Growth, and support inbox tools',
  },
  {
    id: 'threaddrift',
    name: 'BooByte ThreadDrift',
    app: 'ThreadDrift',
    port: 0,
    toolCount: 4,
    readOnly: true,
    command: 'npx',
    args: ['-y', 'threaddrift@1.0.1', '--mcp'],
    registryName: 'io.github.BooByteStudio/threaddrift',
    summary: '4 read-only default-deny SQLite FTS5 AI thread archive and topic-drift recall tools',
  },
  {
    id: 'boobyte-mcp-audit',
    name: 'BooByte MCP Audit',
    app: 'MCP Audit',
    port: 0,
    toolCount: 3,
    readOnly: true,
    command: 'npx',
    args: ['-y', 'boobyte-mcp-audit@1.0.1', '--mcp'],
    registryName: 'io.github.BooByteStudio/boobyte-mcp-audit',
    summary: '3 read-only 64-probe MCP security, config secret/OTP redaction, and probe catalog tools',
  },
  {
    id: 'boobyte-joat',
    name: 'JOAT by BooByte',
    app: 'JOAT',
    port: 8490,
    toolCount: 7,
    readOnly: false,
    command: 'Joat.Host.exe',
    args: ['--mcp'],
    registryName: '',
    summary: '7 local tools for 30 Hz GPU/CPU sensors, Peak VRAM MiB, WASAPI mixer, and SpecBench',
  },
  {
    id: 'boobyte-firefly',
    name: 'BooByte FireFly',
    app: 'FireFly',
    port: 8765,
    toolCount: 10,
    readOnly: false,
    command: 'python',
    args: ['-m', 'govee_sync.mcp_server'],
    registryName: '',
    summary: '10 local LAN tools for Govee/WLED/OpenRGB lighting scenes and CI build auras',
  },
  {
    id: 'boobyte-beam',
    name: 'BooByte Beam',
    app: 'Beam',
    port: 8590,
    toolCount: 8,
    readOnly: false,
    command: 'Beam.Host.exe',
    args: ['--mcp'],
    registryName: '',
    summary: '8 blocklisted LAN tools for PC-to-Android file beam, OTP-scrubbed clipboard, and WoL',
  },
  {
    id: 'boobyte-vox',
    name: 'BooByte Vox',
    app: 'Vox',
    port: 8690,
    toolCount: 7,
    readOnly: false,
    command: 'Vox.Host.exe',
    args: ['--mcp'],
    registryName: '',
    summary: '7 offline tools for 99-language Whisper transcription and local loopback LLM discovery',
  },
];

const SERVER_MAP = new Map(MCP_SERVERS.map((s) => [s.id, s]));

const CLIENT_FORMATS = {
  vscode: {
    id: 'vscode',
    label: 'VS Code (.vscode/mcp.json)',
    relativePath: '.vscode/mcp.json',
    rootKey: 'servers',
    description: 'Native VS Code stdio MCP schema using top-level "servers".',
  },
  cursor: {
    id: 'cursor',
    label: 'Cursor (.cursor/mcp.json)',
    relativePath: '.cursor/mcp.json',
    rootKey: 'mcpServers',
    description: 'Cursor IDE workspace MCP schema using top-level "mcpServers".',
  },
  'claude-code': {
    id: 'claude-code',
    label: 'Claude Code (.mcp.json)',
    relativePath: '.mcp.json',
    rootKey: 'mcpServers',
    description: 'Claude Code project MCP schema using top-level "mcpServers".',
  },
  opencode: {
    id: 'opencode',
    label: 'OpenCode / SAI (opencode.json)',
    relativePath: 'opencode.json',
    rootKey: 'mcp',
    description: 'OpenCode local MCP schema using top-level "mcp" with command arrays.',
  },
};

function resolveSelectedServers(serverIds) {
  if (!Array.isArray(serverIds) || serverIds.length === 0) {
    return [...MCP_SERVERS];
  }
  const seen = new Set();
  const out = [];
  for (const rawId of serverIds) {
    const id = String(rawId || '').trim();
    if (!SERVER_MAP.has(id) || seen.has(id)) continue;
    seen.add(id);
    out.push(SERVER_MAP.get(id));
  }
  if (out.length === 0) {
    throw new Error('No valid BooByte MCP server IDs were selected.');
  }
  return out;
}

function buildEntryForFormat(formatId, server) {
  if (formatId === 'vscode') {
    return {
      type: 'stdio',
      command: server.command,
      args: [...server.args],
    };
  }
  if (formatId === 'opencode') {
    return {
      type: 'local',
      command: [server.command, ...server.args],
      enabled: true,
    };
  }
  // cursor and claude-code
  return {
    command: server.command,
    args: [...server.args],
  };
}

/**
 * Generate a formatted MCP configuration object and JSON string for a target IDE/client.
 * @param {'vscode'|'cursor'|'claude-code'|'opencode'} formatId
 * @param {string[]} [serverIds]
 */
function generateMcpConfig(formatId, serverIds) {
  const format = CLIENT_FORMATS[formatId];
  if (!format) {
    throw new Error(`Unsupported MCP client format: ${formatId}`);
  }
  const selected = resolveSelectedServers(serverIds);
  const section = {};
  for (const srv of selected) {
    section[srv.id] = buildEntryForFormat(formatId, srv);
  }
  const config = { [format.rootKey]: section };
  return {
    format,
    serverIds: selected.map((s) => s.id),
    totalTools: selected.reduce((sum, s) => sum + s.toolCount, 0),
    config,
    json: `${JSON.stringify(config, null, 2)}\n`,
  };
}

/**
 * Plan a strictly non-destructive merge against an existing config file's raw text.
 * Never silently overwrites invalid/commented JSON or deletes non-BooByte entries.
 * @param {string | null | undefined} existingRawText
 * @param {'vscode'|'cursor'|'claude-code'|'opencode'} formatId
 * @param {string[]} [serverIds]
 */
function planSafeConfigMerge(existingRawText, formatId, serverIds) {
  const generated = generateMcpConfig(formatId, serverIds);
  const { format, config } = generated;
  const incomingEntries = config[format.rootKey];

  const normalizedRaw =
    existingRawText === null || existingRawText === undefined
      ? ''
      : String(existingRawText).replace(/^\uFEFF/, '');

  if (!normalizedRaw.trim()) {
    return {
      ok: true,
      isNewFile: true,
      relativePath: format.relativePath,
      rootKey: format.rootKey,
      addedKeys: Object.keys(incomingEntries),
      updatedKeys: [],
      preservedKeys: [],
      mergedConfig: config,
      mergedJson: generated.json,
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(normalizedRaw);
  } catch (err) {
    return {
      ok: false,
      reason: 'invalid_json',
      relativePath: format.relativePath,
      error: `Existing ${format.relativePath} could not be parsed as strict JSON (${err.message}). Refusing to overwrite; copy or preview the snippet instead.`,
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      ok: false,
      reason: 'non_object_root',
      relativePath: format.relativePath,
      error: `Existing ${format.relativePath} does not have a JSON object root. Refusing to overwrite.`,
    };
  }

  const existingSection = parsed[format.rootKey];
  if (existingSection !== undefined && (typeof existingSection !== 'object' || existingSection === null || Array.isArray(existingSection))) {
    return {
      ok: false,
      reason: 'invalid_section',
      relativePath: format.relativePath,
      error: `Existing "${format.rootKey}" field in ${format.relativePath} is not a JSON object. Refusing to overwrite.`,
    };
  }

  const nextSection = { ...(existingSection || {}) };
  const addedKeys = [];
  const updatedKeys = [];
  const preservedKeys = Object.keys(nextSection).filter((k) => !Object.prototype.hasOwnProperty.call(incomingEntries, k));

  for (const [key, entry] of Object.entries(incomingEntries)) {
    if (Object.prototype.hasOwnProperty.call(nextSection, key)) {
      updatedKeys.push(key);
    } else {
      addedKeys.push(key);
    }
    nextSection[key] = entry;
  }

  const mergedConfig = {
    ...parsed,
    [format.rootKey]: nextSection,
  };

  return {
    ok: true,
    isNewFile: false,
    relativePath: format.relativePath,
    rootKey: format.rootKey,
    addedKeys,
    updatedKeys,
    preservedKeys,
    mergedConfig,
    mergedJson: `${JSON.stringify(mergedConfig, null, 2)}\n`,
  };
}

/**
 * Generate copy-pasteable `claude mcp add` CLI commands for selected BooByte servers.
 * @param {string[]} [serverIds]
 * @returns {string[]}
 */
function generateClaudeCliCommands(serverIds) {
  const selected = resolveSelectedServers(serverIds);
  return selected.map((srv) => `claude mcp add ${srv.id} -- ${srv.command} ${srv.args.join(' ')}`);
}

module.exports = {
  MCP_SERVERS,
  SERVER_MAP,
  CLIENT_FORMATS,
  generateMcpConfig,
  planSafeConfigMerge,
  generateClaudeCliCommands,
};
