'use strict';

// Strictly local, in-RAM workspace MCP config security auditor for BooByte Studio Companion.
// Zero network requests, zero bytes uploaded, zero file writes, zero raw secrets emitted.
// Scans .cursor/mcp.json, .vscode/mcp.json, .mcp.json, mcp.json, and opencode.json (JSON & JSONC).

const fs = require('node:fs');
const path = require('node:path');
const { scrubText } = require('./scrubber');

const MAX_CONFIG_BYTES = 4 * 1024 * 1024;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const WILDCARD_HOSTS = new Set(['0.0.0.0', '::', '[::]']);

const WORKSPACE_MCP_CANDIDATES = Object.freeze([
  '.cursor/mcp.json',
  '.vscode/mcp.json',
  '.mcp.json',
  'mcp.json',
  'opencode.json',
]);

const SENSITIVE_KEY_RE = /(?:API_KEY|ACCESS_TOKEN|REFRESH_TOKEN|CLIENT_SECRET|PRIVATE_KEY|SECRET_KEY|AUTH_TOKEN|SIGNING_SECRET|WEBHOOK_SECRET|GITHUB_TOKEN|NPM_TOKEN|OPENAI_KEY|ANTHROPIC_KEY|RESEND_KEY|PASSWORD|PASSWD|DB_PASS|AUTHORIZATION|X-API-KEY|SECRET)/i;
const PLACEHOLDER_RE = /^(?:\$\{[^}]+\}|\{env:[^}]+\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|<[^>]{2,40}>|\[REDACTED[^\]]*\]|REPLACE_ME|YOUR_[A-Z0-9_]+|CHANGEME|EXAMPLE)$/i;
const AUTH_PLACEHOLDER_RE = /^(?:Bearer|Basic|Token)\s+(?:\$\{[^}]+\}|\{env:[^}]+\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|<[^>]{2,40}>|\[REDACTED[^\]]*\])$/i;
const SHELL_BIN_RE = /^(?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?|bash|sh|zsh)$/i;
const SHELL_META_RE = /(?:&&|\|\||[;|`]|\$\()/;
const RUNNER_BIN_RE = /^(?:npx|bunx|pnpx|uvx)(?:\.(?:cmd|exe))?$/i;

function isPlaceholder(val) {
  const s = String(val || '').trim();
  return !s || PLACEHOLDER_RE.test(s) || AUTH_PLACEHOLDER_RE.test(s);
}

function safePreview(raw) {
  const scrubbed = scrubText(String(raw || ''));
  return scrubbed.length > 140 ? `${scrubbed.slice(0, 140)}...` : scrubbed;
}

/**
 * Strip UTF-8 BOM, JSONC comments (// and /* *\/ outside strings), and trailing commas.
 * @param {string} rawText
 * @returns {string}
 */
function stripJsonc(rawText) {
  const input = String(rawText === null || rawText === undefined ? '' : rawText).replace(/^\uFEFF/, '');
  let out = '';
  let inString = false;
  let escaped = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    const next = i + 1 < input.length ? input[i + 1] : '';

    if (inString) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === '/' && next === '/') {
      i += 2;
      while (i < input.length && input[i] !== '\n') i += 1;
      continue;
    }

    if (ch === '/' && next === '*') {
      i += 2;
      while (i < input.length && !(input[i] === '*' && input[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }

    out += ch;
  }

  let clean = '';
  inString = false;
  escaped = false;
  for (let i = 0; i < out.length; i += 1) {
    const ch = out[i];
    if (inString) {
      clean += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      clean += ch;
      continue;
    }
    if (ch === ',') {
      let look = i + 1;
      while (look < out.length && /\s/.test(out[look])) look += 1;
      if (out[look] === '}' || out[look] === ']') continue;
    }
    clean += ch;
  }

  return clean;
}

function extractServers(parsed) {
  const out = [];
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return out;
  for (const section of ['mcpServers', 'servers', 'mcp']) {
    const block = parsed[section];
    if (!block || typeof block !== 'object' || Array.isArray(block)) continue;
    for (const [serverName, cfg] of Object.entries(block)) {
      if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) continue;
      out.push({ section, serverName, cfg });
    }
  }
  return out;
}

function normalizeCmdArgs(cfg) {
  if (Array.isArray(cfg.command) && cfg.command.length > 0) {
    return {
      command: String(cfg.command[0] || ''),
      args: cfg.command.slice(1).map(String),
    };
  }
  return {
    command: typeof cfg.command === 'string' ? cfg.command : '',
    args: Array.isArray(cfg.args) ? cfg.args.map(String) : [],
  };
}

function looksLikeSecretValue(raw) {
  const s = String(raw || '');
  if (!s || isPlaceholder(s)) return false;
  return scrubText(s) !== s;
}

function inspectUrl(rawUrl, ctx, addFinding) {
  const s = String(rawUrl || '').trim();
  if (!/^(?:https?|wss?):\/\//i.test(s)) return;
  let u;
  try {
    u = new URL(s);
  } catch {
    return;
  }

  if (u.username || u.password) {
    addFinding({
      severity: 'critical',
      id: 'url_embedded_credentials',
      penalty: 40,
      ...ctx,
      message: `URL contains embedded credentials (${safePreview(s)}).`,
      remediation: 'Remove credentials from the MCP URL and load auth tokens from environment variables.',
    });
  }

  for (const [k, v] of u.searchParams.entries()) {
    if (/(?:token|api[_-]?key|secret|password|auth)/i.test(k) && !isPlaceholder(v)) {
      addFinding({
        severity: 'critical',
        id: 'url_query_secret',
        penalty: 35,
        ...ctx,
        message: `URL query parameter "${k}" carries a hardcoded secret.`,
        remediation: `Move "${k}" out of the URL query string into an env-referenced Authorization header.`,
      });
    }
  }

  const host = String(u.hostname || '').toLowerCase();
  if (WILDCARD_HOSTS.has(host)) {
    addFinding({
      severity: 'high',
      id: 'wildcard_bind_0_0_0_0',
      penalty: 25,
      ...ctx,
      message: `Endpoint binds or targets wildcard address "${host}" (${safePreview(s)}).`,
      remediation: 'Bind local MCP services strictly to 127.0.0.1 instead of 0.0.0.0.',
    });
    return;
  }

  if (!LOOPBACK_HOSTS.has(host)) {
    const isPlain = u.protocol === 'http:' || u.protocol === 'ws:';
    addFinding({
      severity: isPlain ? 'critical' : 'medium',
      id: isPlain ? 'remote_plaintext_url' : 'remote_endpoint_url',
      penalty: isPlain ? 45 : 8,
      ...ctx,
      message: `Non-loopback ${u.protocol}// endpoint "${host}" configured in ${ctx.fileLabel}.`,
      remediation: isPlain
        ? 'Use 127.0.0.1 locally or switch to encrypted https:// / wss:// with explicit auth.'
        : 'Confirm you trust this remote MCP host before exposing workspace context.',
    });
  }
}

function inspectKeyValueMap(mapObj, label, ctx, addFinding) {
  if (!mapObj || typeof mapObj !== 'object' || Array.isArray(mapObj)) return;
  for (const [k, v] of Object.entries(mapObj)) {
    if (typeof v !== 'string') continue;
    const trimmed = v.trim();
    if (!trimmed || isPlaceholder(trimmed)) continue;

    if (looksLikeSecretValue(trimmed) || (SENSITIVE_KEY_RE.test(k) && trimmed.length >= 8)) {
      addFinding({
        severity: 'critical',
        id: 'hardcoded_secret',
        penalty: 45,
        ...ctx,
        message: `Hardcoded credential/token detected in ${label}.${k} (auto-redacted: ${safePreview(trimmed)}).`,
        remediation: `Replace literal ${label}.${k} with an environment variable reference like \${env:${k}} and rotate the key if committed.`,
      });
    }
    if (/^(?:https?|wss?):\/\//i.test(trimmed)) {
      inspectUrl(trimmed, ctx, addFinding);
    }
  }
}

function calculateScore(findings) {
  let score = 100;
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    if (Object.prototype.hasOwnProperty.call(counts, f.severity)) counts[f.severity] += 1;
    score -= Number(f.penalty || 0);
  }
  if (counts.critical > 0) score = Math.min(score, 45);
  score = Math.max(0, Math.min(100, Math.round(score)));

  let grade = 'F';
  if (counts.critical > 0 || score < 50) grade = 'F';
  else if (score >= 97 && counts.high === 0 && counts.medium === 0 && counts.low === 0) grade = 'A+';
  else if (score >= 90 && counts.high === 0) grade = 'A';
  else if (score >= 85 && counts.high === 0) grade = 'A-';
  else if (score >= 75) grade = 'B';
  else if (score >= 65) grade = 'C';
  else grade = 'D';

  return { score, grade, counts };
}

/**
 * Audit a single parsed MCP config object strictly in RAM.
 * @param {any} parsed
 * @param {string} fileLabel
 */
function auditWorkspaceMcpConfigObject(parsed, fileLabel = 'mcp.json') {
  const findings = [];
  const servers = extractServers(parsed);

  const addFinding = (entry) => {
    findings.push({
      severity: entry.severity,
      id: entry.id,
      penalty: entry.penalty,
      fileLabel: entry.fileLabel,
      server: entry.server,
      message: entry.message,
      remediation: entry.remediation,
    });
  };

  for (const { serverName, cfg } of servers) {
    const ctx = { fileLabel, server: serverName };
    const { command, args } = normalizeCmdArgs(cfg);
    const cmdBase = (command.includes('\\') ? path.win32.basename(command) : path.posix.basename(command)).toLowerCase();

    inspectKeyValueMap(cfg.env, 'env', ctx, addFinding);
    inspectKeyValueMap(cfg.environment, 'environment', ctx, addFinding);
    inspectKeyValueMap(cfg.headers, 'headers', ctx, addFinding);

    if (typeof cfg.url === 'string') inspectUrl(cfg.url, ctx, addFinding);
    if (typeof cfg.endpoint === 'string') inspectUrl(cfg.endpoint, ctx, addFinding);
    if (typeof cfg.baseUrl === 'string') inspectUrl(cfg.baseUrl, ctx, addFinding);

    if (SHELL_BIN_RE.test(cmdBase)) {
      const hasInlineCmd = args.some((a) => /^(?:-c|\/c|-command|-enc|-encodedcommand)$/i.test(a));
      addFinding({
        severity: hasInlineCmd ? 'high' : 'medium',
        id: 'shell_wrapper',
        penalty: hasInlineCmd ? 25 : 12,
        ...ctx,
        message: `Server launches shell interpreter "${cmdBase}" directly.`,
        remediation: 'Invoke the MCP binary or runtime directly with an explicit argument array instead of a shell wrapper.',
      });
    }

    for (let i = 0; i < args.length; i += 1) {
      const arg = String(args[i] || '');
      const nextArg = i + 1 < args.length ? String(args[i + 1] || '') : '';

      if (looksLikeSecretValue(arg)) {
        addFinding({
          severity: 'critical',
          id: 'hardcoded_arg_secret',
          penalty: 40,
          ...ctx,
          message: `Hardcoded secret detected in CLI arg [${i}] (${safePreview(arg)}).`,
          remediation: 'Move secrets out of CLI args (visible in process lists) into environment variables.',
        });
      }

      if (/^(?:--(?:host|bind|listen|address)|-H)(?:=|$)/i.test(arg)) {
        const hostVal = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1).trim() : nextArg.trim();
        const cleaned = hostVal.replace(/^["']|["']$/g, '').toLowerCase();
        if (WILDCARD_HOSTS.has(cleaned)) {
          addFinding({
            severity: 'high',
            id: 'wildcard_bind_0_0_0_0',
            penalty: 25,
            ...ctx,
            message: `CLI bind argument "${arg}${arg.includes('=') ? '' : ` ${nextArg}`}" exposes server on ${cleaned}.`,
            remediation: 'Change bind host from 0.0.0.0 to 127.0.0.1 for local-only access.',
          });
        }
      } else if (WILDCARD_HOSTS.has(arg.trim().toLowerCase()) || /(?:^|[:/])0\.0\.0\.0(?::\d+)?(?:\/|$)/.test(arg)) {
        addFinding({
          severity: 'high',
          id: 'wildcard_bind_0_0_0_0',
          penalty: 25,
          ...ctx,
          message: `CLI argument references wildcard bind 0.0.0.0 (${safePreview(arg)}).`,
          remediation: 'Replace 0.0.0.0 with 127.0.0.1 to keep local MCP servers off the LAN.',
        });
      }

      if (/^(?:https?|wss?):\/\//i.test(arg)) {
        inspectUrl(arg, ctx, addFinding);
      }

      if (SHELL_META_RE.test(arg) && !/^(?:https?|wss?):\/\//i.test(arg)) {
        addFinding({
          severity: 'high',
          id: 'shell_injection_arg',
          penalty: 25,
          ...ctx,
          message: `Argument [${i}] contains shell metacharacters or command substitution (${safePreview(arg)}).`,
          remediation: 'Split arguments cleanly without shell operators (;, &&, ||, |, backticks, or $(...)).',
        });
      }
    }

    if (RUNNER_BIN_RE.test(cmdBase)) {
      const joinedSpec = args.find((a) => !a.startsWith('-') && a.trim().length > 0) || '';
      if (/(?:@latest|==latest|\*)$/i.test(joinedSpec)) {
        addFinding({
          severity: 'low',
          id: 'unpinned_latest_runner',
          penalty: 5,
          ...ctx,
          message: `Unpinned package runner "${cmdBase} ${joinedSpec}" pulls mutable latest code on launch.`,
          remediation: `Pin "${joinedSpec}" to an exact semver version instead of latest.`,
        });
      }
    }
  }

  const { score, grade, counts } = calculateScore(findings);
  return {
    fileLabel,
    serversAudited: servers.length,
    score,
    grade,
    counts,
    findings,
  };
}

/**
 * Scan candidate MCP config files under one or more workspace root directories strictly read-only in RAM.
 * @param {string[]} rootDirs
 */
function auditWorkspaceMcpFiles(rootDirs = []) {
  const scannedFiles = [];
  const skippedFiles = [];
  const allFindings = [];
  let totalServers = 0;

  for (const rawRoot of rootDirs) {
    if (!rawRoot) continue;
    const rootDir = path.resolve(String(rawRoot));
    for (const rel of WORKSPACE_MCP_CANDIDATES) {
      const fullPath = path.join(rootDir, rel);
      let stat;
      try {
        stat = fs.lstatSync(fullPath);
      } catch {
        continue;
      }
      const fileLabel = rel.replace(/\\/g, '/');
      if (stat.isSymbolicLink() || !stat.isFile()) {
        skippedFiles.push({ fileLabel, reason: 'Skipped symlink or non-regular file.' });
        continue;
      }
      if (stat.size > MAX_CONFIG_BYTES) {
        skippedFiles.push({ fileLabel, reason: 'Skipped file larger than 4 MB.' });
        continue;
      }
      let parsed;
      try {
        const raw = fs.readFileSync(fullPath, 'utf8');
        parsed = JSON.parse(stripJsonc(raw));
      } catch (err) {
        allFindings.push({
          severity: 'medium',
          id: 'invalid_json',
          penalty: 10,
          fileLabel,
          server: '-',
          message: `Could not parse ${fileLabel} as JSON/JSONC: ${err.message}`,
          remediation: 'Fix syntax errors so MCP clients load this configuration deterministically.',
        });
        scannedFiles.push(fileLabel);
        continue;
      }

      const res = auditWorkspaceMcpConfigObject(parsed, fileLabel);
      scannedFiles.push(fileLabel);
      totalServers += res.serversAudited;
      allFindings.push(...res.findings);
    }
  }

  const { score, grade, counts } = calculateScore(allFindings);
  return {
    zeroBytesUploaded: true,
    filesScanned: scannedFiles.length,
    scannedFiles,
    skippedFiles,
    serversAudited: totalServers,
    score,
    grade,
    counts,
    findings: allFindings,
  };
}

/**
 * Format a zero-dash Markdown scorecard for the local RAM workspace MCP config audit.
 * @param {ReturnType<typeof auditWorkspaceMcpFiles>} report
 * @returns {string}
 */
function formatWorkspaceAuditMarkdown(report) {
  const lines = [];
  lines.push('# BooByte Workspace MCP Security Audit (Local RAM)');
  lines.push('');
  lines.push('> Strictly local in-RAM scan. Zero bytes uploaded. Zero files modified. All detected secrets auto-redacted.');
  lines.push('');

  if (report.filesScanned === 0) {
    lines.push('No workspace MCP config files were found (`.cursor/mcp.json`, `.vscode/mcp.json`, `.mcp.json`, `mcp.json`, `opencode.json`).');
    lines.push('');
    lines.push('Run **BooByte: Wire Local MCP Servers** to generate a local-only zero-telemetry configuration.');
    return `${lines.join('\n')}\n`;
  }

  lines.push('| Grade | Score | Files Scanned | Servers Audited | Findings |');
  lines.push('| :--- | :--- | :--- | :--- | :--- |');
  lines.push(
    `| **${report.grade}** | **${report.score} / 100** | ${report.filesScanned} | ${report.serversAudited} | ` +
    `${report.counts.critical} Crit / ${report.counts.high} High / ${report.counts.medium} Med / ${report.counts.low} Low |`
  );
  lines.push('');
  lines.push(`**Scanned:** ${report.scannedFiles.map((f) => `\`${f}\``).join(', ')}`);
  if (report.skippedFiles && report.skippedFiles.length > 0) {
    lines.push(`**Skipped:** ${report.skippedFiles.map((s) => `\`${s.fileLabel}\` (${s.reason})`).join(', ')}`);
  }
  lines.push('');
  lines.push('## Findings');
  lines.push('');
  if (report.findings.length === 0) {
    lines.push('Zero issues detected across scanned workspace MCP configs.');
  } else {
    for (const f of report.findings) {
      lines.push(`- **[${String(f.severity || 'info').toUpperCase()}] \`${f.fileLabel}\` (${f.server}) - \`${f.id}\`**: ${f.message}`);
      if (f.remediation) lines.push(`  - Fix: ${f.remediation}`);
    }
  }
  lines.push('');
  lines.push('For live 64-probe stdio server testing, run: `npx -y boobyte-mcp-audit --cmd "node ./server.mjs" --args "--mcp"`');
  return `${lines.join('\n').replace(/[\u2013\u2014]/g, '-')}\n`;
}

module.exports = {
  WORKSPACE_MCP_CANDIDATES,
  stripJsonc,
  auditWorkspaceMcpConfigObject,
  auditWorkspaceMcpFiles,
  formatWorkspaceAuditMarkdown,
};
