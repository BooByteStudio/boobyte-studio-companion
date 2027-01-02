'use strict';

// Strictly read-only runner for the local `threaddrift` CLI.
// Respects ThreadDrift's default-deny opt-in model (never mutates policy or triggers silent disk scans),
// eliminates Windows cmd.exe CVE-2024-27980 (BatBadBut) injection by resolving real node + npx-cli.js
// (with strict cmd.exe metacharacter rejection on any .cmd/.bat fallback), and sets ELECTRON_RUN_AS_NODE=1
// when running inside VS Code / Cursor / Windsurf / Antigravity Electron hosts.

const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { scrubObject, scrubText } = require('./scrubber');

const READ_ONLY_SUBCOMMANDS = new Set(['status', 'search', 'chapters', 'excerpt', '--demo']);
const PINNED_THREADDRIFT_PACKAGE = 'threaddrift@1.0.1';
const DEFAULT_CLI_TIMEOUT_MS = 15000;
const MAX_CLI_BUFFER_BYTES = 4 * 1024 * 1024;
const CMD_METACHAR_RE = /["&|<>^%!\r\n\0]/;

/**
 * Check whether an argument contains Windows cmd.exe metacharacters (CVE-2024-27980 BatBadBut guard).
 * @param {string} val
 * @returns {boolean}
 */
function hasCmdMetacharacters(val) {
  return CMD_METACHAR_RE.test(String(val === null || val === undefined ? '' : val));
}

/**
 * Validate that a .cmd/.bat command and every argument are strictly free of cmd.exe metacharacters.
 * Throws if any unsafe character is present so cmd.exe is never invoked with injectable tokens.
 * @param {string} command
 * @param {string[]} args
 */
function assertSafeBatchArgs(command, args) {
  if (hasCmdMetacharacters(command)) {
    throw new Error('Blocked unsafe cmd.exe metacharacters in batch executable path (CVE-2024-27980 protection).');
  }
  for (const arg of args) {
    if (hasCmdMetacharacters(arg)) {
      throw new Error('Blocked unsafe cmd.exe metacharacters in ThreadDrift query for batch fallback (CVE-2024-27980 protection). Ensure node.exe is on PATH or set boobyte.threaddrift.executablePath to threaddrift.mjs.');
    }
  }
}

/**
 * Check whether an executable path is a standalone Node.js binary (not Electron Code.exe / Cursor.exe).
 * @param {string} execPath
 * @returns {boolean}
 */
function isStandaloneNodeBinary(execPath) {
  const s = String(execPath || '');
  const base = (s.includes('\\') ? path.win32.basename(s) : path.posix.basename(s)).toLowerCase();
  return base === 'node' || base === 'node.exe';
}

/**
 * Locate a real Node.js executable from process.execPath (if standalone Node) or PATH.
 * Avoids returning VS Code / Electron Code.exe when running inside an IDE extension host.
 * @param {{ execPath?: string, envPath?: string, platform?: string, existsSync?: Function }} [env]
 * @returns {string}
 */
function findRealNodeBinary(env = {}) {
  const platform = env.platform || process.platform;
  const pathMod = platform === 'win32' ? path.win32 : path.posix;
  const execPath = env.execPath !== undefined ? env.execPath : process.execPath;
  const exists = typeof env.existsSync === 'function' ? env.existsSync : fs.existsSync;
  const binName = platform === 'win32' ? 'node.exe' : 'node';

  if (isStandaloneNodeBinary(execPath) && exists(execPath)) {
    return execPath;
  }

  const rawPath = env.envPath !== undefined ? env.envPath : (process.env.PATH || process.env.Path || '');
  const delim = platform === 'win32' ? ';' : ':';
  const searchDirs = String(rawPath).split(delim).map((d) => d.trim().replace(/^"|"$/g, '')).filter(Boolean);
  if (platform === 'win32') {
    searchDirs.push('C:\\Program Files\\nodejs');
  }

  for (const dir of searchDirs) {
    const candidate = pathMod.join(dir, binName);
    try {
      if (exists(candidate)) {
        return candidate;
      }
    } catch {
      // ignore inaccessible PATH segment
    }
  }

  return '';
}

/**
 * Locate npm's npx-cli.js alongside a real Node binary or npx shim on PATH so Windows never needs cmd.exe.
 * @param {string} nodeBin
 * @param {{ envPath?: string, platform?: string, existsSync?: Function }} [env]
 * @returns {string}
 */
function findNpxCliScript(nodeBin, env = {}) {
  const platform = env.platform || process.platform;
  const pathMod = platform === 'win32' ? path.win32 : path.posix;
  const exists = typeof env.existsSync === 'function' ? env.existsSync : fs.existsSync;
  const rawPath = env.envPath !== undefined ? env.envPath : (process.env.PATH || process.env.Path || '');
  const delim = platform === 'win32' ? ';' : ':';

  const dirsToCheck = [];
  if (nodeBin) {
    dirsToCheck.push(pathMod.dirname(nodeBin));
  }
  const pathDirs = String(rawPath).split(delim).map((d) => d.trim().replace(/^"|"$/g, '')).filter(Boolean);
  for (const dir of pathDirs) {
    const shim = pathMod.join(dir, platform === 'win32' ? 'npx.cmd' : 'npx');
    try {
      if (exists(shim)) {
        dirsToCheck.push(dir);
      }
    } catch {
      // ignore
    }
  }

  const seen = new Set();
  for (const dir of dirsToCheck) {
    if (!dir || seen.has(dir)) continue;
    seen.add(dir);
    const candidates = [
      pathMod.join(dir, 'node_modules', 'npm', 'bin', 'npx-cli.js'),
      pathMod.join(dir, '..', 'lib', 'node_modules', 'npm', 'bin', 'npx-cli.js'),
    ];
    for (const candidate of candidates) {
      try {
        if (exists(candidate)) {
          return candidate;
        }
      } catch {
        // ignore
      }
    }
  }

  return '';
}

/**
 * Validate and build strictly read-only CLI argument arrays for threaddrift.
 * Uses `--` before user search queries so queries beginning with `-` cannot inject flags.
 * @param {'status'|'search'|'chapters'|'excerpt'|'--demo'} subcommand
 * @param {{ query?: string, session?: string, chapter?: number, limit?: number, dataDir?: string }} [params]
 * @returns {string[]}
 */
function buildReadOnlyArgs(subcommand, params = {}) {
  if (!READ_ONLY_SUBCOMMANDS.has(subcommand)) {
    throw new Error(`Blocked non-read-only ThreadDrift subcommand "${subcommand}".`);
  }

  const args = [];
  const dataDir = String(params.dataDir || '').trim();
  if (dataDir) {
    if (/[\0\r\n]/.test(dataDir)) {
      throw new Error('Invalid characters in ThreadDrift dataDir.');
    }
    args.push('--data-dir', dataDir);
  }

  if (subcommand === '--demo') {
    args.push('--demo', '--json');
    return args;
  }

  if (subcommand === 'status') {
    args.push('status', '--json');
    return args;
  }

  if (subcommand === 'search') {
    const query = String(params.query || '').trim();
    if (!query) {
      throw new Error('Search query cannot be empty.');
    }
    const rawLimit = typeof params.limit === 'number' ? params.limit : 12;
    const limit = Number.isInteger(rawLimit) ? Math.max(1, Math.min(50, rawLimit)) : 12;
    args.push('search', '--json', '--limit', String(limit), '--', query);
    return args;
  }

  if (subcommand === 'chapters') {
    const session = String(params.session || '').trim();
    if (!session) {
      throw new Error('Session ID or title is required for chapters lookup.');
    }
    args.push('chapters', '--json', '--', session);
    return args;
  }

  if (subcommand === 'excerpt') {
    const session = String(params.session || '').trim();
    const chapter = typeof params.chapter === 'number' ? params.chapter : NaN;
    if (!session || !Number.isInteger(chapter) || chapter < 1) {
      throw new Error('Valid session ID and chapter number (>= 1) are required.');
    }
    args.push('excerpt', '--json', '--', session, String(chapter));
    return args;
  }

  throw new Error(`Unhandled subcommand: ${subcommand}`);
}

/**
 * Resolve how to invoke threaddrift with `shell: false` (zero shell injection surface).
 * Prefers real node.exe on PATH (never launches a new Electron IDE window) and resolves npx-cli.js
 * directly so Windows avoids cmd.exe / npx.cmd entirely.
 * @param {string} executablePath
 * @param {string[]} cliArgs
 * @param {{ execPath?: string, envPath?: string, platform?: string, existsSync?: Function }} [env]
 * @returns {{ command: string, args: string[], usesNpx: boolean, usesBatchShim: boolean, extraEnv: Record<string,string> }}
 */
function resolveInvocation(executablePath, cliArgs, env = {}) {
  const platform = env.platform || process.platform;
  const execPath = env.execPath !== undefined ? env.execPath : process.execPath;
  const realNode = findRealNodeBinary(env);
  const custom = String(executablePath || '').trim();

  if (custom) {
    if (/[\0\r\n]/.test(custom)) {
      throw new Error('Invalid characters in boobyte.threaddrift.executablePath.');
    }
    const ext = path.extname(custom.replace(/[.\s]+$/, '')).toLowerCase();
    if (ext === '.js' || ext === '.mjs' || ext === '.cjs') {
      const nodeCmd = realNode || execPath;
      return {
        command: nodeCmd,
        args: [custom, ...cliArgs],
        usesNpx: false,
        usesBatchShim: false,
        extraEnv: { ELECTRON_RUN_AS_NODE: '1' },
      };
    }
    const isWinBatch = platform === 'win32' && (ext === '.cmd' || ext === '.bat');
    return {
      command: custom,
      args: [...cliArgs],
      usesNpx: false,
      usesBatchShim: isWinBatch,
      extraEnv: {},
    };
  }

  // Resolve real node + npx-cli.js directly so Windows never spawns cmd.exe (eliminates CVE-2024-27980).
  const npxCli = findNpxCliScript(realNode, env);
  if (realNode && npxCli) {
    return {
      command: realNode,
      args: [npxCli, '-y', PINNED_THREADDRIFT_PACKAGE, ...cliArgs],
      usesNpx: true,
      usesBatchShim: false,
      extraEnv: { ELECTRON_RUN_AS_NODE: '1' },
    };
  }
  if (!realNode && npxCli && execPath) {
    return {
      command: execPath,
      args: [npxCli, '-y', PINNED_THREADDRIFT_PACKAGE, ...cliArgs],
      usesNpx: true,
      usesBatchShim: false,
      extraEnv: { ELECTRON_RUN_AS_NODE: '1' },
    };
  }

  return {
    command: platform === 'win32' ? 'npx.cmd' : 'npx',
    args: ['-y', PINNED_THREADDRIFT_PACKAGE, ...cliArgs],
    usesNpx: true,
    usesBatchShim: platform === 'win32',
    extraEnv: {},
  };
}

function defaultExecRunner(command, args, timeoutMs, extraEnv = {}) {
  return new Promise((resolve) => {
    const isBatchExt = /\.(cmd|bat)[.\s]*$/i.test(command);
    if (isBatchExt) {
      try {
        assertSafeBatchArgs(command, args);
      } catch (guardErr) {
        resolve({
          exitCode: 1,
          stdout: '',
          stderr: String(guardErr.message || guardErr),
          error: 'BATBADBUT_BLOCKED',
          blocked: true,
        });
        return;
      }
    }
    const isWinBatch = process.platform === 'win32' && isBatchExt;

    const childEnv = { ...process.env, NO_COLOR: '1', ...(extraEnv || {}) };
    delete childEnv.FORCE_COLOR;

    const opts = {
      timeout: timeoutMs,
      maxBuffer: MAX_CLI_BUFFER_BYTES,
      windowsHide: true,
      shell: false,
      env: childEnv,
    };

    const finalCmd = isWinBatch ? (process.env.ComSpec || 'cmd.exe') : command;
    const finalArgs = isWinBatch ? ['/d', '/s', '/c', command, ...args] : args;

    execFile(finalCmd, finalArgs, opts, (err, stdout, stderr) => {
      resolve({
        exitCode: err && typeof err.code === 'number' ? err.code : (err ? 1 : 0),
        stdout: String(stdout || ''),
        stderr: String(stderr || ''),
        error: err ? String(err.message || err) : '',
      });
    });
  });
}

function extractJsonPayload(stdout) {
  const raw = String(stdout || '').trim();
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    // Handle optional leading non-JSON lines (e.g. npx download notice) by parsing from first `{`.
    const start = raw.indexOf('{');
    const end = raw.lastIndexOf('}');
    if (start >= 0 && end > start) {
      try {
        return JSON.parse(raw.slice(start, end + 1));
      } catch {
        return null;
      }
    }
    return null;
  }
}

/**
 * Execute a read-only ThreadDrift command, parse JSON, and apply defense-in-depth OTP/secret scrubbing.
 * @param {'status'|'search'|'chapters'|'excerpt'|'--demo'} subcommand
 * @param {{ query?: string, session?: string, chapter?: number, limit?: number, dataDir?: string, executablePath?: string, timeoutMs?: number, runner?: Function }} [options]
 */
async function runThreadDriftReadOnly(subcommand, options = {}) {
  const cliArgs = buildReadOnlyArgs(subcommand, options);
  const invocation = resolveInvocation(options.executablePath || '', cliArgs);
  const runner = typeof options.runner === 'function' ? options.runner : defaultExecRunner;
  const timeoutMs = Number.isFinite(options.timeoutMs) ? options.timeoutMs : DEFAULT_CLI_TIMEOUT_MS;

  const result = await runner(invocation.command, invocation.args, timeoutMs, invocation.extraEnv);
  if (result && result.blocked) {
    return {
      ok: false,
      blocked: true,
      consentRequired: false,
      data: null,
      error: scrubText(String(result.stderr || result.error || 'Blocked unsafe command invocation.')),
    };
  }

  const parsed = extractJsonPayload(result.stdout);

  if (!parsed) {
    const cleanErr = scrubText((result.stderr || result.error || result.stdout || 'ThreadDrift CLI returned no JSON.').trim());
    const noArchive = /No local archive exists yet|consent|allow --source/i.test(cleanErr);
    return {
      ok: false,
      consentRequired: noArchive,
      data: null,
      error: cleanErr.slice(0, 400),
    };
  }

  // Defense-in-depth OTP/secret scrub on every string returned by CLI
  const safeData = scrubObject(parsed);
  const consentGranted = safeData && safeData.policy ? Boolean(safeData.policy.consentGranted) : true;
  const threadCount = Number(safeData && safeData.threadCount ? safeData.threadCount : 0);

  return {
    ok: Boolean(safeData.ok !== false && result.exitCode === 0),
    consentRequired: subcommand === 'status' ? (!consentGranted && threadCount === 0) : false,
    data: safeData,
    error: safeData.ok === false ? scrubText(String(safeData.message || safeData.error || 'ThreadDrift command failed')) : '',
  };
}

/**
 * Format a ThreadDrift chapter excerpt payload into a clean read-only Markdown document.
 * @param {any} excerptData
 * @returns {string}
 */
function formatExcerptMarkdown(excerptData) {
  const safe = scrubObject(excerptData || {});
  const lines = [
    `# ThreadDrift Excerpt: ${safe.chapterTitle || 'Chapter'}`,
    '',
    `- **Source:** ${safe.source || 'local'}`,
    `- **Original Thread:** ${safe.originalTitle || 'Untitled'}`,
    `- **Session ID:** \`${safe.sessionId || 'unknown'}\``,
    `- **Chapter:** Ch.${safe.chapterNum || 1} (${safe.turnRange || 'turns'})`,
    `- **Privacy Guard:** Read-only archive, OTP/secret scrubbing enforced (\`OTP_LEAK_COUNT=0\`)`,
    '',
    '---',
    '',
  ];

  const turns = Array.isArray(safe.turns) ? safe.turns : [];
  if (turns.length === 0) {
    lines.push('_No turns returned for this chapter._');
  } else {
    for (const turn of turns) {
      lines.push(`## Turn ${turn.turn || '?'} (${turn.iso || ''})`);
      lines.push('');
      lines.push('**User:**');
      lines.push('');
      lines.push(String(turn.user || '').trim() || '_empty_');
      lines.push('');
      lines.push('**Assistant:**');
      lines.push('');
      lines.push(String(turn.assistant || '').trim() || '_empty_');
      lines.push('');
    }
  }

  return `${lines.join('\n')}\n`;
}

module.exports = {
  READ_ONLY_SUBCOMMANDS,
  PINNED_THREADDRIFT_PACKAGE,
  hasCmdMetacharacters,
  assertSafeBatchArgs,
  isStandaloneNodeBinary,
  findRealNodeBinary,
  findNpxCliScript,
  buildReadOnlyArgs,
  resolveInvocation,
  extractJsonPayload,
  runThreadDriftReadOnly,
  formatExcerptMarkdown,
};
