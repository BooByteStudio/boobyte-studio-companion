'use strict';

// Strictly read-only runner for the local `threaddrift` CLI.
// Respects ThreadDrift's default-deny opt-in model (never mutates policy or triggers silent disk scans)
// and enforces defense-in-depth OTP/secret scrubbing (OTP_LEAK_COUNT=0).

const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { scrubObject, scrubText } = require('./scrubber');

const READ_ONLY_SUBCOMMANDS = new Set(['status', 'search', 'chapters', 'excerpt', '--demo']);
const DEFAULT_CLI_TIMEOUT_MS = 15000;
const MAX_CLI_BUFFER_BYTES = 4 * 1024 * 1024;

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
 * Prefers a user-configured local executable/script path; otherwise resolves `npx-cli.js` next to Node
 * or falls back cleanly to `npx`.
 * @param {string} executablePath
 * @param {string[]} cliArgs
 * @returns {{ command: string, args: string[], usesNpx: boolean }}
 */
function resolveInvocation(executablePath, cliArgs) {
  const custom = String(executablePath || '').trim();
  if (custom) {
    if (/[\0\r\n]/.test(custom)) {
      throw new Error('Invalid characters in boobyte.threaddrift.executablePath.');
    }
    const ext = path.extname(custom).toLowerCase();
    if (ext === '.js' || ext === '.mjs' || ext === '.cjs') {
      return {
        command: process.execPath,
        args: [custom, ...cliArgs],
        usesNpx: false,
      };
    }
    return {
      command: custom,
      args: [...cliArgs],
      usesNpx: false,
    };
  }

  // On Windows, running node.exe directly with npm's npx-cli.js avoids cmd.exe shell invocation entirely.
  const nodeDir = path.dirname(process.execPath);
  const candidateNpxCli = [
    path.join(nodeDir, 'node_modules', 'npm', 'bin', 'npx-cli.js'),
    path.join(nodeDir, '..', 'lib', 'node_modules', 'npm', 'bin', 'npx-cli.js'),
  ];

  for (const candidate of candidateNpxCli) {
    try {
      if (fs.existsSync(candidate)) {
        return {
          command: process.execPath,
          args: [candidate, '-y', 'threaddrift@latest', ...cliArgs],
          usesNpx: true,
        };
      }
    } catch {
      // ignore probe failure
    }
  }

  return {
    command: process.platform === 'win32' ? 'npx.cmd' : 'npx',
    args: ['-y', 'threaddrift@latest', ...cliArgs],
    usesNpx: true,
  };
}

function defaultExecRunner(command, args, timeoutMs) {
  return new Promise((resolve) => {
    const isWinBatch = process.platform === 'win32' && /\.(cmd|bat)$/i.test(command);
    // Avoid shell interpolation whenever possible; only fall back to ComSpec if user points to a .cmd/.bat shim.
    const opts = {
      timeout: timeoutMs,
      maxBuffer: MAX_CLI_BUFFER_BYTES,
      windowsHide: true,
      shell: false,
      env: { ...process.env, NO_COLOR: '1' },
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

  const result = await runner(invocation.command, invocation.args, timeoutMs);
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
  buildReadOnlyArgs,
  resolveInvocation,
  extractJsonPayload,
  runThreadDriftReadOnly,
  formatExcerptMarkdown,
};
