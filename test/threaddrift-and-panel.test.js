'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  PINNED_THREADDRIFT_PACKAGE,
  hasCmdMetacharacters,
  assertSafeBatchArgs,
  buildReadOnlyArgs,
  resolveInvocation,
  runThreadDriftReadOnly,
  formatExcerptMarkdown,
} = require('../src/threaddrift');
const {
  INSTALL_PS1_COMMAND,
  PULSE_DEMO_COMMAND,
  THREADDRIFT_DEMO_COMMAND,
  SCOOP_BUCKET_COMMAND,
  renderStudioPanelHtml,
} = require('../src/panel');

function synth(...parts) {
  return parts.join('');
}

test('buildReadOnlyArgs blocks non-read-only ThreadDrift subcommands and shields queries with --', () => {
  for (const forbidden of ['allow', 'revoke', 'forget', 'sync', 'policy']) {
    assert.throws(() => buildReadOnlyArgs(forbidden), `Expected mutation command "${forbidden}" to be blocked`);
  }

  const searchArgs = buildReadOnlyArgs('search', { query: '--delete-everything', limit: 10 });
  assert.deepEqual(searchArgs, ['search', '--json', '--limit', '10', '--', '--delete-everything']);

  const statusArgs = buildReadOnlyArgs('status', { dataDir: 'C:\\Temp\\td' });
  assert.deepEqual(statusArgs, ['--data-dir', 'C:\\Temp\\td', 'status', '--json']);
});

test('runThreadDriftReadOnly respects default-deny consent and scrubs secrets in CLI JSON output', async () => {
  const defaultDeny = await runThreadDriftReadOnly('status', {
    runner: async () => ({
      exitCode: 0,
      stdout: JSON.stringify({
        ok: true,
        policy: { consentGranted: false, allowedSources: [] },
        threadCount: 0,
      }),
      stderr: '',
    }),
  });
  assert.equal(defaultDeny.ok, true);
  assert.equal(defaultDeny.consentRequired, true);

  const secretTok = synth('ghp', '_', '99887766554433221100zzyyxx');
  const searchRes = await runThreadDriftReadOnly('search', {
    query: 'cloudflare d1',
    runner: async () => ({
      exitCode: 0,
      stdout: JSON.stringify({
        ok: true,
        query: 'cloudflare d1',
        latencyMs: 2,
        hits: [
          {
            source: 'claude-code',
            sessionId: 'sess-1',
            originalTitle: 'Fix login CSS',
            chapterNum: 2,
            chapterTitle: 'Cloudflare D1 migration',
            snippet: `Leaked ${secretTok} and OTP G-654321`,
          },
        ],
      }),
      stderr: '',
    }),
  });

  assert.equal(searchRes.ok, true);
  assert.equal(searchRes.data.hits[0].snippet.includes(secretTok), false);
  assert.equal(searchRes.data.hits[0].snippet.includes('654321'), false);
  assert.match(searchRes.data.hits[0].snippet, /\[REDACTED_SECRET\]/);
  assert.match(searchRes.data.hits[0].snippet, /\[REDACTED_OTP\]/);
});

test('formatExcerptMarkdown renders scrubbed markdown with zero secret leaks', () => {
  const md = formatExcerptMarkdown({
    source: 'cursor',
    originalTitle: 'API refactor',
    sessionId: 'abc-123',
    chapterNum: 1,
    chapterTitle: 'Auth guard',
    turnRange: 'T1-T4',
    turns: [{ turn: 1, iso: '2026-12-30T12:00:00Z', user: 'My code is 818283', assistant: 'Fixed guard.' }],
  });
  assert.match(md, /# ThreadDrift Excerpt: Auth guard/);
  assert.equal(md.includes('818283'), false);
  assert.match(md, /\[REDACTED_OTP\]/);
});

test('renderStudioPanelHtml uses native Light/Dark VS Code CSS vars, Signal Orange, strict CSP, and escapes HTML', () => {
  const html = renderStudioPanelHtml(
    {
      snapshot: {
        onlineCount: 1,
        totalCount: 5,
        pollDurationMs: 11,
        hosts: {
          joat: {
            id: 'joat',
            name: 'JOAT',
            port: 8490,
            online: true,
            latencyMs: 5,
            summary: '44C | 2.8/31.8 GB',
            gpu: { name: 'RTX <script>alert(1)</script>', tempC: 44, loadPct: 1, powerW: 32 },
          },
          vox: { id: 'vox', name: 'Vox', port: 8690, online: false },
          firefly: { id: 'firefly', name: 'FireFly', port: 8765, online: false },
          beam: { id: 'beam', name: 'Beam', port: 8590, online: false },
          pulse: { id: 'pulse', name: 'Pulse', port: 8791, online: false },
        },
      },
      liveStatusBarEnabled: false,
      flashOnTaskEnd: false,
      activeFileName: 'index<script>.ts',
      voxRecording: false,
      lastMessage: 'Ready',
      cspSource: 'vscode-webview://unit-test',
    },
    { nonce: 'testNonce123' }
  );

  // Native Light & Dark VS Code theme variables (never hardcoded dark-only background)
  assert.ok(html.includes('--vscode-editor-background'));
  assert.ok(html.includes('--vscode-editor-foreground'));
  assert.ok(html.includes('--vscode-panel-border'));
  assert.ok(html.includes('#FF4F17'));

  // Strict CSP & nonce (zero unsafe-inline), zero inline event handlers or style attrs
  assert.ok(html.includes("default-src 'none'"));
  assert.ok(html.includes("img-src 'none'"));
  assert.ok(html.includes("style-src 'nonce-testNonce123'"));
  assert.ok(html.includes("script-src 'nonce-testNonce123'"));
  assert.ok(html.includes("base-uri 'none'"));
  assert.ok(html.includes("form-action 'none'"));
  assert.ok(html.includes("connect-src 'none'"));
  assert.equal(html.includes("'unsafe-inline'"), false);
  assert.equal(/\bonclick\s*=/i.test(html), false);
  assert.equal(/\bstyle\s*=\s*"/i.test(html), false);
  assert.ok(html.includes('<style nonce="testNonce123">'));

  // XSS escaping of dynamic fields
  assert.equal(html.includes('<script>alert(1)</script>'), false);
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.equal(html.includes('index<script>.ts'), false);

  // Required user-facing links & Scoop install option when hosts are offline
  assert.ok(html.includes('Star BooByte on GitHub'));
  assert.ok(html.includes('Founding Studio Pass (boobyte.com/pricing)'));
  assert.ok(html.includes('Install via Scoop / boobyte.com'));
  assert.ok(html.includes(SCOOP_BUCKET_COMMAND));
});

test('resolveInvocation avoids cmd.exe inside Electron hosts by resolving real node.exe + npx-cli.js from PATH', () => {
  const fakeNode = 'C:\\Tools\\node\\node.exe';
  const fakeNpxCli = 'C:\\Tools\\node\\node_modules\\npm\\bin\\npx-cli.js';
  const existing = new Set([fakeNode, fakeNpxCli]);

  const inv = resolveInvocation('', ['status', '--json'], {
    platform: 'win32',
    execPath: 'C:\\Users\\dev\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe',
    envPath: 'C:\\Windows\\System32;C:\\Tools\\node',
    existsSync: (p) => existing.has(p),
  });

  assert.equal(inv.command, fakeNode);
  assert.equal(inv.args[0], fakeNpxCli);
  assert.equal(inv.args[2], PINNED_THREADDRIFT_PACKAGE);
  assert.equal(PINNED_THREADDRIFT_PACKAGE, 'threaddrift@1.0.1');
  assert.equal(inv.usesBatchShim, false);
  assert.equal(inv.extraEnv.ELECTRON_RUN_AS_NODE, '1');
});

test('resolveInvocation sets ELECTRON_RUN_AS_NODE=1 and prefers real node.exe for .mjs scripts inside Electron', () => {
  const fakeNode = 'C:\\Tools\\node\\node.exe';
  const withNode = resolveInvocation('C:\\Apps\\threaddrift.mjs', ['status', '--json'], {
    platform: 'win32',
    execPath: 'C:\\Program Files\\Cursor\\Cursor.exe',
    envPath: 'C:\\Tools\\node',
    existsSync: (p) => p === fakeNode,
  });
  assert.equal(withNode.command, fakeNode);
  assert.equal(withNode.extraEnv.ELECTRON_RUN_AS_NODE, '1');

  const withoutNode = resolveInvocation('C:\\Apps\\threaddrift.mjs', ['status', '--json'], {
    platform: 'win32',
    execPath: 'C:\\Program Files\\Cursor\\Cursor.exe',
    envPath: '',
    existsSync: () => false,
  });
  assert.equal(withoutNode.command, 'C:\\Program Files\\Cursor\\Cursor.exe');
  assert.equal(withoutNode.extraEnv.ELECTRON_RUN_AS_NODE, '1');
});

test('CVE-2024-27980 BatBadBut guard blocks cmd.exe metacharacters on any .cmd/.bat fallback', async () => {
  const payload = 'foo"&echo BATBADBUT_HIT_1&"';
  assert.equal(hasCmdMetacharacters(payload), true);
  assert.throws(() => assertSafeBatchArgs('npx.cmd', ['-y', 'threaddrift@latest', 'search', '--', payload]));

  const liveRes = await runThreadDriftReadOnly('search', {
    query: payload,
    executablePath: 'npx.cmd',
  });
  assert.equal(liveRes.ok, false);
  assert.equal(liveRes.blocked, true);
  assert.equal(String(liveRes.error || '').includes('BATBADBUT_HIT_1'), false);
  assert.match(liveRes.error, /CVE-2024-27980/);

  const trailingDotRes = await runThreadDriftReadOnly('search', {
    query: payload,
    executablePath: 'npx.cmd.',
  });
  assert.equal(trailingDotRes.ok, false);
  assert.equal(trailingDotRes.blocked, true);
  assert.match(trailingDotRes.error, /CVE-2024-27980/);
});

test('renderStudioPanelHtml renders cold-install 0/5 empty state, OLED dark override, setup commands, and zero ECONNREFUSED noise', () => {
  const html = renderStudioPanelHtml(
    {
      snapshot: {
        onlineCount: 0,
        totalCount: 5,
        pollDurationMs: 4,
        hosts: {
          joat: { id: 'joat', name: 'JOAT', port: 8490, online: false, error: 'connect ECONNREFUSED 127.0.0.1:8490' },
          vox: { id: 'vox', name: 'Vox', port: 8690, online: false, error: 'connect ECONNREFUSED 127.0.0.1:8690' },
          firefly: { id: 'firefly', name: 'FireFly', port: 8765, online: false, error: 'connect ECONNREFUSED 127.0.0.1:8765' },
          beam: { id: 'beam', name: 'Beam', port: 8590, online: false, error: 'connect ECONNREFUSED 127.0.0.1:8590' },
          pulse: { id: 'pulse', name: 'Pulse', port: 8791, online: false, error: 'connect ECONNREFUSED 127.0.0.1:8791' },
        },
      },
      liveStatusBarEnabled: false,
      flashOnTaskEnd: false,
      activeFileName: '',
      voxRecording: false,
    },
    { nonce: 'coldNonce456' }
  );

  // Zero raw socket errors leaked
  assert.equal(html.includes('ECONNREFUSED'), false);
  assert.ok(html.includes('NOT RUNNING'));

  // Cold-install setup card prominently placed before host cards
  const setupIdx = html.indexOf('Cold-Install Quick Setup (0/5 Local Hosts Running)');
  const hostsIdx = html.indexOf('id="hosts-heading"');
  assert.ok(setupIdx > 0 && hostsIdx > setupIdx);

  // All 1-click copy setup/demo commands present
  assert.ok(html.includes(INSTALL_PS1_COMMAND));
  assert.ok(html.includes(PULSE_DEMO_COMMAND));
  assert.ok(html.includes(THREADDRIFT_DEMO_COMMAND));
  assert.ok(html.includes(SCOOP_BUCKET_COMMAND));
  assert.ok(html.includes('data-action="copyInstaller"'));
  assert.ok(html.includes('data-action="copyPulseDemo"'));
  assert.ok(html.includes('data-action="copyThreadDriftDemo"'));

  // Pure #000000 OLED dark theme override + strict CSP without unsafe-inline
  assert.ok(html.includes('body.vscode-dark'));
  assert.ok(html.includes('--bb-bg: #000000;'));
  assert.ok(html.includes('--bb-border: #1F1F1F;'));
  assert.ok(html.includes('--bb-accent: #FF4F17;'));
  assert.ok(html.includes("style-src 'nonce-coldNonce456'"));
  assert.ok(html.includes("base-uri 'none'; form-action 'none'; connect-src 'none'"));
  assert.equal(html.includes("'unsafe-inline'"), false);
  assert.equal(/\bstyle\s*=\s*"/i.test(html), false);

  // When 5/5 hosts are online, setup commands stay accessible in Setup details block
  const allOnlineHtml = renderStudioPanelHtml(
    {
      snapshot: {
        onlineCount: 5,
        totalCount: 5,
        pollDurationMs: 8,
        hosts: {
          joat: { id: 'joat', name: 'JOAT', port: 8490, online: true, summary: '40C' },
          vox: { id: 'vox', name: 'Vox', port: 8690, online: true, summary: 'Ready' },
          firefly: { id: 'firefly', name: 'FireFly', port: 8765, online: true, summary: 'Idle' },
          beam: { id: 'beam', name: 'Beam', port: 8590, online: true, summary: 'Ready' },
          pulse: { id: 'pulse', name: 'Pulse', port: 8791, online: true, summary: 'Quiet' },
        },
      },
      liveStatusBarEnabled: true,
      flashOnTaskEnd: false,
      activeFileName: 'app.js',
      voxRecording: false,
    },
    { nonce: 'allNonce789' }
  );
  assert.ok(allOnlineHtml.includes('<details class="setup-details">'));
  assert.ok(allOnlineHtml.includes(INSTALL_PS1_COMMAND));
});

test('renderStudioPanelHtml surfaces escaped JOAT P2 sleep downclock warning and Audit Workspace MCP Config button', () => {
  const html = renderStudioPanelHtml(
    {
      snapshot: {
        onlineCount: 1,
        totalCount: 5,
        pollDurationMs: 7,
        hosts: {
          joat: {
            id: 'joat',
            name: 'JOAT',
            port: 8490,
            online: true,
            latencyMs: 5,
            summary: '58C | 18.0/31.8 GB | P2 CLAMP',
            p2ComputeDownclockDetected: true,
            p2DownclockGpus: [
              {
                index: 0,
                name: 'RTX 5090',
                pState: 'P2',
                memoryClockMhz: 13001,
                memoryClockMaxMhz: 14001,
                p2DiagnosticHint: 'Disable CUDA Force P2 <script>x</script>',
              },
            ],
            gpu: { name: 'RTX 5090', tempC: 58, loadPct: 88, powerW: 410, pState: 'P2', p2ComputeDownclockDetected: true },
          },
          vox: { id: 'vox', name: 'Vox', port: 8690, online: false },
          firefly: { id: 'firefly', name: 'FireFly', port: 8765, online: false },
          beam: { id: 'beam', name: 'Beam', port: 8590, online: false },
          pulse: { id: 'pulse', name: 'Pulse', port: 8791, online: false },
        },
      },
      liveStatusBarEnabled: true,
      flashOnTaskEnd: false,
      activeFileName: 'mcp.json',
      voxRecording: false,
    },
    { nonce: 'p2Nonce001' }
  );

  assert.ok(html.includes('GPU SLEEP WARNING: RTX 5090 LOCKED IN P2 (VRAM 13001/14001 MHz)'));
  assert.equal(html.includes('<script>x</script>'), false);
  assert.ok(html.includes('Disable CUDA Force P2 &lt;script&gt;x&lt;/script&gt;'));
  assert.ok(html.includes('data-action="auditMcp"'));
  assert.ok(html.includes('Audit Workspace MCP Config (Local RAM)'));
  assert.ok(html.includes('data-action="openTechWire"'));
  assert.ok(html.includes('Browse Gritty AI Tech Wire (2x Daily)'));
  assert.equal(html.includes("'unsafe-inline'"), false);
  assert.equal(/\bstyle\s*=\s*"/i.test(html), false);
});
