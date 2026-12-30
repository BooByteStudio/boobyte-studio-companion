'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  buildReadOnlyArgs,
  runThreadDriftReadOnly,
  formatExcerptMarkdown,
} = require('../src/threaddrift');
const { renderStudioPanelHtml, SCOOP_BUCKET_COMMAND } = require('../src/panel');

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

  // Strict CSP & nonce, zero inline event handlers
  assert.ok(html.includes("default-src 'none'"));
  assert.ok(html.includes("script-src 'nonce-testNonce123'"));
  assert.equal(/\bonclick\s*=/i.test(html), false);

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
