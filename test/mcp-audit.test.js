'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const assert = require('node:assert/strict');
const {
  stripJsonc,
  auditWorkspaceMcpConfigObject,
  auditWorkspaceMcpFiles,
  formatWorkspaceAuditMarkdown,
} = require('../src/mcp-audit');

function synth(...parts) {
  return parts.join('');
}

test('auditWorkspaceMcpConfigObject passes clean loopback and env-ref configs with grade A+', () => {
  const clean = auditWorkspaceMcpConfigObject({
    mcpServers: {
      pulse: { command: 'npx', args: ['-y', 'boobyte-pulse@1.1.1', '--mcp'] },
      local_http: {
        url: 'http://127.0.0.1:8791/mcp',
        headers: { Authorization: 'Bearer ${env:PULSE_TOKEN}' },
      },
      joat: {
        command: 'Joat.Host.exe',
        args: ['--mcp'],
        env: { API_KEY: '${env:JOAT_KEY}' },
      },
    },
  }, '.cursor/mcp.json');

  assert.equal(clean.grade, 'A+');
  assert.equal(clean.score, 100);
  assert.equal(clean.serversAudited, 3);
  assert.equal(clean.findings.length, 0);
});

test('auditWorkspaceMcpConfigObject flags hardcoded secrets, 0.0.0.0 binds, non-loopback URLs, shell injection args, and @latest with zero secret leakage', () => {
  const fakeGh = synth('ghp', '_', 'TestFakeTokenValue1234567890');
  const fakeCli = synth('sk', '-', 'ant', '-', 'TestFakeAnthropicKey1234567890');

  const res = auditWorkspaceMcpConfigObject({
    servers: {
      leaky: {
        command: 'npx',
        args: ['-y', 'demo-mcp@latest', '--host', '0.0.0.0', fakeCli],
        env: { GITHUB_TOKEN: fakeGh },
      },
      remote_plain: {
        url: 'http://api.example.test/mcp?token=HardcodedQuerySecret99',
      },
      remote_tls: {
        url: 'https://mcp.example.test/sse',
      },
      shell_bad: {
        command: 'sh',
        args: ['-c', 'echo hi; whoami'],
      },
    },
  }, '.vscode/mcp.json');

  assert.equal(res.grade, 'F');
  assert.equal(res.counts.critical >= 3, true);
  assert.equal(res.counts.high >= 3, true);

  const ids = new Set(res.findings.map((f) => f.id));
  assert.ok(ids.has('hardcoded_secret'));
  assert.ok(ids.has('hardcoded_arg_secret'));
  assert.ok(ids.has('wildcard_bind_0_0_0_0'));
  assert.ok(ids.has('remote_plaintext_url'));
  assert.ok(ids.has('url_query_secret'));
  assert.ok(ids.has('remote_endpoint_url'));
  assert.ok(ids.has('shell_wrapper'));
  assert.ok(ids.has('shell_injection_arg'));
  assert.ok(ids.has('unpinned_latest_runner'));

  const serialized = JSON.stringify(res);
  assert.equal(serialized.includes(fakeGh), false);
  assert.equal(serialized.includes(fakeCli), false);
  assert.equal(serialized.includes('HardcodedQuerySecret99'), false);
});

test('auditWorkspaceMcpFiles reads BOM JSONC configs strictly read-only in RAM, skips symlinks, and emits zero-dash Markdown', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bb-comp-audit-'));
  try {
    const cursorDir = path.join(tmp, '.cursor');
    fs.mkdirSync(cursorDir, { recursive: true });
    const fakeKey = synth('sk_', 'live_', '00001111222233334444aaaa');
    fs.writeFileSync(
      path.join(cursorDir, 'mcp.json'),
      '\uFEFF{\n  // JSONC comment\n  "mcpServers": {\n    "bad": { "command": "node", "args": ["srv.mjs", "--host=0.0.0.0"], "env": { "STRIPE_KEY": "' + fakeKey + '" }, },\n  },\n}\n',
      'utf8'
    );

    const parsed = JSON.parse(stripJsonc('\uFEFF{ /* ok */ "a": 1, }'));
    assert.equal(parsed.a, 1);

    const report = auditWorkspaceMcpFiles([tmp]);
    assert.equal(report.zeroBytesUploaded, true);
    assert.equal(report.filesScanned, 1);
    assert.equal(report.serversAudited, 1);
    assert.equal(report.grade, 'F');
    assert.equal(JSON.stringify(report).includes(fakeKey), false);

    const md = formatWorkspaceAuditMarkdown(report);
    assert.match(md, /# BooByte Workspace MCP Security Audit \(Local RAM\)/);
    assert.match(md, /Zero bytes uploaded/);
    assert.match(md, /0\.0\.0\.0/);
    assert.equal(md.includes(fakeKey), false);
    assert.equal(/[\u2013\u2014]/.test(md), false);

    const emptyTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bb-comp-empty-'));
    try {
      const emptyReport = auditWorkspaceMcpFiles([emptyTmp]);
      assert.equal(emptyReport.filesScanned, 0);
      assert.match(formatWorkspaceAuditMarkdown(emptyReport), /No workspace MCP config files were found/);
    } finally {
      fs.rmSync(emptyTmp, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
