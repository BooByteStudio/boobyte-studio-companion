'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  MCP_SERVERS,
  generateMcpConfig,
  planSafeConfigMerge,
  generateClaudeCliCommands,
} = require('../src/mcp-config');
const { auditWorkspaceMcpConfigObject } = require('../src/mcp-audit');

test('MCP_SERVERS defines all 7 BooByte local servers totaling 45 tools', () => {
  const ids = MCP_SERVERS.map((s) => s.id);
  assert.deepEqual(ids, [
    'boobyte-pulse',
    'threaddrift',
    'boobyte-mcp-audit',
    'boobyte-joat',
    'boobyte-firefly',
    'boobyte-beam',
    'boobyte-vox',
  ]);
  const totalTools = MCP_SERVERS.reduce((sum, s) => sum + s.toolCount, 0);
  assert.equal(totalTools, 45);
});

test('generateMcpConfig emits pinned A+ schemas for VS Code, Cursor, Claude Code, and OpenCode', () => {
  const vscode = generateMcpConfig('vscode');
  assert.equal(vscode.format.relativePath, '.vscode/mcp.json');
  assert.equal(vscode.totalTools, 45);
  assert.equal(vscode.config.servers['boobyte-pulse'].type, 'stdio');
  assert.equal(vscode.config.servers['boobyte-pulse'].command, 'npx');
  assert.deepEqual(vscode.config.servers['boobyte-pulse'].args, ['-y', 'boobyte-pulse@1.1.1', '--mcp']);
  assert.deepEqual(vscode.config.servers['threaddrift'].args, ['-y', 'threaddrift@1.0.1', '--mcp']);
  assert.deepEqual(vscode.config.servers['boobyte-mcp-audit'].args, ['-y', 'boobyte-mcp-audit@1.0.1', '--mcp']);

  const cursor = generateMcpConfig('cursor', ['boobyte-pulse', 'boobyte-firefly']);
  assert.equal(cursor.format.relativePath, '.cursor/mcp.json');
  assert.deepEqual(Object.keys(cursor.config.mcpServers), ['boobyte-pulse', 'boobyte-firefly']);
  assert.equal(cursor.config.mcpServers['boobyte-firefly'].command, 'python');
  assert.equal(cursor.totalTools, 16);

  const claude = generateMcpConfig('claude-code', ['threaddrift']);
  assert.equal(claude.format.relativePath, '.mcp.json');
  assert.equal(claude.config.mcpServers.threaddrift.command, 'npx');

  const opencode = generateMcpConfig('opencode', ['boobyte-joat', 'boobyte-vox']);
  assert.equal(opencode.format.relativePath, 'opencode.json');
  assert.equal(opencode.config.mcp['boobyte-joat'].type, 'local');
  assert.deepEqual(opencode.config.mcp['boobyte-joat'].command, ['Joat.Host.exe', '--mcp']);
  assert.equal(opencode.config.mcp['boobyte-vox'].enabled, true);

  for (const fmt of ['vscode', 'cursor', 'claude-code', 'opencode']) {
    const full = generateMcpConfig(fmt);
    const audit = auditWorkspaceMcpConfigObject(full.config, full.format.relativePath);
    assert.equal(audit.grade, 'A+');
    assert.equal(audit.score, 100);
    assert.equal(audit.findings.length, 0);
  }
});

test('planSafeConfigMerge accepts UTF-8 BOM JSON and preserves existing non-BooByte servers and unrelated root keys', () => {
  const existing = '\uFEFF' + JSON.stringify({
    $schema: 'https://example.org/mcp-schema.json',
    mcpServers: {
      'custom-postgres': { command: 'npx', args: ['-y', 'pg-mcp@1.0.0'] },
      'boobyte-pulse': { command: 'old', args: [] },
    },
  }, null, 2);

  const plan = planSafeConfigMerge(existing, 'cursor', ['boobyte-pulse', 'threaddrift']);
  assert.equal(plan.ok, true);
  assert.equal(plan.isNewFile, false);
  assert.deepEqual(plan.addedKeys, ['threaddrift']);
  assert.deepEqual(plan.updatedKeys, ['boobyte-pulse']);
  assert.deepEqual(plan.preservedKeys, ['custom-postgres']);
  assert.equal(plan.mergedConfig.$schema, 'https://example.org/mcp-schema.json');
  assert.deepEqual(plan.mergedConfig.mcpServers['custom-postgres'], { command: 'npx', args: ['-y', 'pg-mcp@1.0.0'] });
  assert.equal(plan.mergedConfig.mcpServers['boobyte-pulse'].command, 'npx');
});

test('planSafeConfigMerge refuses to silently overwrite invalid or commented JSON configs', () => {
  const commented = '{\n  // user comment\n  "servers": {}\n}\n';
  const plan = planSafeConfigMerge(commented, 'vscode', ['boobyte-pulse']);
  assert.equal(plan.ok, false);
  assert.equal(plan.reason, 'invalid_json');

  const arrayRoot = planSafeConfigMerge('[]', 'vscode', ['boobyte-pulse']);
  assert.equal(arrayRoot.ok, false);
  assert.equal(arrayRoot.reason, 'non_object_root');
});

test('generateClaudeCliCommands produces clean pinned claude mcp add commands', () => {
  const cmds = generateClaudeCliCommands(['boobyte-pulse', 'threaddrift', 'boobyte-mcp-audit']);
  assert.deepEqual(cmds, [
    'claude mcp add boobyte-pulse -- npx -y boobyte-pulse@1.1.1 --mcp',
    'claude mcp add threaddrift -- npx -y threaddrift@1.0.1 --mcp',
    'claude mcp add boobyte-mcp-audit -- npx -y boobyte-mcp-audit@1.0.1 --mcp',
  ]);
});
