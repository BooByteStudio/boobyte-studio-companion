'use strict';

const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const assert = require('node:assert/strict');
const {
  VRAM_LAB_URL,
  AI_TECH_WIRE_URL,
  PULSE_POCKET_URL,
  EXTERNAL_LINKS,
  QUICK_OPEN_COMMANDS,
  ALLOWED_PANEL_MESSAGES,
  isValidPanelMessage,
  resolveExternalQuickLink,
  buildVramLabUrl,
} = require('../src/quick-links');
const { renderStudioPanelHtml } = require('../src/panel');

const ROOT = path.resolve(__dirname, '..');

test('quick-open links pin strictly to https://boobyte.com/vram-lab and https://boobyte.com/news', () => {
  assert.equal(VRAM_LAB_URL, 'https://boobyte.com/vram-lab');
  assert.equal(AI_TECH_WIRE_URL, 'https://boobyte.com/news');
  assert.equal(PULSE_POCKET_URL, 'https://boobyte.com/pulse#android-pocket');
  assert.equal(resolveExternalQuickLink('vramLab'), 'https://boobyte.com/vram-lab');
  assert.equal(resolveExternalQuickLink('news'), 'https://boobyte.com/news');
  assert.equal(resolveExternalQuickLink('pulsePocket'), 'https://boobyte.com/pulse#android-pocket');
  assert.equal(resolveExternalQuickLink('mcpDocs'), 'https://boobyte.com/mcp');
  assert.equal(resolveExternalQuickLink('pricing'), 'https://boobyte.com/pricing');
  assert.equal(resolveExternalQuickLink('github'), 'https://github.com/BooByteStudio');

  // Reject unknown, prototype, or non-string keys
  for (const bad of ['', 'unknown', '__proto__', 'constructor', 'toString', null, undefined, 123]) {
    assert.equal(resolveExternalQuickLink(bad), null);
  }
});

test('buildVramLabUrl encodes safe GPU/model/context presets and rejects XSS or out-of-range inputs', () => {
  assert.equal(buildVramLabUrl(), 'https://boobyte.com/vram-lab');
  assert.equal(
    buildVramLabUrl({ gpu: 'rtx5090', model: 'qwen4-35b-a3b', ctx: 32768 }),
    'https://boobyte.com/vram-lab?gpu=rtx5090&model=qwen4-35b-a3b&ctx=32768'
  );

  assert.throws(() => buildVramLabUrl({ gpu: '<script>alert(1)</script>' }), /Invalid VRAM Lab gpu/);
  assert.throws(() => buildVramLabUrl({ model: '../evil' }), /Invalid VRAM Lab model/);
  assert.throws(() => buildVramLabUrl({ ctx: -1 }), /Invalid VRAM Lab ctx/);
  assert.throws(() => buildVramLabUrl({ ctx: 999999999 }), /Invalid VRAM Lab ctx/);
  assert.throws(() => buildVramLabUrl({ ctx: '32768;drop' }), /Invalid VRAM Lab ctx/);
});

test('Command Palette and Studio Panel wire BooByte: Open AI Tech Wire and BooByte: Open Local LLM VRAM Lab', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const cmdMap = new Map((pkg.contributes?.commands || []).map((c) => [c.command, c.title]));

  for (const spec of QUICK_OPEN_COMMANDS) {
    assert.equal(cmdMap.get(spec.command), spec.title);
    assert.equal(EXTERNAL_LINKS[spec.linkKey], spec.url);
  }

  const extSource = fs.readFileSync(path.join(ROOT, 'src', 'extension.js'), 'utf8');
  assert.ok(extSource.includes("registerCommand('boobyte.openAiTechWire'"));
  assert.ok(extSource.includes("registerCommand('boobyte.openVramLab'"));
  assert.ok(extSource.includes("registerCommand('boobyte.openPulsePocket'"));

  assert.equal(ALLOWED_PANEL_MESSAGES.has('openVramLab'), true);
  assert.equal(ALLOWED_PANEL_MESSAGES.has('openNews'), true);
  assert.equal(ALLOWED_PANEL_MESSAGES.has('openPulsePocket'), true);
  assert.equal(isValidPanelMessage({ type: 'openVramLab' }), true);
  assert.equal(isValidPanelMessage({ type: 'openNews' }), true);
  assert.equal(isValidPanelMessage({ type: 'openPulsePocket' }), true);
  assert.equal(isValidPanelMessage({ type: 'javascript:alert(1)' }), false);
  assert.equal(isValidPanelMessage(null), false);
  assert.equal(isValidPanelMessage([]), false);

  const html = renderStudioPanelHtml(
    {
      snapshot: null,
      liveStatusBarEnabled: false,
      flashOnTaskEnd: false,
      activeFileName: '',
      voxRecording: false,
    },
    { nonce: 'quickLinksNonce1' }
  );
  assert.ok(html.includes('data-action="openPulsePocket"'));
  assert.ok(html.includes('Pulse Pocket Android (boobyte.com/pulse#android-pocket)'));
  assert.ok(html.includes('data-action="openVramLab"'));
  assert.ok(html.includes('Local LLM VRAM Lab (boobyte.com/vram-lab)'));
  assert.ok(html.includes('data-action="openNews"'));
  assert.ok(html.includes('AI Tech Wire (boobyte.com/news)'));
});
