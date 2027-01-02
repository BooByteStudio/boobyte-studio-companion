'use strict';

// Strictly pinned HTTPS external browser quick-open links and panel message allowlist
// for BooByte Studio Companion (/vram-lab, /news, /mcp, /pricing, GitHub).
// Zero network requests; read-only URI construction and validation only.

const VRAM_LAB_URL = 'https://boobyte.com/vram-lab';
const AI_TECH_WIRE_URL = 'https://boobyte.com/news';
const PULSE_POCKET_URL = 'https://boobyte.com/pulse#android-pocket';

const EXTERNAL_LINKS = Object.freeze({
  install: 'https://boobyte.com',
  mcpDocs: 'https://boobyte.com/mcp',
  news: AI_TECH_WIRE_URL,
  vramLab: VRAM_LAB_URL,
  pulsePocket: PULSE_POCKET_URL,
  pricing: 'https://boobyte.com/pricing',
  github: 'https://github.com/BooByteStudio',
});

const ALLOWED_EXTERNAL_HOSTS = new Set(['boobyte.com', 'github.com']);

const QUICK_OPEN_COMMANDS = Object.freeze([
  Object.freeze({
    command: 'boobyte.openAiTechWire',
    title: 'BooByte: Open AI Tech Wire',
    linkKey: 'news',
    url: AI_TECH_WIRE_URL,
  }),
  Object.freeze({
    command: 'boobyte.openVramLab',
    title: 'BooByte: Open Local LLM VRAM Lab',
    linkKey: 'vramLab',
    url: VRAM_LAB_URL,
  }),
  Object.freeze({
    command: 'boobyte.openPulsePocket',
    title: 'BooByte: Open Pulse Pocket for Android',
    linkKey: 'pulsePocket',
    url: PULSE_POCKET_URL,
  }),
]);

const ALLOWED_PANEL_MESSAGES = new Set([
  'refresh',
  'searchThreads',
  'wireMcp',
  'auditMcp',
  'openTechWire',
  'dictateVox',
  'beamFile',
  'flashPass',
  'flashFail',
  'toggleStatusBar',
  'toggleTaskAura',
  'copyInstaller',
  'copyPulseDemo',
  'copyThreadDriftDemo',
  'copyScoop',
  'openInstall',
  'openGithub',
  'openPricing',
  'openMcpDocs',
  'openVramLab',
  'openNews',
  'openPulsePocket',
]);

const SAFE_PRESET_TOKEN_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;

function isValidPanelMessage(msg) {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
    return false;
  }
  const type = msg.type;
  return typeof type === 'string' && type.length > 0 && type.length <= 32 && ALLOWED_PANEL_MESSAGES.has(type);
}

/**
 * Resolve a pinned external browser URL by allowlisted key and verify strict HTTPS + host pinning.
 * @param {string} key
 * @returns {string|null}
 */
function resolveExternalQuickLink(key) {
  if (typeof key !== 'string' || !Object.prototype.hasOwnProperty.call(EXTERNAL_LINKS, key)) {
    return null;
  }
  const raw = EXTERNAL_LINKS[key];
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
    return null;
  }
  if (!ALLOWED_EXTERNAL_HOSTS.has(parsed.hostname.toLowerCase())) {
    return null;
  }
  return raw;
}

/**
 * Build a strictly validated https://boobyte.com/vram-lab deep link with optional preset parameters.
 * Rejects any non-alphanumeric/slug tokens or out-of-range context sizes.
 * @param {{ gpu?: string, model?: string, ctx?: number }} [params]
 * @returns {string}
 */
function buildVramLabUrl(params = {}) {
  const opts = params && typeof params === 'object' && !Array.isArray(params) ? params : {};
  const u = new URL(VRAM_LAB_URL);

  if (opts.gpu !== undefined) {
    const gpu = String(opts.gpu).trim();
    if (!SAFE_PRESET_TOKEN_RE.test(gpu)) {
      throw new Error('Invalid VRAM Lab gpu preset identifier.');
    }
    u.searchParams.set('gpu', gpu);
  }
  if (opts.model !== undefined) {
    const model = String(opts.model).trim();
    if (!SAFE_PRESET_TOKEN_RE.test(model)) {
      throw new Error('Invalid VRAM Lab model preset identifier.');
    }
    u.searchParams.set('model', model);
  }
  if (opts.ctx !== undefined) {
    const ctx = Number(opts.ctx);
    if (!Number.isInteger(ctx) || ctx < 512 || ctx > 2097152) {
      throw new Error('Invalid VRAM Lab ctx window size.');
    }
    u.searchParams.set('ctx', String(ctx));
  }

  return u.toString();
}

module.exports = {
  VRAM_LAB_URL,
  AI_TECH_WIRE_URL,
  PULSE_POCKET_URL,
  EXTERNAL_LINKS,
  QUICK_OPEN_COMMANDS,
  ALLOWED_PANEL_MESSAGES,
  isValidPanelMessage,
  resolveExternalQuickLink,
  buildVramLabUrl,
};
