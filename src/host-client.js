'use strict';

// Loopback-only client for local BooByte desktop hosts on 127.0.0.1.
// Zero outbound internet requests, strict 127.0.0.1 SSRF guard, sensitive-file blocklist, and OTP scrubbing.

const path = require('node:path');
const { probeLoopbackWithFallback } = require('./loopback');
const { isBlockedSensitivePath, scrubText } = require('./scrubber');

const DEFAULT_PORTS = Object.freeze({
  joat: 8490,
  vox: 8690,
  firefly: 8765,
  beam: 8590,
  pulse: 8791,
});

const VALID_FIREFLY_EFFECTS = new Set([
  'emerald_success',
  'amber_alert',
  'crimson_heartbeat',
  'cyan_sonar',
  'gold_victory',
]);

function normalizePorts(rawPorts = {}) {
  const out = { ...DEFAULT_PORTS };
  for (const key of Object.keys(DEFAULT_PORTS)) {
    const raw = rawPorts[key];
    const val = typeof raw === 'number' ? raw : (typeof raw === 'string' && /^\d+$/.test(raw.trim()) ? Number(raw.trim()) : NaN);
    if (Number.isInteger(val) && val >= 1 && val <= 65535) {
      out[key] = val;
    }
  }
  return out;
}

function toFiniteNumber(val) {
  if (typeof val === 'boolean' || val === null || val === undefined || val === '') return null;
  const n = Number(val);
  return Number.isFinite(n) ? n : null;
}

const RAW_SOCKET_ERR_RE = /ECONNREFUSED|ECONNRESET|ETIMEDOUT|EHOSTUNREACH|EPROTO|ERR_[A-Z_]+|socket hang up|timed out/i;

function formatHostOfflineError(res) {
  if (!res || res.offline) return 'Not running';
  const status = Number(res.status || 0);
  if (status >= 400) return `HTTP ${status}`;
  const raw = String(res.error || '').trim();
  if (!raw || RAW_SOCKET_ERR_RE.test(raw)) return 'Not running';
  return 'Offline';
}

function sanitizeActionError(res, fallback) {
  const raw = String((res && res.json && res.json.error) || (res && res.error) || '').trim();
  if (!raw || RAW_SOCKET_ERR_RE.test(raw)) return fallback;
  return raw.slice(0, 180);
}

async function pollJoat(port, transport) {
  const health = await probeLoopbackWithFallback(port, '/api/v1/health', {
    preferHttps: true,
    timeoutMs: 1200,
    transport,
  });
  if (!health.ok || !health.json) {
    return {
      id: 'joat',
      name: 'JOAT',
      port,
      online: false,
      latencyMs: health.latencyMs || 0,
      summary: 'Offline',
      gpu: null,
      version: null,
      error: formatHostOfflineError(health),
    };
  }

  const preferHttps = health.protocol === 'https';
  const bench = await probeLoopbackWithFallback(port, '/api/local/benchmark/status?limit=1', {
    preferHttps,
    timeoutMs: 1200,
    transport,
  });

  const gpus = bench.ok && bench.json && bench.json.liveFrame && Array.isArray(bench.json.liveFrame.gpus)
    ? bench.json.liveFrame.gpus
    : [];
  const p2DownclockGpus = gpus
    .filter((g) => g && g.p2ComputeDownclockDetected === true)
    .map((g, idx) => ({
      index: toFiniteNumber(g.index) !== null ? Number(g.index) : idx,
      name: String(g.name || `GPU ${idx}`),
      pState: g.pState ? String(g.pState).trim().toUpperCase() : 'P2',
      memoryClockMhz: toFiniteNumber(g.memoryClockMhz),
      memoryClockMaxMhz: toFiniteNumber(g.memoryClockMaxMhz),
      memoryClockRatioPct: toFiniteNumber(g.memoryClockRatioPct),
      throttleReasonsHex: g.throttleReasonsHex ? String(g.throttleReasonsHex) : null,
      p2DiagnosticHint: g.p2DiagnosticHint ? String(g.p2DiagnosticHint) : null,
    }));

  const primaryGpu = gpus[0] || null;
  const gpu = primaryGpu
    ? {
        name: String(primaryGpu.name || 'GPU'),
        tempC: toFiniteNumber(primaryGpu.tempC),
        vramUsedGb: toFiniteNumber(primaryGpu.vramUsedGb),
        vramTotalGb: toFiniteNumber(primaryGpu.vramTotalGb),
        vramPct: toFiniteNumber(primaryGpu.vramPct),
        loadPct: toFiniteNumber(primaryGpu.loadPct),
        powerW: toFiniteNumber(primaryGpu.powerW),
        pState: primaryGpu.pState ? String(primaryGpu.pState).trim().toUpperCase() : null,
        memoryClockMhz: toFiniteNumber(primaryGpu.memoryClockMhz),
        memoryClockMaxMhz: toFiniteNumber(primaryGpu.memoryClockMaxMhz),
        memoryClockRatioPct: toFiniteNumber(primaryGpu.memoryClockRatioPct),
        throttleReasonsHex: primaryGpu.throttleReasonsHex ? String(primaryGpu.throttleReasonsHex) : null,
        p2ComputeDownclockDetected: Boolean(primaryGpu.p2ComputeDownclockDetected),
        p2DiagnosticHint: primaryGpu.p2DiagnosticHint ? String(primaryGpu.p2DiagnosticHint) : null,
      }
    : null;

  const p2ComputeDownclockDetected = p2DownclockGpus.length > 0;

  let summary = `v${health.json.version || '?'}`;
  if (gpu && (gpu.tempC !== null || gpu.vramUsedGb !== null)) {
    const parts = [];
    if (gpu.tempC !== null) parts.push(`${Math.round(gpu.tempC)}C`);
    if (gpu.vramUsedGb !== null && gpu.vramTotalGb !== null && gpu.vramTotalGb > 0) {
      parts.push(`${gpu.vramUsedGb.toFixed(1)}/${gpu.vramTotalGb.toFixed(1)} GB`);
    }
    if (parts.length > 0) {
      summary = parts.join(' | ');
    }
  }
  if (p2ComputeDownclockDetected) {
    const clampedTag = p2DownclockGpus[0].pState || 'P2';
    summary = `${summary} | ${clampedTag} CLAMP`;
  }

  return {
    id: 'joat',
    name: 'JOAT',
    port,
    online: true,
    protocol: health.protocol,
    latencyMs: Math.max(health.latencyMs || 0, bench.latencyMs || 0),
    version: String(health.json.version || ''),
    host: String(health.json.host || ''),
    gpu,
    p2ComputeDownclockDetected,
    p2DownclockGpus,
    summary,
  };
}

async function pollVox(port, transport) {
  const health = await probeLoopbackWithFallback(port, '/api/v1/health', {
    preferHttps: true,
    timeoutMs: 1200,
    transport,
  });
  if (!health.ok || !health.json) {
    return {
      id: 'vox',
      name: 'Vox',
      port,
      online: false,
      latencyMs: health.latencyMs || 0,
      recording: false,
      state: 'offline',
      summary: 'Offline',
      version: null,
      error: formatHostOfflineError(health),
    };
  }

  const preferHttps = health.protocol === 'https';
  const rec = await probeLoopbackWithFallback(port, '/api/local/state/recording', {
    preferHttps,
    timeoutMs: 1000,
    transport,
  });

  const recording = Boolean(rec.ok && rec.json && (rec.json.recording || rec.json.dictating));
  const state = recording ? 'recording' : (health.json.modelInstalled === false ? 'no-model' : 'ready');
  const modelName = String(health.json.selectedModel || '').replace(/^ggml-|\.bin$/g, '');
  const summary = recording
    ? 'Recording'
    : (modelName ? `Ready (${modelName})` : 'Ready');

  return {
    id: 'vox',
    name: 'Vox',
    port,
    online: true,
    protocol: health.protocol,
    latencyMs: health.latencyMs || 0,
    version: String(health.json.version || ''),
    recording,
    state,
    model: String(health.json.selectedModel || ''),
    modelInstalled: Boolean(health.json.modelInstalled),
    micCount: Number(health.json.micCount || 0),
    summary,
  };
}

async function pollFireFly(port, transport) {
  const res = await probeLoopbackWithFallback(port, '/api/status', {
    preferHttps: false,
    timeoutMs: 1200,
    transport,
  });
  if (!res.ok || !res.json) {
    return {
      id: 'firefly',
      name: 'FireFly',
      port,
      online: false,
      latencyMs: res.latencyMs || 0,
      streaming: false,
      syncMode: 'offline',
      summary: 'Offline',
      version: null,
      error: formatHostOfflineError(res),
    };
  }

  const streaming = Boolean(res.json.streaming);
  const syncMode = String(res.json.sync_mode || 'off');
  const stateLabel = String(res.json.state_label || (streaming ? 'Syncing' : syncMode));

  return {
    id: 'firefly',
    name: 'FireFly',
    port,
    online: true,
    protocol: res.protocol,
    latencyMs: res.latencyMs || 0,
    version: String(res.json.version || ''),
    streaming,
    syncMode,
    stateLabel,
    summary: streaming ? `Sync (${syncMode})` : (syncMode === 'off' ? 'Idle' : syncMode),
  };
}

async function pollBeam(port, transport) {
  const res = await probeLoopbackWithFallback(port, '/api/v1/health', {
    preferHttps: true,
    timeoutMs: 1200,
    transport,
  });
  if (!res.ok || !res.json) {
    return {
      id: 'beam',
      name: 'Beam',
      port,
      online: false,
      latencyMs: res.latencyMs || 0,
      pairedCount: 0,
      summary: 'Offline',
      version: null,
      error: formatHostOfflineError(res),
    };
  }

  const pairedCount = Number(res.json.pairedCount || 0);
  return {
    id: 'beam',
    name: 'Beam',
    port,
    online: true,
    protocol: res.protocol,
    latencyMs: res.latencyMs || 0,
    version: String(res.json.version || ''),
    pairedCount,
    summary: pairedCount > 0 ? `${pairedCount} paired` : 'Ready',
  };
}

async function pollPulse(port, transport) {
  const health = await probeLoopbackWithFallback(port, '/api/health', {
    preferHttps: false,
    timeoutMs: 1200,
    transport,
  });
  if (!health.ok || !health.json) {
    return {
      id: 'pulse',
      name: 'Pulse',
      port,
      online: false,
      latencyMs: health.latencyMs || 0,
      badgeCount: 0,
      hasNewActivity: false,
      summary: 'Offline',
      version: null,
      error: formatHostOfflineError(health),
    };
  }

  const snap = await probeLoopbackWithFallback(port, '/api/snapshot', {
    preferHttps: health.protocol === 'https',
    timeoutMs: 1500,
    transport,
  });

  let badgeCount = 0;
  let hasNewActivity = false;
  let githubStars = 0;
  let views = 0;

  if (snap.ok && snap.json) {
    hasNewActivity = Boolean(snap.json.hasNewActivity);
    const deltas = snap.json.deltas || {};
    const totals = snap.json.totals || {};
    githubStars = Number(totals.githubStars || 0);
    views = Number(totals.views || 0);

    const positiveDeltaCount =
      Math.max(0, Number(deltas.comments || 0)) +
      Math.max(0, Number(deltas.githubHumanInstalls || 0)) +
      Math.max(0, Number(deltas.githubStars || 0)) +
      Math.max(0, Number(deltas.revenueOrders || 0));

    badgeCount = positiveDeltaCount;
    if (badgeCount === 0 && hasNewActivity) {
      badgeCount = Math.max(1, Number(deltas.views || 0) > 0 ? 1 : 0);
    }
  }

  return {
    id: 'pulse',
    name: 'Pulse',
    port,
    online: true,
    protocol: health.protocol,
    latencyMs: Math.max(health.latencyMs || 0, snap.latencyMs || 0),
    version: String(health.json.version || ''),
    demoMode: Boolean(health.json.demoMode),
    badgeCount,
    hasNewActivity,
    githubStars,
    views,
    summary: badgeCount > 0 ? `+${badgeCount} new` : 'Quiet',
  };
}

/**
 * Poll all 5 local BooByte hosts strictly over 127.0.0.1 in parallel.
 * @param {Partial<typeof DEFAULT_PORTS>} [rawPorts]
 * @param {Function} [transport]
 */
async function pollAllHosts(rawPorts = {}, transport) {
  const ports = normalizePorts(rawPorts);
  const started = Date.now();
  const [joat, vox, firefly, beam, pulse] = await Promise.all([
    pollJoat(ports.joat, transport),
    pollVox(ports.vox, transport),
    pollFireFly(ports.firefly, transport),
    pollBeam(ports.beam, transport),
    pollPulse(ports.pulse, transport),
  ]);

  const hosts = { joat, vox, firefly, beam, pulse };
  const list = [joat, vox, firefly, beam, pulse];
  const onlineHosts = list.filter((h) => h.online).map((h) => h.id);
  const offlineHosts = list.filter((h) => !h.online).map((h) => h.id);

  return {
    checkedAt: new Date().toISOString(),
    pollDurationMs: Math.max(0, Date.now() - started),
    onlineCount: onlineHosts.length,
    totalCount: list.length,
    onlineHosts,
    offlineHosts,
    hosts,
  };
}

/**
 * Flash a build pass/fail room aura on local BooByte FireFly (127.0.0.1).
 * @param {string} effect
 * @param {number} durationSeconds
 * @param {number} [port]
 * @param {Function} [transport]
 */
async function triggerFireFlyAura(effect = 'emerald_success', durationSeconds = 1.8, port = DEFAULT_PORTS.firefly, transport) {
  const cleanEffect = VALID_FIREFLY_EFFECTS.has(effect) ? effect : 'emerald_success';
  const rawDur = toFiniteNumber(durationSeconds);
  const cleanDuration = rawDur !== null ? Math.max(0.5, Math.min(6.0, rawDur)) : 1.8;

  const res = await probeLoopbackWithFallback(port, '/api/aura/notify', {
    preferHttps: false,
    method: 'POST',
    body: {
      effect: cleanEffect,
      duration_s: cleanDuration,
    },
    timeoutMs: 1800,
    transport,
  });

  if (!res.ok) {
    return {
      ok: false,
      offline: Boolean(res.offline),
      effect: cleanEffect,
      durationSeconds: cleanDuration,
      error: res.offline
        ? `BooByte FireFly (127.0.0.1:${port}) is not running.`
        : sanitizeActionError(res, `FireFly returned HTTP ${res.status}`),
    };
  }

  return {
    ok: true,
    ignored: Boolean(res.json && res.json.ignored),
    effect: cleanEffect,
    durationSeconds: cleanDuration,
    response: res.json,
  };
}

/**
 * Resolve which FireFly aura should fire when a VS Code task ends (strictly opt-in).
 * @param {number | undefined} exitCode
 * @param {{ enabled?: boolean, passEffect?: string, failEffect?: string, durationSeconds?: number }} config
 */
function resolveTaskEndAura(exitCode, config = {}) {
  if (!config.enabled) {
    return { shouldFlash: false, reason: 'disabled' };
  }
  if (typeof exitCode !== 'number') {
    return { shouldFlash: false, reason: 'unknown_exit_code' };
  }
  const passed = exitCode === 0;
  const effect = passed
    ? (VALID_FIREFLY_EFFECTS.has(config.passEffect) ? config.passEffect : 'emerald_success')
    : (VALID_FIREFLY_EFFECTS.has(config.failEffect) ? config.failEffect : 'crimson_heartbeat');
  const rawDur = toFiniteNumber(config.durationSeconds);
  const durationSeconds = rawDur !== null ? Math.max(0.5, Math.min(6.0, rawDur)) : 1.8;

  return {
    shouldFlash: true,
    passed,
    exitCode,
    effect,
    durationSeconds,
  };
}

/**
 * Start or stop local BooByte Vox microphone dictation on 127.0.0.1.
 * Any returned transcript text is passed through scrubText() before returning to the editor.
 * @param {boolean} currentlyRecording
 * @param {number} [port]
 * @param {Function} [transport]
 */
async function toggleVoxDictation(currentlyRecording, port = DEFAULT_PORTS.vox, transport) {
  const endpoint = currentlyRecording ? '/api/local/mic/stop' : '/api/local/mic/start';
  const res = await probeLoopbackWithFallback(port, endpoint, {
    preferHttps: true,
    method: 'POST',
    body: {},
    timeoutMs: currentlyRecording ? 8000 : 2500,
    transport,
  });

  if (!res.ok) {
    return {
      ok: false,
      offline: Boolean(res.offline),
      recording: Boolean(currentlyRecording),
      transcript: '',
      error: res.offline
        ? `BooByte Vox (127.0.0.1:${port}) is not running.`
        : sanitizeActionError(res, `Vox returned HTTP ${res.status}`),
    };
  }

  const rawTranscript = res.json && res.json.record
    ? String(res.json.record.cleanText || res.json.record.text || res.json.record.rawText || '')
    : '';
  const safeTranscript = scrubText(rawTranscript);

  return {
    ok: true,
    recording: !currentlyRecording,
    transcript: safeTranscript,
    response: res.json,
  };
}

/**
 * Beam an active saved file to a paired phone via local BooByte Beam (127.0.0.1).
 * Hard-blocks sensitive credential/key/env files BEFORE making any request.
 * @param {string} filePath
 * @param {number} [port]
 * @param {Function} [transport]
 */
async function beamFileToPhone(filePath, port = DEFAULT_PORTS.beam, transport) {
  const check = isBlockedSensitivePath(filePath);
  if (check.blocked) {
    return {
      ok: false,
      blocked: true,
      error: `Blocked by BooByte sensitive-file guard: ${check.reason}`,
    };
  }

  const fileName = path.basename(filePath);
  const res = await probeLoopbackWithFallback(port, '/api/local/ecosystem/beam-file', {
    preferHttps: true,
    method: 'POST',
    body: {
      filePath,
      path: filePath,
      fileName,
      label: `IDE Beam: ${fileName}`.slice(0, 100),
      sourceApp: 'boobyte-studio-companion',
      source: 'boobyte-studio-companion',
    },
    timeoutMs: 4500,
    transport,
  });

  if (!res.ok) {
    return {
      ok: false,
      offline: Boolean(res.offline),
      error: res.offline
        ? `BooByte Beam (127.0.0.1:${port}) is not running.`
        : sanitizeActionError(res, `Beam returned HTTP ${res.status}`),
    };
  }

  return {
    ok: true,
    fileName,
    filePath,
    response: res.json,
  };
}

module.exports = {
  DEFAULT_PORTS,
  VALID_FIREFLY_EFFECTS,
  normalizePorts,
  pollAllHosts,
  triggerFireFlyAura,
  resolveTaskEndAura,
  toggleVoxDictation,
  beamFileToPhone,
};
