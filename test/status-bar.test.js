'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { formatStatusBarSnapshot } = require('../src/status-bar');
const {
  pollAllHosts,
  resolveTaskEndAura,
  triggerFireFlyAura,
  toggleVoxDictation,
  beamFileToPhone,
} = require('../src/host-client');

test('formatStatusBarSnapshot stays idle with zero polling copy when opt-in is disabled', () => {
  const out = formatStatusBarSnapshot(null, { enabled: false });
  assert.equal(out.text, '$(pulse) BooByte');
  assert.equal(out.onlineCount, 0);
  assert.ok(out.tooltipLines.some((l) => l.includes('127.0.0.1')));
});

test('formatStatusBarSnapshot formats all 5 online local hosts concisely', () => {
  const snap = {
    onlineCount: 5,
    totalCount: 5,
    pollDurationMs: 14,
    hosts: {
      joat: {
        id: 'joat',
        name: 'JOAT',
        port: 8490,
        online: true,
        latencyMs: 6,
        summary: '44C | 2.8/31.8 GB',
        gpu: { tempC: 44.2, vramUsedGb: 2.79, vramTotalGb: 31.84 },
      },
      vox: {
        id: 'vox',
        name: 'Vox',
        port: 8690,
        online: true,
        latencyMs: 4,
        recording: false,
        summary: 'Ready (base.en)',
      },
      firefly: {
        id: 'firefly',
        name: 'FireFly',
        port: 8765,
        online: true,
        latencyMs: 3,
        streaming: true,
        syncMode: 'smart',
        summary: 'Sync (smart)',
      },
      beam: {
        id: 'beam',
        name: 'Beam',
        port: 8590,
        online: true,
        latencyMs: 5,
        pairedCount: 3,
        summary: '3 paired',
      },
      pulse: {
        id: 'pulse',
        name: 'Pulse',
        port: 8791,
        online: true,
        latencyMs: 9,
        badgeCount: 7,
        summary: '+7 new',
      },
    },
  };

  const out = formatStatusBarSnapshot(snap, { enabled: true });
  assert.equal(out.text, '$(pulse) GPU 44C 2.8/31.8G | Vox OK | FF Sync | Beam 3 | Pulse +7');
  assert.equal(out.anyOffline, false);
  assert.equal(out.onlineCount, 5);
});

test('formatStatusBarSnapshot degrades gracefully when hosts are offline and surfaces Scoop install hint', () => {
  const allOff = {
    onlineCount: 0,
    totalCount: 5,
    pollDurationMs: 12,
    hosts: {
      joat: { id: 'joat', name: 'JOAT', port: 8490, online: false },
      vox: { id: 'vox', name: 'Vox', port: 8690, online: false },
      firefly: { id: 'firefly', name: 'FireFly', port: 8765, online: false },
      beam: { id: 'beam', name: 'Beam', port: 8590, online: false },
      pulse: { id: 'pulse', name: 'Pulse', port: 8791, online: false },
    },
  };

  const out = formatStatusBarSnapshot(allOff, { enabled: true });
  assert.equal(out.text, '$(pulse) BooByte: 0/5 Local');
  assert.equal(out.anyOffline, true);
  assert.ok(out.tooltipLines.some((l) => l.includes('Install via Scoop / boobyte.com')));
});

test('pollAllHosts queries strictly 127.0.0.1 ports and parses real host payload shapes', async () => {
  const requestedUrls = [];
  const fakeTransport = async (url) => {
    requestedUrls.push(url);
    if (url.includes(':8490/api/v1/health')) {
      return { ok: true, status: 200, latencyMs: 5, json: { ok: true, version: '2.5.0', host: 'FORGE' } };
    }
    if (url.includes(':8490/api/local/benchmark/status')) {
      return {
        ok: true,
        status: 200,
        latencyMs: 6,
        json: { liveFrame: { gpus: [{ name: 'RTX 5090', tempC: 45, vramUsedGb: 3.1, vramTotalGb: 31.8, loadPct: 2, powerW: 35 }] } },
      };
    }
    if (url.includes(':8690/api/v1/health')) {
      return { ok: true, status: 200, latencyMs: 4, json: { ok: true, version: '1.0.0', selectedModel: 'ggml-base.en.bin', modelInstalled: true, micCount: 2 } };
    }
    if (url.includes(':8690/api/local/state/recording')) {
      return { ok: true, status: 200, latencyMs: 3, json: { ok: true, recording: true } };
    }
    if (url.includes(':8765/api/status')) {
      return { ok: true, status: 200, latencyMs: 2, json: { ok: true, version: '1.2.1', sync_mode: 'off', streaming: false, state_label: 'Paused' } };
    }
    if (url.includes(':8590/api/v1/health')) {
      return { ok: false, status: 0, latencyMs: 1, offline: true, error: 'connect ECONNREFUSED 127.0.0.1:8590' };
    }
    if (url.includes(':8791/api/health')) {
      return { ok: true, status: 200, latencyMs: 3, json: { ok: true, version: '1.1.0', demoMode: false } };
    }
    if (url.includes(':8791/api/snapshot')) {
      return { ok: true, status: 200, latencyMs: 7, json: { hasNewActivity: true, totals: { views: 2226, githubStars: 12 }, deltas: { comments: 2, githubHumanInstalls: 3 } } };
    }
    return { ok: false, status: 404, offline: false, error: 'Not found' };
  };

  const snap = await pollAllHosts({}, fakeTransport);
  assert.equal(snap.onlineCount, 4);
  assert.deepEqual(snap.offlineHosts, ['beam']);
  assert.equal(snap.hosts.joat.gpu.tempC, 45);
  assert.equal(snap.hosts.vox.recording, true);
  assert.equal(snap.hosts.pulse.badgeCount, 5);
  for (const url of requestedUrls) {
    assert.ok(url.startsWith('http://127.0.0.1:') || url.startsWith('https://127.0.0.1:'), `Non-loopback URL probed: ${url}`);
  }
});

test('resolveTaskEndAura enforces opt-in gating and maps exit codes to pass/fail effects', () => {
  assert.equal(resolveTaskEndAura(0, { enabled: false }).shouldFlash, false);
  assert.equal(resolveTaskEndAura(undefined, { enabled: true }).shouldFlash, false);

  const pass = resolveTaskEndAura(0, { enabled: true, passEffect: 'emerald_success', durationSeconds: 2.0 });
  assert.equal(pass.shouldFlash, true);
  assert.equal(pass.passed, true);
  assert.equal(pass.effect, 'emerald_success');

  const fail = resolveTaskEndAura(1, { enabled: true, failEffect: 'crimson_heartbeat', durationSeconds: 2.5 });
  assert.equal(fail.shouldFlash, true);
  assert.equal(fail.passed, false);
  assert.equal(fail.effect, 'crimson_heartbeat');
});

test('beamFileToPhone hard-blocks sensitive files before making any loopback call', async () => {
  let called = false;
  const res = await beamFileToPhone('C:\\Projects\\app\\.env', 8590, async () => {
    called = true;
    return { ok: true, status: 200, json: { ok: true } };
  });
  assert.equal(res.ok, false);
  assert.equal(res.blocked, true);
  assert.equal(called, false);
});

test('toggleVoxDictation scrubs OTP codes from returned transcripts and triggerFireFlyAura posts to 127.0.0.1', async () => {
  const voxRes = await toggleVoxDictation(true, 8690, async (url) => {
    assert.equal(url, 'https://127.0.0.1:8690/api/local/mic/stop');
    return {
      ok: true,
      status: 200,
      json: { ok: true, record: { cleanText: 'Deploy notes and my 2FA code is 492817' } },
    };
  });
  assert.equal(voxRes.ok, true);
  assert.equal(voxRes.recording, false);
  assert.equal(voxRes.transcript.includes('492817'), false);
  assert.match(voxRes.transcript, /\[REDACTED_OTP\]/);

  const ffRes = await triggerFireFlyAura('emerald_success', 1.8, 8765, async (url, opts) => {
    assert.equal(url, 'http://127.0.0.1:8765/api/aura/notify');
    assert.equal(opts.body.effect, 'emerald_success');
    return { ok: true, status: 200, json: { ok: true, effect: 'emerald_success' } };
  });
  assert.equal(ffRes.ok, true);
});

test('pollAllHosts keeps JOAT version summary when GPU temp is null and vramTotalGb is missing', async () => {
  const snap = await pollAllHosts({}, async (url) => {
    if (url.includes(':8490/api/v1/health')) {
      return { ok: true, status: 200, latencyMs: 2, json: { ok: true, version: '2.5.1' } };
    }
    if (url.includes(':8490/api/local/benchmark/status')) {
      return { ok: true, status: 200, latencyMs: 3, json: { liveFrame: { gpus: [{ name: 'iGPU', tempC: null, vramUsedGb: 1.2, vramTotalGb: 0 }] } } };
    }
    return { ok: false, status: 0, latencyMs: 1, offline: true, error: 'connect ECONNREFUSED' };
  });
  assert.equal(snap.hosts.joat.online, true);
  assert.equal(snap.hosts.joat.summary, 'v2.5.1');
});

test('cold-install 0/5 hosts strips raw ECONNREFUSED errors across pollAllHosts, status bar, and action helpers', async () => {
  const refusedTransport = async (url) => ({
    ok: false,
    status: 0,
    latencyMs: 1,
    offline: true,
    error: `connect ECONNREFUSED ${url}`,
  });

  const snap = await pollAllHosts({}, refusedTransport);
  assert.equal(snap.onlineCount, 0);
  assert.equal(snap.totalCount, 5);
  assert.equal(JSON.stringify(snap).includes('ECONNREFUSED'), false);
  for (const h of Object.values(snap.hosts)) {
    assert.equal(h.online, false);
    assert.equal(h.summary, 'Offline');
    assert.equal(h.error, 'Not running');
  }

  const bar = formatStatusBarSnapshot(snap, { enabled: true });
  assert.equal(bar.text, '$(pulse) BooByte: 0/5 Local');
  assert.equal(bar.tooltipLines.join('\n').includes('ECONNREFUSED'), false);
  assert.ok(bar.tooltipLines.some((l) => l.includes('No local hosts running yet')));
  assert.ok(bar.tooltipLines.some((l) => l.includes('Install via Scoop / boobyte.com')));

  const ff = await triggerFireFlyAura('emerald_success', 1.8, 8765, refusedTransport);
  assert.equal(ff.ok, false);
  assert.equal(ff.error.includes('ECONNREFUSED'), false);
  assert.match(ff.error, /not running/i);

  const vox = await toggleVoxDictation(false, 8690, refusedTransport);
  assert.equal(vox.ok, false);
  assert.equal(vox.error.includes('ECONNREFUSED'), false);
  assert.match(vox.error, /not running/i);

  const beam = await beamFileToPhone('C:\\Projects\\boobyte\\README.md', 8590, refusedTransport);
  assert.equal(beam.ok, false);
  assert.equal(beam.error.includes('ECONNREFUSED'), false);
  assert.match(beam.error, /not running/i);
});

test('pollAllHosts and formatStatusBarSnapshot surface JOAT dual-GPU pState and p2ComputeDownclockDetected warnings', async () => {
  const snap = await pollAllHosts({}, async (url) => {
    if (url.includes(':8490/api/v1/health')) {
      return { ok: true, status: 200, latencyMs: 4, json: { ok: true, version: '2.5.0', host: 'FORGE' } };
    }
    if (url.includes(':8490/api/local/benchmark/status')) {
      return {
        ok: true,
        status: 200,
        latencyMs: 6,
        json: {
          liveFrame: {
            gpus: [
              {
                index: 0,
                name: 'RTX 5090',
                tempC: 50,
                vramUsedGb: 2.0,
                vramTotalGb: 31.8,
                loadPct: 1,
                powerW: 34,
                pState: 'P8',
                p2ComputeDownclockDetected: false,
              },
              {
                index: 1,
                name: 'RTX 5060 Ti',
                tempC: 61,
                vramUsedGb: 12.1,
                vramTotalGb: 15.9,
                loadPct: 92,
                powerW: 155,
                pState: 'P2',
                memoryClockMhz: 13501,
                memoryClockMaxMhz: 14001,
                memoryClockRatioPct: 96.4,
                throttleReasonsHex: '0x0000000000000000',
                p2ComputeDownclockDetected: true,
                p2DiagnosticHint: 'Set NVIDIA CUDA - Force P2 State to Off.',
              },
            ],
          },
        },
      };
    }
    return { ok: false, status: 0, latencyMs: 1, offline: true, error: 'connect ECONNREFUSED' };
  });

  assert.equal(snap.hosts.joat.p2ComputeDownclockDetected, true);
  assert.equal(snap.hosts.joat.p2DownclockGpus.length, 1);
  assert.equal(snap.hosts.joat.p2DownclockGpus[0].name, 'RTX 5060 Ti');
  assert.equal(snap.hosts.joat.p2DownclockGpus[0].pState, 'P2');
  assert.match(snap.hosts.joat.summary, /P2 CLAMP/);

  const bar = formatStatusBarSnapshot(snap, { enabled: true });
  assert.match(bar.text, /GPU 50C 2\.0\/31\.8G P2!/);
  assert.ok(bar.tooltipLines.some((l) => l.includes('NVIDIA P2 sleep downclock detected on RTX 5060 Ti')));
});
