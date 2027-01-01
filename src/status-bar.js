'use strict';

// Compact tabular-nums status bar formatter and tooltip builder for BooByte's 5 local hosts.
// Degrades gracefully when hosts are offline and highlights Scoop / boobyte.com install option.

function formatJoatSegment(joat) {
  if (!joat || !joat.online) return null;
  const g = joat.gpu;
  const p2Alert = Boolean(joat.p2ComputeDownclockDetected || (g && g.p2ComputeDownclockDetected));
  const pStateTag = (joat.p2DownclockGpus && joat.p2DownclockGpus[0] && joat.p2DownclockGpus[0].pState)
    || (g && g.pState)
    || 'P2';
  const suffix = p2Alert ? ` ${pStateTag}!` : '';
  if (g && (g.tempC !== null || (g.vramUsedGb !== null && g.vramTotalGb !== null && g.vramTotalGb > 0))) {
    const bits = [];
    if (g.tempC !== null) bits.push(`${Math.round(g.tempC)}C`);
    if (g.vramUsedGb !== null && g.vramTotalGb !== null && g.vramTotalGb > 0) {
      bits.push(`${g.vramUsedGb.toFixed(1)}/${g.vramTotalGb.toFixed(1)}G`);
    }
    return `GPU ${bits.join(' ')}${suffix}`;
  }
  return `JOAT OK${suffix}`;
}

function formatVoxSegment(vox) {
  if (!vox || !vox.online) return null;
  if (vox.recording) return 'Vox REC';
  return 'Vox OK';
}

function formatFireFlySegment(firefly) {
  if (!firefly || !firefly.online) return null;
  return firefly.streaming ? 'FF Sync' : 'FF Idle';
}

function formatBeamSegment(beam) {
  if (!beam || !beam.online) return null;
  const count = Number(beam.pairedCount || 0);
  return count > 0 ? `Beam ${count}` : 'Beam OK';
}

function formatPulseSegment(pulse) {
  if (!pulse || !pulse.online) return null;
  const badge = Number(pulse.badgeCount || 0);
  return badge > 0 ? `Pulse +${badge}` : 'Pulse OK';
}

/**
 * Format the VS Code status bar label and metadata from a loopback host poll snapshot.
 * @param {any} snapshot
 * @param {{ enabled?: boolean }} [options]
 */
function formatStatusBarSnapshot(snapshot, { enabled = false } = {}) {
  if (!enabled) {
    return {
      text: '$(pulse) BooByte',
      anyOffline: false,
      onlineCount: 0,
      totalCount: 5,
      segments: [],
      tooltipLines: [
        'BooByte Studio Companion (Loopback polling paused)',
        'Strict 127.0.0.1 only - zero outbound internet requests.',
        'Click to enable Live Cockpit Status Bar or open Studio Panel.',
      ],
    };
  }

  if (!snapshot || !snapshot.hosts) {
    return {
      text: '$(pulse) BooByte: Probing 127.0.0.1...',
      anyOffline: false,
      onlineCount: 0,
      totalCount: 5,
      segments: [],
      tooltipLines: [
        'BooByte Local Cockpit',
        'Probing 127.0.0.1 loopback hosts...',
      ],
    };
  }

  const { joat, vox, firefly, beam, pulse } = snapshot.hosts;
  const segments = [
    formatJoatSegment(joat),
    formatVoxSegment(vox),
    formatFireFlySegment(firefly),
    formatBeamSegment(beam),
    formatPulseSegment(pulse),
  ].filter(Boolean);

  const onlineCount = Number(snapshot.onlineCount || segments.length);
  const totalCount = Number(snapshot.totalCount || 5);
  const anyOffline = onlineCount < totalCount;

  const text = segments.length > 0
    ? `$(pulse) ${segments.join(' | ')}`
    : `$(pulse) BooByte: 0/${totalCount} Local`;

  const hostLine = (h) => {
    if (!h) return 'Unknown: Offline';
    const state = h.online
      ? `ONLINE (${h.summary || 'Ready'}, ${h.latencyMs || 0} ms)`
      : 'OFFLINE';
    return `${h.name} (127.0.0.1:${h.port}): ${state}`;
  };

  const tooltipLines = [
    `BooByte Local Cockpit (${onlineCount}/${totalCount} online on 127.0.0.1, ${snapshot.pollDurationMs || 0} ms)`,
    hostLine(joat),
    hostLine(vox),
    hostLine(firefly),
    hostLine(beam),
    hostLine(pulse),
  ];

  if (joat && joat.online && (joat.p2ComputeDownclockDetected || (joat.gpu && joat.gpu.p2ComputeDownclockDetected))) {
    const clamped = (Array.isArray(joat.p2DownclockGpus) && joat.p2DownclockGpus.length > 0)
      ? joat.p2DownclockGpus[0]
      : joat.gpu;
    const pTag = (clamped && clamped.pState) ? clamped.pState : 'P2';
    tooltipLines.push(`WARN: NVIDIA ${pTag} sleep downclock detected on ${clamped && clamped.name ? clamped.name : 'GPU'}. Open Studio Panel for fix hint.`);
  }

  if (anyOffline) {
    tooltipLines.push(
      onlineCount === 0
        ? 'No local hosts running yet. Click to open Setup (1-line installer, demos, or Install via Scoop / boobyte.com).'
        : 'Offline host? Click to open Studio Panel or Install via Scoop / boobyte.com.'
    );
  } else {
    tooltipLines.push('Click to open BooByte Studio Companion Panel.');
  }

  return {
    text,
    anyOffline,
    onlineCount,
    totalCount,
    segments,
    tooltipLines,
  };
}

module.exports = {
  formatJoatSegment,
  formatVoxSegment,
  formatFireFlySegment,
  formatBeamSegment,
  formatPulseSegment,
  formatStatusBarSnapshot,
};
