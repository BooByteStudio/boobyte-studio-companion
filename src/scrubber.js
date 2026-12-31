'use strict';

// Mandatory defense-in-depth OTP/2FA, token, verification-link, and credential scrubber (OTP_LEAK_COUNT=0),
// plus sensitive-file blocklist for BooByte Beam local file handoffs.

const path = require('node:path');

const SECRET_RULES = [
  {
    name: 'pem_private_key',
    re: /-{5}BEGIN [A-Z0-9 ]*PRIVATE KEY-{5}[\s\S]*?-{5}END [A-Z0-9 ]*PRIVATE KEY-{5}/g,
    replace: () => '[REDACTED_KEY]',
  },
  {
    name: 'stripe_key',
    re: /\b(?:sk|rk|pk)[_](?:live|test)[_][A-Za-z0-9]{16,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'stripe_webhook_secret',
    re: /\bwhsec[_][A-Za-z0-9]{16,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'resend_key',
    re: /\bre[_][A-Za-z0-9_]{16,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'openrouter_key',
    re: /\bsk[-]or[-]v1[-][A-Za-z0-9]{20,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'huggingface_token',
    re: /\bhf[_][A-Za-z0-9]{20,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'github_token',
    re: /\b(?:gh[pousr][_][A-Za-z0-9_]{16,}|github[_]pat[_][A-Za-z0-9_]{20,})\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'anthropic_or_openai_key',
    re: /\b(?:sk[-]ant[-][A-Za-z0-9\-_]{16,}|sk[-]proj[-][A-Za-z0-9\-_]{16,}|sk[-][A-Za-z0-9]{32,})\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'google_api_key',
    re: /\bAIz[a][0-9A-Za-z\-_]{28,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'aws_access_key',
    re: /\b(?:AKI[A]|ASI[A])[0-9A-Z]{16,20}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'slack_token',
    re: /\bxox[baprs][-][0-9A-Za-z-]{16,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'npm_token',
    re: /\bnpm[_][A-Za-z0-9]{20,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'meta_access_token',
    re: /\bEAA[A-Za-z0-9]{20,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'oauth_bearer_or_basic',
    re: /\b(?:ya29\.[0-9A-Za-z\-_]{20,}|(?:Bearer|Basic)\s+[A-Za-z0-9\-._~+/]{8,}=*)/gi,
    replace: () => '[REDACTED_AUTH]',
  },
  {
    name: 'bare_jwt',
    re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    replace: () => '[REDACTED_JWT]',
  },
  {
    name: 'url_userinfo',
    re: /\b((?:https?|wss?|postgres(?:ql)?|mysql|rediss?|mongodb(?:\+srv)?|amqps?|ftp|ssh):\/\/)([^\s/@"'<>]+:[^\s/@"'<>]+)(@)/gi,
    replace: (_m, scheme, _creds, at) => `${scheme}[REDACTED_CREDENTIALS]${at}`,
  },
  {
    name: 'generic_env_secret',
    re: /((?:^|[\s"'`(,;])(?:[A-Z0-9_]*?(?:API_KEY|ACCESS_TOKEN|REFRESH_TOKEN|CLIENT_SECRET|PRIVATE_KEY|SECRET_KEY|AUTH_TOKEN|SIGNING_SECRET|WEBHOOK_SECRET|GITHUB_TOKEN|NPM_TOKEN|OPENAI_KEY|RESEND_KEY))\s*[=:]\s*["']?)([^\s"'`),;]{8,})(["']?)/gi,
    replace: (_m, prefix, _val, suffix) => `${prefix}[REDACTED_SECRET]${suffix}`,
  },
  {
    name: 'generic_password',
    re: /((?:^|[\s"'`(,;])(?:[A-Z0-9_]*?(?:PASSWORD|PASSWD|DB_PASS|SECRET))\s*[=:]\s*["']?)([^\s"'`),;]{5,})(["']?)/gi,
    replace: (_m, prefix, _val, suffix) => `${prefix}[REDACTED_SECRET]${suffix}`,
  },
  {
    name: 'verify_link',
    re: /(?:https?|wss?|rediss?|amqps?):\/\/[^\s"'<>)]+(?:verify|confirm|magic[-_]?link|reset[-_]?password|auth[-_]?code|one[-_]?time|signin[-_]?token|[?&#][A-Za-z0-9_.-]*(?:token|code|sig|signature|key|secret|password|passwd|session)=[A-Za-z0-9\-._~+/=%]{6,})[^\s"'<>)]*/gi,
    replace: () => '[REDACTED_LINK]',
  },
  {
    name: 'tracking_redirect_link',
    re: /https?:\/\/(?:[^\s"'<>)/]*\.(?:sendgrid\.net|awstrack\.me|pstmrk\.it|mandrillapp\.com|list-manage\.com|sparkpostmail\.com)|(?:email\.mg|mail\.mg|click|links|trk|track|url\d*)\.[a-z0-9.-]+\.[a-z]{2,})\/[^\s"'<>)]+/gi,
    replace: () => '[REDACTED_LINK]',
  },
  {
    name: 'google_g_otp',
    re: /\bG[-\s]\d{6}\b/gi,
    replace: () => '[REDACTED_OTP]',
  },
  {
    name: 'otp_label_direct',
    re: /(\b(?:otp|2fa|mfa|pin|passcode|totp)\b\s*(?:is|code|number)?\s*[:=\-]?\s*)(?:[A-Za-z]{1,4}-)?(?:\d{2}\s+\d{2}\s+\d{2}|\d{3}[-\s]\d{3}|\d{4,8})\b/gi,
    replace: (_m, prefix) => `${prefix}[REDACTED_OTP]`,
  },
  {
    name: 'otp_code',
    re: /(\b(?:verification|security|login|sign[- ]?in|one[- ]?time|2fa|mfa|passcode|otp|auth(?:entication)?|confirm(?:ation)?)\s+(?:code|pin|number|token)\b[^\d\n]{0,28})(?:[A-Za-z]{1,4}-)?(?:\d{2}\s+\d{2}\s+\d{2}|\d{3}[-\s]\d{3}|\d{4,8})\b/gi,
    replace: (_m, prefix) => `${prefix}[REDACTED_OTP]`,
  },
  {
    name: 'short_code_phrase',
    re: /(\b(?:your|my)\s+(?:[\w-]+\s+)?code(?:\s+is)?\s*(?:[:=\-]\s*|\s+))(?:[A-Za-z]{1,4}-)?(?:\d{2}\s+\d{2}\s+\d{2}|\d{3}[-\s]\d{3}|\d{4,8})\b/gi,
    replace: (_m, prefix) => `${prefix}[REDACTED_OTP]`,
  },
];

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const DOS_DEVICE_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;

const BLOCKED_EXTENSIONS = new Set([
  '.pem',
  '.key',
  '.p12',
  '.pfx',
  '.jks',
  '.keystore',
  '.kdbx',
  '.ppk',
  '.crt',
  '.cer',
  '.der',
]);

const BLOCKED_BASENAMES = new Set([
  '.env',
  '.npmrc',
  '.pypirc',
  '.netrc',
  '.vault.key',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'id_dsa',
  'credentials.json',
  'secrets.json',
  'service-account.json',
  'wallet.dat',
]);

function createScrubStats() {
  return { total: 0, byType: {} };
}

/**
 * Scrub secrets, tokens, verification links, OTP/2FA codes, and optionally emails from text.
 * @param {string} input
 * @param {{ stats?: { total: number, byType: Record<string,number> } | null, redactEmails?: boolean }} [options]
 * @returns {string}
 */
function scrubText(input, { stats = null, redactEmails = false } = {}) {
  let out = String(input === null || input === undefined ? '' : input);
  if (!out) return '';

  for (const rule of SECRET_RULES) {
    out = out.replace(rule.re, (...args) => {
      if (stats) {
        stats.total += 1;
        stats.byType[rule.name] = (stats.byType[rule.name] || 0) + 1;
      }
      return rule.replace(...args);
    });
  }

  if (redactEmails) {
    out = out.replace(EMAIL_RE, () => {
      if (stats) {
        stats.total += 1;
        stats.byType.email = (stats.byType.email || 0) + 1;
      }
      return '[REDACTED_EMAIL]';
    });
  }

  return out;
}

/**
 * Recursively scrub all string values inside a JSON-like structure.
 * @param {any} value
 * @param {{ stats?: { total: number, byType: Record<string,number> } | null, redactEmails?: boolean }} [options]
 * @returns {any}
 */
function scrubObject(value, options = {}) {
  if (typeof value === 'string') {
    return scrubText(value, options);
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubObject(item, options));
  }
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = scrubObject(v, options);
    }
    return out;
  }
  return value;
}

/**
 * Check whether a filesystem path is unsafe or points to a sensitive secret/credential file.
 * Mirrors BooByte MCP Invariant 04 before beaming any active editor file to a phone.
 * @param {string} filePath
 * @returns {{ blocked: boolean, reason: string }}
 */
function isBlockedSensitivePath(filePath) {
  const s = String(filePath || '').trim();
  if (!s || s.includes('\0')) {
    return { blocked: true, reason: 'Empty or null-byte path is blocked.' };
  }

  // Block Win32/NT device namespaces (\??\, \\?\, \\.\) and UNC network paths (\\server\share, //server/share)
  if (/^\\+\?\?\\/.test(s) || /^\\\\[?.]\\/.test(s) || /^\\\\/.test(s) || /^\/\//.test(s)) {
    return { blocked: true, reason: 'UNC and Windows device paths are blocked.' };
  }

  // Block NTFS Alternate Data Streams (colon after drive prefix)
  const afterDrive = s.replace(/^[A-Za-z]:[\\/]/, '');
  if (afterDrive.includes(':')) {
    return { blocked: true, reason: 'NTFS alternate data streams are blocked.' };
  }

  const segments = afterDrive.split(/[\\/]+/).filter(Boolean);
  for (const seg of segments) {
    if (seg === '.' || seg === '..') {
      return { blocked: true, reason: 'Relative path traversal segments are blocked.' };
    }
    if (/[.\s]$/.test(seg) || DOS_DEVICE_RE.test(seg)) {
      return { blocked: true, reason: 'Reserved Windows device filename is blocked.' };
    }
  }

  const normalizedLower = s.replace(/\\/g, '/').toLowerCase();
  if (
    /^[a-z]:\/windows(\/|$)/.test(normalizedLower) ||
    /\/\.ssh(\/|$)/.test(normalizedLower) ||
    /\/\.aws(\/|$)/.test(normalizedLower) ||
    /\/\.gnupg(\/|$)/.test(normalizedLower)
  ) {
    return { blocked: true, reason: 'System and credential directories are blocked.' };
  }

  const base = (s.includes('\\') ? path.win32.basename(s) : path.posix.basename(s)).toLowerCase();
  const ext = path.posix.extname(base).toLowerCase();

  if (BLOCKED_BASENAMES.has(base) || base.startsWith('.env.') || base.endsWith('.env')) {
    return { blocked: true, reason: `Sensitive file "${base}" is blocked from beaming.` };
  }
  if (BLOCKED_EXTENSIONS.has(ext)) {
    return { blocked: true, reason: `Sensitive key/certificate extension "${ext}" is blocked from beaming.` };
  }
  if (/secret|credential|keystore|private[-_]?key|vault\.key/i.test(base)) {
    return { blocked: true, reason: `Sensitive filename pattern "${base}" is blocked from beaming.` };
  }

  return { blocked: false, reason: '' };
}

module.exports = {
  createScrubStats,
  scrubText,
  scrubObject,
  isBlockedSensitivePath,
};
