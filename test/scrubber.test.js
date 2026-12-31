'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  createScrubStats,
  scrubText,
  scrubObject,
  isBlockedSensitivePath,
} = require('../src/scrubber');

// Dynamically construct synthetic test strings so zero raw secret literals exist in source or tests.
function synth(...parts) {
  return parts.join('');
}

test('scrubText redacts API keys, tokens, JWTs, credentials, magic links, and OTP codes (OTP_LEAK_COUNT=0)', () => {
  const stripeTok = synth('sk', '_', 'live', '_', '99887766554433221100aabb');
  const ghTok = synth('ghp', '_', 'AbCdEfGhIjKlMnOpQrStUvWxYz');
  const patTok = synth('github', '_', 'pat', '_', '11ABCDEF0123456789abcdef012345');
  const googTok = synth('AIz', 'aSyAbCdEfGhIjKlMnOpQrStUvWxYz0123456');
  const metaTok = synth('EA', 'AB1234567890abcdefghijklmnop12345');
  const awsTok = synth('AKI', 'A1234567890ABCDEF');
  const jwtTok = synth('eyJhbGciOiJIUzI1NiJ9', '.', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', '.', 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c');
  const pemBlock = synth('-----', 'BEGIN ', 'RSA PRIVATE KEY', '-----\nMIIEowIBAAKCAQEAtest\n-----', 'END ', 'RSA PRIVATE KEY', '-----');

  const sample = [
    `Stripe: ${stripeTok}`,
    `GH: ${ghTok} and ${patTok}`,
    `Google: ${googTok} Meta: ${metaTok} AWS: ${awsTok}`,
    `Auth: Bearer superSecretBearerTokenValue999`,
    `JWT: ${jwtTok}`,
    `DB: postgres://admin:superpass123@127.0.0.1:5432/app`,
    `Magic: https://app.example.com/auth/verify?token=abc123def456789`,
    `Tracking1: https://u12345.ct.sendgrid.net/ls/click?upn=OpaqueRedirectToken999`,
    `Tracking2: https://r.awstrack.me/L0/https:%2F%2Fauth.example.test/OpaqueAwsToken888`,
    `Tracking3: https://email.mg.vendor.io/c/eJxOpaqueMailgun777`,
    `Google OTP upper: G-482910 and lower: g-123938`,
    `Your verification code is 739204`,
    `Your login code is 123 456`,
    `Your security code is 12 34 56`,
    `2FA passcode: OTP-9381`,
    `OTP: 123-456`,
    pemBlock,
  ].join('\n');

  const stats = createScrubStats();
  const clean = scrubText(sample, { stats });

  assert.equal(clean.includes(stripeTok), false);
  assert.equal(clean.includes(ghTok), false);
  assert.equal(clean.includes(patTok), false);
  assert.equal(clean.includes(googTok), false);
  assert.equal(clean.includes(metaTok), false);
  assert.equal(clean.includes(awsTok), false);
  assert.equal(clean.includes(jwtTok), false);
  assert.equal(clean.includes('superpass123'), false);
  assert.equal(clean.includes('abc123def456789'), false);
  assert.equal(clean.includes('OpaqueRedirectToken999'), false);
  assert.equal(clean.includes('OpaqueAwsToken888'), false);
  assert.equal(clean.includes('eJxOpaqueMailgun777'), false);
  assert.equal(clean.includes('482910'), false);
  assert.equal(clean.includes('123938'), false);
  assert.equal(clean.includes('739204'), false);
  assert.equal(clean.includes('123 456'), false);
  assert.equal(clean.includes('12 34 56'), false);
  assert.equal(clean.includes('OTP-9381'), false);
  assert.equal(clean.includes('123-456'), false);
  assert.equal(clean.includes('MIIEowIBAAKCAQEAtest'), false);
  assert.ok(stats.total >= 16);
});

test('scrubObject recursively scrubs nested chapter hits and turns', () => {
  const secretVal = synth('sk', '_', 'test', '_', 'abcdef1234567890abcdef');
  const payload = {
    hits: [
      {
        chapterTitle: 'Stripe setup',
        snippet: `Key ${secretVal} and login code 908172`,
      },
    ],
  };

  const scrubbed = scrubObject(payload);
  assert.equal(scrubbed.hits[0].snippet.includes(secretVal), false);
  assert.equal(scrubbed.hits[0].snippet.includes('908172'), false);
  assert.match(scrubbed.hits[0].snippet, /\[REDACTED_SECRET\]/);
  assert.match(scrubbed.hits[0].snippet, /\[REDACTED_OTP\]/);
});

test('isBlockedSensitivePath hard-blocks env, keys, certs, vaults, UNC, and Windows system paths while allowing normal code', () => {
  const blocked = [
    'C:\\Projects\\app\\.env',
    'C:\\Projects\\app\\.env.production',
    'C:\\Users\\dev\\.ssh\\id_rsa',
    'C:\\Keys\\signing.pem',
    'C:\\Keys\\release.jks',
    'C:\\Users\\dev\\AppData\\Local\\BooBytePulse\\.vault.key',
    'C:\\Projects\\credentials.json',
    'C:\\Windows\\System32\\drivers\\etc\\hosts',
    '\\\\fileserver\\share\\notes.txt',
    '\\\\.\\PhysicalDrive0',
    'C:\\Projects\\notes.txt:hiddenstream',
    'C:\\Projects\\..\\secrets.txt',
    'C:\\Projects\\CON.txt',
    '',
  ];

  for (const p of blocked) {
    assert.equal(isBlockedSensitivePath(p).blocked, true, `Expected blocked path: ${p}`);
  }

  const allowed = [
    'C:\\Projects\\boobyte\\README.md',
    'C:\\Projects\\boobyte\\src\\extension.js',
    'D:\\Shots\\demo-clip.mp4',
  ];

  for (const p of allowed) {
    assert.equal(isBlockedSensitivePath(p).blocked, false, `Expected allowed path: ${p}`);
  }
});
