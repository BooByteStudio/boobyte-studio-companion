'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const {
  assertLoopbackUrl,
  buildLoopbackUrl,
  loopbackRequest,
  probeLoopbackWithFallback,
} = require('../src/loopback');

test('assertLoopbackUrl allows exact 127.0.0.1 http and https URLs', () => {
  const u1 = assertLoopbackUrl('http://127.0.0.1:8765/api/status');
  assert.equal(u1.hostname, '127.0.0.1');
  assert.equal(u1.port, '8765');

  const u2 = assertLoopbackUrl('https://127.0.0.1:8490/api/v1/health');
  assert.equal(u2.hostname, '127.0.0.1');
  assert.equal(u2.protocol, 'https:');
});

test('assertLoopbackUrl blocks external domains, localhost DNS, LAN IPs, metadata IPs, IPv6, and creds', () => {
  const forbidden = [
    'https://boobyte.com/api/v1/health',
    'https://api.github.com/users',
    'http://localhost:8765/api/status',
    'http://[::1]:8765/api/status',
    'http://169.254.169.254/latest/meta-data/',
    'http://192.168.1.50:8765/api/status',
    'http://0.0.0.0:8765/api/status',
    'http://user:pass@127.0.0.1:8765/api/status',
    'file:///etc/passwd',
    'ftp://127.0.0.1:21/test',
    'http://127.0.0.1:0/bad-port',
    'http://127.0.0.1:70000/bad-port',
    'http://127.0.0.1:8765/api\r\nInjected: 1',
    '',
  ];

  for (const url of forbidden) {
    assert.throws(() => assertLoopbackUrl(url), `Expected rejection for ${url}`);
  }
});

test('buildLoopbackUrl normalizes paths and validates ports', () => {
  assert.equal(buildLoopbackUrl('http', 8791, 'api/health'), 'http://127.0.0.1:8791/api/health');
  assert.equal(buildLoopbackUrl('https', 8490, '/api/v1/health'), 'https://127.0.0.1:8490/api/v1/health');
  assert.throws(() => buildLoopbackUrl('http', 0, '/'));
  assert.throws(() => buildLoopbackUrl('http', 99999, '/'));
  assert.throws(() => buildLoopbackUrl('http', true, '/'));
  assert.throws(() => buildLoopbackUrl('http', false, '/'));
});

test('loopbackRequest fetches local JSON, refuses redirects, and caps oversized bodies', async () => {
  const server = http.createServer((req, res) => {
    if (req.url === '/ok') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, service: 'test-loopback' }));
      return;
    }
    if (req.url === '/redirect') {
      res.writeHead(302, { Location: 'https://example.com/steal' });
      res.end();
      return;
    }
    if (req.url === '/huge') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('A'.repeat(4096));
      return;
    }
    if (req.url === '/huge-chunked') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.write('B'.repeat(700));
      setTimeout(() => {
        if (!res.destroyed) res.write('C'.repeat(700));
        setTimeout(() => {
          if (!res.destroyed) res.end('D'.repeat(700));
        }, 50);
      }, 15);
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;

  try {
    const okRes = await loopbackRequest(`http://127.0.0.1:${port}/ok`);
    assert.equal(okRes.ok, true);
    assert.equal(okRes.status, 200);
    assert.equal(okRes.json.service, 'test-loopback');

    const redirRes = await loopbackRequest(`http://127.0.0.1:${port}/redirect`);
    assert.equal(redirRes.ok, false);
    assert.equal(redirRes.redirectBlocked, true);
    assert.equal(redirRes.status, 302);

    const hugeRes = await loopbackRequest(`http://127.0.0.1:${port}/huge`, { maxBytes: 1024 });
    assert.equal(hugeRes.ok, false);
    assert.equal(hugeRes.status, 413);

    const chunkedRes = await loopbackRequest(`http://127.0.0.1:${port}/huge-chunked`, { maxBytes: 1024 });
    assert.equal(chunkedRes.ok, false);
    assert.equal(chunkedRes.status, 413);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('probeLoopbackWithFallback retries HTTP on TLS mismatch error and skips fallback on ECONNREFUSED', async () => {
  const calls = [];
  const res = await probeLoopbackWithFallback(8490, '/api/v1/health', {
    preferHttps: true,
    transport: async (url) => {
      calls.push(url);
      if (url.startsWith('https://')) {
        return { ok: false, status: 0, offline: true, error: 'wrong version number (SSL/TLS)' };
      }
      return { ok: true, status: 200, json: { ok: true }, latencyMs: 4, offline: false };
    },
  });

  assert.equal(res.ok, true);
  assert.equal(res.protocol, 'http');
  assert.deepEqual(calls, [
    'https://127.0.0.1:8490/api/v1/health',
    'http://127.0.0.1:8490/api/v1/health',
  ]);

  const refusedCalls = [];
  const refused = await probeLoopbackWithFallback(8490, '/api/v1/health', {
    preferHttps: true,
    transport: async (url) => {
      refusedCalls.push(url);
      return { ok: false, status: 0, offline: true, error: 'connect ECONNREFUSED 127.0.0.1:8490' };
    },
  });
  assert.equal(refused.ok, false);
  assert.equal(refusedCalls.length, 1);
});
