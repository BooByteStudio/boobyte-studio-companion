'use strict';

// Strict 127.0.0.1 loopback-only HTTP/HTTPS transport layer.
// Zero outbound internet calls, zero DNS lookups, zero redirect following.

const http = require('node:http');
const https = require('node:https');

const LOOPBACK_HOST = '127.0.0.1';
const DEFAULT_TIMEOUT_MS = 1400;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB ceiling

/**
 * Validate that a URL targets strictly http://127.0.0.1:<port> or https://127.0.0.1:<port>.
 * Rejects external domains, LAN IPs, metadata IPs, localhost DNS names, IPv6, credentials, and control chars.
 * @param {string} rawUrl
 * @returns {URL}
 */
function assertLoopbackUrl(rawUrl) {
  const input = String(rawUrl || '').trim();
  if (!input || /[\r\n\0\t]/.test(input)) {
    throw new Error('Blocked invalid loopback URL.');
  }

  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    throw new Error('Blocked malformed loopback URL.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Blocked disallowed protocol "${parsed.protocol}" (only http/https on 127.0.0.1 allowed).`);
  }

  if (parsed.username || parsed.password) {
    throw new Error('Blocked credentials embedded in loopback URL.');
  }

  if (parsed.hostname !== LOOPBACK_HOST) {
    throw new Error(`Blocked non-loopback host "${parsed.hostname}" (strictly 127.0.0.1 only).`);
  }

  const portNum = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new Error(`Blocked invalid loopback port "${parsed.port}".`);
  }

  return parsed;
}

/**
 * Safely construct a verified 127.0.0.1 loopback URL.
 * @param {'http'|'https'} protocol
 * @param {number} port
 * @param {string} reqPath
 * @returns {string}
 */
function buildLoopbackUrl(protocol, port, reqPath = '/') {
  const proto = protocol === 'https' ? 'https' : 'http';
  const portNum = typeof port === 'number' ? port : (typeof port === 'string' && /^\d+$/.test(port.trim()) ? Number(port.trim()) : NaN);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new Error(`Invalid loopback port: ${port}`);
  }
  const cleanPath = String(reqPath || '/').startsWith('/') ? String(reqPath || '/') : `/${reqPath}`;
  const full = `${proto}://${LOOPBACK_HOST}:${portNum}${cleanPath}`;
  assertLoopbackUrl(full);
  return full;
}

/**
 * Perform a strict 127.0.0.1 loopback HTTP/HTTPS request.
 * Never follows redirects and caps response size and timeout.
 * @param {string} rawUrl
 * @param {{ method?: string, headers?: Record<string,string>, body?: any, timeoutMs?: number, maxBytes?: number }} [options]
 * @returns {Promise<{ ok: boolean, status: number, text: string, json: any, latencyMs: number, offline: boolean, redirectBlocked?: boolean, error?: string }>}
 */
function loopbackRequest(rawUrl, options = {}) {
  const parsed = assertLoopbackUrl(rawUrl);
  const method = String(options.method || 'GET').toUpperCase();
  if (!['GET', 'POST', 'HEAD'].includes(method)) {
    return Promise.reject(new Error(`Disallowed loopback HTTP method: ${method}`));
  }

  const timeoutMs = Number.isFinite(options.timeoutMs)
    ? Math.max(150, Math.min(10000, Math.floor(options.timeoutMs)))
    : DEFAULT_TIMEOUT_MS;
  const maxBytes = Number.isFinite(options.maxBytes)
    ? Math.max(1024, Math.min(MAX_RESPONSE_BYTES, Math.floor(options.maxBytes)))
    : MAX_RESPONSE_BYTES;

  let bodyBuf = null;
  const headers = {
    Accept: 'application/json',
    'X-BooByte-Source': 'boobyte-studio-companion',
    ...(options.headers || {}),
  };

  if (options.body !== undefined && options.body !== null) {
    const serialized = typeof options.body === 'string' ? options.body : JSON.stringify(options.body);
    bodyBuf = Buffer.from(serialized, 'utf8');
    if (!headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    headers['Content-Length'] = String(bodyBuf.length);
  }

  const isHttps = parsed.protocol === 'https:';
  const lib = isHttps ? https : http;
  const port = parsed.port ? Number(parsed.port) : (isHttps ? 443 : 80);
  const started = Date.now();

  return new Promise((resolve) => {
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve({
        ...result,
        latencyMs: Math.max(0, Date.now() - started),
      });
    };

    const reqOpts = {
      hostname: LOOPBACK_HOST,
      host: LOOPBACK_HOST,
      port,
      path: `${parsed.pathname}${parsed.search}`,
      method,
      headers,
      timeout: timeoutMs,
      // Self-signed TLS certificates are accepted ONLY after assertLoopbackUrl verifies exact 127.0.0.1.
      ...(isHttps ? { rejectUnauthorized: false } : {}),
    };

    const req = lib.request(reqOpts, (res) => {
      const status = Number(res.statusCode || 0);
      if (status >= 300 && status < 400) {
        res.resume();
        finish({
          ok: false,
          status,
          text: '',
          json: null,
          offline: false,
          redirectBlocked: true,
          error: `Loopback redirect (${status}) blocked for SSRF protection.`,
        });
        return;
      }

      const chunks = [];
      let totalBytes = 0;
      let overflow = false;

      res.on('data', (chunk) => {
        if (overflow) return;
        totalBytes += chunk.length;
        if (totalBytes > maxBytes) {
          overflow = true;
          finish({
            ok: false,
            status: 413,
            text: '',
            json: null,
            offline: false,
            error: `Loopback response exceeded ${maxBytes} byte safety cap.`,
          });
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });

      res.on('end', () => {
        if (overflow) {
          finish({
            ok: false,
            status: 413,
            text: '',
            json: null,
            offline: false,
            error: `Loopback response exceeded ${maxBytes} byte safety cap.`,
          });
          return;
        }
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        if (text.trim()) {
          try {
            json = JSON.parse(text);
          } catch {
            json = null;
          }
        }
        finish({
          ok: status >= 200 && status < 300,
          status,
          text,
          json,
          offline: false,
          error: status >= 200 && status < 300 ? undefined : `HTTP ${status}`,
        });
      });
    });

    req.on('timeout', () => {
      req.destroy(Object.assign(new Error('Loopback request timed out'), { code: 'ETIMEDOUT' }));
    });

    req.on('error', (err) => {
      const code = String(err && err.code ? err.code : '');
      const msg = String(err && err.message ? err.message : 'Loopback connection failed');
      const offline =
        code === 'ECONNREFUSED' ||
        code === 'ECONNRESET' ||
        code === 'ETIMEDOUT' ||
        code === 'EHOSTUNREACH' ||
        /ECONNREFUSED|timed out|socket hang up/i.test(msg);
      finish({
        ok: false,
        status: 0,
        text: '',
        json: null,
        offline,
        error: msg,
      });
    });

    if (bodyBuf) {
      req.write(bodyBuf);
    }
    req.end();
  });
}

/**
 * Probe a 127.0.0.1 port trying the preferred protocol first and falling back cleanly on TLS mismatch.
 * @param {number} port
 * @param {string} reqPath
 * @param {{ preferHttps?: boolean, method?: string, body?: any, timeoutMs?: number, transport?: Function }} [options]
 */
async function probeLoopbackWithFallback(port, reqPath, options = {}) {
  const transport = typeof options.transport === 'function' ? options.transport : loopbackRequest;
  const preferHttps = Boolean(options.preferHttps);
  const firstProto = preferHttps ? 'https' : 'http';
  const secondProto = preferHttps ? 'http' : 'https';

  const primaryUrl = buildLoopbackUrl(firstProto, port, reqPath);
  const first = await transport(primaryUrl, options);
  if (first.ok || first.status > 0 || first.redirectBlocked) {
    return { ...first, protocol: firstProto, url: primaryUrl };
  }

  // Only retry opposite protocol on TLS/reset mismatch, not pure ECONNREFUSED.
  const errStr = String(first.error || '');
  const shouldFallback = !/ECONNREFUSED/i.test(errStr) && /SSL|TLS|wrong version|ECONNRESET|socket hang up|EPROTO/i.test(errStr);
  if (!shouldFallback) {
    return { ...first, protocol: firstProto, url: primaryUrl };
  }

  const fallbackUrl = buildLoopbackUrl(secondProto, port, reqPath);
  const second = await transport(fallbackUrl, options);
  return { ...second, protocol: secondProto, url: fallbackUrl };
}

module.exports = {
  LOOPBACK_HOST,
  DEFAULT_TIMEOUT_MS,
  MAX_RESPONSE_BYTES,
  assertLoopbackUrl,
  buildLoopbackUrl,
  loopbackRequest,
  probeLoopbackWithFallback,
};
