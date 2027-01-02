'use strict';

// BooByte Gritty AI Tech Wire (2x Daily, 06:00 & 18:00 CST) client, strict HTTPS URL validator,
// dash/secret sanitizer, 15-minute memory cache, and Rule #9 Pure #000000 OLED Webview renderer.
// Never polls in the background: fetches https://boobyte.com/api/v1/news?limit=30 strictly on user command.

const crypto = require('node:crypto');
const https = require('node:https');
const { scrubText } = require('./scrubber');

const TECH_WIRE_API_URL = 'https://boobyte.com/api/v1/news?limit=30';
const TECH_WIRE_ALLOWED_HOST = 'boobyte.com';
const TECH_WIRE_ALLOWED_PATH = '/api/v1/news';
const TECH_WIRE_NEWS_HOME_URL = 'https://boobyte.com/news';
const TECH_WIRE_USER_AGENT = 'BooByte-Studio-Companion/1.0.0';
const TECH_WIRE_TIMEOUT_MS = 8000;
const TECH_WIRE_CACHE_TTL_MS = 15 * 60 * 1000; // 15 minutes
const TECH_WIRE_MAX_BYTES = 2 * 1024 * 1024; // 2 MiB ceiling
const TECH_WIRE_CURL_COMMAND = 'curl -fsSL "https://boobyte.com/api/v1/news?limit=30"';

const TECH_WIRE_CATEGORIES = Object.freeze([
  Object.freeze({ id: 'all', label: 'ALL', key: '1' }),
  Object.freeze({ id: 'benchmarks', label: 'BENCHMARKS', key: '2' }),
  Object.freeze({ id: 'coding-agents', label: 'CODING AGENTS', key: '3' }),
  Object.freeze({ id: 'local-ai', label: 'LOCAL AI', key: '4' }),
  Object.freeze({ id: 'models', label: 'MODELS', key: '5' }),
  Object.freeze({ id: 'hardware', label: 'HARDWARE', key: '6' }),
]);

const CATEGORY_LABELS = Object.freeze({
  all: 'ALL',
  benchmarks: 'BENCHMARKS',
  'coding-agents': 'CODING AGENTS',
  'local-ai': 'LOCAL AI',
  models: 'MODELS',
  hardware: 'HARDWARE',
  devtools: 'DEVTOOLS',
});

const ALLOWED_TECH_WIRE_MESSAGES = new Set([
  'refresh',
  'openDiscuss',
  'openSource',
  'copyItemJson',
  'copyFeedJson',
  'copyCurl',
  'openNewsHome',
  'openQuickPick',
]);

const SAFE_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,120}$/i;
const PUBLIC_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const IPV4_LITERAL_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

function createNonce() {
  return crypto.randomBytes(16).toString('base64');
}

function escapeHtml(raw) {
  return String(raw === null || raw === undefined ? '' : raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Strip all em dashes (U+2014), en dashes (U+2013), and ASCII control characters.
 * @param {string} raw
 * @returns {string}
 */
function sanitizeDashes(raw) {
  if (raw === null || raw === undefined) return '';
  return String(raw)
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, ' ')
    .replace(/\s+[\u2014\u2013]+\s+/g, ' - ')
    .replace(/[\u2014\u2013]+/g, '-');
}

/**
 * Scrub accidental secrets/OTPs, strip em/en dashes, collapse whitespace, and bound length.
 * @param {any} raw
 * @param {number} [maxLen]
 * @returns {string}
 */
function cleanFeedText(raw, maxLen = 600) {
  if (raw === null || raw === undefined) return '';
  const scrubbed = scrubText(String(raw));
  const dashFree = sanitizeDashes(scrubbed).replace(/\s+/g, ' ').trim();
  if (dashFree.length <= maxLen) return dashFree;
  return `${dashFree.slice(0, Math.max(1, maxLen - 3)).trimEnd()}...`;
}

function toNonNegativeInt(val, fallback = 0) {
  if (Array.isArray(val)) return val.length;
  const num = Number(val);
  if (!Number.isFinite(num) || num < 0) return fallback;
  return Math.floor(num);
}

/**
 * Assert that the Tech Wire API fetch URL targets strictly https://boobyte.com/api/v1/news.
 * @param {string} rawUrl
 * @returns {URL}
 */
function assertTechWireApiUrl(rawUrl) {
  const input = String(rawUrl || '').trim();
  if (!input || /[\u0000-\u001F\u007F<>"'`\s]/.test(input)) {
    throw new Error('Blocked invalid Tech Wire API URL.');
  }

  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    throw new Error('Blocked malformed Tech Wire API URL.');
  }

  if (parsed.protocol !== 'https:') {
    throw new Error(`Blocked non-HTTPS Tech Wire protocol "${parsed.protocol}".`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Blocked credentials in Tech Wire API URL.');
  }
  if (parsed.hostname.toLowerCase() !== TECH_WIRE_ALLOWED_HOST) {
    throw new Error(`Blocked unexpected Tech Wire host "${parsed.hostname}".`);
  }
  if (parsed.port && parsed.port !== '443') {
    throw new Error(`Blocked unexpected Tech Wire port "${parsed.port}".`);
  }
  if (parsed.pathname !== TECH_WIRE_ALLOWED_PATH) {
    throw new Error(`Blocked unexpected Tech Wire path "${parsed.pathname}".`);
  }

  return parsed;
}

/**
 * Validate a BooByte discussion URL strictly against https://boobyte.com/news or https://boobyte.com/news/<path>.
 * Blocks javascript:, data:, file:, http:, domain spoofing, path traversal, credentials, and XSS payloads.
 * @param {string} rawUrl
 * @returns {string|null}
 */
function validateDiscussionHttpsUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  const input = rawUrl.trim();
  if (!input || input.length > 512 || /[\u0000-\u001F\u007F<>"'`\\\s]/.test(input)) {
    return null;
  }

  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:') return null;
  if (parsed.username || parsed.password) return null;
  if (parsed.hostname.toLowerCase() !== TECH_WIRE_ALLOWED_HOST) return null;
  if (parsed.port && parsed.port !== '443') return null;

  const pathname = parsed.pathname || '';
  let decodedPath = pathname;
  try {
    decodedPath = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (
    pathname.includes('..') ||
    decodedPath.includes('..') ||
    decodedPath.includes('\\') ||
    pathname.includes('//')
  ) {
    return null;
  }

  if (pathname === '/news') {
    return TECH_WIRE_NEWS_HOME_URL;
  }

  if (!/^\/news\/(?:signal\/)?[a-z0-9][a-z0-9-]{0,120}$/i.test(pathname)) {
    return null;
  }

  return `https://${TECH_WIRE_ALLOWED_HOST}${pathname}`;
}

/**
 * Validate an external primary source URL strictly for https:// public domains.
 * Blocks javascript:, file:, data:, vbscript:, vscode:, command:, http:, credentials,
 * localhost, private/loopback/metadata IPs, IPv6 literals, and XSS breakout chars.
 * @param {string} rawUrl
 * @returns {string|null}
 */
function validatePrimarySourceHttpsUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  const input = rawUrl.trim();
  if (!input || input.length > 2048 || /[\u0000-\u001F\u007F<>"'`\s]/.test(input)) {
    return null;
  }

  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:') return null;
  if (parsed.username || parsed.password) return null;

  const host = parsed.hostname.toLowerCase();
  if (!host || host.includes(':') || host.startsWith('[') || host.endsWith(']')) {
    return null;
  }
  if (IPV4_LITERAL_RE.test(host) || /^\d+$/.test(host)) {
    return null;
  }
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.home.arpa')
  ) {
    return null;
  }
  if (!PUBLIC_DOMAIN_RE.test(host)) {
    return null;
  }

  const serialized = parsed.toString();
  if (/[\u0000-\u001F\u007F<>"'`\s]/.test(serialized)) {
    return null;
  }
  return serialized;
}

/**
 * Resolve the canonical BooByte discussion URL for a feed item:
 * https://boobyte.com/news/<slug> or https://boobyte.com/news/signal/<slug> (fallback https://boobyte.com/news).
 * @param {any} rawItem
 * @param {string|null} validRawSlug
 * @returns {string}
 */
function resolveDiscussionUrl(rawItem, validRawSlug) {
  const item = rawItem && typeof rawItem === 'object' ? rawItem : {};
  const candidates = [
    item.discussUrl,
    item.discussionUrl,
    item.signalUrl,
    item.internalUrl,
  ];

  for (const cand of candidates) {
    if (typeof cand !== 'string' || !cand.trim()) continue;
    const trimmed = cand.trim();
    const expanded = trimmed.startsWith('/')
      ? `https://${TECH_WIRE_ALLOWED_HOST}${trimmed}`
      : trimmed;
    const validated = validateDiscussionHttpsUrl(expanded);
    if (validated && validated !== TECH_WIRE_NEWS_HOME_URL) {
      return validated;
    }
  }

  if (validRawSlug && SAFE_SLUG_RE.test(validRawSlug)) {
    const isDirectNewsDispatch = item.sourceType === 'boobyte_dispatch' && !item.internalUrl;
    const route = isDirectNewsDispatch
      ? `https://${TECH_WIRE_ALLOWED_HOST}/news/${validRawSlug}`
      : `https://${TECH_WIRE_ALLOWED_HOST}/news/signal/${validRawSlug}`;
    const validated = validateDiscussionHttpsUrl(route);
    if (validated) return validated;
  }

  return TECH_WIRE_NEWS_HOME_URL;
}

function normalizePublishedDate(rawDate) {
  if (typeof rawDate !== 'string' || !rawDate.trim()) return '';
  const trimmed = sanitizeDashes(rawDate.trim());
  const ms = Date.parse(trimmed);
  if (!Number.isFinite(ms)) return '';
  return new Date(ms).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
}

function createEmptyCategoryCounts() {
  return {
    all: 0,
    benchmarks: 0,
    'coding-agents': 0,
    'local-ai': 0,
    models: 0,
    hardware: 0,
  };
}

const MAX_TECH_WIRE_ITEMS = 50;
const MAX_TECH_WIRE_SCAN_ENTRIES = 250;

/**
 * Parse and sanitize a raw JSON payload from https://boobyte.com/api/v1/news.
 * Strictly bounds scanned entries (<= 250), retained items (<= 50), and slug set size (<= 50).
 * @param {any} payload
 */
function parseTechWirePayload(payload) {
  const root = payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : {};
  const rawList = Array.isArray(root.items)
    ? root.items
    : (Array.isArray(root.featured) ? root.featured : []);

  const seenSlugs = new Set();
  const items = [];
  const categoryCounts = createEmptyCategoryCounts();
  const maxScan = Math.min(rawList.length, MAX_TECH_WIRE_SCAN_ENTRIES);

  for (let i = 0; i < maxScan && items.length < MAX_TECH_WIRE_ITEMS; i += 1) {
    const entry = rawList[i];
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;

    const rawSlugStr = typeof entry.slug === 'string' ? entry.slug.trim().toLowerCase() : '';
    const hasValidRawSlug = SAFE_SLUG_RE.test(rawSlugStr);
    let slug = hasValidRawSlug ? rawSlugStr : `signal-item-${i + 1}`;
    if (seenSlugs.has(slug)) {
      slug = `${slug}-${i + 1}`;
    }
    seenSlugs.add(slug);

    const rawCat = typeof entry.category === 'string'
      ? entry.category.trim().toLowerCase().replace(/[^a-z0-9-]/g, '')
      : 'models';
    const category = rawCat || 'models';
    const categoryLabel = CATEGORY_LABELS[category] || sanitizeDashes(category.toUpperCase());

    const title = cleanFeedText(entry.title || entry.headline || 'Untitled AI Signal', 240) || 'Untitled AI Signal';
    const source = cleanFeedText(entry.source || 'Tech Wire', 120) || 'Tech Wire';
    const sourceType = cleanFeedText(entry.sourceType || 'external', 48) || 'external';
    const summary = cleanFeedText(entry.summary || '', 520);
    const whyItMatters = cleanFeedText(entry.whyItMatters || entry.why_it_matters || '', 420);
    const engagementLabel = cleanFeedText(entry.engagementLabel || '', 160);
    const tags = Array.isArray(entry.tags)
      ? entry.tags
          .map((t) => cleanFeedText(t, 36))
          .filter(Boolean)
          .slice(0, 6)
      : [];

    const score = toNonNegativeInt(entry.score !== undefined ? entry.score : entry.signalScore, 0);
    const upvotes = toNonNegativeInt(
      entry.upvotes !== undefined
        ? entry.upvotes
        : (entry.upvoteCount !== undefined
            ? entry.upvoteCount
            : (entry.votes !== undefined
                ? entry.votes
                : (entry.voteCount !== undefined ? entry.voteCount : entry.boobyteUpvotes))),
      0
    );
    const comments = toNonNegativeInt(
      entry.comments !== undefined
        ? entry.comments
        : (entry.commentCount !== undefined
            ? entry.commentCount
            : (entry.commentsCount !== undefined
                ? entry.commentsCount
                : (entry.replyCount !== undefined ? entry.replyCount : entry.boobyteComments))),
      0
    );

    const discussUrl = resolveDiscussionUrl(entry, hasValidRawSlug ? rawSlugStr : null);
    const primarySourceUrl = validatePrimarySourceHttpsUrl(entry.externalUrl || entry.url || '');
    const publishedLabel = normalizePublishedDate(entry.publishedAt || entry.firstSeenAt || '');
    const isFeatured = Boolean(entry.isFeatured);

    const normalizedItem = {
      slug,
      title,
      source,
      sourceType,
      category,
      categoryLabel,
      summary,
      whyItMatters,
      engagementLabel,
      tags,
      score,
      upvotes,
      comments,
      isFeatured,
      publishedLabel,
      discussUrl,
      primarySourceUrl,
    };

    items.push(normalizedItem);
    categoryCounts.all += 1;
    if (Object.prototype.hasOwnProperty.call(categoryCounts, category)) {
      categoryCounts[category] += 1;
    }
  }

  return {
    cadence: cleanFeedText(root.cadence || 'twice_daily_0600_1800_cst', 64),
    lastScrapeLabel: normalizePublishedDate(root.lastScrapeAt || ''),
    totalStored: toNonNegativeInt(root.totalStored, items.length),
    items,
    categoryCounts,
  };
}

/**
 * Serialize a single parsed Tech Wire signal item as clean, dash-free JSON for clipboard copy.
 * @param {any} item
 * @returns {string}
 */
function serializeWireItemJson(item) {
  const clean = {
    slug: sanitizeDashes(item.slug || ''),
    title: sanitizeDashes(item.title || ''),
    category: sanitizeDashes(item.category || ''),
    score: toNonNegativeInt(item.score, 0),
    upvotes: toNonNegativeInt(item.upvotes, 0),
    comments: toNonNegativeInt(item.comments, 0),
    source: sanitizeDashes(item.source || ''),
    whyItMatters: sanitizeDashes(item.whyItMatters || ''),
    summary: sanitizeDashes(item.summary || ''),
    discussUrl: item.discussUrl || TECH_WIRE_NEWS_HOME_URL,
    primarySourceUrl: item.primarySourceUrl || null,
    tags: Array.isArray(item.tags) ? item.tags.map((t) => sanitizeDashes(t)) : [],
    publishedAt: sanitizeDashes(item.publishedLabel || ''),
  };
  return sanitizeDashes(JSON.stringify(clean, null, 2));
}

function formatTechWireOfflineError(rawErr, status = 0) {
  if (status === 413) {
    return 'Tech Wire response exceeded safety byte cap. Try again later.';
  }
  if (status >= 300 && status < 400) {
    return 'Tech Wire blocked an unexpected HTTP redirect for security.';
  }
  if (status >= 500) {
    return `BooByte Tech Wire is temporarily unavailable (HTTP ${status}). Press Refresh [R] to retry.`;
  }
  if (status >= 400) {
    return `BooByte Tech Wire returned HTTP ${status}. Press Refresh [R] to retry.`;
  }
  const msg = String(rawErr || '');
  if (/timed out|ETIMEDOUT/i.test(msg)) {
    return 'Offline: Request to boobyte.com/api/v1/news timed out after 8s. Check your connection and press Refresh [R].';
  }
  return 'Offline: Unable to reach boobyte.com/api/v1/news right now. Check your internet connection and press Refresh [R].';
}

/**
 * Perform a pinned HTTPS GET against https://boobyte.com/api/v1/news?limit=30.
 * Never follows redirects, verifies TLS certificates, enforces 8s timeout and 2 MiB cap.
 * @param {string} [rawUrl]
 * @param {{ timeoutMs?: number, maxBytes?: number }} [options]
 */
function httpsGetTechWire(rawUrl = TECH_WIRE_API_URL, options = {}) {
  let parsed;
  try {
    parsed = assertTechWireApiUrl(rawUrl);
  } catch (err) {
    return Promise.resolve({
      ok: false,
      status: 0,
      json: null,
      latencyMs: 0,
      offline: false,
      error: err.message,
    });
  }

  const timeoutMs = Number.isFinite(options.timeoutMs)
    ? Math.max(250, Math.min(15000, Math.floor(options.timeoutMs)))
    : TECH_WIRE_TIMEOUT_MS;
  const maxBytes = Number.isFinite(options.maxBytes)
    ? Math.max(1024, Math.min(TECH_WIRE_MAX_BYTES, Math.floor(options.maxBytes)))
    : TECH_WIRE_MAX_BYTES;

  const started = Date.now();

  return new Promise((resolve) => {
    let settled = false;
    const finish = (resObj) => {
      if (settled) return;
      settled = true;
      resolve({
        ...resObj,
        latencyMs: Math.max(0, Date.now() - started),
      });
    };

    const req = https.request(
      {
        hostname: TECH_WIRE_ALLOWED_HOST,
        port: 443,
        path: `${parsed.pathname}${parsed.search}`,
        method: 'GET',
        timeout: timeoutMs,
        rejectUnauthorized: true,
        headers: {
          Accept: 'application/json',
          'X-BooByte-QA': '1',
          'User-Agent': TECH_WIRE_USER_AGENT,
        },
      },
      (res) => {
        const status = Number(res.statusCode || 0);
        if (status >= 300 && status < 400) {
          res.resume();
          finish({
            ok: false,
            status,
            json: null,
            offline: false,
            redirectBlocked: true,
            error: formatTechWireOfflineError('', status),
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
              json: null,
              offline: false,
              error: formatTechWireOfflineError('', 413),
            });
            req.destroy();
            return;
          }
          chunks.push(chunk);
        });

        res.on('end', () => {
          if (overflow) return;
          const text = Buffer.concat(chunks).toString('utf8');
          if (status < 200 || status >= 300) {
            finish({
              ok: false,
              status,
              json: null,
              offline: status === 0 || status >= 502,
              error: formatTechWireOfflineError('', status),
            });
            return;
          }

          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            finish({
              ok: false,
              status,
              json: null,
              offline: false,
              error: 'Received malformed JSON from boobyte.com/api/v1/news. Press Refresh [R] to retry.',
            });
            return;
          }

          finish({
            ok: true,
            status,
            json,
            offline: false,
          });
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(Object.assign(new Error('Tech Wire request timed out'), { code: 'ETIMEDOUT' }));
    });

    req.on('error', (err) => {
      finish({
        ok: false,
        status: 0,
        json: null,
        offline: true,
        error: formatTechWireOfflineError(err && err.message ? err.message : '', 0),
      });
    });

    req.end();
  });
}

/**
 * Create a Tech Wire feed client with a 15-minute in-memory cache and offline fallback.
 * @param {{ transport?: Function, ttlMs?: number, timeoutMs?: number }} [clientOpts]
 */
function createTechWireClient(clientOpts = {}) {
  const defaultTransport = typeof clientOpts.transport === 'function' ? clientOpts.transport : httpsGetTechWire;
  const defaultTtlMs = Number.isFinite(clientOpts.ttlMs) && clientOpts.ttlMs >= 0
    ? Math.floor(clientOpts.ttlMs)
    : TECH_WIRE_CACHE_TTL_MS;
  const defaultTimeoutMs = Number.isFinite(clientOpts.timeoutMs)
    ? Math.floor(clientOpts.timeoutMs)
    : TECH_WIRE_TIMEOUT_MS;

  let cached = null;

  async function fetchFeed(options = {}) {
    const now = Number.isFinite(options.now) ? options.now : Date.now();
    const forceRefresh = Boolean(options.forceRefresh);
    const transport = typeof options.transport === 'function' ? options.transport : defaultTransport;
    const ttlMs = Number.isFinite(options.ttlMs) && options.ttlMs >= 0 ? Math.floor(options.ttlMs) : defaultTtlMs;
    const timeoutMs = Number.isFinite(options.timeoutMs) ? Math.floor(options.timeoutMs) : defaultTimeoutMs;

    if (!forceRefresh && cached && (now - cached.fetchedAtMs) < ttlMs) {
      const ageMs = Math.max(0, now - cached.fetchedAtMs);
      return {
        ok: true,
        offline: false,
        fromCache: true,
        staleCache: false,
        latencyMs: 0,
        cacheAgeMs: ageMs,
        cacheTtlRemainingMs: Math.max(0, ttlMs - ageMs),
        ...cached.parsed,
      };
    }

    const res = await transport(TECH_WIRE_API_URL, { timeoutMs });
    if (!res || !res.ok || !res.json) {
      const cleanErr = res && res.error
        ? sanitizeDashes(res.error)
        : formatTechWireOfflineError('', res ? res.status : 0);

      if (cached) {
        const ageMs = Math.max(0, now - cached.fetchedAtMs);
        return {
          ok: true,
          offline: true,
          fromCache: true,
          staleCache: true,
          offlineWarning: `${cleanErr} Showing cached snapshot from memory.`,
          latencyMs: Number(res && res.latencyMs ? res.latencyMs : 0),
          cacheAgeMs: ageMs,
          cacheTtlRemainingMs: 0,
          ...cached.parsed,
        };
      }

      return {
        ok: false,
        offline: true,
        fromCache: false,
        staleCache: false,
        error: cleanErr,
        latencyMs: Number(res && res.latencyMs ? res.latencyMs : 0),
        cacheAgeMs: 0,
        cacheTtlRemainingMs: 0,
        cadence: 'twice_daily_0600_1800_cst',
        lastScrapeLabel: '',
        totalStored: 0,
        items: [],
        categoryCounts: createEmptyCategoryCounts(),
      };
    }

    const parsed = parseTechWirePayload(res.json);
    cached = {
      fetchedAtMs: now,
      parsed,
    };

    return {
      ok: true,
      offline: false,
      fromCache: false,
      staleCache: false,
      latencyMs: Number(res.latencyMs || 0),
      cacheAgeMs: 0,
      cacheTtlRemainingMs: ttlMs,
      ...parsed,
    };
  }

  function clearCache() {
    cached = null;
  }

  function getCacheStats() {
    return {
      cacheSlots: cached ? 1 : 0,
      cachedItemCount: cached && cached.parsed && Array.isArray(cached.parsed.items)
        ? cached.parsed.items.length
        : 0,
      maxCacheSlots: 1,
      maxCachedItems: MAX_TECH_WIRE_ITEMS,
    };
  }

  return {
    fetchFeed,
    clearCache,
    getCacheStats,
  };
}

const defaultClient = createTechWireClient();

function fetchTechWireFeed(options = {}) {
  return defaultClient.fetchFeed(options);
}

function clearTechWireCache() {
  defaultClient.clearCache();
}

function isValidTechWireMessage(msg) {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
    return false;
  }
  const type = msg.type;
  if (typeof type !== 'string' || !ALLOWED_TECH_WIRE_MESSAGES.has(type)) {
    return false;
  }
  if (type === 'openDiscuss' || type === 'openSource' || type === 'copyItemJson') {
    return typeof msg.slug === 'string' && SAFE_SLUG_RE.test(msg.slug);
  }
  return true;
}

function renderWireCard(item, rank) {
  const safeSlug = escapeHtml(item.slug);
  const safeCat = escapeHtml(item.category);
  const featuredClass = item.isFeatured ? ' wire-card-featured' : '';
  const rankStr = String(rank).padStart(2, '0');
  const metaParts = [item.source];
  if (item.engagementLabel) metaParts.push(item.engagementLabel);
  if (item.publishedLabel) metaParts.push(item.publishedLabel);

  const tagsHtml = item.tags && item.tags.length > 0
    ? `<div class="wire-tags mono">${item.tags.map((t) => `<span class="wire-tag">#${escapeHtml(t)}</span>`).join('')}</div>`
    : '';

  const summaryHtml = item.summary
    ? `<p class="wire-summary">${escapeHtml(item.summary)}</p>`
    : '';

  const whyHtml = item.whyItMatters
    ? `<div class="wire-why"><span class="wire-why-label mono">WHY IT MATTERS:</span> ${escapeHtml(item.whyItMatters)}</div>`
    : '';

  const sourceBtnHtml = item.primarySourceUrl
    ? `<button type="button" class="btn" data-wire-action="openSource" data-slug="${safeSlug}">Open Primary Source</button>`
    : `<button type="button" class="btn btn-disabled" disabled title="No external HTTPS source URL">Primary Source Unavailable</button>`;

  return `
    <article class="wire-card${featuredClass}" data-category="${safeCat}" data-slug="${safeSlug}">
      <div class="wire-card-head">
        <div class="wire-metrics mono">
          <span class="wire-rank">#${rankStr}</span>
          <span class="wire-score-badge">SIGNAL ${item.score}</span>
          <span class="wire-stat" title="Community upvotes">&#9650; ${item.upvotes}</span>
          <span class="wire-stat" title="Community comments">&#128172; ${item.comments}</span>
          <span class="wire-cat-pill">${escapeHtml(item.categoryLabel)}</span>
          ${item.isFeatured ? '<span class="wire-featured-pill">DISPATCH</span>' : ''}
        </div>
        <div class="wire-source mono">${escapeHtml(metaParts.join(' | '))}</div>
      </div>
      <h3 class="wire-headline">${escapeHtml(item.title)}</h3>
      ${summaryHtml}
      ${whyHtml}
      ${tagsHtml}
      <div class="wire-actions">
        <button type="button" class="btn btn-accent" data-wire-action="openDiscuss" data-slug="${safeSlug}">Upvote &amp; Discuss on boobyte.com/news</button>
        ${sourceBtnHtml}
        <button type="button" class="btn mono" data-wire-action="copyItemJson" data-slug="${safeSlug}">Copy JSON</button>
      </div>
    </article>`;
}

/**
 * Render the Rule #9 Pure #000000 OLED + Signal Orange #FF4F17 Webview HTML for BooByte AI Tech Wire.
 * Strict nonce CSP, zero inline event handlers, zero inline style attributes, tabular-nums counters.
 * @param {{
 *   feed: any,
 *   activeCategory?: string,
 *   statusMessage?: string
 * }} state
 * @param {{ nonce?: string }} [options]
 */
function renderTechWirePanelHtml(state, options = {}) {
  const nonce = options.nonce || createNonce();
  const safeNonce = String(nonce || '').replace(/[^A-Za-z0-9+/=_-]/g, '');

  const feed = state && state.feed ? state.feed : {
    ok: false,
    offline: true,
    fromCache: false,
    staleCache: false,
    error: 'Offline: Unable to reach boobyte.com/api/v1/news right now. Check your internet connection and press Refresh [R].',
    latencyMs: 0,
    cacheTtlRemainingMs: 0,
    items: [],
    categoryCounts: createEmptyCategoryCounts(),
  };

  const items = Array.isArray(feed.items) ? feed.items : [];
  const counts = feed.categoryCounts || createEmptyCategoryCounts();
  const requestedCat = typeof (state && state.activeCategory) === 'string'
    ? state.activeCategory.toLowerCase()
    : 'all';
  const validTabIds = new Set(TECH_WIRE_CATEGORIES.map((c) => c.id));
  const initialCat = validTabIds.has(requestedCat) ? requestedCat : 'all';

  let cacheBadge = 'OFFLINE';
  if (feed.ok && feed.staleCache) {
    cacheBadge = 'CACHED (OFFLINE)';
  } else if (feed.ok && feed.fromCache) {
    const minsLeft = Math.max(1, Math.ceil(Number(feed.cacheTtlRemainingMs || 0) / 60000));
    cacheBadge = `RAM CACHE (${minsLeft}m TTL)`;
  } else if (feed.ok) {
    cacheBadge = `LIVE (${Number(feed.latencyMs || 0)} ms)`;
  }

  const scrapeNote = feed.lastScrapeLabel
    ? `LAST WIRE: ${feed.lastScrapeLabel}`
    : '2X DAILY WIRE (06:00 & 18:00 CST)';

  const statusLine = state && state.statusMessage
    ? sanitizeDashes(state.statusMessage)
    : (feed.offlineWarning
        ? sanitizeDashes(feed.offlineWarning)
        : (feed.ok
            ? `Loaded ${items.length} signals from boobyte.com/api/v1/news (15m RAM cache, zero background polling, zero telemetry).`
            : sanitizeDashes(feed.error || 'Offline: Unable to reach boobyte.com/api/v1/news.')));

  const csp = [
    "default-src 'none'",
    "img-src 'none'",
    `style-src 'nonce-${safeNonce}'`,
    `script-src 'nonce-${safeNonce}'`,
    "base-uri 'none'",
    "form-action 'none'",
    "connect-src 'none'",
  ].join('; ');

  const tabsHtml = TECH_WIRE_CATEGORIES.map((tab) => {
    const count = toNonNegativeInt(counts[tab.id], 0);
    const isActive = tab.id === initialCat;
    return `<button type="button" role="tab" aria-selected="${isActive ? 'true' : 'false'}" class="cat-tab mono${isActive ? ' active' : ''}" data-cat-tab="${escapeHtml(tab.id)}"><span class="cat-label">${escapeHtml(tab.label)}</span><span class="cat-count">${count}</span></button>`;
  }).join('');

  let bodyHtml = '';
  if (!feed.ok && items.length === 0) {
    bodyHtml = `
      <section class="offline-box" role="alert">
        <div class="offline-title mono">TECH WIRE OFFLINE // ZERO RAW SOCKET ERRORS</div>
        <p class="offline-desc">${escapeHtml(sanitizeDashes(feed.error || 'Offline: Unable to reach boobyte.com/api/v1/news right now.'))}</p>
        <div class="wire-actions">
          <button type="button" class="btn btn-accent" data-wire-action="refresh">Retry Fetch [R]</button>
          <button type="button" class="btn" data-wire-action="openNewsHome">Open boobyte.com/news in Browser</button>
          <button type="button" class="btn mono" data-wire-action="copyCurl">Copy curl</button>
        </div>
      </section>`;
  } else {
    const staleBannerHtml = feed.staleCache && feed.offlineWarning
      ? `<div class="stale-banner mono" role="status">${escapeHtml(sanitizeDashes(feed.offlineWarning))}</div>`
      : '';
    const cardsHtml = items.map((item, idx) => renderWireCard(item, idx + 1)).join('\n');
    bodyHtml = `
      ${staleBannerHtml}
      <div id="wire-list" class="wire-list">
        ${cardsHtml}
      </div>
      <div id="wire-empty-filter" class="empty-filter mono hidden">
        No signals in this category snapshot right now. Switch back to [1] ALL or press [R] to refresh.
      </div>`;
  }

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="${csp}" />
  <title>BooByte AI Tech Wire (2x Daily)</title>
  <style nonce="${safeNonce}">
    :root {
      --bb-accent: #FF4F17;
      --bb-accent-text: #FF4F17;
      --bb-accent-soft: rgba(255, 79, 23, 0.14);
      --bb-bg: var(--vscode-editor-background);
      --bb-surface: var(--vscode-sideBar-background, var(--vscode-editorWidget-background, var(--vscode-editor-background)));
      --bb-surface-alt: var(--vscode-input-background, var(--bb-surface));
      --bb-fg: var(--vscode-editor-foreground, var(--vscode-foreground));
      --bb-fg-sec: var(--vscode-foreground, #27272A);
      --bb-muted: var(--vscode-descriptionForeground);
      --bb-border: var(--vscode-panel-border, var(--vscode-widget-border, rgba(128, 128, 128, 0.28)));
      --bb-border-strong: var(--vscode-input-border, var(--bb-border));
      --bb-btn-bg: var(--vscode-button-secondaryBackground);
      --bb-btn-fg: var(--vscode-button-secondaryForeground);
      --bb-focus: var(--vscode-focusBorder, #FF4F17);
      --bb-font-ui: var(--vscode-font-family, system-ui, -apple-system, sans-serif);
      --bb-font-mono: var(--vscode-editor-font-family, ui-monospace, Consolas, monospace);
    }

    body.vscode-dark,
    body.vscode-high-contrast {
      --bb-accent: #FF4F17;
      --bb-accent-text: #FF6B3D;
      --bb-bg: #000000;
      --bb-surface: #050505;
      --bb-surface-alt: #09090B;
      --bb-fg: #FFFFFF;
      --bb-fg-sec: #E4E4E7;
      --bb-muted: #A1A1AA;
      --bb-border: #1F1F1F;
      --bb-border-strong: #262626;
      --bb-btn-bg: #0B0B0B;
      --bb-btn-fg: #E4E4E7;
    }

    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      padding: 16px;
      background: var(--bb-bg);
      color: var(--bb-fg);
      font-family: var(--bb-font-ui);
      font-size: 13px;
      line-height: 1.45;
    }

    .mono {
      font-family: var(--bb-font-mono);
      font-variant-numeric: tabular-nums;
    }

    .hidden {
      display: none !important;
    }

    .instrument-rail {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 10px 12px;
      border: 1px solid var(--bb-border);
      border-left: 3px solid var(--bb-accent);
      background: var(--bb-surface);
      border-radius: 2px;
      margin-bottom: 10px;
    }

    .brand-block {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .brand-mark {
      width: 10px;
      height: 10px;
      background: var(--bb-accent);
      display: inline-block;
      border-radius: 0;
    }

    .brand-title {
      font-weight: 700;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      font-size: 12px;
    }

    .rail-sub {
      font-size: 11px;
      color: var(--bb-muted);
    }

    .rail-controls {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
      font-size: 11px;
    }

    .rail-pill {
      padding: 2px 6px;
      border: 1px solid var(--bb-border);
      border-radius: 2px;
      color: var(--bb-muted);
    }

    .rail-pill.accent {
      border-color: var(--bb-accent);
      color: var(--bb-fg);
      background: var(--bb-accent-soft);
    }

    .cat-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
      padding: 8px 0;
      margin-bottom: 10px;
      border-bottom: 1px solid var(--bb-border);
    }

    .cat-tab {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 5px 9px;
      border: 1px solid var(--bb-border);
      border-radius: 2px;
      background: var(--bb-surface);
      color: var(--bb-muted);
      cursor: pointer;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.04em;
    }

    .cat-tab:hover {
      border-color: var(--bb-accent);
      color: var(--bb-fg);
    }

    .cat-tab.active {
      border-color: var(--bb-accent);
      background: var(--bb-accent-soft);
      color: var(--bb-fg);
      box-shadow: inset 0 -2px 0 var(--bb-accent);
    }

    .cat-count {
      padding: 0 4px;
      border: 1px solid var(--bb-border-strong);
      border-radius: 1px;
      font-size: 10px;
      color: var(--bb-fg-sec);
    }

    .wire-list {
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .wire-card {
      border: 1px solid var(--bb-border);
      border-radius: 2px;
      background: var(--bb-surface);
      padding: 12px 14px;
      display: flex;
      flex-direction: column;
      gap: 8px;
      transition: box-shadow 110ms ease, border-color 110ms ease;
    }

    .wire-card:hover {
      box-shadow: inset 2px 0 0 var(--bb-accent);
      border-color: var(--bb-border-strong);
    }

    .wire-card-featured {
      border-left: 2px solid var(--bb-accent);
    }

    .wire-card-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }

    .wire-metrics {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
      font-size: 11px;
    }

    .wire-rank {
      color: var(--bb-muted);
      font-weight: 600;
    }

    .wire-score-badge {
      padding: 1px 6px;
      border: 1px solid var(--bb-accent);
      border-radius: 2px;
      color: var(--bb-accent-text);
      background: var(--bb-accent-soft);
      font-weight: 700;
      letter-spacing: 0.04em;
    }

    .wire-stat {
      padding: 1px 6px;
      border: 1px solid var(--bb-border-strong);
      border-radius: 2px;
      color: var(--bb-fg-sec);
      font-weight: 600;
    }

    .wire-cat-pill {
      padding: 1px 6px;
      border: 1px solid var(--bb-border);
      border-radius: 2px;
      color: var(--bb-muted);
      font-size: 10px;
      letter-spacing: 0.05em;
    }

    .wire-featured-pill {
      padding: 1px 5px;
      background: var(--bb-accent);
      color: #FFFFFF;
      border-radius: 1px;
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.05em;
    }

    .wire-source {
      font-size: 11px;
      color: var(--bb-muted);
    }

    .wire-headline {
      margin: 0;
      font-size: 14px;
      font-weight: 700;
      line-height: 1.35;
      color: var(--bb-fg);
    }

    .wire-summary {
      margin: 0;
      font-size: 12px;
      color: var(--bb-fg-sec);
    }

    body.dense-mode .wire-summary,
    body.dense-mode .wire-tags {
      display: none;
    }

    body.dense-mode .wire-card {
      padding: 9px 12px;
      gap: 5px;
    }

    .wire-why {
      padding: 7px 9px;
      border: 1px solid var(--bb-border-strong);
      border-left: 2px solid var(--bb-accent);
      background: var(--bb-surface-alt);
      border-radius: 2px;
      font-size: 12px;
      color: var(--bb-fg);
    }

    .wire-why-label {
      color: var(--bb-accent-text);
      font-weight: 700;
      font-size: 10px;
      letter-spacing: 0.05em;
      margin-right: 4px;
    }

    .wire-tags {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      font-size: 10px;
      color: var(--bb-muted);
    }

    .wire-tag {
      padding: 1px 5px;
      border: 1px solid var(--bb-border);
      border-radius: 1px;
    }

    .wire-actions {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
      padding-top: 4px;
      border-top: 1px solid var(--bb-border);
    }

    .btn {
      padding: 5px 10px;
      border-radius: 2px;
      border: 1px solid var(--bb-border-strong);
      background: var(--bb-btn-bg);
      color: var(--bb-btn-fg);
      cursor: pointer;
      font-family: var(--bb-font-ui);
      font-size: 11px;
      font-weight: 600;
      white-space: nowrap;
    }

    .btn:hover {
      border-color: var(--bb-accent);
    }

    .btn.btn-accent {
      background: var(--bb-accent);
      color: #FFFFFF;
      border-color: var(--bb-accent);
    }

    .btn.btn-accent:hover {
      opacity: 0.92;
    }

    .btn.btn-active {
      border-color: var(--bb-accent);
      color: var(--bb-fg);
      background: var(--bb-accent-soft);
    }

    .btn.btn-disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }

    .btn:focus-visible,
    .cat-tab:focus-visible,
    .link-btn:focus-visible {
      outline: 2px solid var(--bb-focus);
      outline-offset: 1px;
    }

    .link-btn {
      background: none;
      border: none;
      padding: 0;
      color: var(--bb-accent-text);
      cursor: pointer;
      font-size: 11px;
      font-weight: 600;
      text-decoration: underline;
    }

    .offline-box {
      padding: 14px;
      border: 1px solid var(--bb-accent);
      border-left: 3px solid var(--bb-accent);
      border-radius: 2px;
      background: var(--bb-surface);
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .offline-title {
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.05em;
      color: var(--bb-accent-text);
    }

    .offline-desc {
      margin: 0;
      font-size: 12px;
      color: var(--bb-fg-sec);
    }

    .stale-banner,
    .empty-filter,
    .status-banner {
      margin-top: 10px;
      padding: 8px 10px;
      border: 1px solid var(--bb-border);
      border-radius: 2px;
      background: var(--bb-surface);
      font-size: 11px;
      color: var(--bb-muted);
    }

    .stale-banner {
      margin-top: 0;
      margin-bottom: 8px;
      border-color: var(--bb-accent);
      color: var(--bb-fg);
    }

    .shortcuts-overlay {
      display: none;
      margin-top: 10px;
      padding: 9px 12px;
      border: 1px solid var(--bb-accent);
      border-radius: 2px;
      background: var(--bb-surface);
      font-size: 11px;
    }

    .shortcuts-overlay.visible {
      display: block;
    }

    .footer-bar {
      margin-top: 14px;
      padding-top: 10px;
      border-top: 1px solid var(--bb-border);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      font-size: 11px;
      color: var(--bb-muted);
    }

    .footer-links {
      display: flex;
      flex-wrap: wrap;
      gap: 14px;
    }
  </style>
</head>
<body>
  <header class="instrument-rail">
    <div class="brand-block">
      <span class="brand-mark" aria-hidden="true"></span>
      <div>
        <div class="brand-title">BooByte Gritty AI Tech Wire</div>
        <div class="mono rail-sub">${escapeHtml(scrapeNote)} | ZERO TELEMETRY</div>
      </div>
    </div>
    <div class="rail-controls mono">
      <span class="rail-pill accent">${items.length} SIGNALS</span>
      <span class="rail-pill">${escapeHtml(cacheBadge)}</span>
      <button type="button" class="btn mono" id="dense-toggle-btn">[DENSE]</button>
      <button type="button" class="btn mono" data-wire-action="copyCurl">Copy curl</button>
      <button type="button" class="btn mono" data-wire-action="copyFeedJson">Copy Feed JSON</button>
      <button type="button" class="btn mono" data-wire-action="openQuickPick">QuickPick [Q]</button>
      <button type="button" class="btn mono" data-wire-action="refresh">Refresh [R]</button>
      <button type="button" class="link-btn mono" id="shortcuts-btn">[?]</button>
    </div>
  </header>

  <nav class="cat-bar" role="tablist" aria-label="AI Tech Wire category filters">
    ${tabsHtml}
  </nav>

  <div id="shortcuts-overlay" class="shortcuts-overlay mono">
    Keys: [1] ALL | [2] BENCHMARKS | [3] CODING AGENTS | [4] LOCAL AI | [5] MODELS | [6] HARDWARE | [D] Toggle Dense Mode | [Q] QuickPick | [R] Force Refresh | [?] Shortcuts
  </div>

  <main>
    ${bodyHtml}
  </main>

  <div class="status-banner mono" role="status" aria-live="polite">${escapeHtml(statusLine)}</div>

  <footer class="footer-bar">
    <span>BooByte: programming, apps, tech news, and reviews that's scary good!</span>
    <div class="footer-links">
      <button type="button" class="link-btn" data-wire-action="openNewsHome">Open boobyte.com/news</button>
    </div>
  </footer>

  <script nonce="${safeNonce}">
    (function () {
      'use strict';
      const vscode = acquireVsCodeApi();
      let activeCategory = ${JSON.stringify(initialCat)};

      function applyCategory(catId) {
        activeCategory = catId;
        const tabs = document.querySelectorAll('[data-cat-tab]');
        tabs.forEach(function (tab) {
          const isMatch = tab.getAttribute('data-cat-tab') === catId;
          tab.classList.toggle('active', isMatch);
          tab.setAttribute('aria-selected', isMatch ? 'true' : 'false');
        });

        const cards = document.querySelectorAll('.wire-card');
        let visibleCount = 0;
        cards.forEach(function (card) {
          const itemCat = card.getAttribute('data-category') || '';
          const show = catId === 'all' || itemCat === catId;
          card.classList.toggle('hidden', !show);
          if (show) visibleCount += 1;
        });

        const emptyEl = document.getElementById('wire-empty-filter');
        if (emptyEl && cards.length > 0) {
          emptyEl.classList.toggle('hidden', visibleCount > 0);
        }
      }

      document.querySelectorAll('[data-cat-tab]').forEach(function (tab) {
        tab.addEventListener('click', function () {
          const catId = tab.getAttribute('data-cat-tab');
          if (catId) applyCategory(catId);
        });
      });

      document.querySelectorAll('[data-wire-action]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          const action = btn.getAttribute('data-wire-action');
          const slug = btn.getAttribute('data-slug');
          if (!action) return;
          if (slug) {
            vscode.postMessage({ type: action, slug: slug });
          } else {
            vscode.postMessage({ type: action });
          }
        });
      });

      const denseBtn = document.getElementById('dense-toggle-btn');
      if (denseBtn) {
        denseBtn.addEventListener('click', function () {
          const on = document.body.classList.toggle('dense-mode');
          denseBtn.classList.toggle('btn-active', on);
        });
      }

      const shortcutsBtn = document.getElementById('shortcuts-btn');
      const shortcutsOverlay = document.getElementById('shortcuts-overlay');
      if (shortcutsBtn && shortcutsOverlay) {
        shortcutsBtn.addEventListener('click', function () {
          shortcutsOverlay.classList.toggle('visible');
        });
      }

      const keyToCat = {
        '1': 'all',
        '2': 'benchmarks',
        '3': 'coding-agents',
        '4': 'local-ai',
        '5': 'models',
        '6': 'hardware',
      };

      window.addEventListener('keydown', function (ev) {
        if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
        const tag = (ev.target && ev.target.tagName) ? ev.target.tagName.toLowerCase() : '';
        if (tag === 'input' || tag === 'textarea') return;
        const k = String(ev.key || '').toLowerCase();
        if (Object.prototype.hasOwnProperty.call(keyToCat, k)) {
          applyCategory(keyToCat[k]);
        } else if (k === 'r') {
          vscode.postMessage({ type: 'refresh' });
        } else if (k === 'q') {
          vscode.postMessage({ type: 'openQuickPick' });
        } else if (k === 'd' && denseBtn) {
          const on = document.body.classList.toggle('dense-mode');
          denseBtn.classList.toggle('btn-active', on);
        } else if (k === '?' && shortcutsOverlay) {
          shortcutsOverlay.classList.toggle('visible');
        }
      });

      applyCategory(activeCategory);
    })();
  </script>
</body>
</html>`;
}

module.exports = {
  TECH_WIRE_API_URL,
  TECH_WIRE_ALLOWED_HOST,
  TECH_WIRE_ALLOWED_PATH,
  TECH_WIRE_NEWS_HOME_URL,
  TECH_WIRE_USER_AGENT,
  TECH_WIRE_TIMEOUT_MS,
  TECH_WIRE_CACHE_TTL_MS,
  TECH_WIRE_MAX_BYTES,
  MAX_TECH_WIRE_ITEMS,
  MAX_TECH_WIRE_SCAN_ENTRIES,
  TECH_WIRE_CURL_COMMAND,
  TECH_WIRE_CATEGORIES,
  ALLOWED_TECH_WIRE_MESSAGES,
  sanitizeDashes,
  cleanFeedText,
  assertTechWireApiUrl,
  validateDiscussionHttpsUrl,
  validatePrimarySourceHttpsUrl,
  resolveDiscussionUrl,
  parseTechWirePayload,
  serializeWireItemJson,
  formatTechWireOfflineError,
  httpsGetTechWire,
  createTechWireClient,
  fetchTechWireFeed,
  clearTechWireCache,
  isValidTechWireMessage,
  renderTechWirePanelHtml,
};
