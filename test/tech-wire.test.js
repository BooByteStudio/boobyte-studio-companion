'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  TECH_WIRE_API_URL,
  TECH_WIRE_NEWS_HOME_URL,
  TECH_WIRE_USER_AGENT,
  TECH_WIRE_TIMEOUT_MS,
  TECH_WIRE_CACHE_TTL_MS,
  TECH_WIRE_CATEGORIES,
  sanitizeDashes,
  assertTechWireApiUrl,
  validateDiscussionHttpsUrl,
  validatePrimarySourceHttpsUrl,
  resolveDiscussionUrl,
  parseTechWirePayload,
  serializeWireItemJson,
  formatTechWireOfflineError,
  httpsGetTechWire,
  createTechWireClient,
  isValidTechWireMessage,
  renderTechWirePanelHtml,
} = require('../src/tech-wire');

function synth(...parts) {
  return parts.join('');
}

test('assertTechWireApiUrl pins strictly to https://boobyte.com/api/v1/news and blocks spoofing or downgrade', () => {
  const ok = assertTechWireApiUrl(TECH_WIRE_API_URL);
  assert.equal(ok.hostname, 'boobyte.com');
  assert.equal(ok.pathname, '/api/v1/news');
  assert.equal(TECH_WIRE_TIMEOUT_MS, 8000);
  assert.equal(TECH_WIRE_CACHE_TTL_MS, 15 * 60 * 1000);
  assert.equal(TECH_WIRE_USER_AGENT, 'BooByte-Studio-Companion/1.0.0');

  const forbidden = [
    'http://boobyte.com/api/v1/news?limit=30',
    'https://boobyte.com.evil.example/api/v1/news',
    'https://evil.com/api/v1/news',
    'https://user:pass@boobyte.com/api/v1/news',
    'https://boobyte.com:8443/api/v1/news',
    'https://boobyte.com/api/v1/other',
    'javascript:alert(1)',
    'file:///etc/passwd',
    'https://boobyte.com/api/v1/news\r\nX-Injected: 1',
    '',
  ];
  for (const bad of forbidden) {
    assert.throws(() => assertTechWireApiUrl(bad), `Expected rejection for ${bad}`);
  }
});

test('validatePrimarySourceHttpsUrl and validateDiscussionHttpsUrl block javascript:, file:, http:, private IPs, and XSS payloads', () => {
  // Valid primary source HTTPS URLs
  assert.equal(
    validatePrimarySourceHttpsUrl('https://huggingface.co/spaces/harness-hub/harness-leaderboard'),
    'https://huggingface.co/spaces/harness-hub/harness-leaderboard'
  );
  assert.equal(
    validatePrimarySourceHttpsUrl('https://github.com/BooByteStudio/ThreadDrift/releases/tag/v1.0.1'),
    'https://github.com/BooByteStudio/ThreadDrift/releases/tag/v1.0.1'
  );
  assert.equal(
    validatePrimarySourceHttpsUrl('https://boobyte.com/guides/nvidia-gpu-p2-state-local-ai-fix'),
    'https://boobyte.com/guides/nvidia-gpu-p2-state-local-ai-fix'
  );

  // Blocked hostile / local / non-HTTPS primary source URLs
  const hostileSources = [
    'javascript:alert(document.cookie)',
    'JAVASCRIPT:void(0)',
    'data:text/html,<script>alert(1)</script>',
    'vbscript:msgbox(1)',
    'file:///etc/passwd',
    'file://C:/Windows/System32/drivers/etc/hosts',
    'vscode://vscode.git/clone?url=https://evil.example/repo.git',
    'command:workbench.action.terminal.new',
    'http://huggingface.co/insecure',
    'ftp://files.example.com/archive.zip',
    'https://admin:secret@github.com/org/repo',
    'https://localhost:3000/test',
    'https://sub.localhost/test',
    'https://printer.local/admin',
    'https://127.0.0.1:8490/api/v1/health',
    'https://0.0.0.0/test',
    'https://10.0.0.8/internal',
    'https://192.168.1.1/router',
    'https://169.254.169.254/latest/meta-data/',
    'https://[::1]/loopback',
    'https://2130706433/decimal-ip',
    'https://example.com/"><script>alert(1)</script>',
    "https://example.com/'onclick='alert(1)",
    'https://example.com/`alert(1)`',
    'https://example.com/path\r\nInjected: 1',
    '',
    null,
  ];
  for (const bad of hostileSources) {
    assert.equal(validatePrimarySourceHttpsUrl(bad), null, `Expected null for hostile primary URL: ${bad}`);
  }

  // Valid BooByte discussion URLs
  assert.equal(
    validateDiscussionHttpsUrl('https://boobyte.com/news/coding-harness-leaderboard-148k-trials'),
    'https://boobyte.com/news/coding-harness-leaderboard-148k-trials'
  );
  assert.equal(
    validateDiscussionHttpsUrl('https://boobyte.com/news/signal/hfs-openevals-local-llm-leaderboard'),
    'https://boobyte.com/news/signal/hfs-openevals-local-llm-leaderboard'
  );
  assert.equal(validateDiscussionHttpsUrl('https://boobyte.com/news'), TECH_WIRE_NEWS_HOME_URL);

  // Blocked discussion URLs (wrong host, traversal, non-HTTPS, non-/news path, XSS)
  const hostileDiscuss = [
    'javascript:alert(1)',
    'file:///C:/secrets.txt',
    'http://boobyte.com/news/slug-1',
    'https://boobyte.com.attacker.io/news/slug-1',
    'https://evil.com/news/slug-1',
    'https://user:pass@boobyte.com/news/slug-1',
    'https://boobyte.com:9443/news/slug-1',
    'https://boobyte.com/news/../admin',
    'https://boobyte.com/news/%2e%2e/admin',
    'https://boobyte.com/api/v1/news',
    'https://boobyte.com/news/slug"onclick="alert(1)',
    'https://boobyte.com/news//double-slash',
  ];
  for (const bad of hostileDiscuss) {
    assert.equal(validateDiscussionHttpsUrl(bad), null, `Expected null for hostile discuss URL: ${bad}`);
  }

  // resolveDiscussionUrl routing rules
  assert.equal(
    resolveDiscussionUrl({ internalUrl: '/news/coding-harness-leaderboard-148k-trials' }, 'coding-harness-leaderboard-148k-trials'),
    'https://boobyte.com/news/coding-harness-leaderboard-148k-trials'
  );
  assert.equal(
    resolveDiscussionUrl({ internalUrl: null, sourceType: 'huggingface_space' }, 'hfs-openevals-local-llm-leaderboard'),
    'https://boobyte.com/news/signal/hfs-openevals-local-llm-leaderboard'
  );
  assert.equal(
    resolveDiscussionUrl({ internalUrl: '/guides/nvidia-gpu-p2-state-local-ai-fix', sourceType: 'boobyte_dispatch' }, 'nvidia-gpu-p2-state-local-ai-fix'),
    'https://boobyte.com/news/signal/nvidia-gpu-p2-state-local-ai-fix'
  );
  assert.equal(
    resolveDiscussionUrl({ internalUrl: 'javascript:alert(1)' }, null),
    TECH_WIRE_NEWS_HOME_URL
  );
});

test('parseTechWirePayload parses categories, scores, upvotes, comments, sanitizes em/en dashes, and scrubs accidental secrets', () => {
  const em = '\u2014';
  const en = '\u2013';
  const accidentalPat = synth('ghp', '_', '99887766554433221100aabbccdd');

  const parsed = parseTechWirePayload({
    ok: true,
    cadence: `twice_daily${em}0600_1800_cst`,
    lastScrapeAt: '2027-01-01T14:19:13.672Z',
    totalStored: 77,
    items: [
      {
        slug: 'coding-harness-leaderboard-148k-trials',
        externalUrl: 'https://huggingface.co/spaces/harness-hub/harness-leaderboard',
        internalUrl: '/news/coding-harness-leaderboard-148k-trials',
        title: `29 Coding Harnesses ${em} 148,003 Trials (${en}v0.1.27)`,
        source: `BooByte Deep Teardown ${em} HF`,
        sourceType: 'boobyte_dispatch',
        category: 'benchmarks',
        summary: `Accuracy swing 39.8${en}77.8% across harnesses.`,
        whyItMatters: `Harness defaults ${em} temperature and stdout caps ${em} swing solve rates.`,
        engagementLabel: `148,003 trials ${en} 1,209 likes`,
        tags: [`open${en}weights`, 'coding-agents'],
        score: 165,
        upvotes: 42,
        comments: 9,
        isFeatured: true,
        publishedAt: '2027-01-01T12:00:00.000Z',
      },
      {
        slug: 'hostile-link-and-token-signal',
        externalUrl: 'javascript:alert(1)',
        internalUrl: null,
        title: 'Local Agent Sandbox Audit',
        source: 'Hacker News',
        sourceType: 'hackernews',
        category: 'coding-agents',
        summary: `Leaked token ${accidentalPat} and OTP G-482910 in upstream comment`,
        whyItMatters: 'Validates zero secret bleed in IDE companion.',
        score: 120,
        upvoteCount: 15,
        commentCount: 4,
      },
      {
        slug: 'local-quant-bench',
        externalUrl: 'https://github.com/ggml-org/llama.cpp',
        category: 'local-ai',
        title: 'GGUF Q4_K_M throughput',
        whyItMatters: 'Faster local tokens.',
        score: 112,
        votes: 7,
        comments: [{ id: 1 }, { id: 2 }],
      },
      {
        slug: 'river-open-weights',
        externalUrl: 'https://river.ai/river-1-base',
        category: 'models',
        title: 'River 1 Base Weights',
        whyItMatters: 'Open Apache-2.0 base.',
        score: 135,
      },
      {
        slug: 'rtx-5090-p2-fix',
        externalUrl: 'https://boobyte.com/guides/nvidia-gpu-p2-state-local-ai-fix',
        internalUrl: '/guides/nvidia-gpu-p2-state-local-ai-fix',
        category: 'hardware',
        title: 'RTX 5090 + 5060 Ti P2 State Fix',
        whyItMatters: 'Unlocks full GDDR7 memory clock.',
        score: 142,
      },
      {
        slug: 'rust-devtools-item',
        externalUrl: 'https://github.com/example/rust-tool',
        category: 'devtools',
        title: 'Rust CLI profiler',
        whyItMatters: 'Zero overhead tracing.',
        score: 98,
      },
    ],
  });

  assert.equal(parsed.items.length, 6);
  assert.deepEqual(parsed.categoryCounts, {
    all: 6,
    benchmarks: 1,
    'coding-agents': 1,
    'local-ai': 1,
    models: 1,
    hardware: 1,
  });

  // Check item 0 metrics and dash sanitization
  const first = parsed.items[0];
  assert.equal(first.score, 165);
  assert.equal(first.upvotes, 42);
  assert.equal(first.comments, 9);
  assert.equal(first.discussUrl, 'https://boobyte.com/news/coding-harness-leaderboard-148k-trials');
  assert.equal(first.primarySourceUrl, 'https://huggingface.co/spaces/harness-hub/harness-leaderboard');

  // Check item 1 hostile URL blocked + secret/OTP scrubbed + alternate count fields
  const second = parsed.items[1];
  assert.equal(second.primarySourceUrl, null);
  assert.equal(second.discussUrl, 'https://boobyte.com/news/signal/hostile-link-and-token-signal');
  assert.equal(second.upvotes, 15);
  assert.equal(second.comments, 4);
  assert.equal(second.summary.includes(accidentalPat), false);
  assert.equal(second.summary.includes('482910'), false);

  // Check item 2 array comments count
  assert.equal(parsed.items[2].upvotes, 7);
  assert.equal(parsed.items[2].comments, 2);

  // Zero U+2014 / U+2013 anywhere in parsed output or Copy JSON output
  const fullDump = JSON.stringify(parsed);
  assert.equal(fullDump.includes('\u2014'), false);
  assert.equal(fullDump.includes('\u2013'), false);

  const itemJson = serializeWireItemJson(first);
  assert.equal(itemJson.includes('\u2014'), false);
  assert.equal(itemJson.includes('\u2013'), false);
  const reparsed = JSON.parse(itemJson);
  assert.equal(reparsed.upvotes, 42);
  assert.equal(reparsed.comments, 9);
  assert.equal(reparsed.score, 165);
  assert.equal(sanitizeDashes(`a ${em} b ${en} c`), 'a - b - c');
});

test('createTechWireClient caches for 15 minutes, honors forceRefresh, and falls back cleanly when offline', async () => {
  let networkCalls = 0;
  const sampleApiJson = {
    ok: true,
    lastScrapeAt: '2027-01-01T12:00:00.000Z',
    items: [
      {
        slug: 'bench-1',
        externalUrl: 'https://huggingface.co/spaces/test/board',
        category: 'benchmarks',
        title: 'Bench Signal 1',
        source: 'HF',
        whyItMatters: 'Reproducible evals.',
        score: 150,
        upvotes: 11,
        comments: 3,
      },
    ],
  };

  const client = createTechWireClient({
    ttlMs: 15 * 60 * 1000,
    transport: async (url, opts) => {
      networkCalls += 1;
      assert.equal(url, TECH_WIRE_API_URL);
      assert.equal(opts.timeoutMs, 8000);
      return { ok: true, status: 200, latencyMs: 42, json: sampleApiJson };
    },
  });

  // 1) Initial live fetch at t = 1,000
  const r1 = await client.fetchFeed({ now: 1000 });
  assert.equal(r1.ok, true);
  assert.equal(r1.fromCache, false);
  assert.equal(r1.items.length, 1);
  assert.equal(networkCalls, 1);

  // 2) Within 15-minute TTL (t = 1,000 + 14 min): served from RAM cache with 0 network calls
  const r2 = await client.fetchFeed({ now: 1000 + 14 * 60 * 1000 });
  assert.equal(r2.ok, true);
  assert.equal(r2.fromCache, true);
  assert.equal(r2.staleCache, false);
  assert.equal(networkCalls, 1);

  // 3) After 15-minute TTL expires (t = 1,000 + 15 min + 1 ms): refetches live
  const r3 = await client.fetchFeed({ now: 1000 + 15 * 60 * 1000 + 1 });
  assert.equal(r3.ok, true);
  assert.equal(r3.fromCache, false);
  assert.equal(networkCalls, 2);

  // 4) forceRefresh bypasses fresh cache
  const r4 = await client.fetchFeed({ now: 1000 + 15 * 60 * 1000 + 500, forceRefresh: true });
  assert.equal(r4.ok, true);
  assert.equal(r4.fromCache, false);
  assert.equal(networkCalls, 3);

  // 5) Disconnected AFTER cache exists -> preserves cached snapshot with clean stale warning and 0 raw socket codes
  const r5 = await client.fetchFeed({
    now: 1000 + 40 * 60 * 1000,
    transport: async () => ({
      ok: false,
      status: 0,
      offline: true,
      error: 'Offline: Unable to reach boobyte.com/api/v1/news right now. Check your internet connection and press Refresh [R].',
    }),
  });
  assert.equal(r5.ok, true);
  assert.equal(r5.staleCache, true);
  assert.equal(r5.items.length, 1);
  assert.match(r5.offlineWarning, /Showing cached snapshot/);
  assert.equal(/ECONNREFUSED|ENOTFOUND|ETIMEDOUT/.test(r5.offlineWarning), false);

  // 6) Cold offline (no prior cache) -> clean offline fallback with 0 raw socket error noise
  client.clearCache();
  const coldOff = await client.fetchFeed({
    now: 5000,
    transport: async () => ({
      ok: false,
      status: 0,
      offline: true,
      error: 'Offline: Unable to reach boobyte.com/api/v1/news right now. Check your internet connection and press Refresh [R].',
    }),
  });
  assert.equal(coldOff.ok, false);
  assert.equal(coldOff.offline, true);
  assert.equal(coldOff.items.length, 0);
  assert.match(coldOff.error, /Offline: Unable to reach boobyte\.com\/api\/v1\/news/);
  assert.equal(/ECONNREFUSED|ENOTFOUND|ETIMEDOUT/.test(coldOff.error), false);
});

test('renderTechWirePanelHtml enforces Rule #9 Pure #000000 OLED, Signal Orange, tabular-nums, strict nonce CSP, 6 category tabs, and XSS escaping', () => {
  assert.deepEqual(
    TECH_WIRE_CATEGORIES.map((c) => c.label),
    ['ALL', 'BENCHMARKS', 'CODING AGENTS', 'LOCAL AI', 'MODELS', 'HARDWARE']
  );

  const feed = parseTechWirePayload({
    ok: true,
    lastScrapeAt: '2027-01-01T12:00:00.000Z',
    items: [
      {
        slug: 'xss-probe-item',
        externalUrl: 'https://huggingface.co/spaces/open/eval',
        internalUrl: '/news/xss-probe-item',
        category: 'benchmarks',
        title: 'Eval <script>alert("xss")</script> \u2014 Fast',
        source: 'HF <img src=x onerror=alert(1)>',
        whyItMatters: 'Stops <svg onload=alert(2)> regressions \u2013 deterministic.',
        score: 165,
        upvotes: 19,
        comments: 5,
        isFeatured: true,
      },
    ],
  });

  const html = renderTechWirePanelHtml(
    {
      feed: {
        ok: true,
        offline: false,
        fromCache: false,
        staleCache: false,
        latencyMs: 38,
        ...feed,
      },
    },
    { nonce: 'wireNonce999' }
  );

  // Rule #9 Pure #000000 OLED + Signal Orange #FF4F17 + tabular-nums + Light theme CSS vars
  assert.ok(html.includes('--vscode-editor-background'));
  assert.ok(html.includes('body.vscode-dark'));
  assert.ok(html.includes('--bb-bg: #000000;'));
  assert.ok(html.includes('--bb-border: #1F1F1F;'));
  assert.ok(html.includes('#FF4F17'));
  assert.ok(html.includes('font-variant-numeric: tabular-nums;'));

  // Strict nonce CSP, zero unsafe-inline, zero inline on*= handlers, zero inline style=
  assert.ok(html.includes("default-src 'none'"));
  assert.ok(html.includes("img-src 'none'"));
  assert.ok(html.includes("style-src 'nonce-wireNonce999'"));
  assert.ok(html.includes("script-src 'nonce-wireNonce999'"));
  assert.ok(html.includes("base-uri 'none'; form-action 'none'; connect-src 'none'"));
  assert.equal(html.includes("'unsafe-inline'"), false);
  assert.equal(/<[a-z][a-z0-9-]*\b[^<>]*\son[a-z]+\s*=/i.test(html), false);
  assert.equal(/\bstyle\s*=\s*"/i.test(html), false);

  // Required UI elements: 6 tabs, Signal Score, upvotes, comments, Why It Matters, and 3 action buttons
  for (const label of ['ALL', 'BENCHMARKS', 'CODING AGENTS', 'LOCAL AI', 'MODELS', 'HARDWARE']) {
    assert.ok(html.includes(`<span class="cat-label">${label}</span>`), `Missing tab ${label}`);
  }
  assert.ok(html.includes('SIGNAL 165'));
  assert.ok(html.includes('&#9650; 19'));
  assert.ok(html.includes('&#128172; 5'));
  assert.ok(html.includes('WHY IT MATTERS:'));
  assert.ok(html.includes('Upvote &amp; Discuss on boobyte.com/news'));
  assert.ok(html.includes('Open Primary Source'));
  assert.ok(html.includes('Copy JSON'));

  // Zero XSS breakouts and zero U+2014 / U+2013
  assert.equal(html.includes('<script>alert("xss")</script>'), false);
  assert.equal(html.includes('<img src=x'), false);
  assert.equal(html.includes('<svg onload='), false);
  assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  assert.equal(html.includes('\u2014'), false);
  assert.equal(html.includes('\u2013'), false);

  // Offline panel rendering
  const offlineHtml = renderTechWirePanelHtml(
    {
      feed: {
        ok: false,
        offline: true,
        error: 'Offline: Unable to reach boobyte.com/api/v1/news right now.',
        items: [],
        categoryCounts: { all: 0, benchmarks: 0, 'coding-agents': 0, 'local-ai': 0, models: 0, hardware: 0 },
      },
    },
    { nonce: 'offNonce111' }
  );
  assert.ok(offlineHtml.includes('TECH WIRE OFFLINE'));
  assert.ok(offlineHtml.includes('Retry Fetch [R]'));
  assert.equal(offlineHtml.includes('\u2014'), false);
  assert.equal(offlineHtml.includes('\u2013'), false);

  // Strict message validator
  assert.equal(isValidTechWireMessage({ type: 'refresh' }), true);
  assert.equal(isValidTechWireMessage({ type: 'openDiscuss', slug: 'xss-probe-item' }), true);
  assert.equal(isValidTechWireMessage({ type: 'openDiscuss', slug: '../evil' }), false);
  assert.equal(isValidTechWireMessage({ type: 'openSource', slug: '' }), false);
  assert.equal(isValidTechWireMessage({ type: 'evalCode', code: 'alert(1)' }), false);
  assert.equal(isValidTechWireMessage(null), false);
});

test('httpsGetTechWire blocks unpinned hosts before opening a socket and formatTechWireOfflineError strips raw error codes', async () => {
  const blocked = await httpsGetTechWire('https://evil.example/api/v1/news?limit=30');
  assert.equal(blocked.ok, false);
  assert.match(blocked.error, /Blocked unexpected Tech Wire host/);

  const downgrade = await httpsGetTechWire('http://boobyte.com/api/v1/news?limit=30');
  assert.equal(downgrade.ok, false);
  assert.match(downgrade.error, /Blocked non-HTTPS/);

  for (const raw of [
    ['connect ECONNREFUSED 104.21.1.1:443', 0],
    ['getaddrinfo ENOTFOUND boobyte.com', 0],
    ['Tech Wire request timed out (ETIMEDOUT)', 0],
    ['', 302],
    ['', 413],
    ['', 503],
  ]) {
    const msg = formatTechWireOfflineError(raw[0], raw[1]);
    assert.equal(/ECONNREFUSED|ENOTFOUND|ETIMEDOUT/.test(msg), false, `Leaked raw socket code in: ${msg}`);
    assert.equal(/[\u2013\u2014]/.test(msg), false);
  }
});

test('Wave 4 companion memory bounds: 500 Tech Wire refreshes retain <= 1 cache slot & <= 50 items, and SERVER_MAP stays fixed at 6', async () => {
  const { MAX_TECH_WIRE_ITEMS, MAX_TECH_WIRE_SCAN_ENTRIES } = require('../src/tech-wire');
  const { MCP_SERVERS, SERVER_MAP } = require('../src/mcp-config');

  assert.equal(SERVER_MAP.size, 6);
  assert.equal(MCP_SERVERS.length, 6);

  // Oversized 2,000-entry feed payload is strictly bounded at <= 50 items and <= 250 scanned entries
  const hugeList = Array.from({ length: 2000 }, (_, idx) => ({
    slug: `signal-flood-${idx}`,
    category: 'models',
    title: `Signal ${idx}`,
    score: 100,
  }));
  const parsedHuge = parseTechWirePayload({ items: hugeList });
  assert.equal(parsedHuge.items.length, MAX_TECH_WIRE_ITEMS);
  assert.equal(MAX_TECH_WIRE_ITEMS, 50);
  assert.equal(MAX_TECH_WIRE_SCAN_ENTRIES, 250);

  // Flood 500 distinct refreshes through createTechWireClient -> strictly 1 cache slot & <= 50 items
  const client = createTechWireClient({
    ttlMs: 900000,
    transport: async () => ({
      ok: true,
      status: 200,
      latencyMs: 2,
      json: {
        items: Array.from({ length: 120 }, (_, j) => ({
          slug: `refresh-item-${j}`,
          category: 'local-ai',
          title: `Refresh item ${j}`,
          score: 90,
        })),
      },
    }),
  });

  for (let i = 0; i < 500; i += 1) {
    const feed = await client.fetchFeed({ forceRefresh: true, now: 1000000 + i * 1000 });
    assert.equal(feed.ok, true);
    assert.equal(feed.items.length, 50);
  }

  const stats = client.getCacheStats();
  assert.equal(stats.cacheSlots, 1);
  assert.equal(stats.maxCacheSlots, 1);
  assert.equal(stats.cachedItemCount, 50);
  client.clearCache();
  assert.equal(client.getCacheStats().cacheSlots, 0);
});
