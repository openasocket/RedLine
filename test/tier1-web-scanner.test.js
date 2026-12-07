'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const {
  verifyDnsRebindingGuard,
  runWebPrivacyScan,
} = require('../engine/web-scanner');
const { REQUIRED_FRAMING } = require('../hooks/ledger');

function makeTempDir(prefix = 'redline-t1-web-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function makeCleanEnv() {
  return { ...process.env, REDLINE_ENCLAVE: '', CREW_ENCLAVE: '' };
}

function startLoopbackServer(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        port: addr.port,
        origin: `http://127.0.0.1:${addr.port}`,
        close: () =>
          new Promise((res) => {
            if (typeof server.closeAllConnections === 'function') {
              server.closeAllConnections();
            }
            server.close(() => res());
          }),
      });
    });
  });
}

// ============================================================================
// 1. /.well-known/gpc.json Edge Cases Over Loopback 127.0.0.1:0
// ============================================================================

test('Tier 1 web-scanner: /.well-known/gpc.json edge cases (404, 500, 302, HTML 200, array, string-bool, gpc:false, oversized, valid)', async (t) => {
  const tmpDir = makeTempDir('rl-t1-gpc-edge-');
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const gpcCases = [
    {
      label: '404 missing',
      respond: (res) => { res.writeHead(404); res.end('Not Found'); },
      expectPresent: false,
      expectValid: false,
    },
    {
      label: '500 server error',
      respond: (res) => { res.writeHead(500); res.end('Internal Error'); },
      expectPresent: false,
      expectValid: false,
    },
    {
      label: '302 redirect (must not follow)',
      respond: (res) => { res.writeHead(302, { Location: '/other-gpc.json' }); res.end(); },
      expectPresent: false,
      expectValid: false,
    },
    {
      label: '200 HTML SPA fallback (malformed JSON)',
      respond: (res) => { res.writeHead(200, { 'Content-Type': 'text/html' }); res.end('<!doctype html><html><body>SPA</body></html>'); },
      expectPresent: true,
      expectValid: false,
    },
    {
      label: '200 JSON array (non-object)',
      respond: (res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('[{"gpc":true}]'); },
      expectPresent: true,
      expectValid: false,
    },
    {
      label: '200 JSON primitive true (non-object)',
      respond: (res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('true'); },
      expectPresent: true,
      expectValid: false,
    },
    {
      label: '200 string "true" instead of boolean true',
      respond: (res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"gpc":"true","lastUpdate":"2026-12-06"}'); },
      expectPresent: true,
      expectValid: false,
    },
    {
      label: '200 explicit gpc: false',
      respond: (res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"gpc":false,"lastUpdate":"2026-12-06"}'); },
      expectPresent: true,
      expectValid: false,
    },
    {
      label: '200 oversized > 32 KiB payload (bounded truncation -> invalid)',
      respond: (res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"padding":"' + 'x'.repeat(40 * 1024) + '","gpc":true}');
      },
      expectPresent: true,
      expectValid: false,
    },
    {
      label: '200 valid {"gpc":true} without lastUpdate',
      respond: (res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"gpc":true}'); },
      expectPresent: true,
      expectValid: true,
    },
    {
      label: '200 valid {"gpc":true,"lastUpdate":"2026-12-07"}',
      respond: (res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"gpc":true,"lastUpdate":"2026-12-07"}'); },
      expectPresent: true,
      expectValid: true,
    },
  ];

  let activeCase = gpcCases[0];
  let gpcHeadersSeen = [];

  // Page suppresses PostHog when Sec-GPC: 1 is sent, so /.well-known/gpc.json validity solely decides REDLINE-WEB-004.
  const srv = await startLoopbackServer((req, res) => {
    const pathname = new URL(req.url, 'http://127.0.0.1').pathname;
    if (pathname === '/.well-known/gpc.json') {
      gpcHeadersSeen.push(req.headers['sec-gpc'] || '');
      activeCase.respond(res);
      return;
    }
    if (pathname === '/') {
      const hasGpc = req.headers['sec-gpc'] === '1';
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
        'Permissions-Policy': 'geolocation=(), camera=(), microphone=(), browsing-topics=()',
        'Content-Security-Policy': "default-src 'self'",
      });
      res.end(
        `<!doctype html><html><head>${
          hasGpc ? '' : '<script src="https://us.i.posthog.com/static/array.js"></script>'
        }</head><body><a href="/privacy">Privacy Policy</a><a href="/dsar">Delete Account</a></body></html>`
      );
      return;
    }
    if (pathname === '/privacy') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><body>We use PostHog analytics and honor Sec-GPC: 1 signals.</body></html>');
      return;
    }
    res.writeHead(404);
    res.end('Not Found');
  });
  t.after(() => srv.close());

  for (const tc of gpcCases) {
    activeCase = tc;
    gpcHeadersSeen = [];

    const scan = await runWebPrivacyScan(srv.origin + '/', {
      root: tmpDir,
      collector: 'http',
      env: makeCleanEnv(),
    });

    assert.equal(scan.summary.framing, REQUIRED_FRAMING);
    assert.equal(scan.summary.gpcStatus.wellKnownPresent, tc.expectPresent, `${tc.label}: wellKnownPresent mismatch`);
    assert.equal(scan.summary.gpcStatus.wellKnownValid, tc.expectValid, `${tc.label}: wellKnownValid mismatch`);
    assert.equal(scan.summary.gpcStatus.honored, tc.expectValid, `${tc.label}: honored mismatch`);
    assert.equal(scan.summary.gpcStatus.suppressedCount, 1, `${tc.label}: expected 1 suppressed tracker in Pass 2`);
    assert.deepEqual(gpcHeadersSeen, ['1'], `${tc.label}: /.well-known/gpc.json request must carry Sec-GPC: 1`);

    const hasRule004 = scan.fullResult.findings.some((f) => f.ruleId === 'REDLINE-WEB-004');
    assert.equal(hasRule004, !tc.expectValid, `${tc.label}: REDLINE-WEB-004 should be ${!tc.expectValid}`);
  }
});

// ============================================================================
// 2. Pass 1 (No GPC) vs Pass 2 (Sec-GPC: 1) Diff Verification
// ============================================================================

test('Tier 1 web-scanner: Pass 1 (no GPC) vs Pass 2 (Sec-GPC: 1) diff detects full, partial, cookie-leak, and swapped suppression', async (t) => {
  const tmpDir = makeTempDir('rl-t1-gpc-diff-');
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const scenarios = [
    {
      name: 'full-suppression',
      gpcValid: true,
      pass1Scripts: [
        'https://us.i.posthog.com/static/array.js',
        'https://connect.facebook.net/en_US/fbevents.js',
      ],
      pass2Scripts: [],
      pass1Cookies: ['_fbp=fb.1.111; Path=/; Secure; SameSite=Lax'],
      pass2Cookies: [],
      expectHonored: true,
      expectSuppressed: 2,
      expectPersistingTrackers: [],
      expectPersistingCookies: [],
      expectRule004: false,
    },
    {
      name: 'partial-suppression',
      gpcValid: true,
      pass1Scripts: [
        'https://us.i.posthog.com/static/array.js',
        'https://connect.facebook.net/en_US/fbevents.js',
      ],
      pass2Scripts: ['https://connect.facebook.net/en_US/fbevents.js'],
      pass1Cookies: [],
      pass2Cookies: [],
      expectHonored: false,
      expectSuppressed: 1,
      expectPersistingTrackers: ['meta-pixel'],
      expectPersistingCookies: [],
      expectRule004: true,
    },
    {
      name: 'cookie-persists-under-gpc',
      gpcValid: true,
      pass1Scripts: ['https://us.i.posthog.com/static/array.js'],
      pass2Scripts: [],
      pass1Cookies: ['_ga=GA1.2.123.456; Path=/; Secure; SameSite=Lax'],
      pass2Cookies: ['_ga=GA1.2.123.456; Path=/; Secure; SameSite=Lax'],
      expectHonored: false,
      expectSuppressed: 1, // posthog suppressed, google-analytics cookie persists
      expectPersistingTrackers: ['google-analytics'],
      expectPersistingCookies: ['_ga'],
      expectRule004: true,
    },
    {
      name: 'tracker-swapped-under-gpc',
      gpcValid: true,
      pass1Scripts: ['https://us.i.posthog.com/static/array.js'],
      pass2Scripts: ['https://cdn.mxpnl.com/libs/mixpanel-2-latest.min.js'],
      pass1Cookies: [],
      pass2Cookies: [],
      expectHonored: false,
      expectSuppressed: 1, // posthog removed in Pass 2, mixpanel introduced in Pass 2
      expectPersistingTrackers: ['mixpanel'],
      expectPersistingCookies: [],
      expectRule004: true,
    },
  ];

  let current = scenarios[0];
  let requestLog = [];

  const srv = await startLoopbackServer((req, res) => {
    const pathname = new URL(req.url, 'http://127.0.0.1').pathname;
    if (pathname === '/') {
      const secGpc = req.headers['sec-gpc'] || null;
      requestLog.push({ pathname, secGpc });
      const isPass2 = secGpc === '1';
      const scripts = isPass2 ? current.pass2Scripts : current.pass1Scripts;
      const cookies = isPass2 ? current.pass2Cookies : current.pass1Cookies;
      const headers = {
        'Content-Type': 'text/html; charset=utf-8',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
        'Permissions-Policy': 'geolocation=(), camera=(), microphone=(), browsing-topics=()',
        'Content-Security-Policy': "default-src 'self'",
      };
      if (cookies.length > 0) headers['Set-Cookie'] = cookies;
      res.writeHead(200, headers);
      res.end(
        `<!doctype html><html><head>${scripts
          .map((s) => `<script src="${s}"></script>`)
          .join('')}</head><body><a href="/privacy">Privacy Policy</a><a href="/do-not-sell">Do Not Sell</a><a href="/dsar">DSAR</a></body></html>`
      );
      return;
    }
    if (pathname === '/.well-known/gpc.json') {
      if (current.gpcValid) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ gpc: true, lastUpdate: '2026-12-07' }));
      } else {
        res.writeHead(404);
        res.end('Not Found');
      }
      return;
    }
    if (pathname === '/privacy') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><body>We disclose PostHog, Meta Pixel, Mixpanel, and Google Analytics.</body></html>');
      return;
    }
    res.writeHead(404);
    res.end('Not Found');
  });
  t.after(() => srv.close());

  for (const sc of scenarios) {
    current = sc;
    requestLog = [];

    const scan = await runWebPrivacyScan(srv.origin + '/', {
      root: tmpDir,
      collector: 'http',
      env: makeCleanEnv(),
    });

    assert.equal(requestLog.length, 2, `${sc.name}: expected exactly 2 main-document passes`);
    assert.equal(requestLog[0].secGpc, null, `${sc.name}: Pass 1 must NOT send Sec-GPC`);
    assert.equal(requestLog[1].secGpc, '1', `${sc.name}: Pass 2 MUST send Sec-GPC: 1`);

    assert.equal(scan.summary.gpcStatus.honored, sc.expectHonored, `${sc.name}: honored mismatch`);
    assert.equal(scan.summary.gpcStatus.suppressedCount, sc.expectSuppressed, `${sc.name}: suppressedCount mismatch`);
    assert.deepEqual(
      scan.summary.gpcStatus.persistingTrackersUnderGpc,
      sc.expectPersistingTrackers,
      `${sc.name}: persistingTrackersUnderGpc mismatch`
    );
    assert.deepEqual(
      scan.summary.gpcStatus.persistingCookiesUnderGpc,
      sc.expectPersistingCookies,
      `${sc.name}: persistingCookiesUnderGpc mismatch`
    );

    const has004 = scan.fullResult.findings.some((f) => f.ruleId === 'REDLINE-WEB-004');
    assert.equal(has004, sc.expectRule004, `${sc.name}: REDLINE-WEB-004 mismatch`);
  }
});

// ============================================================================
// 3. verifyDnsRebindingGuard Comprehensive SSRF & Rebinding Edge Cases
// ============================================================================

test('Tier 1 web-scanner: verifyDnsRebindingGuard allows stable public/loopback targets and rejects rebinding, blocked IPs, empty, and DNS errors', async () => {
  // 1. Loopback & IP literals skip DNS lookup cleanly
  let lookupCalls = 0;
  const countingLookup = async () => {
    lookupCalls += 1;
    return [{ address: '93.184.216.34' }];
  };
  for (const directHost of ['127.0.0.1', '::1', 'localhost', 'app.localhost', '93.184.216.34']) {
    const res = await verifyDnsRebindingGuard(directHost, { lookupFn: countingLookup });
    assert.equal(res.skipped, true, `Expected skipped=true for ${directHost}`);
  }
  assert.equal(lookupCalls, 0, 'Direct IPs and localhost must not invoke DNS lookupFn');

  // 2. Stable public IPv4 & dual-stack IPv4+IPv6 pass and normalize/dedupe/sort
  const stableV4 = await verifyDnsRebindingGuard('stable.example.com', {
    lookupFn: async () => [{ address: '93.184.216.34' }, { address: '93.184.216.34' }],
  });
  assert.equal(stableV4.skipped, false);
  assert.deepEqual(stableV4.addresses, ['93.184.216.34']);

  let orderToggle = 0;
  const stableDual = await verifyDnsRebindingGuard('dual.example.com', {
    lookupFn: async () =>
      orderToggle++ === 0
        ? [{ address: '2606:2800:220:1:248:1893:25c8:1946' }, { address: '93.184.216.34' }]
        : [{ address: '93.184.216.34' }, { address: '2606:2800:220:1:248:1893:25c8:1946' }],
  });
  assert.equal(stableDual.skipped, false);
  assert.deepEqual(stableDual.addresses, ['2606:2800:220:1:248:1893:25c8:1946', '93.184.216.34']);

  // 3. Rebinding shifts between consecutive lookups fail closed with WEB_SCAN_SSRF_BLOCKED
  const rebindVectors = [
    { name: 'public->imds', first: ['93.184.216.34'], second: ['169.254.169.254'] },
    { name: 'public->loopback', first: ['93.184.216.34'], second: ['127.0.0.1'] },
    { name: 'publicA->publicB', first: ['93.184.216.34'], second: ['198.51.100.10'] },
    { name: 'ipv4->ipv6', first: ['93.184.216.34'], second: ['2606:2800:220:1:248:1893:25c8:1946'] },
    { name: 'set-shrink', first: ['93.184.216.34', '198.51.100.10'], second: ['93.184.216.34'] },
  ];
  for (const vec of rebindVectors) {
    let call = 0;
    await assert.rejects(
      () =>
        verifyDnsRebindingGuard(`${vec.name}.attacker.example`, {
          lookupFn: async () => (call++ === 0 ? vec.first : vec.second).map((address) => ({ address })),
        }),
      (err) => err && err.code === 'WEB_SCAN_SSRF_BLOCKED',
      `Expected WEB_SCAN_SSRF_BLOCKED for rebinding vector ${vec.name}`
    );
  }

  // 4. Stable resolution to blocked/metadata/loopback/transition IPs fails closed
  const blockedIps = [
    '169.254.169.254',
    '100.100.100.200',
    '0.0.0.0',
    '127.0.0.1',
    '127.0.1.5',
    '224.0.0.1',
    '::',
    '::1',
    'fd00:ec2::254',
    'fe80::1',
    'ff02::1',
    '::ffff:169.254.169.254',
    '::ffff:127.0.0.1',
    '64:ff9b::a9fe:a9fe',
    '64:ff9b:1::1',
    '2002:a9fe:a9fe::1',
    '2001:0000::1',
  ];
  for (const ip of blockedIps) {
    await assert.rejects(
      () => verifyDnsRebindingGuard('evil.example.com', { lookupFn: async () => [{ address: ip }] }),
      (err) => err && err.code === 'WEB_SCAN_SSRF_BLOCKED',
      `Expected WEB_SCAN_SSRF_BLOCKED when DNS resolves to ${ip}`
    );
  }

  // 5. Empty hostname, empty DNS records, and DNS lookup failures fail closed
  await assert.rejects(
    () => verifyDnsRebindingGuard('   '),
    (err) => err && err.code === 'WEB_SCAN_SSRF_BLOCKED'
  );
  await assert.rejects(
    () => verifyDnsRebindingGuard('nodata.example.com', { lookupFn: async () => [] }),
    (err) => err && err.code === 'WEB_SCAN_SSRF_BLOCKED'
  );
  await assert.rejects(
    () =>
      verifyDnsRebindingGuard('nxdomain.example.com', {
        lookupFn: async () => { throw new Error('ENOTFOUND nxdomain.example.com'); },
      }),
    (err) => err && err.code === 'WEB_SCAN_DNS_FAILED'
  );
});

// ============================================================================
// 4. Dynamic JS Tracker Detection Over Loopback 127.0.0.1:0 Fixtures
// ============================================================================

test('Tier 1 web-scanner: detects dynamic inline & same-origin JS trackers over 127.0.0.1:0 while ignoring commented-out code', async (t) => {
  const tmpDir = makeTempDir('rl-t1-dynjs-');
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  // Fixture A: Inline dynamic script injection, fetch, sendBeacon, protocol-relative URL, and localStorage write
  const inlineDynServer = await startLoopbackServer((req, res) => {
    const pathname = new URL(req.url, 'http://127.0.0.1').pathname;
    if (pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html><head>
        <script>
          (function() {
            var s = document.createElement('script');
            s.src = 'https://cdn.amplitude.com/script/proj123.js';
            document.head.appendChild(s);
            fetch('https://api.segment.io/v1/t', { method: 'POST', body: '{}' });
            navigator.sendBeacon('https://in.hotjar.com/api/v2/client/sites/42', '{}');
            var p = '//snap.licdn.com/li.lms-analytics/insight.min.js';
            localStorage.setItem('ph_distinct_id', 'user-42');
          })();
        </script>
      </head><body><h1>Dynamic Inline Trackers</h1><a href="/privacy">Privacy Policy</a></body></html>`);
      return;
    }
    if (pathname === '/privacy') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><body>We do not use third-party trackers.</body></html>');
      return;
    }
    res.writeHead(404);
    res.end('Not Found');
  });
  t.after(() => inlineDynServer.close());

  // Fixture B: Same-origin external /static/app.js bundle that dynamically fires Mixpanel on Pass 1 & suppresses on Sec-GPC: 1
  const sameOriginBundleServer = await startLoopbackServer((req, res) => {
    const pathname = new URL(req.url, 'http://127.0.0.1').pathname;
    const hasGpc = req.headers['sec-gpc'] === '1';
    if (pathname === '/') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
        'Permissions-Policy': 'geolocation=(), camera=(), microphone=(), browsing-topics=()',
        'Content-Security-Policy': "default-src 'self'",
      });
      res.end(`<!doctype html><html><head>
        <script src="/static/app.js"></script>
      </head><body><h1>Same-Origin Bundle</h1><a href="/privacy">Privacy Policy</a><a href="/dsar">Delete Data</a></body></html>`);
      return;
    }
    if (pathname === '/static/app.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
      res.end(
        hasGpc
          ? '/* GPC active: analytics disabled */\nconsole.log("clean");'
          : 'fetch("https://api.mixpanel.com/track", { method: "POST" });\nlocalStorage.setItem("mp_project_mixpanel", "1");'
      );
      return;
    }
    if (pathname === '/.well-known/gpc.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ gpc: true, lastUpdate: '2026-12-07' }));
      return;
    }
    if (pathname === '/privacy') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><body>We use Mixpanel analytics and honor Sec-GPC: 1.</body></html>');
      return;
    }
    res.writeHead(404);
    res.end('Not Found');
  });
  t.after(() => sameOriginBundleServer.close());

  // Fixture C: Clean page with only commented-out tracker references -> 0 trackers, CLEAR
  const commentedServer = await startLoopbackServer((req, res) => {
    const pathname = new URL(req.url, 'http://127.0.0.1').pathname;
    if (pathname === '/') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Referrer-Policy': 'no-referrer',
        'Permissions-Policy': 'geolocation=(), camera=(), microphone=(), browsing-topics=()',
        'Content-Security-Policy': "default-src 'self'",
      });
      res.end(`<!doctype html><html><head>
        <script>
          // Removed legacy trackers:
          // posthog.init('phc_old');
          /*
           * fetch('https://api.segment.io/v1/t');
           * localStorage.setItem('ph_distinct_id', 'old');
           */
          console.log('strictly privacy-first');
        </script>
      </head><body><h1>Clean Page</h1><a href="/privacy">Privacy Policy</a></body></html>`);
      return;
    }
    if (pathname === '/privacy') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><body>We do not use third-party tracking or cookies.</body></html>');
      return;
    }
    res.writeHead(404);
    res.end('Not Found');
  });
  t.after(() => commentedServer.close());

  // Assert Fixture A
  const dynScan = await runWebPrivacyScan(inlineDynServer.origin + '/', {
    root: tmpDir,
    collector: 'http',
    env: makeCleanEnv(),
  });
  const dynIds = new Set(dynScan.summary.preConsentTrackers.map((x) => x.id));
  for (const expectedId of ['amplitude', 'segment', 'hotjar', 'linkedin-insight', 'posthog']) {
    assert.ok(dynIds.has(expectedId), `Expected dynamic JS tracker "${expectedId}" in [${[...dynIds].join(', ')}]`);
  }
  const dynRules = new Set(dynScan.fullResult.findings.map((f) => f.ruleId));
  assert.ok(dynRules.has('REDLINE-WEB-001'), 'Expected REDLINE-WEB-001 on dynamic JS trackers');
  assert.ok(dynRules.has('REDLINE-WEB-002'), 'Expected REDLINE-WEB-002 on localStorage ph_distinct_id write');
  assert.ok(dynRules.has('REDLINE-WEB-005'), 'Expected REDLINE-WEB-005 on no-tracking contradiction');
  assert.equal(dynScan.summary.verdict, 'BLOCK');

  // Assert Fixture B
  const bundleScan = await runWebPrivacyScan(sameOriginBundleServer.origin + '/', {
    root: tmpDir,
    collector: 'http',
    env: makeCleanEnv(),
  });
  const bundleIds = bundleScan.summary.preConsentTrackers.map((x) => x.id);
  assert.ok(bundleIds.includes('mixpanel'), 'Expected Mixpanel detected inside same-origin /static/app.js');
  assert.equal(bundleScan.summary.gpcStatus.honored, true, 'Same-origin bundle suppressed Mixpanel on Sec-GPC: 1');
  assert.equal(bundleScan.summary.gpcStatus.suppressedCount, 1);
  assert.equal(
    bundleScan.fullResult.findings.some((f) => f.ruleId === 'REDLINE-WEB-004'),
    false,
    'REDLINE-WEB-004 must not fire when same-origin JS suppresses tracker under Sec-GPC: 1'
  );

  // Assert Fixture C
  const cleanScan = await runWebPrivacyScan(commentedServer.origin + '/', {
    root: tmpDir,
    collector: 'http',
    env: makeCleanEnv(),
  });
  assert.equal(cleanScan.summary.verdict, 'CLEAR');
  assert.equal(cleanScan.summary.preConsentTrackers.length, 0);
  assert.equal(cleanScan.fullResult.findings.length, 0);
});
