'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const legalAudit = require('../engine/legal-audit');
const datasets = require('../engine/datasets');
const lawsSync = require('../engine/laws-sync');
const { runWebPrivacyScan } = require('../engine/web-scanner');
const { VALID_RULE_IDS } = require('../engine/web-rules-blob');
const { REQUIRED_FRAMING } = require('../hooks/ledger');

function makeTempDir(prefix = 'redline-t3-bench-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function sha256(content) {
  return crypto.createHash('sha256').update(content).digest('hex');
}

function writeFile(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, 'utf8');
}

function writeJsonFile(filePath, obj) {
  const raw = JSON.stringify(obj, null, 2) + '\n';
  writeFile(filePath, raw);
  return { raw, sha256: sha256(raw) };
}

function makeIsolatedEnv(tmpRoot) {
  const crewConfigDir = path.join(tmpRoot, 'crew-config');
  const fakeHome = path.join(tmpRoot, 'home');
  fs.mkdirSync(crewConfigDir, { recursive: true });
  fs.mkdirSync(fakeHome, { recursive: true });
  return {
    crewConfigDir,
    fakeHome,
    env: {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      CREW_CONFIG_DIR: crewConfigDir,
      CREW_ENCLAVE: '1',
      PATH: '',
    },
  };
}

function makeWebCleanEnv() {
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
// Benchmark 1: 36-Fixture Policy-Drift Corpus (>= 0.95 Recall, <= 0.05 FPR)
// ============================================================================

test('Tier 3 benchmark: 36-fixture policy-drift corpus achieves >= 0.95 recall and <= 0.05 false-positive rate', (t) => {
  const tmp = makeTempDir('rl-t3-drift-corpus-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { env, fakeHome } = makeIsolatedEnv(tmp);

  const corpus = [
    // --- 18 Planted Policy-Drift Fixtures (expectedDrift: true) ---
    {
      id: 'pos-01-undisclosed-posthog',
      expectedDrift: true,
      files: {
        'src/analytics.js': 'import posthog from "posthog-js";\nexport function boot(hasConsent) { if (hasConsent) posthog.init("phc_x"); }\n',
        'PRIVACY.md': '# Privacy Policy\nWe collect basic support email inquiries.\n',
      },
    },
    {
      id: 'pos-02-undisclosed-segment',
      expectedDrift: true,
      files: {
        'src/track.js': 'const { Analytics } = require("@segment/analytics-node");\nexport const a = new Analytics({ writeKey: "k" });\n',
        'PRIVACY.md': '# Privacy Policy\nWe store user preferences locally.\n',
      },
    },
    {
      id: 'pos-03-undisclosed-mixpanel',
      expectedDrift: true,
      files: {
        'src/events.js': 'import mixpanel from "mixpanel-browser";\nexport const send = (e) => mixpanel.track(e);\n',
      },
    },
    {
      id: 'pos-04-undisclosed-ga',
      expectedDrift: true,
      files: {
        'src/web.js': 'export function trackPage(hasConsent) { if (hasConsent) gtag("config", "G-ABC123"); }\n',
        'PRIVACY.md': '# Privacy Policy\nWe only process billing invoices via Stripe.\n',
      },
    },
    {
      id: 'pos-05-undisclosed-meta-pixel',
      expectedDrift: true,
      files: {
        'src/ads.js': 'export function trackAd(hasConsent) { if (hasConsent) fbq("init", "1234567890"); }\n',
        'PRIVACY.md': '# Privacy Policy\nWe use PostHog for product analytics.\n',
      },
    },
    {
      id: 'pos-06-undisclosed-sentry',
      expectedDrift: true,
      files: {
        'src/errors.js': 'import * as Sentry from "@sentry/node";\nSentry.init({ dsn: "https://ingest.sentry.io/123" });\n',
        'PRIVACY.md': '# Privacy Policy\nWe store your account email for login.\n',
      },
    },
    {
      id: 'pos-07-undisclosed-datadog',
      expectedDrift: true,
      files: {
        'src/rum.js': 'import { datadogRum } from "@datadog/browser-rum";\nexport function start(hasConsent) { if (hasConsent) datadogRum.init({ applicationId: "1" }); }\n',
        'PRIVACY.md': '# Privacy Policy\nWe do not share data with third-party monitoring services.\n',
      },
    },
    {
      id: 'pos-08-undisclosed-openai',
      expectedDrift: true,
      files: {
        'src/ai.js': 'import OpenAI from "openai";\nexport const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\n',
        'PRIVACY.md': '# Privacy Policy\nWe process account emails for authentication.\n',
      },
    },
    {
      id: 'pos-09-undisclosed-anthropic',
      expectedDrift: true,
      files: {
        'src/claude.js': 'import Anthropic from "@anthropic-ai/sdk";\nexport const claude = new Anthropic();\n',
        'PRIVACY.md': '# Privacy Policy\nWe process billing payments via Stripe.\n',
      },
    },
    {
      id: 'pos-10-undisclosed-stripe',
      expectedDrift: true,
      files: {
        'src/billing.js': 'import { loadStripe } from "@stripe/stripe-js";\nexport const initPay = () => loadStripe("pk_demo");\n',
        'PRIVACY.md': '# Privacy Policy\nWe collect basic usage metrics via PostHog.\n',
      },
    },
    {
      id: 'pos-11-undisclosed-custom-telemetry-endpoint',
      expectedDrift: true,
      files: {
        'src/beacon.js': 'export const ping = (ev) => fetch("https://telemetry.metrics-sink.io/v1/events", { method: "POST", body: JSON.stringify(ev) });\n',
        'PRIVACY.md': '# Privacy Policy\nWe only maintain local application logs.\n',
      },
    },
    {
      id: 'pos-12-undisclosed-sql-users-table',
      expectedDrift: true,
      files: {
        'db/schema.sql': 'CREATE TABLE users (\n  id SERIAL PRIMARY KEY,\n  email TEXT NOT NULL,\n  phone_number TEXT\n);\n',
        'PRIVACY.md': '# Privacy Policy\nThis application serves static public documentation.\n',
      },
    },
    {
      id: 'pos-13-undisclosed-prisma-phi',
      expectedDrift: true,
      files: {
        'prisma/schema.prisma': 'model Patient {\n  id Int @id\n  diagnosis String\n  medical_record String\n}\n',
        'PRIVACY.md': '# Privacy Policy\nWe collect general product usage analytics.\n',
      },
    },
    {
      id: 'pos-14-undisclosed-drizzle-payments',
      expectedDrift: true,
      files: {
        'src/db.ts': 'export const payments = pgTable("payments", { id: serial("id"), amount: integer("amount") });\n',
        'PRIVACY.md': '# Privacy Policy\nWe collect user profile emails for newsletter updates.\n',
      },
    },
    {
      id: 'pos-15-undisclosed-mongoose-events',
      expectedDrift: true,
      files: {
        'src/models.js': 'export const EventModel = mongoose.model("events", eventSchema);\n',
        'PRIVACY.md': '# Privacy Policy\nWe store billing invoices for paid accounts.\n',
      },
    },
    {
      id: 'pos-16-undisclosed-client-storage',
      expectedDrift: true,
      files: {
        'src/store.js': 'export function saveDraft(v) { localStorage.setItem("draft", v); indexedDB.open("app_cache", 1); }\n',
        'PRIVACY.md': '# Privacy Policy\nWe process account emails on our servers.\n',
      },
    },
    {
      id: 'pos-17-contradiction-zero-tracking',
      expectedDrift: true,
      expectBlock: true,
      files: {
        'src/tracker.js': 'export function boot(hasConsent) { if (hasConsent) { posthog.init("phc_x"); fetch("https://telemetry.acme-track.io/v1/collect", { method: "POST" }); } }\n',
        'PRIVACY.md': '# Privacy Policy\nWe perform zero tracking and zero telemetry across our platform.\n',
      },
    },
    {
      id: 'pos-18-contradiction-zero-personal-data',
      expectedDrift: true,
      expectBlock: true,
      files: {
        'db/init.sql': 'CREATE TABLE users (\n  id INT PRIMARY KEY,\n  email VARCHAR(255),\n  full_name VARCHAR(255)\n);\n',
        'PRIVACY.md': '# Privacy Policy\nWe do not collect any personal data from visitors.\n',
      },
    },

    // --- 18 Compliant / Clean Fixtures (expectedDrift: false) ---
    {
      id: 'neg-01-pure-library',
      expectedDrift: false,
      files: {
        'src/math.js': 'export const add = (a, b) => a + b;\nexport const clamp = (v, lo, hi) => Math.min(Math.max(v, lo), hi);\n',
      },
    },
    {
      id: 'neg-02-disclosed-posthog',
      expectedDrift: false,
      files: {
        'src/analytics.js': 'import posthog from "posthog-js";\nexport function boot(hasConsent) { if (hasConsent) posthog.init("phc_x"); }\n',
        'PRIVACY.md': '# Privacy Policy\nWith your explicit opt-in consent, we use PostHog for product analytics.\n',
      },
    },
    {
      id: 'neg-03-disclosed-segment-mixpanel-docs-dir',
      expectedDrift: false,
      files: {
        'src/track.js': 'import mixpanel from "mixpanel-browser";\nconst { Analytics } = require("@segment/analytics-node");\nexport const run = (hasConsent) => { if (hasConsent) { mixpanel.init("m"); new Analytics({ writeKey: "k" }); } };\n',
        'docs/PRIVACY_POLICY.md': '# Privacy Policy\nWe disclose our analytics subprocessors: Segment and Mixpanel.\n',
      },
    },
    {
      id: 'neg-04-disclosed-sentry-datadog-legal-dir',
      expectedDrift: false,
      files: {
        'src/obs.js': 'import * as Sentry from "@sentry/node";\nimport { datadogRum } from "@datadog/browser-rum";\nexport function init(hasConsent) { Sentry.init({ dsn: "https://ingest.sentry.io/1" }); if (hasConsent) datadogRum.init({ applicationId: "1" }); }\n',
        'legal/PRIVACY.md': '# Privacy Policy\nWe use Sentry for error tracking and Datadog for performance observability.\n',
      },
    },
    {
      id: 'neg-05-disclosed-ai-subprocessors',
      expectedDrift: false,
      files: {
        'src/llm.js': 'import OpenAI from "openai";\nimport Anthropic from "@anthropic-ai/sdk";\nexport const o = new OpenAI();\nexport const a = new Anthropic();\n',
        'PRIVACY.md': '# Privacy Policy\nSee our subprocessor disclosures in SUBPROCESSORS.md.\n',
        'SUBPROCESSORS.md': '# Subprocessors\n- OpenAI (AI inference)\n- Anthropic (Claude AI inference)\n',
      },
    },
    {
      id: 'neg-06-disclosed-stripe-and-billing-table',
      expectedDrift: false,
      files: {
        'src/billing.js': 'import { loadStripe } from "@stripe/stripe-js";\nexport const s = () => loadStripe("pk_demo");\n',
        'db/billing.sql': 'CREATE TABLE payments (\n  id SERIAL PRIMARY KEY,\n  amount INT\n);\n',
        'PRIVACY.md': '# Privacy Policy\nPayments and billing transactions are processed via Stripe and recorded in our payments ledger.\n',
      },
    },
    {
      id: 'neg-07-disclosed-users-and-sessions',
      expectedDrift: false,
      files: {
        'db/auth.sql': 'CREATE TABLE users (id INT PRIMARY KEY, email TEXT);\nCREATE TABLE sessions (id INT PRIMARY KEY, user_id INT);\n',
        'PRIVACY.md': '# Privacy Policy\nWe store user account personal data (email) and login authentication session records.\n',
      },
    },
    {
      id: 'neg-08-disclosed-prisma-hipaa',
      expectedDrift: false,
      files: {
        'prisma/schema.prisma': 'model Patient {\n  id Int @id\n  diagnosis String\n}\n',
        'PRIVACY.md': '# Privacy Policy\nProtected Health Information (PHI) for patient records is handled under HIPAA safeguards.\n',
      },
    },
    {
      id: 'neg-09-disclosed-client-storage-privacy-dir',
      expectedDrift: false,
      files: {
        'src/storage.js': 'export function save(k, v) { localStorage.setItem(k, v); indexedDB.open("offline_db"); }\n',
        'privacy/cookie-policy.md': '# Cookie & Storage Notice\nWe use browser local storage and IndexedDB offline storage for UI preferences.\n',
      },
    },
    {
      id: 'neg-10-disclosed-custom-telemetry-endpoint',
      expectedDrift: false,
      files: {
        'src/metrics.js': 'export const report = (ev) => fetch("https://telemetry.acme-metrics.io/v1/events", { method: "POST", body: ev });\n',
        'PRIVACY.md': '# Privacy Policy\nWe transmit diagnostic telemetry data to telemetry.acme-metrics.io.\n',
      },
    },
    {
      id: 'neg-11-disclosed-cookies-geo-ip',
      expectedDrift: false,
      files: {
        'src/req.js': 'export function handle(req, res) { const ip = req.headers["x-forwarded-for"]; res.cookie("pref", "1"); navigator.geolocation.getCurrentPosition(() => {}); return ip; }\n',
        'PRIVACY.md': '# Privacy Policy\nWe use cookies, collect IP address headers for abuse prevention, and request geolocation when enabled.\n',
      },
    },
    {
      id: 'neg-12-commented-out-sdks',
      expectedDrift: false,
      files: {
        'src/clean.js': [
          '// Previously used trackers (all removed):',
          '// posthog.init("phc_removed");',
          '/* fetch("https://api.segment.io/v1/t"); */',
          '/* mixpanel.track("old_event"); */',
          'export const version = "2.0.0";',
          '',
        ].join('\n'),
      },
    },
    {
      id: 'neg-13-test-only-mocks',
      expectedDrift: false,
      files: {
        'src/index.js': 'export const greet = (n) => `Hello ${n}`;\n',
        'tests/analytics.test.js': 'import posthog from "posthog-js";\nposthog.init("mock");\nfetch("https://api.mixpanel.com/track");\n',
        'src/helper.spec.js': 'localStorage.setItem("test", "1");\n',
      },
    },
    {
      id: 'neg-14-benign-standard-urls',
      expectedDrift: false,
      files: {
        'src/links.js': [
          'export const DOCS = [',
          '  "https://www.w3.org/TR/gpc/",',
          '  "https://spdx.org/licenses/MIT.html",',
          '  "https://github.com/openasocket/RedLine",',
          '  "https://example.com/docs/getting-started",',
          '];',
          '',
        ].join('\n'),
      },
    },
    {
      id: 'neg-15-internal-cluster-urls',
      expectedDrift: false,
      files: {
        'src/internal.js': [
          'export const localPing = () => fetch("http://127.0.0.1:8080/telemetry");',
          'export const clusterPing = () => fetch("https://metrics.svc.cluster.local/ingest");',
          '',
        ].join('\n'),
      },
    },
    {
      id: 'neg-16-non-pii-schemas',
      expectedDrift: false,
      files: {
        'db/catalog.sql': [
          'CREATE TABLE products (id INT PRIMARY KEY, sku TEXT, price NUMERIC);',
          'CREATE TABLE feature_flags (flag_key TEXT PRIMARY KEY, enabled BOOLEAN);',
          '',
        ].join('\n'),
      },
    },
    {
      id: 'neg-17-disclosed-ga-meta-data-safety',
      expectedDrift: false,
      files: {
        'src/marketing.js': 'export function boot(hasConsent) { if (hasConsent) { gtag("config", "G-999"); fbq("init", "999"); } }\n',
        'PRIVACY.md': '# Privacy Policy\nWith consent we use Google Analytics and Meta Pixel.\n',
        'DATA_SAFETY.md': '# Data Safety\nDiscloses Google Analytics and Meta Pixel advertising telemetry.\n',
      },
    },
    {
      id: 'neg-18-disclosed-django-and-mistral',
      expectedDrift: false,
      files: {
        'app/models.py': 'class Subscriber(models.Model):\n    email = models.EmailField()\n',
        'app/ai.py': 'import requests\nrequests.post("https://api.mistral.ai/v1/chat/completions")\n',
        'PRIVACY.md': '# Privacy Policy\nWe store subscriber account email personal data and route AI prompts to Mistral.\n',
      },
    },
  ];

  assert.ok(corpus.length >= 30, `Corpus must have >= 30 fixtures (got ${corpus.length})`);

  let tp = 0;
  let fn = 0;
  let fp = 0;
  let tn = 0;
  const misclassified = [];

  for (const fx of corpus) {
    const repoDir = path.join(tmp, fx.id);
    writeJsonFile(path.join(repoDir, 'package.json'), { name: fx.id, version: '1.0.0', license: 'MIT' });
    writeFile(path.join(repoDir, 'LICENSE'), 'MIT License\n');
    for (const [rel, content] of Object.entries(fx.files)) {
      writeFile(path.join(repoDir, rel), content);
    }

    const report = legalAudit.runLegalAudit({
      root: repoDir,
      targetLicense: 'MIT',
      env,
      homeDir: fakeHome,
      enclave: true,
      disableExternalTools: true,
    });

    assert.equal(report.ok, true, `${fx.id}: runLegalAudit failed`);
    assert.equal(report.framing, REQUIRED_FRAMING);

    const detectedDrift = report.gates.policyMatchesCode !== 'PASS';
    if (fx.expectBlock) {
      assert.equal(report.verdict, 'BLOCK', `${fx.id}: contradiction must trigger BLOCK`);
    }

    if (fx.expectedDrift && detectedDrift) tp += 1;
    else if (fx.expectedDrift && !detectedDrift) {
      fn += 1;
      misclassified.push({ id: fx.id, kind: 'FN', gate: report.gates.policyMatchesCode });
    } else if (!fx.expectedDrift && detectedDrift) {
      fp += 1;
      misclassified.push({
        id: fx.id,
        kind: 'FP',
        gate: report.gates.policyMatchesCode,
        deltas: report.deltas.filter((d) => d.gate === 'policyMatchesCode').map((d) => d.message),
      });
    } else {
      tn += 1;
    }
  }

  const recall = tp / (tp + fn);
  const fpr = fp / (fp + tn);

  assert.ok(
    recall >= 0.95,
    `Policy-drift recall ${recall.toFixed(4)} < 0.95 (TP=${tp}, FN=${fn}, misclassified=${JSON.stringify(misclassified)})`
  );
  assert.ok(
    fpr <= 0.05,
    `Policy-drift FPR ${fpr.toFixed(4)} > 0.05 (FP=${fp}, TN=${tn}, misclassified=${JSON.stringify(misclassified)})`
  );
});

// ============================================================================
// Benchmark 2: All 12 REDLINE-WEB-001..012 Rules (12/12 Recall, 0% False BLOCK)
// ============================================================================

test('Tier 3 benchmark: REDLINE-WEB-001..012 achieves 12/12 recall on planted violations and 0% false BLOCK on compliant pages', async (t) => {
  const tmpDir = makeTempDir('rl-t3-web12-');
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const safeHeaders = {
    'Content-Type': 'text/html; charset=utf-8',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'geolocation=(), camera=(), microphone=(), browsing-topics=()',
    'Content-Security-Policy': "default-src 'self'",
  };

  // --- Planted violation fixtures targeting each of the 12 rules ---
  const violationScenarios = [
    {
      targetRule: 'REDLINE-WEB-001',
      label: 'pre-consent non-essential tracker egress',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, safeHeaders);
          res.end('<html><head><script src="https://us.i.posthog.com/static/array.js"></script></head><body><a href="/privacy">Privacy Policy</a><a href="/dsar">DSAR</a></body></html>');
          return;
        }
        if (p === '/privacy') { res.writeHead(200); res.end('<html><body>We use PostHog analytics.</body></html>'); return; }
        res.writeHead(404); res.end();
      },
    },
    {
      targetRule: 'REDLINE-WEB-002',
      label: 'pre-consent tracking cookie/storage write',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, { ...safeHeaders, 'Set-Cookie': ['_ga=GA1.2.1.2; Path=/; Secure; SameSite=Lax'] });
          res.end('<html><body><a href="/privacy">Privacy Policy</a><a href="/dsar">DSAR</a></body></html>');
          return;
        }
        if (p === '/privacy') { res.writeHead(200); res.end('<html><body>We use Google Analytics.</body></html>'); return; }
        res.writeHead(404); res.end();
      },
    },
    {
      targetRule: 'REDLINE-WEB-003',
      label: 'insecure auth session cookie missing HttpOnly/Secure/SameSite',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, { ...safeHeaders, 'Set-Cookie': ['session_id=abc123; Path=/'] });
          res.end('<html><body><a href="/privacy">Privacy Policy</a></body></html>');
          return;
        }
        if (p === '/privacy') { res.writeHead(200); res.end('<html><body>Standard session cookies.</body></html>'); return; }
        res.writeHead(404); res.end();
      },
    },
    {
      targetRule: 'REDLINE-WEB-004',
      label: 'ignores Sec-GPC: 1 and missing /.well-known/gpc.json',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, safeHeaders);
          res.end('<html><head><script src="https://connect.facebook.net/en_US/fbevents.js"></script></head><body><a href="/privacy">Privacy Policy</a><a href="/do-not-sell">Do Not Sell</a><a href="/dsar">DSAR</a></body></html>');
          return;
        }
        if (p === '/privacy') { res.writeHead(200); res.end('<html><body>We use Meta Pixel.</body></html>'); return; }
        res.writeHead(404); res.end();
      },
    },
    {
      targetRule: 'REDLINE-WEB-005',
      label: 'privacy policy claims zero tracking/cookies while firing tracker',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, safeHeaders);
          res.end('<html><head><script src="https://cdn.mxpnl.com/libs/mixpanel-2-latest.min.js"></script></head><body><a href="/privacy">Privacy Policy</a></body></html>');
          return;
        }
        if (p === '/privacy') { res.writeHead(200); res.end('<html><body>We use zero tracking or cookies on this website.</body></html>'); return; }
        res.writeHead(404); res.end();
      },
    },
    {
      targetRule: 'REDLINE-WEB-006',
      label: 'undisclosed third-party tracker missing from live privacy policy',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, safeHeaders);
          res.end('<html><head><script src="https://browser.sentry-cdn.com/7.0.0/bundle.min.js"></script></head><body><a href="/privacy">Privacy Policy</a><a href="/dsar">DSAR</a></body></html>');
          return;
        }
        if (p === '/privacy') { res.writeHead(200); res.end('<html><body>We only collect support emails.</body></html>'); return; }
        res.writeHead(404); res.end();
      },
    },
    {
      targetRule: 'REDLINE-WEB-007',
      label: 'missing privacy policy and DSAR surfaces',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, safeHeaders);
          res.end('<html><body><h1>No privacy links at all</h1></body></html>');
          return;
        }
        res.writeHead(404); res.end();
      },
    },
    {
      targetRule: 'REDLINE-WEB-008',
      label: 'unsafe Referrer-Policy: unsafe-url',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, { ...safeHeaders, 'Referrer-Policy': 'unsafe-url' });
          res.end('<html><body><a href="/privacy">Privacy Policy</a></body></html>');
          return;
        }
        if (p === '/privacy') { res.writeHead(200); res.end('<html><body>Privacy policy.</body></html>'); return; }
        res.writeHead(404); res.end();
      },
    },
    {
      targetRule: 'REDLINE-WEB-009',
      label: 'overly permissive Permissions-Policy allowing browsing-topics=*',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, { ...safeHeaders, 'Permissions-Policy': 'browsing-topics=*' });
          res.end('<html><body><a href="/privacy">Privacy Policy</a></body></html>');
          return;
        }
        if (p === '/privacy') { res.writeHead(200); res.end('<html><body>Privacy policy.</body></html>'); return; }
        res.writeHead(404); res.end();
      },
    },
    {
      targetRule: 'REDLINE-WEB-010',
      label: 'wildcard script-src * in Content-Security-Policy',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, { ...safeHeaders, 'Content-Security-Policy': "default-src 'self'; script-src *" });
          res.end('<html><body><a href="/privacy">Privacy Policy</a></body></html>');
          return;
        }
        if (p === '/privacy') { res.writeHead(200); res.end('<html><body>Privacy policy.</body></html>'); return; }
        res.writeHead(404); res.end();
      },
    },
    {
      targetRule: 'REDLINE-WEB-011',
      label: 'non-essential tracking cookie lifetime > 395 days',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, { ...safeHeaders, 'Set-Cookie': ['_ga=GA1.2.1.2; Path=/; Max-Age=63072000; Secure; SameSite=Lax'] });
          res.end('<html><body><a href="/privacy">Privacy Policy</a><a href="/dsar">DSAR</a></body></html>');
          return;
        }
        if (p === '/privacy') { res.writeHead(200); res.end('<html><body>We use Google Analytics.</body></html>'); return; }
        res.writeHead(404); res.end();
      },
    },
    {
      targetRule: 'REDLINE-WEB-012',
      label: 'embedded AI widget without AI transparency disclosure',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, safeHeaders);
          res.end('<html><head><script src="https://widget.kapa.ai/kapa-widget.bundle.js"></script></head><body><h1>Help Center</h1><a href="/privacy">Privacy Policy</a><a href="/dsar">DSAR</a></body></html>');
          return;
        }
        if (p === '/privacy') { res.writeHead(200); res.end('<html><body>We use OpenAI to answer support queries.</body></html>'); return; }
        res.writeHead(404); res.end();
      },
    },
    {
      targetRule: 'REDLINE-WEB-012',
      label: 'child-directed kids mode surface without age-gate/parental consent',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, safeHeaders);
          res.end('<html><body><h1>Kids Mode Learning App</h1><p>Fun games for children under-13!</p><a href="/privacy">Privacy Policy</a></body></html>');
          return;
        }
        if (p === '/privacy') { res.writeHead(200); res.end('<html><body>Welcome to our kids mode app.</body></html>'); return; }
        res.writeHead(404); res.end();
      },
    },
  ];

  // --- Compliant pages (must produce 0% false BLOCK verdicts) ---
  const compliantScenarios = [
    {
      name: 'compliant-01-minimal-static',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, safeHeaders);
          res.end('<html><body><h1>Static Docs</h1><a href="/privacy">Privacy Policy</a></body></html>');
          return;
        }
        if (p === '/.well-known/gpc.json') { res.writeHead(200); res.end('{"gpc":true}'); return; }
        if (p === '/privacy') { res.writeHead(200); res.end('<html><body>We do not use third-party tracking or cookies.</body></html>'); return; }
        res.writeHead(404); res.end();
      },
    },
    {
      name: 'compliant-02-auth-session-with-no-tracking-cookies-policy',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, {
            ...safeHeaders,
            'Set-Cookie': ['__Host-session=tok123; Path=/; HttpOnly; Secure; SameSite=Strict'],
          });
          res.end('<html><body><h1>Authenticated App</h1><a href="/privacy">Privacy Policy</a><a href="/dsar">Delete Account</a></body></html>');
          return;
        }
        if (p === '/.well-known/gpc.json') { res.writeHead(200); res.end('{"gpc":true}'); return; }
        if (p === '/privacy') {
          res.writeHead(200);
          res.end('<html><body>We do not use tracking cookies or third-party analytics. We only use a strictly necessary session cookie for authentication.</body></html>');
          return;
        }
        res.writeHead(404); res.end();
      },
    },
    {
      name: 'compliant-03-essential-stripe-disclosed',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, safeHeaders);
          res.end('<html><head><script src="https://js.stripe.com/v3/"></script></head><body><h1>Checkout</h1><a href="/privacy">Privacy Policy</a><a href="/dsar">Delete Account</a></body></html>');
          return;
        }
        if (p === '/.well-known/gpc.json') { res.writeHead(200); res.end('{"gpc":true}'); return; }
        if (p === '/privacy') {
          res.writeHead(200);
          res.end('<html><body>Payments are processed securely by Stripe. You can delete your account anytime.</body></html>');
          return;
        }
        res.writeHead(404); res.end();
      },
    },
    {
      name: 'compliant-04-disclosed-ai-widget-with-transparency',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, safeHeaders);
          res.end('<html><head><script src="https://widget.kapa.ai/kapa-widget.bundle.js"></script></head><body><h1>Docs</h1><p>This help widget is powered by AI and produces AI-generated responses.</p><a href="/privacy">Privacy Policy</a><a href="/dsar">DSAR</a></body></html>');
          return;
        }
        if (p === '/.well-known/gpc.json') { res.writeHead(200); res.end('{"gpc":true}'); return; }
        if (p === '/privacy') {
          res.writeHead(200);
          res.end('<html><body>Our AI assistant uses OpenAI as an artificial intelligence subprocessor. Data subject requests are handled via /dsar.</body></html>');
          return;
        }
        res.writeHead(404); res.end();
      },
    },
    {
      name: 'compliant-05-kids-portal-with-age-gate-and-parental-consent',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, safeHeaders);
          res.end('<html><body><h1>Kids Mode</h1><p>Age verification and verifiable parental consent are required before signup.</p><a href="/privacy">Privacy Policy</a></body></html>');
          return;
        }
        if (p === '/privacy') {
          res.writeHead(200);
          res.end('<html><body>We follow COPPA with an age gate and verifiable parental consent.</body></html>');
          return;
        }
        res.writeHead(404); res.end();
      },
    },
    {
      name: 'compliant-06-b2b-with-coppa-non-applicability-disclaimer',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, safeHeaders);
          res.end('<html><body><h1>Enterprise B2B SaaS</h1><a href="/privacy">Privacy Policy</a></body></html>');
          return;
        }
        if (p === '/privacy') {
          res.writeHead(200);
          res.end('<html><body>Our service is not directed to children under 13, and we do not knowingly collect personal information from children under 13.</body></html>');
          return;
        }
        res.writeHead(404); res.end();
      },
    },
    {
      name: 'compliant-07-commented-out-legacy-scripts',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, safeHeaders);
          res.end('<html><head><script>// posthog.init("old");\n/* fetch("https://api.segment.io/v1/t"); */</script></head><body><a href="/privacy">Privacy Policy</a></body></html>');
          return;
        }
        if (p === '/privacy') { res.writeHead(200); res.end('<html><body>We use zero tracking or cookies.</body></html>'); return; }
        res.writeHead(404); res.end();
      },
    },
    {
      name: 'compliant-08-zero-tracker-no-gpc-file',
      handle: (req, res, p) => {
        if (p === '/') {
          res.writeHead(200, safeHeaders);
          res.end('<html><body><h1>Zero-Tracker Blog</h1><a href="/privacy">Privacy Policy</a></body></html>');
          return;
        }
        if (p === '/privacy') { res.writeHead(200); res.end('<html><body>Zero tracking and zero cookies.</body></html>'); return; }
        res.writeHead(404); res.end();
      },
    },
  ];

  let activeHandler = null;
  const srv = await startLoopbackServer((req, res) => {
    const pathname = new URL(req.url, 'http://127.0.0.1').pathname;
    activeHandler(req, res, pathname);
  });
  t.after(() => srv.close());

  // 1. Assert 12/12 rule recall on planted violations
  const triggeredRuleIds = new Set();
  for (const sc of violationScenarios) {
    activeHandler = sc.handle;
    const scan = await runWebPrivacyScan(srv.origin + '/', {
      root: tmpDir,
      collector: 'http',
      env: makeWebCleanEnv(),
    });
    const ruleSet = new Set(scan.fullResult.findings.map((f) => f.ruleId));
    assert.ok(
      ruleSet.has(sc.targetRule),
      `Expected ${sc.targetRule} (${sc.label}) to fire; got [${[...ruleSet].join(', ')}]`
    );
    triggeredRuleIds.add(sc.targetRule);
  }

  assert.equal(VALID_RULE_IDS.length, 12);
  for (const ruleId of VALID_RULE_IDS) {
    assert.ok(triggeredRuleIds.has(ruleId), `Missing recall for rule ${ruleId}`);
  }
  assert.equal(triggeredRuleIds.size, 12, 'Must achieve 12/12 recall across REDLINE-WEB-001..012');

  // 2. Assert 0% false BLOCK verdicts (and CLEAR verdict) across all compliant pages
  let falseBlocks = 0;
  for (const sc of compliantScenarios) {
    activeHandler = sc.handle;
    const scan = await runWebPrivacyScan(srv.origin + '/', {
      root: tmpDir,
      collector: 'http',
      env: makeWebCleanEnv(),
    });
    if (scan.summary.verdict === 'BLOCK') {
      falseBlocks += 1;
    }
    assert.notEqual(
      scan.summary.verdict,
      'BLOCK',
      `${sc.name}: compliant page produced false BLOCK (${JSON.stringify(scan.fullResult.findings)})`
    );
    assert.equal(
      scan.summary.verdict,
      'CLEAR',
      `${sc.name}: expected CLEAR verdict, got ${scan.summary.verdict} (${JSON.stringify(scan.fullResult.findings)})`
    );
  }
  assert.equal(falseBlocks, 0, 'Must achieve 0% false BLOCK rate on compliant pages');
});

// ============================================================================
// Benchmark 3: 600-SPDX / 14-Privacy-Law Deterministic Lookup < 100 ms
// ============================================================================

test('Tier 3 benchmark: 600-SPDX and 14-privacy-law verified offline lookups complete deterministically in < 100 ms', async (t) => {
  const tmp = makeTempDir('rl-t3-perf-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { crewConfigDir, env } = makeIsolatedEnv(tmp);

  // 1. Seed SHA-256-verified 600-SPDX license bundle + OSADL matrix
  const spdxDir = path.join(crewConfigDir, 'datasets', 'spdx-osadl-licenses');
  const version = '2026.12.07';
  const spdxLicenses = [];
  const seededKnown = [
    { licenseId: 'MIT', name: 'MIT License', isOsiApproved: true },
    { licenseId: 'Apache-2.0', name: 'Apache License 2.0', isOsiApproved: true },
    { licenseId: 'BSD-3-Clause', name: 'BSD 3-Clause New or Revised License', isOsiApproved: true },
    { licenseId: 'GPL-2.0-only', name: 'GNU General Public License v2.0 only', isOsiApproved: true },
    { licenseId: 'GPL-3.0-only', name: 'GNU General Public License v3.0 only', isOsiApproved: true },
    { licenseId: 'AGPL-3.0-only', name: 'GNU Affero General Public License v3.0 only', isOsiApproved: true },
    { licenseId: 'MPL-2.0', name: 'Mozilla Public License 2.0', isOsiApproved: true },
    { licenseId: 'LGPL-3.0-only', name: 'GNU Lesser General Public License v3.0 only', isOsiApproved: true },
  ];
  for (const item of seededKnown) spdxLicenses.push({ ...item, isDeprecatedLicenseId: false });
  for (let i = seededKnown.length; i < 600; i += 1) {
    spdxLicenses.push({
      licenseId: `SPDX-Bench-${String(i).padStart(4, '0')}`,
      name: `Synthetic Benchmark License ${i}`,
      isOsiApproved: i % 2 === 0,
      isDeprecatedLicenseId: false,
      category: i % 10 === 0 ? 'weak-copyleft' : 'permissive',
    });
  }
  assert.equal(spdxLicenses.length, 600);

  const spdxFile = writeJsonFile(path.join(spdxDir, version, 'spdx.json'), {
    licenseListVersion: '3.25',
    licenses: spdxLicenses,
  });
  const osadlFile = writeJsonFile(path.join(spdxDir, version, 'osadl-matrix.json'), {
    matrix: {
      'Apache-2.0': { 'GPL-2.0-only': 'No', 'GPL-3.0-only': 'Yes', MIT: 'Yes' },
      MIT: { 'Apache-2.0': 'Yes', 'GPL-2.0-only': 'Yes', proprietary: 'Yes' },
      'AGPL-3.0-only': { proprietary: 'No', MIT: 'No' },
    },
  });
  writeJsonFile(path.join(spdxDir, 'current.json'), {
    dataset: 'spdx-osadl-licenses',
    version,
    updatedAt: '2026-12-07T00:00:00Z',
    files: [
      { path: 'spdx.json', sha256: spdxFile.sha256, role: 'spdx' },
      { path: 'osadl-matrix.json', sha256: osadlFile.sha256, role: 'osadl' },
    ],
  });

  // 2. Sync all 14 official privacy laws via local air-gapped mirror (enclave-safe, zero network)
  assert.equal(lawsSync.OFFICIAL_LAW_IDS.length, 14, 'Expected exactly 14 official privacy laws');
  const mirrorDir = path.join(tmp, 'laws-mirror');
  fs.mkdirSync(mirrorDir, { recursive: true });
  for (const lawId of lawsSync.OFFICIAL_LAW_IDS) {
    const src = lawsSync.OFFICIAL_LAW_SOURCES[lawId];
    writeJsonFile(path.join(mirrorDir, `${lawId}.json`), {
      controls: src.baselineControls,
    });
  }
  const syncRes = await lawsSync.syncPrivacyLaws({
    sourceDir: mirrorDir,
    enclave: true,
    root: tmp,
    env,
    version: '2026-12-07',
  });
  assert.equal(syncRes.ok, true);
  assert.equal(syncRes.syncedCount, 14);

  // Verify full 600-SPDX and 14-privacy-law indexes are loaded from verified local bundles
  const spdxIndex = datasets.loadDataset('spdx-osadl-licenses', { env });
  assert.equal(spdxIndex.source, 'local-verified');
  assert.equal(spdxIndex.licenses.size, 600);

  const lawsIndex = datasets.loadDataset('privacy-laws', { env });
  assert.equal(lawsIndex.source, 'local-verified');
  assert.equal(lawsIndex.syncedCount, 14);
  assert.ok(lawsIndex.controls.length >= 14);

  // Warm JIT once before measuring deterministic lookup latency
  datasets.querySpdxOsadl({ query: 'SPDX-Bench-0599' }, { env, enclave: true, useCrewCli: false });
  lawsSync.queryPrivacyLaws({ query: 'consent', limit: 20 }, { root: tmp, env, enclave: true });

  // Measure deterministic 600-SPDX + 14-privacy-law lookup pair across 3 repetitions
  const snapshots = [];
  for (let iter = 0; iter < 3; iter += 1) {
    const t0 = performance.now();
    const spdxExact = datasets.querySpdxOsadl({ query: 'SPDX-Bench-0599' }, { env, enclave: true, useCrewCli: false });
    const spdxCompatPair = datasets.querySpdxOsadl({ query: 'Apache-2.0->GPL-2.0-only' }, { env, enclave: true, useCrewCli: false });
    const lawConsent = lawsSync.queryPrivacyLaws({ query: 'consent', limit: 20 }, { root: tmp, env, enclave: true });
    const lawGpc = datasets.queryPrivacyLawsDataset({ domain: 'ccpa', query: 'gpc', limit: 10 }, { env, enclave: true, useCrewCli: false });
    const elapsedMs = performance.now() - t0;

    assert.equal(spdxExact.source, 'local-verified');
    assert.equal(spdxExact.results[0].spdxId, 'SPDX-Bench-0599');
    assert.equal(spdxCompatPair.compatibility.verdict, 'No');
    assert.equal(lawConsent.source, 'local-verified');
    assert.ok(lawConsent.returnedCount >= 1);
    assert.equal(lawGpc.source, 'local-verified');
    assert.equal(lawGpc.syncedCount, 14);
    assert.ok(lawGpc.returnedCount >= 1);

    assert.ok(
      elapsedMs < 100,
      `Iteration ${iter}: 600-SPDX + 14-privacy-law lookup took ${elapsedMs.toFixed(2)}ms (must be < 100ms)`
    );

    snapshots.push(JSON.stringify({ spdxExact, spdxCompatPair, lawConsent, lawGpc }));
  }

  // Determinism check: every iteration emits byte-for-byte identical output
  assert.equal(snapshots[0], snapshots[1], '600-SPDX / 14-law lookups must be byte-for-byte deterministic');
  assert.equal(snapshots[1], snapshots[2], '600-SPDX / 14-law lookups must be byte-for-byte deterministic');
});
