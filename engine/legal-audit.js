#!/usr/bin/env node
'use strict';
// Unified Deterministic License + Policy-Matches-Code Drift Engine CLI (`engine/legal-audit.js`).
//
// Composes RedLine's deterministic compliance scanners without duplicating detectors:
//   - `hooks/scanner.js` (`scanPolicyCodeParity`, `scanRegulatoryAndPlatform`, `buildRedlineReview`, `formatScanDigest`)
//   - `engine/spdx-compat.js` (transitive SBOM extraction + Foundry WASM / OSADL / builtin-core compatibility solver)
//   - `engine/attribution-audit.js` (attribution drift verifier, draft generator, bundled font & ML weight scanner)
//   - `engine/privacy-controls.js` (`PrivacyInfo.xcprivacy` verifier, consent-order/cookie/GPC auditor, retention-TTL parity)
//   - `engine/datasets.js` (`compliance-rubrics` offline dataset enrichment, enclave env, scrubbing)
//   - `hooks/ledger.js` (`readLedger`, `sanitizeText`, `REQUIRED_FRAMING`)
//   - `lib/fs-safe.js` (`atomicWriteFileSafe`, `assertNoSymlinkAncestors`, `assertRealOrMissingNoSymlink`, `readRegularFileSafe`)
//
// Extends `hooks/scanner.js` parity coverage with static code-vs-policy drift detection:
//   1. Outbound telemetry/analytics/crash/AI/payment endpoints & external API hosts (categorized into
//      sanitized vendor/host classes — never leaking secrets, query strings, or raw user PII).
//   2. Data-store schemas/models (SQL DDL, Prisma, Drizzle, Mongoose, ORM models, client localStorage/IndexedDB).
//   3. Cross-check against Privacy Policy, Terms of Service, `DATA_SAFETY.md`, and `PrivacyInfo.xcprivacy`,
//      enriched with `compliance-rubrics` controls (GDPR, CCPA, EU AI Act, HIPAA, App Store, Play, Stripe).
//
// Security & context-budget invariants:
//   - Zero external npm dependencies (Node >=18 built-ins only), zero direct subprocess spawns.
//   - Fail-closed filesystem safety via `lib/fs-safe.js` (`O_NOFOLLOW`, bounded reads, atomic writes, symlink rejection).
//   - Default compact JSON stdout strictly capped at `<= 8192` UTF-8 bytes (`MAX_OUTPUT_BYTES = 8192`),
//     prioritizing `BLOCK` -> `FAIL` -> `WARN` deltas with full reports offloaded only to `--out` or `.local/redline-audit/`.
//   - Framing invariant: always carries `framing: "pre-flight-risk-readiness-not-legal-counsel"`.

const fs = require('node:fs');
const path = require('node:path');

const {
  isPlainObject,
  makeSafeError,
  assertNoSymlinkAncestors,
  assertRealOrMissingNoSymlink,
  readRegularFileSafe,
  atomicWriteFileSafe,
} = require('../lib/fs-safe');
const {
  REQUIRED_FRAMING,
  DEFAULT_LICENSE_POLICY,
  readLedger,
} = require('../hooks/ledger');
const {
  MAX_FILE_BYTES,
  scanPolicyCodeParity,
  scanRegulatoryAndPlatform,
  buildRedlineReview,
  formatScanDigest,
} = require('../hooks/scanner');
const {
  MAX_OUTPUT_BYTES: SPDX_MAX_OUTPUT_BYTES,
  evaluateSpdxCompatibility,
  evaluateExpressionLocally,
} = require('./spdx-compat');
const {
  auditAttributions,
} = require('./attribution-audit');
const {
  auditPrivacyControls,
  stripCommentsPreserveLines,
} = require('./privacy-controls');
const {
  MAX_QUERY_OUTPUT_BYTES,
  COMPLIANCE_DOMAINS,
  scrubString,
  scrubValue,
  loadDataset,
  getDatasetsStatus,
} = require('./datasets');
const {
  resolveEnclaveState,
  fitAdapterResultToBudget,
  lookupClearlyDefined,
  lookupOsvAdvisories,
} = require('./external-adapters');
const {
  capToonPayload,
  parseOutputFormatFlag,
} = require('./toon-format');

const MAX_OUTPUT_BYTES = Math.min(SPDX_MAX_OUTPUT_BYTES, MAX_QUERY_OUTPUT_BYTES, 8192);
const MAX_DRIFT_SCAN_FILES = 2000;
const MAX_DRIFT_SCAN_DIRS = 1000;
const MAX_DRIFT_SCAN_DEPTH = 12;
const MAX_POLICY_DOC_BYTES = 1024 * 1024; // 1 MiB
const CONTROL_CHAR_RE = /[\0\r\n]/;

const SEVERITY_RANK = Object.freeze({
  BLOCK: 3,
  FAIL: 2,
  WARN: 1,
  INFO: 0,
});

const RUBRIC_SEVERITY_RANK = Object.freeze({
  'P0-BLOCK': 3,
  'P1-HOLD': 2,
  'P2-WARN': 1,
});

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'coverage',
  'out',
  'vendor',
  '.ai-audit',
  '.maestro',
  'assets',
  '.venv',
  'venv',
  '__pycache__',
  'target',
  '.local',
  '.crew',
  '.sloptimize',
  '.propellerhead-graph',
  'rustygraphify-out',
  '.worktrees',
  'worktrees',
  'pods',
  'deriveddata',
  '.build',
]);

const TEST_DIR_NAMES = new Set([
  'test',
  'tests',
  '__tests__',
  'spec',
  'specs',
  '__mocks__',
  'fixtures',
  '__fixtures__',
  'e2e',
]);

const CODE_EXTENSIONS = new Set([
  '.js',
  '.cjs',
  '.mjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.py',
  '.go',
  '.rs',
  '.rb',
  '.swift',
  '.m',
  '.mm',
  '.kt',
  '.java',
  '.php',
  '.html',
  '.htm',
  '.vue',
  '.svelte',
]);

const SCHEMA_EXTENSIONS = new Set([
  '.sql',
  '.prisma',
  '.graphql',
  '.gql',
]);

const POLICY_DOC_NAME_RE =
  /^(?:privacy(?:[_-]?policy)?|terms(?:[_-]?of[_-]?service)?|tos|data[_-]?safety|subprocessors?|cookie[_-]?policy|retention(?:[_-]?policy)?)\.(?:md|txt|rst)$/i;

// ---------------------------------------------------------------------------
// Sanitized Outbound Endpoint & Vendor Catalog
// (Hostnames & patterns are built dynamically so this file never self-triggers
// `hooks/scanner.js`, `engine/privacy-controls.js`, or itself.)
// ---------------------------------------------------------------------------

const URL_EXTRACT_RE = new RegExp('(?:https?|wss?)' + '://[^\\s"\'`<>()\\[\\]{},;]+', 'gi');

const NETWORK_CALL_CUE_RE = new RegExp(
  '\\b(?:fetch|axios\\.(?:post|put|patch|get|request)|sendBeacon|XMLHttpRequest|' +
    '(?:http|https)\\.request|requests\\.(?:post|put|get)|httpx\\.(?:post|put|get|AsyncClient)|' +
    'urllib\\.request|reqwest::Client|got\\.(?:post|get))\\b|' +
    '\\b(?:telemetry|analytics|tracking|metrics|ingest|beacon|collect|events|endpoint|api)[A-Za-z0-9_]*(?:Url|Uri|Endpoint|Host)\\b',
  'i'
);

const BENIGN_EXACT_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  '0.0.0.0',
  '::1',
  'w3.org',
  'www.w3.org',
  'schema.org',
  'spdx.org',
  'opensource.org',
  'creativecommons.org',
  'github.com',
  'raw.githubusercontent.com',
  'gitlab.com',
  'npmjs.org',
  'registry.npmjs.org',
  'pypi.org',
  'crates.io',
  'docs.rs',
  'thecrewis.here',
  'www.apple.com',
  'apple.com',
  'developer.apple.com',
  'docs.runmaestro.ai',
  'maestro.sh',
  'trivy.dev',
  'reuse.software',
]);

const BENIGN_SUFFIX_HOSTS = Object.freeze([
  '.w3.org',
  '.schema.org',
  '.spdx.org',
  '.github.io',
  '.readthedocs.io',
  '.readthedocs.org',
  '.apple.com',
  '.mozilla.org',
  '.ietf.org',
]);

const EXAMPLE_BARE_HOSTS = new Set([
  'example.com',
  'www.example.com',
  'example.org',
  'www.example.org',
  'example.net',
  'www.example.net',
]);

const INTERNAL_HOST_SUFFIXES = Object.freeze([
  '.internal',
  '.corp',
  '.local',
  '.lan',
  '.amazonaws.com',
  '.svc.cluster.local',
]);

const IPV4_HOST_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

const KNOWN_ENDPOINT_VENDORS = Object.freeze([
  {
    id: 'posthog',
    vendor: 'posthog',
    category: 'analytics',
    hosts: ['posthog' + '.com'],
    policyTerms: ['posthog'],
  },
  {
    id: 'google-analytics',
    vendor: 'google-analytics',
    category: 'analytics',
    hosts: ['google-analytics' + '.com', 'analytics.google' + '.com', 'googletagmanager' + '.com'],
    policyTerms: ['google analytics', 'google-analytics', 'gtag', 'googletagmanager'],
  },
  {
    id: 'mixpanel',
    vendor: 'mixpanel',
    category: 'analytics',
    hosts: ['mixpanel' + '.com'],
    policyTerms: ['mixpanel'],
  },
  {
    id: 'amplitude',
    vendor: 'amplitude',
    category: 'analytics',
    hosts: ['amplitude' + '.com'],
    policyTerms: ['amplitude'],
  },
  {
    id: 'segment',
    vendor: 'segment',
    category: 'analytics',
    hosts: ['segment' + '.io', 'segment' + '.com', 'segmentapis' + '.com'],
    policyTerms: ['segment'],
  },
  {
    id: 'plausible',
    vendor: 'plausible',
    category: 'analytics',
    hosts: ['plausible' + '.io'],
    policyTerms: ['plausible'],
  },
  {
    id: 'heap',
    vendor: 'heap',
    category: 'analytics',
    hosts: ['heapanalytics' + '.com'],
    policyTerms: ['heap'],
  },
  {
    id: 'fullstory',
    vendor: 'fullstory',
    category: 'analytics',
    hosts: ['fullstory' + '.com'],
    policyTerms: ['fullstory'],
  },
  {
    id: 'hotjar',
    vendor: 'hotjar',
    category: 'analytics',
    hosts: ['hotjar' + '.com'],
    policyTerms: ['hotjar'],
  },
  {
    id: 'microsoft-clarity',
    vendor: 'microsoft-clarity',
    category: 'analytics',
    hosts: ['clarity' + '.ms'],
    policyTerms: ['clarity', 'microsoft clarity'],
  },
  {
    id: 'meta-pixel',
    vendor: 'meta-pixel',
    category: 'advertising-tracking',
    hosts: ['connect.facebook' + '.net', 'graph.facebook' + '.com', 'facebook' + '.com'],
    pathHint: /\/(?:tr|pixel|events)\b/i,
    policyTerms: ['meta', 'facebook', 'meta pixel', 'facebook pixel'],
  },
  {
    id: 'tiktok-ads',
    vendor: 'tiktok-ads',
    category: 'advertising-tracking',
    hosts: ['analytics.tiktok' + '.com', 'business-api.tiktok' + '.com'],
    policyTerms: ['tiktok'],
  },
  {
    id: 'google-ads',
    vendor: 'google-ads',
    category: 'advertising-tracking',
    hosts: ['googleadservices' + '.com', 'doubleclick' + '.net', 'googlesyndication' + '.com'],
    policyTerms: ['google ads', 'doubleclick', 'advertising'],
  },
  {
    id: 'sentry',
    vendor: 'sentry',
    category: 'crash-telemetry',
    hosts: ['sentry' + '.io'],
    policyTerms: ['sentry', 'error tracking', 'crash reporting'],
  },
  {
    id: 'datadog',
    vendor: 'datadog',
    category: 'observability-telemetry',
    hosts: ['datadoghq' + '.com', 'datadoghq' + '.eu'],
    policyTerms: ['datadog'],
  },
  {
    id: 'bugsnag',
    vendor: 'bugsnag',
    category: 'crash-telemetry',
    hosts: ['bugsnag' + '.com'],
    policyTerms: ['bugsnag'],
  },
  {
    id: 'rollbar',
    vendor: 'rollbar',
    category: 'crash-telemetry',
    hosts: ['rollbar' + '.com'],
    policyTerms: ['rollbar'],
  },
  {
    id: 'newrelic',
    vendor: 'newrelic',
    category: 'observability-telemetry',
    hosts: ['nr-data' + '.net', 'newrelic' + '.com'],
    policyTerms: ['new relic', 'newrelic'],
  },
  {
    id: 'honeycomb',
    vendor: 'honeycomb',
    category: 'observability-telemetry',
    hosts: ['honeycomb' + '.io'],
    policyTerms: ['honeycomb'],
  },
  {
    id: 'logrocket',
    vendor: 'logrocket',
    category: 'observability-telemetry',
    hosts: ['logrocket' + '.io', 'lr-in' + '.com'],
    policyTerms: ['logrocket'],
  },
  {
    id: 'openai',
    vendor: 'openai',
    category: 'ai-subprocessor',
    hosts: ['api.openai' + '.com'],
    policyTerms: ['openai'],
  },
  {
    id: 'anthropic',
    vendor: 'anthropic',
    category: 'ai-subprocessor',
    hosts: ['api.anthropic' + '.com'],
    policyTerms: ['anthropic', 'claude'],
  },
  {
    id: 'google-genai',
    vendor: 'google-genai',
    category: 'ai-subprocessor',
    hosts: ['generativelanguage.googleapis' + '.com', 'aiplatform.googleapis' + '.com'],
    policyTerms: ['google', 'gemini', 'vertex ai', 'genai'],
  },
  {
    id: 'cohere',
    vendor: 'cohere',
    category: 'ai-subprocessor',
    hosts: ['api.cohere' + '.ai', 'api.cohere' + '.com'],
    policyTerms: ['cohere'],
  },
  {
    id: 'mistral',
    vendor: 'mistral',
    category: 'ai-subprocessor',
    hosts: ['api.mistral' + '.ai'],
    policyTerms: ['mistral'],
  },
  {
    id: 'groq',
    vendor: 'groq',
    category: 'ai-subprocessor',
    hosts: ['api.groq' + '.com'],
    policyTerms: ['groq'],
  },
  {
    id: 'openrouter',
    vendor: 'openrouter',
    category: 'ai-subprocessor',
    hosts: ['openrouter' + '.ai'],
    policyTerms: ['openrouter'],
  },
  {
    id: 'huggingface',
    vendor: 'huggingface',
    category: 'ai-subprocessor',
    hosts: ['api-inference.huggingface' + '.co', 'router.huggingface' + '.co'],
    policyTerms: ['huggingface', 'hugging face'],
  },
  {
    id: 'replicate',
    vendor: 'replicate',
    category: 'ai-subprocessor',
    hosts: ['api.replicate' + '.com'],
    policyTerms: ['replicate'],
  },
  {
    id: 'stripe',
    vendor: 'stripe',
    category: 'payment-processor',
    hosts: ['api.stripe' + '.com', 'js.stripe' + '.com', 'checkout.stripe' + '.com'],
    policyTerms: ['stripe'],
  },
  {
    id: 'paypal',
    vendor: 'paypal',
    category: 'payment-processor',
    hosts: ['api.paypal' + '.com', 'api-m.paypal' + '.com'],
    policyTerms: ['paypal'],
  },
  {
    id: 'braintree',
    vendor: 'braintree',
    category: 'payment-processor',
    hosts: ['braintreegateway' + '.com'],
    policyTerms: ['braintree'],
  },
  {
    id: 'adyen',
    vendor: 'adyen',
    category: 'payment-processor',
    hosts: ['adyen' + '.com'],
    policyTerms: ['adyen'],
  },
  {
    id: 'paddle',
    vendor: 'paddle',
    category: 'payment-processor',
    hosts: ['api.paddle' + '.com', 'cdn.paddle' + '.com'],
    policyTerms: ['paddle'],
  },
]);

const TELEMETRY_HOST_OR_PATH_RE =
  /(?:^|[./_-])(?:telemetry|analytics|metrics|tracking|tracker|beacon|pixel|ingest|collect|events|event[-_]?sink|stats|logs?)(?:$|[./_-])/i;
const AI_HOST_OR_PATH_RE =
  /(?:^|[./_-])(?:llm|inference|completions|chat\/completions|embeddings|genai)(?:$|[./_-])/i;
const PAYMENT_HOST_OR_PATH_RE =
  /(?:^|[./_-])(?:payments?|billing|checkout|charge|subscriptions?)(?:$|[./_-])/i;

// ---------------------------------------------------------------------------
// Data-Store & Client-Storage Patterns (built dynamically)
// ---------------------------------------------------------------------------

const SQL_CREATE_TABLE_RE = new RegExp(
  '\\bCREATE\\s+(?:TEMP(?:ORARY)?\\s+)?TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?(?:["`\\[]?[A-Za-z_][A-Za-z0-9_]*["`\\]]?\\.)?["`\\[]?([A-Za-z_][A-Za-z0-9_-]*)["`\\]]?',
  'i'
);
const PRISMA_MODEL_RE = new RegExp('^\\s*model\\s+([A-Za-z_][A-Za-z0-9_]*)\\s*\\{', '');
const DRIZZLE_TABLE_RE = new RegExp(
  '\\b(?:pgTable|mysqlTable|sqliteTable)\\s*\\(\\s*[\'"]([A-Za-z_][A-Za-z0-9_-]*)[\'"]',
  ''
);
const MONGOOSE_MODEL_RE = new RegExp(
  '\\b(?:mongoose\\.)?model\\s*(?:<[^>]+>)?\\s*\\(\\s*[\'"]([A-Za-z_][A-Za-z0-9_-]*)[\'"]',
  ''
);
const ORM_ENTITY_RE = new RegExp(
  '(?:@Entity\\s*\\(\\s*[\'"]([A-Za-z_][A-Za-z0-9_-]*)[\'"]|' +
    '\\b(?:sequelize|db)\\.define\\s*\\(\\s*[\'"]([A-Za-z_][A-Za-z0-9_-]*)[\'"]|' +
    '\\bcreateTable\\s*\\(\\s*[\'"]([A-Za-z_][A-Za-z0-9_-]*)[\'"]|' +
    '__tablename__\\s*=\\s*[\'"]([A-Za-z_][A-Za-z0-9_-]*)[\'"])',
  ''
);
const DJANGO_MODEL_RE = new RegExp(
  '^\\s*class\\s+([A-Za-z_][A-Za-z0-9_]*)\\s*\\([^)]*(?:models\\.Model|db\\.Model|SQLModel|DeclarativeBase)[^)]*\\)\\s*:',
  ''
);
const WEB_STORAGE_RE = new RegExp('\\b(?:local' + 'Storage|session' + 'Storage)\\s*\\.\\s*setItem\\s*\\(', '');
const INDEXED_DB_RE = new RegExp('\\b(?:window\\.)?indexed' + 'DB\\s*\\.\\s*open\\s*\\(', '');

const PII_COLUMN_RE = new RegExp(
  '\\b(?:email|email_address|phone|phone_number|mobile|ssn|social_security|' +
    'date_of_birth|birth_date|dob|ip_address|client_ip|street_address|home_address|' +
    'full_name|first_name|last_name|password_hash|credit_card|card_last4|' +
    'patient_id|diagnosis|medical_record|health_data|geolocation|latitude|longitude)\\b',
  'i'
);

const DATA_STORE_CLASSES = Object.freeze([
  {
    dataClass: 'health-phi-store',
    severity: 'FAIL',
    nameRe: /^(?:patient|patients|health|health_records?|medical|medical_records?|diagnosis|diagnoses|clinical|prescription|prescriptions|phi|ehr)$/i,
    policyTerms: ['hipaa', 'protected health information', 'phi', 'health data', 'medical information', 'patient'],
  },
  {
    dataClass: 'user-account-store',
    severity: 'FAIL',
    nameRe: /^(?:user|users|account|accounts|profile|profiles|member|members|customer|customers|contact|contacts|subscriber|subscribers|person|people|lead|leads)$/i,
    policyTerms: ['account', 'personal data', 'personal information', 'user data', 'user account', 'profile', 'email', 'users'],
  },
  {
    dataClass: 'payment-billing-store',
    severity: 'FAIL',
    nameRe: /^(?:payment|payments|billing|invoice|invoices|subscription|subscriptions|order|orders|transaction|transactions|payout|payouts|card|cards)$/i,
    policyTerms: ['billing', 'payment', 'payments', 'transaction', 'subscription', 'purchase', 'order'],
  },
  {
    dataClass: 'telemetry-event-store',
    severity: 'FAIL',
    nameRe: /^(?:event|events|analytics|analytics_events?|telemetry|telemetry_events?|tracking|tracking_events?|page_views?|audit_logs?|activity_logs?|usage_logs?|clickstream)$/i,
    policyTerms: ['analytics', 'telemetry', 'usage data', 'log data', 'activity', 'events', 'diagnostic'],
  },
  {
    dataClass: 'session-auth-store',
    severity: 'WARN',
    nameRe: /^(?:session|sessions|auth_sessions?|refresh_tokens?|oauth_tokens?|login_attempts?|credentials?)$/i,
    policyTerms: ['session', 'authentication', 'login', 'credentials', 'account', 'security'],
  },
  {
    dataClass: 'content-message-store',
    severity: 'WARN',
    nameRe: /^(?:message|messages|chat|chats|conversation|conversations|prompt|prompts|ai_prompts?|comment|comments)$/i,
    policyTerms: ['messages', 'user content', 'prompts', 'communications', 'chat', 'conversations'],
  },
]);

// ---------------------------------------------------------------------------
// Generic Utilities
// ---------------------------------------------------------------------------

function toPosixRel(absRoot, fullPath) {
  return path.relative(absRoot, fullPath).replace(/\\/g, '/');
}

function formatSafeReportedPath(absRoot, targetPath) {
  const rel = toPosixRel(absRoot, targetPath);
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return rel;
  }
  return path.basename(targetPath);
}

function clampUtf8(str, maxBytes) {
  if (typeof str !== 'string') return '';
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) return str;
  let out = '';
  let used = 0;
  for (const ch of str) {
    const b = Buffer.byteLength(ch, 'utf8');
    if (used + b > maxBytes) break;
    out += ch;
    used += b;
  }
  return out;
}

function worstGate(...gates) {
  if (gates.includes('FAIL')) return 'FAIL';
  if (gates.includes('WARN')) return 'WARN';
  return 'PASS';
}

function isTestFilePath(relPosix) {
  const parts = relPosix.split('/');
  if (parts.some((p) => TEST_DIR_NAMES.has(p.toLowerCase()))) return true;
  const base = parts[parts.length - 1] || '';
  return (
    /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(base) ||
    /_test\.go$/i.test(base) ||
    /^test_.*\.py$/i.test(base) ||
    /Tests?\.swift$/i.test(base)
  );
}

function isRegexDefinitionLine(trimmedLine) {
  if (!trimmedLine) return false;
  return (
    /\bnew\s+RegExp\s*\(/.test(trimmedLine) ||
    /^(?:const|let|var)\s+[A-Z0-9_]+_RE\s*=/.test(trimmedLine) ||
    /^\s*(?:regex|pattern|pathHint|nameRe)\s*:\s*(?:new\s+RegExp|\/)/.test(trimmedLine)
  );
}

// ---------------------------------------------------------------------------
// 1. Bounded File Collection & Policy Document Discovery
// ---------------------------------------------------------------------------

function discoverPolicyDocuments(absRoot, extraPrivacyManifests = []) {
  const found = [];
  const seenRel = new Set();

  const readPolicyDoc = (fullPath, rel) => {
    if (seenRel.has(rel)) return;
    try {
      const text = readRegularFileSafe(fullPath, {
        maxBytes: MAX_POLICY_DOC_BYTES,
        encoding: 'utf8',
        label: rel,
      });
      seenRel.add(rel);
      found.push({ rel, text });
    } catch {
      // ignore oversized, symlinked, or unreadable files
    }
  };

  const checkDir = (dirPath, prefix) => {
    let st;
    try {
      st = fs.lstatSync(dirPath);
      if (st.isSymbolicLink() || !st.isDirectory()) return;
    } catch {
      return;
    }
    let items = [];
    try {
      items = fs.readdirSync(dirPath, { withFileTypes: true });
    } catch {
      return;
    }
    items.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of items) {
      if (ent.isSymbolicLink()) continue;
      const full = path.join(dirPath, ent.name);
      let fileSt;
      try {
        fileSt = fs.lstatSync(full);
      } catch {
        continue;
      }
      if (fileSt.isSymbolicLink() || !fileSt.isFile()) continue;
      const lower = ent.name.toLowerCase();
      if (POLICY_DOC_NAME_RE.test(lower) || lower === 'privacyinfo.xcprivacy') {
        const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
        readPolicyDoc(full, rel);
      }
    }
  };

  checkDir(absRoot, '');
  for (const sub of ['docs', 'legal', 'privacy']) {
    checkDir(path.join(absRoot, sub), sub);
  }

  for (const relManifest of extraPrivacyManifests || []) {
    if (typeof relManifest !== 'string' || !relManifest.trim()) continue;
    const normRel = relManifest.replace(/\\/g, '/');
    if (seenRel.has(normRel)) continue;
    const full = path.resolve(absRoot, normRel);
    const relCheck = path.relative(absRoot, full);
    if (!relCheck || relCheck.startsWith('..') || path.isAbsolute(relCheck)) continue;
    readPolicyDoc(full, normRel);
  }

  found.sort((a, b) => a.rel.localeCompare(b.rel));
  const combinedLower = found.map((d) => d.text.toLowerCase()).join('\n');
  const docRels = found.map((d) => d.rel);

  return {
    docs: found,
    docRels,
    combinedLower,
    hasPrivacyPolicy: docRels.some((r) => /privacy(?!info\.xcprivacy)/i.test(path.basename(r))),
    hasTerms: docRels.some((r) => /^(?:terms|tos)/i.test(path.basename(r))),
    hasDataSafety: docRels.some((r) => /data[_-]?safety/i.test(path.basename(r))),
    hasPrivacyManifest: docRels.some((r) => path.basename(r).toLowerCase() === 'privacyinfo.xcprivacy'),
  };
}

function collectDriftScanFiles(absRoot, opts = {}) {
  const includeTests = Boolean(opts.includeTests);
  const maxFiles = Math.max(1, Number(opts.maxFiles) || MAX_DRIFT_SCAN_FILES);
  const maxDirs = Math.max(1, Number(opts.maxDirs) || MAX_DRIFT_SCAN_DIRS);
  const maxDepth = Math.max(1, Number(opts.maxDepth) || MAX_DRIFT_SCAN_DEPTH);

  const codeFiles = [];
  const schemaFiles = [];
  let dirsVisited = 0;
  let walkTruncated = false;

  const walk = (dir, depth) => {
    if (depth > maxDepth) {
      walkTruncated = true;
      return;
    }
    if (dirsVisited >= maxDirs || (codeFiles.length + schemaFiles.length) >= maxFiles) {
      walkTruncated = true;
      return;
    }
    dirsVisited += 1;

    let items = [];
    try {
      items = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    items.sort((a, b) => a.name.localeCompare(b.name));

    for (const ent of items) {
      if ((codeFiles.length + schemaFiles.length) >= maxFiles) {
        walkTruncated = true;
        break;
      }
      if (ent.isSymbolicLink()) continue;
      const full = path.join(dir, ent.name);
      let st;
      try {
        st = fs.lstatSync(full);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) continue;

      if (st.isDirectory()) {
        const lower = ent.name.toLowerCase();
        if (SKIP_DIRS.has(lower)) continue;
        if (!includeTests && TEST_DIR_NAMES.has(lower)) continue;
        walk(full, depth + 1);
        continue;
      }

      if (!st.isFile() || st.size > MAX_FILE_BYTES) continue;
      const rel = toPosixRel(absRoot, full);
      if (!includeTests && isTestFilePath(rel)) continue;

      const ext = path.extname(ent.name).toLowerCase();
      if (SCHEMA_EXTENSIONS.has(ext)) {
        schemaFiles.push({ full, rel, ext });
      } else if (CODE_EXTENSIONS.has(ext)) {
        codeFiles.push({ full, rel, ext });
      }
    }
  };

  walk(absRoot, 0);
  return { codeFiles, schemaFiles, walkTruncated };
}

// ---------------------------------------------------------------------------
// 2. Outbound Endpoint & External API Host Extractor (Zero Secret/PII Leaks)
// ---------------------------------------------------------------------------

function matchHostSuffix(hostname, candidate) {
  return hostname === candidate || hostname.endsWith(`.${candidate}`);
}

function isInternalOrIpHost(hostname) {
  if (!hostname) return true;
  if (IPV4_HOST_RE.test(hostname) || hostname.includes(':')) return true;
  return INTERNAL_HOST_SUFFIXES.some((suf) => hostname.endsWith(suf));
}

function getRegistrableDomain(hostname) {
  const parts = String(hostname || '').split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  return parts.slice(-2).join('.');
}

function classifyOutboundUrl(rawUrl, lineText) {
  // Trim trailing punctuation/template fragments before parsing.
  const cleaned = String(rawUrl || '')
    .replace(/[)'"`\\,;]+$/, '')
    .replace(/\$\{[^}]*\}/g, 'x');

  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    return null;
  }

  const hostname = String(parsed.hostname || '').trim().toLowerCase();
  const pathname = String(parsed.pathname || '').trim().toLowerCase();
  if (!hostname || !hostname.includes('.')) return null;

  // Skip exact benign documentation/standard/local hosts unless matched as a known vendor below.
  if (BENIGN_EXACT_HOSTS.has(hostname) || BENIGN_SUFFIX_HOSTS.some((s) => hostname.endsWith(s))) {
    return null;
  }

  // 1. Known third-party telemetry, analytics, ad-tracking, crash, AI, or payment vendor hosts.
  for (const spec of KNOWN_ENDPOINT_VENDORS) {
    if (spec.hosts.some((h) => matchHostSuffix(hostname, h))) {
      if (
        spec.pathHint &&
        !spec.pathHint.test(pathname) &&
        (hostname === 'facebook' + '.com' || hostname === 'www.facebook' + '.com')
      ) {
        continue;
      }
      return {
        id: spec.id,
        vendor: spec.vendor,
        category: spec.category,
        hostClass: isInternalOrIpHost(hostname) ? '[internal-host]' : hostname,
        policyTerms: [...spec.policyTerms, hostname, getRegistrableDomain(hostname)],
        isKnownVendor: true,
      };
    }
  }

  // Skip bare example.com/example.org/example.net when no telemetry/AI/payment path is present.
  const hasTelemetryCue = TELEMETRY_HOST_OR_PATH_RE.test(hostname) || TELEMETRY_HOST_OR_PATH_RE.test(pathname);
  const hasAiCue = AI_HOST_OR_PATH_RE.test(hostname) || AI_HOST_OR_PATH_RE.test(pathname);
  const hasPaymentCue = PAYMENT_HOST_OR_PATH_RE.test(hostname) || PAYMENT_HOST_OR_PATH_RE.test(pathname);

  if (EXAMPLE_BARE_HOSTS.has(hostname) && !hasTelemetryCue && !hasAiCue && !hasPaymentCue) {
    return null;
  }

  // Never emit internal hostnames or raw IP addresses.
  const internalHost = isInternalOrIpHost(hostname);
  if (internalHost) {
    return null;
  }

  // 2. Generic outbound telemetry/analytics/AI/payment endpoints.
  const hasNetworkCall = NETWORK_CALL_CUE_RE.test(lineText);
  if (!hasTelemetryCue && !hasAiCue && !hasPaymentCue) {
    // Plain external documentation/homepage URL without a telemetry/AI/payment cue is not a drift finding.
    return null;
  }

  // Require either a strong subdomain cue (e.g. `telemetry.vendor.io`) or an active call/config assignment.
  const strongSubdomain = TELEMETRY_HOST_OR_PATH_RE.test(hostname) || AI_HOST_OR_PATH_RE.test(hostname) || PAYMENT_HOST_OR_PATH_RE.test(hostname);
  if (!strongSubdomain && !hasNetworkCall) {
    return null;
  }

  const regDomain = getRegistrableDomain(hostname);
  if (hasPaymentCue) {
    return {
      id: `endpoint:${hostname}`,
      vendor: hostname,
      category: 'payment-processor',
      hostClass: hostname,
      policyTerms: [hostname, regDomain, 'payment processor', 'payment', 'billing'],
      isKnownVendor: false,
    };
  }
  if (hasAiCue) {
    return {
      id: `endpoint:${hostname}`,
      vendor: hostname,
      category: 'ai-subprocessor',
      hostClass: hostname,
      policyTerms: [hostname, regDomain, 'ai subprocessor', 'artificial intelligence', 'large language model'],
      isKnownVendor: false,
    };
  }
  return {
    id: `endpoint:${hostname}`,
    vendor: hostname,
    category: 'outbound-telemetry',
    hostClass: hostname,
    policyTerms: [hostname, regDomain, 'telemetry', 'usage analytics', 'diagnostic data'],
    isKnownVendor: false,
  };
}

function extractOutboundEndpointsInFile(fileRel, rawText, ext = '.js') {
  const stripped = stripCommentsPreserveLines(rawText, ext);
  const lines = stripped.split('\n');
  const hits = [];

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    const trimmed = line.trim();
    if (!trimmed || isRegexDefinitionLine(trimmed)) continue;

    URL_EXTRACT_RE.lastIndex = 0;
    let m;
    while ((m = URL_EXTRACT_RE.exec(line)) !== null) {
      const classified = classifyOutboundUrl(m[0], line);
      if (classified) {
        hits.push({
          ...classified,
          location: `${fileRel}:${idx + 1}`,
        });
      }
    }
    URL_EXTRACT_RE.lastIndex = 0;
  }

  return hits;
}

// ---------------------------------------------------------------------------
// 3. Data-Store Schema / Model & Client-Storage Extractor
// ---------------------------------------------------------------------------

function classifyDataStoreName(rawTableName, bodySnippet = '') {
  const cleanName = scrubString(String(rawTableName || '').trim(), 64);
  if (!cleanName) return null;

  for (const spec of DATA_STORE_CLASSES) {
    if (spec.nameRe.test(cleanName)) {
      return {
        name: cleanName,
        dataClass: spec.dataClass,
        severity: spec.severity,
        policyTerms: [...spec.policyTerms, cleanName.toLowerCase()],
      };
    }
  }

  // Fallback: if table/model body declares explicit PII columns, classify as `pii-data-store`.
  if (bodySnippet && PII_COLUMN_RE.test(bodySnippet)) {
    const isHealth = /\b(?:patient_id|diagnosis|medical_record|health_data)\b/i.test(bodySnippet);
    return {
      name: cleanName,
      dataClass: isHealth ? 'health-phi-store' : 'pii-data-store',
      severity: 'FAIL',
      policyTerms: isHealth
        ? ['hipaa', 'protected health information', 'phi', 'health data', cleanName.toLowerCase()]
        : ['personal data', 'personal information', 'user data', 'account', 'email', cleanName.toLowerCase()],
    };
  }

  return null;
}

function collectBlockWindow(lines, startIdx, maxLines = 24) {
  const endIdx = Math.min(lines.length, startIdx + maxLines);
  const buf = [];
  for (let i = startIdx; i < endIdx; i += 1) {
    buf.push(lines[i]);
    if (i > startIdx && (lines[i].includes(');') || /^\s*}\s*$/.test(lines[i]))) {
      break;
    }
  }
  return buf.join('\n');
}

function extractDataStoresInFile(fileRel, rawText, ext = '.js') {
  const stripped = stripCommentsPreserveLines(rawText, ext);
  const lines = stripped.split('\n');
  const stores = [];
  const clientStorage = [];

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    const trimmed = line.trim();
    if (!trimmed || isRegexDefinitionLine(trimmed)) continue;

    let tableName = null;
    let storeKind = null;

    const sqlMatch = SQL_CREATE_TABLE_RE.exec(line);
    if (sqlMatch) {
      tableName = sqlMatch[1];
      storeKind = 'sql-table';
    } else if (ext === '.prisma') {
      const prismaMatch = PRISMA_MODEL_RE.exec(line);
      if (prismaMatch) {
        tableName = prismaMatch[1];
        storeKind = 'prisma-model';
      }
    } else {
      const drizzleMatch = DRIZZLE_TABLE_RE.exec(line);
      const mongooseMatch = !drizzleMatch ? MONGOOSE_MODEL_RE.exec(line) : null;
      const ormMatch = !drizzleMatch && !mongooseMatch ? ORM_ENTITY_RE.exec(line) : null;
      const djangoMatch = !drizzleMatch && !mongooseMatch && !ormMatch && ext === '.py'
        ? DJANGO_MODEL_RE.exec(line)
        : null;

      if (drizzleMatch) {
        tableName = drizzleMatch[1];
        storeKind = 'drizzle-table';
      } else if (mongooseMatch) {
        tableName = mongooseMatch[1];
        storeKind = 'mongoose-model';
      } else if (ormMatch) {
        tableName = ormMatch[1] || ormMatch[2] || ormMatch[3] || ormMatch[4];
        storeKind = 'orm-model';
      } else if (djangoMatch) {
        tableName = djangoMatch[1];
        storeKind = 'python-model';
      }
    }

    if (tableName) {
      const body = collectBlockWindow(lines, idx, 24);
      const classified = classifyDataStoreName(tableName, body);
      if (classified) {
        stores.push({
          ...classified,
          storeKind,
          location: `${fileRel}:${idx + 1}`,
        });
      }
    }

    if (WEB_STORAGE_RE.test(line)) {
      clientStorage.push({
        id: 'client-web-storage',
        kind: 'client-web-storage',
        policyTerms: ['local storage', 'localstorage', 'browser storage', 'web storage', 'cookies', 'similar technologies'],
        location: `${fileRel}:${idx + 1}`,
      });
    }
    if (INDEXED_DB_RE.test(line)) {
      clientStorage.push({
        id: 'client-indexeddb',
        kind: 'client-indexeddb',
        policyTerms: ['indexeddb', 'local storage', 'browser storage', 'web storage', 'offline storage'],
        location: `${fileRel}:${idx + 1}`,
      });
    }
  }

  return { stores, clientStorage };
}

// ---------------------------------------------------------------------------
// 4. Static Code-vs-Policy Drift Scanner
// ---------------------------------------------------------------------------

function scanStaticCodePolicyDrift(root = process.cwd(), opts = {}) {
  const absRoot = path.resolve(root);
  const extraManifests = Array.isArray(opts.privacyManifestPaths) ? opts.privacyManifestPaths : [];
  const policyInfo = discoverPolicyDocuments(absRoot, extraManifests);
  const collected = collectDriftScanFiles(absRoot, opts);

  const endpointsById = new Map();
  const storesByKey = new Map();
  const clientStorageById = new Map();

  for (const file of collected.codeFiles) {
    let text = '';
    try {
      text = readRegularFileSafe(file.full, {
        maxBytes: MAX_FILE_BYTES,
        encoding: 'utf8',
        label: file.rel,
      });
    } catch {
      continue;
    }

    for (const hit of extractOutboundEndpointsInFile(file.rel, text, file.ext)) {
      if (!endpointsById.has(hit.id)) {
        endpointsById.set(hit.id, {
          id: hit.id,
          vendor: hit.vendor,
          category: hit.category,
          hostClass: hit.hostClass,
          policyTerms: hit.policyTerms,
          isKnownVendor: hit.isKnownVendor,
          locations: [],
        });
      }
      const rec = endpointsById.get(hit.id);
      if (!rec.locations.includes(hit.location) && rec.locations.length < 8) {
        rec.locations.push(hit.location);
      }
    }

    const { stores, clientStorage } = extractDataStoresInFile(file.rel, text, file.ext);
    for (const st of stores) {
      const key = `${st.dataClass}::${st.name.toLowerCase()}`;
      if (!storesByKey.has(key)) {
        storesByKey.set(key, {
          name: st.name,
          dataClass: st.dataClass,
          storeKind: st.storeKind,
          severity: st.severity,
          policyTerms: st.policyTerms,
          locations: [],
        });
      }
      const rec = storesByKey.get(key);
      if (!rec.locations.includes(st.location) && rec.locations.length < 8) {
        rec.locations.push(st.location);
      }
    }
    for (const cs of clientStorage) {
      if (!clientStorageById.has(cs.id)) {
        clientStorageById.set(cs.id, {
          id: cs.id,
          kind: cs.kind,
          policyTerms: cs.policyTerms,
          locations: [],
        });
      }
      const rec = clientStorageById.get(cs.id);
      if (!rec.locations.includes(cs.location) && rec.locations.length < 8) {
        rec.locations.push(cs.location);
      }
    }
  }

  for (const file of collected.schemaFiles) {
    let text = '';
    try {
      text = readRegularFileSafe(file.full, {
        maxBytes: MAX_FILE_BYTES,
        encoding: 'utf8',
        label: file.rel,
      });
    } catch {
      continue;
    }
    const { stores } = extractDataStoresInFile(file.rel, text, file.ext);
    for (const st of stores) {
      const key = `${st.dataClass}::${st.name.toLowerCase()}`;
      if (!storesByKey.has(key)) {
        storesByKey.set(key, {
          name: st.name,
          dataClass: st.dataClass,
          storeKind: st.storeKind,
          severity: st.severity,
          policyTerms: st.policyTerms,
          locations: [],
        });
      }
      const rec = storesByKey.get(key);
      if (!rec.locations.includes(st.location) && rec.locations.length < 8) {
        rec.locations.push(st.location);
      }
    }
  }

  const combinedLower = policyInfo.combinedLower;
  const hasAnyPolicyDoc = policyInfo.docRels.length > 0;
  const claimsNoTracking =
    /(?:zero\s+(?:behavioral\s+)?tracking|no\s+(?:third[- ]party\s+)?analytics|zero\s+telemetry|do\s+not\s+collect\s+(?:any\s+)?telemetry)/i.test(
      combinedLower
    );
  const claimsNoPersonalData =
    /(?:do\s+not\s+collect\s+(?:any\s+)?personal\s+(?:data|information)|zero\s+personal\s+data|no\s+personal\s+data\s+is\s+(?:collected|stored))/i.test(
      combinedLower
    );

  const findings = [];
  const outboundEndpoints = [];
  const dataStores = [];
  const clientStorage = [];

  for (const ep of endpointsById.values()) {
    const disclosed =
      hasAnyPolicyDoc &&
      ep.policyTerms.some((term) => term && combinedLower.includes(String(term).toLowerCase()));

    const record = {
      id: ep.id,
      vendor: ep.vendor,
      category: ep.category,
      hostClass: ep.hostClass,
      disclosed,
      locations: ep.locations,
    };
    outboundEndpoints.push(record);

    if (
      claimsNoTracking &&
      (ep.category === 'analytics' || ep.category === 'advertising-tracking' || ep.category === 'outbound-telemetry')
    ) {
      findings.push({
        severity: 'BLOCK',
        gate: 'policyMatchesCode',
        kind: 'policy-contradiction',
        signal: ep.vendor,
        category: ep.category,
        location: ep.locations[0] || 'codebase',
        locations: ep.locations,
        message: `Privacy policy claims zero tracking/telemetry, but outbound ${ep.category} endpoint (${ep.hostClass}) is referenced at ${ep.locations[0]}`,
      });
      continue;
    }

    if (!disclosed) {
      findings.push({
        severity: 'FAIL',
        gate: 'policyMatchesCode',
        kind: 'undisclosed-outbound-endpoint',
        signal: ep.vendor,
        category: ep.category,
        location: ep.locations[0] || 'codebase',
        locations: ep.locations,
        message: hasAnyPolicyDoc
          ? `Undisclosed outbound ${ep.category} endpoint (${ep.hostClass}) at ${ep.locations[0]} missing from policy docs (${policyInfo.docRels.join(', ')})`
          : `Undisclosed outbound ${ep.category} endpoint (${ep.hostClass}) at ${ep.locations[0]} with no PRIVACY.md / policy document present`,
      });
    }
  }

  for (const st of storesByKey.values()) {
    const disclosed =
      hasAnyPolicyDoc &&
      st.policyTerms.some((term) => term && combinedLower.includes(String(term).toLowerCase()));

    const record = {
      name: st.name,
      dataClass: st.dataClass,
      storeKind: st.storeKind,
      disclosed,
      locations: st.locations,
    };
    dataStores.push(record);

    if (
      claimsNoPersonalData &&
      (st.dataClass === 'user-account-store' || st.dataClass === 'health-phi-store' || st.dataClass === 'pii-data-store')
    ) {
      findings.push({
        severity: 'BLOCK',
        gate: 'policyMatchesCode',
        kind: 'policy-contradiction',
        signal: st.name,
        category: st.dataClass,
        location: st.locations[0] || 'codebase',
        locations: st.locations,
        message: `Privacy policy claims no personal data is collected, but schema defines ${st.dataClass} "${st.name}" at ${st.locations[0]}`,
      });
      continue;
    }

    if (!disclosed) {
      findings.push({
        severity: st.severity,
        gate: 'policyMatchesCode',
        kind: 'undisclosed-data-store',
        signal: st.name,
        category: st.dataClass,
        location: st.locations[0] || 'codebase',
        locations: st.locations,
        message: hasAnyPolicyDoc
          ? `Undisclosed ${st.dataClass} (${st.storeKind} "${st.name}") at ${st.locations[0]} missing from policy docs (${policyInfo.docRels.join(', ')})`
          : `Undisclosed ${st.dataClass} (${st.storeKind} "${st.name}") at ${st.locations[0]} with no PRIVACY.md / policy document present`,
      });
    }
  }

  for (const cs of clientStorageById.values()) {
    const disclosed =
      hasAnyPolicyDoc &&
      cs.policyTerms.some((term) => term && combinedLower.includes(String(term).toLowerCase()));

    const record = {
      id: cs.id,
      kind: cs.kind,
      disclosed,
      locations: cs.locations,
    };
    clientStorage.push(record);

    if (!disclosed) {
      findings.push({
        severity: 'WARN',
        gate: 'policyMatchesCode',
        kind: 'undisclosed-client-storage',
        signal: cs.id,
        category: 'client-storage',
        location: cs.locations[0] || 'codebase',
        locations: cs.locations,
        message: hasAnyPolicyDoc
          ? `Undisclosed client storage (${cs.id}) at ${cs.locations[0]} missing from policy docs (${policyInfo.docRels.join(', ')})`
          : `Undisclosed client storage (${cs.id}) at ${cs.locations[0]} with no PRIVACY.md / cookie notice present`,
      });
    }
  }

  const hasFail = findings.some((f) => f.severity === 'BLOCK' || f.severity === 'FAIL');
  const hasWarn = findings.some((f) => f.severity === 'WARN');

  return {
    gate: hasFail ? 'FAIL' : hasWarn ? 'WARN' : 'PASS',
    policyDocsFound: policyInfo.docRels,
    hasPrivacyPolicy: policyInfo.hasPrivacyPolicy,
    hasTerms: policyInfo.hasTerms,
    hasDataSafety: policyInfo.hasDataSafety,
    hasPrivacyManifest: policyInfo.hasPrivacyManifest,
    filesScanned: collected.codeFiles.length + collected.schemaFiles.length,
    walkTruncated: collected.walkTruncated,
    outboundEndpoints,
    dataStores,
    clientStorage,
    findings,
  };
}

// ---------------------------------------------------------------------------
// 5. Compliance Rubrics Enrichment (`engine/datasets.js`)
// ---------------------------------------------------------------------------

function inferDomainsForDelta(delta, context = {}) {
  const domains = new Set();
  const kind = String(delta.kind || '').toLowerCase();
  const domainHint = String(delta.domain || '').toLowerCase();
  const category = String(delta.category || '').toLowerCase();
  const signal = String(delta.signal || '').toLowerCase();
  const msg = String(delta.message || '').toLowerCase();

  // GDPR
  if (
    domainHint.includes('gdpr') ||
    kind.includes('consent') ||
    kind.includes('tracker-before-consent') ||
    kind.includes('retention') ||
    kind.includes('deletion') ||
    kind.includes('soft-delete') ||
    kind.includes('export-route') ||
    kind.includes('cookie') ||
    kind === 'undisclosed-data-store' ||
    kind === 'undisclosed-outbound-endpoint' ||
    kind === 'policy-breach' ||
    kind === 'policy-contradiction'
  ) {
    domains.add('gdpr');
  }

  // CCPA
  if (
    domainHint.includes('ccpa') ||
    kind.includes('gpc') ||
    kind.includes('tracker-before-consent') ||
    kind.includes('deletion') ||
    kind.includes('export-route') ||
    category === 'advertising-tracking' ||
    category === 'analytics' ||
    category === 'outbound-telemetry' ||
    (context.jurisdictions && context.jurisdictions.includes('us-ca') && delta.gate !== 'licenseClean')
  ) {
    domains.add('ccpa');
  }

  // EU AI Act
  if (
    domainHint.includes('ai') ||
    category === 'ai-subprocessor' ||
    kind.includes('ai-') ||
    kind.includes('model-') ||
    signal === 'openai' ||
    signal === 'anthropic' ||
    signal === 'google-genai'
  ) {
    domains.add('eu-ai-act');
  }

  // HIPAA
  if (
    domainHint.includes('hipaa') ||
    category === 'health-phi-store' ||
    msg.includes('hipaa') ||
    msg.includes('protected health') ||
    (context.compartmentTier === 'hipaa' && delta.gate !== 'licenseClean')
  ) {
    domains.add('hipaa');
  }

  // Apple App Store
  if (
    domainHint.includes('apple') ||
    kind.startsWith('apple-') ||
    kind.includes('app-store') ||
    kind.includes('privacy-manifest') ||
    msg.includes('privacyinfo.xcprivacy') ||
    msg.includes('itms-91053')
  ) {
    domains.add('apple-app-store');
  }

  // Google Play
  if (
    domainHint.includes('play') ||
    msg.includes('data_safety') ||
    msg.includes('google play') ||
    (context.platforms && context.platforms.some((p) => /android|play/i.test(p)) && delta.gate === 'policyMatchesCode')
  ) {
    domains.add('google-play');
  }

  // Stripe Restricted & Billing
  if (
    domainHint.includes('stripe') ||
    kind.startsWith('stripe-') ||
    kind.includes('subscription') ||
    signal === 'stripe' ||
    category === 'payment-processor' ||
    category === 'payment-billing-store'
  ) {
    domains.add('stripe-restricted');
  }

  return [...domains].filter((d) => COMPLIANCE_DOMAINS.includes(d));
}

function matchSpecificRubricsForDelta(delta, rubricsByDomain, domains) {
  const kind = String(delta.kind || '').toLowerCase();
  const matchedIds = [];
  const matchedMap = new Map();

  for (const dom of domains) {
    const list = rubricsByDomain.get(dom) || [];
    for (const rubric of list) {
      // Narrow GDPR-01 (consent/cookie) vs GDPR-02 (deletion/export/TTL) when multiple rubrics exist in `gdpr`.
      if (dom === 'gdpr' && list.length > 1) {
        const isConsentRubric = rubric.id === 'GDPR-01' || /consent|cookie/i.test(rubric.title);
        const isDsarTtlRubric = rubric.id === 'GDPR-02' || /dsar|delete|export|ttl|retention/i.test(rubric.title);
        const isDsarTtlDelta =
          kind.includes('retention') ||
          kind.includes('delete') ||
          kind.includes('deletion') ||
          kind.includes('export') ||
          kind === 'undisclosed-data-store';
        const isConsentDelta =
          kind.includes('consent') ||
          kind.includes('tracker') ||
          kind.includes('cookie') ||
          kind.includes('outbound-endpoint') ||
          kind === 'policy-breach' ||
          kind === 'policy-contradiction';

        if (isConsentRubric && !isConsentDelta && isDsarTtlDelta) continue;
        if (isDsarTtlRubric && !isDsarTtlDelta && isConsentDelta) continue;
      }

      if (!matchedMap.has(rubric.id)) {
        matchedMap.set(rubric.id, rubric);
        matchedIds.push(rubric.id);
      }
    }
  }

  return { ids: matchedIds, rubrics: [...matchedMap.values()] };
}

function enrichWithComplianceRubrics(deltas, context = {}, options = {}) {
  const dataset = loadDataset('compliance-rubrics', {
    env: options.env || process.env,
    homeDir: options.homeDir || null,
  });

  const rubricsByDomain = new Map();
  for (const r of dataset.rubrics || []) {
    if (!rubricsByDomain.has(r.domain)) {
      rubricsByDomain.set(r.domain, []);
    }
    rubricsByDomain.get(r.domain).push(r);
  }

  const triggeredRubrics = new Map();
  const activeDomains = new Set();

  const enrichedDeltas = deltas.map((delta) => {
    const domains = inferDomainsForDelta(delta, context);
    for (const d of domains) activeDomains.add(d);
    const { ids, rubrics } = matchSpecificRubricsForDelta(delta, rubricsByDomain, domains);
    for (const r of rubrics) {
      if (!triggeredRubrics.has(r.id)) {
        triggeredRubrics.set(r.id, r);
      }
    }
    return ids.length > 0 ? { ...delta, rubricIds: ids } : delta;
  });

  // Also surface domain rubrics when active code surfaces exist (e.g., Apple app, Stripe, AI, HIPAA)
  // even if all checks passed, only when explicitly requested via `includeSurfaceRubrics` or when
  // matching signals triggered findings.
  const surfaceDomains = new Set();
  if (context.appleApplicable) surfaceDomains.add('apple-app-store');
  if (context.hasStripeSurface) surfaceDomains.add('stripe-restricted');
  if (context.hasAiSurface) surfaceDomains.add('eu-ai-act');
  if (context.hasGooglePlaySurface) surfaceDomains.add('google-play');
  if (context.hasHipaaSurface) surfaceDomains.add('hipaa');

  if (options.includeSurfaceRubrics !== false) {
    for (const dom of surfaceDomains) {
      activeDomains.add(dom);
      for (const r of rubricsByDomain.get(dom) || []) {
        if (!triggeredRubrics.has(r.id)) {
          triggeredRubrics.set(r.id, r);
        }
      }
    }
  }

  const rubricControls = [...triggeredRubrics.values()]
    .sort((a, b) =>
      ((RUBRIC_SEVERITY_RANK[b.severity] || 0) - (RUBRIC_SEVERITY_RANK[a.severity] || 0)) ||
      a.id.localeCompare(b.id)
    )
    .map((r) => ({
      id: r.id,
      domain: r.domain,
      gate: r.gate,
      severity: r.severity,
      title: r.title,
      requirement: r.requirement,
      remediation: r.remediation,
      counselTrigger: Boolean(r.counselTrigger),
    }));

  return {
    source: dataset.source,
    version: dataset.version,
    activeDomains: [...activeDomains].sort(),
    rubricControls,
    deltas: enrichedDeltas,
  };
}

// ---------------------------------------------------------------------------
// 6. Unified Audit Composition & Gate Synthesis
// ---------------------------------------------------------------------------

function normalizeDelta(raw) {
  const sev = ['BLOCK', 'FAIL', 'WARN', 'INFO'].includes(String(raw.severity || '').toUpperCase())
    ? String(raw.severity).toUpperCase()
    : 'WARN';
  const gate = ['policyMatchesCode', 'licenseClean', 'regulatoryReady'].includes(raw.gate)
    ? raw.gate
    : 'policyMatchesCode';

  const out = {
    severity: sev,
    gate,
    kind: scrubString(String(raw.kind || 'compliance-delta'), 48) || 'compliance-delta',
    location: scrubString(String(raw.location || 'codebase'), 120) || 'codebase',
    message: scrubString(String(raw.message || 'Compliance delta detected'), 220),
  };
  if (raw.signal) out.signal = scrubString(String(raw.signal), 64);
  if (raw.category) out.category = scrubString(String(raw.category), 48);
  if (raw.domain) out.domain = scrubString(String(raw.domain), 48);
  if (Array.isArray(raw.rubricIds) && raw.rubricIds.length > 0) {
    out.rubricIds = raw.rubricIds.map((id) => scrubString(String(id), 32)).filter(Boolean);
  }
  return out;
}

function buildCounselAsks(verdict, gates, deltas, rubricControls) {
  const asks = [];
  const addAsk = (text) => {
    const clean = scrubString(text, 200);
    if (clean && !asks.includes(clean)) asks.push(clean);
  };

  if (gates.licenseClean === 'FAIL') {
    addAsk('Qualify any viral copyleft, source-available, or NonCommercial/UNLICENSED dependency/font/model-weight obligations with IP counsel (or replace with permissive SPDX equivalents).');
  }
  if (gates.policyMatchesCode === 'FAIL') {
    addAsk('Have privacy counsel review Privacy Policy, Terms of Service, Data Safety, and subprocessor disclosures against all active SDKs, endpoints, and data stores.');
  }
  if (gates.regulatoryReady === 'FAIL') {
    addAsk('Confirm GDPR/CCPA opt-in consent, GPC suppression, retention TTLs, DSAR delete/export, App Store manifest, and Stripe/PCI compliance with counsel before launch.');
  }

  for (const r of rubricControls || []) {
    if (r.counselTrigger && asks.length < 6) {
      addAsk(`[${r.id}] ${r.title}: ${r.remediation || r.requirement}`);
    }
  }

  if (asks.length === 0) {
    if (verdict === 'BLOCK') {
      addAsk('Escalate unresolved Domain Floor blockers to qualified legal counsel before release.');
    } else if (verdict === 'HOLD') {
      addAsk('Have qualified legal counsel review open pre-flight warnings and policy wording prior to release.');
    } else {
      addAsk('None blocking; consult qualified legal counsel for binding Privacy/Terms sign-off prior to commercial launch.');
    }
  }

  return asks.slice(0, 8);
}

function writeLegalAuditArtifact(absRoot, fullReport, options = {}) {
  const explicitOut = typeof options.outPath === 'string' && options.outPath.trim()
    ? options.outPath.trim()
    : null;
  if (!explicitOut && !options.saveArtifact) return null;

  let targetPath;
  if (explicitOut) {
    if (CONTROL_CHAR_RE.test(explicitOut)) {
      throw makeSafeError('INVALID_PATH', 'Refusing control characters in legal audit output path');
    }
    targetPath = path.isAbsolute(explicitOut) ? path.resolve(explicitOut) : path.resolve(absRoot, explicitOut);
  } else {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    targetPath = path.join(absRoot, '.local', 'redline-audit', `${stamp}.json`);
  }

  assertNoSymlinkAncestors(path.dirname(targetPath), 'legal audit output directory');
  const existing = assertRealOrMissingNoSymlink(targetPath, 'legal audit output file');
  if (existing && existing.isDirectory()) {
    throw makeSafeError('EISDIR', 'Legal audit output path points to an existing directory');
  }

  const scrubbed = scrubValue(fullReport);
  scrubbed.framing = REQUIRED_FRAMING;

  atomicWriteFileSafe(targetPath, JSON.stringify(scrubbed, null, 2) + '\n', {
    encoding: 'utf8',
    mode: 0o600,
    dirMode: 0o700,
    label: 'legal audit report artifact',
  });

  return formatSafeReportedPath(absRoot, targetPath);
}

function buildSkippedExternalAdaptersState(requested, enclaveState) {
  const reason = requested
    ? (enclaveState && enclaveState.enclave ? 'enclave-disabled' : 'sync-offline-mode')
    : 'offline-default';
  return {
    requested: Boolean(requested),
    enabled: false,
    skipped: true,
    reason,
    enclave: enclaveState,
    clearlyDefined: {
      skipped: true,
      reason,
      queried: 0,
      resolved: 0,
      results: [],
    },
    osv: {
      skipped: true,
      reason,
      queried: 0,
      totalAdvisories: 0,
      results: [],
    },
  };
}

function selectUnknownSpdxPackages(spdxReport) {
  if (!isPlainObject(spdxReport)) return [];
  const unknownList = Array.isArray(spdxReport.unknown) ? spdxReport.unknown : [];
  const depsList = Array.isArray(spdxReport.dependencies) ? spdxReport.dependencies : [];
  const selected = [];
  const seen = new Set();

  const isAmbiguousExpr = (expr) => {
    const s = String(expr || '').trim().toLowerCase();
    return (
      !s ||
      s === 'noassertion' ||
      s === 'none' ||
      s === 'unknown' ||
      s === '(missing)' ||
      s === '(empty)' ||
      s.startsWith('see license in') ||
      s.startsWith('licenseref-')
    );
  };

  const addCandidate = (dep) => {
    if (!isPlainObject(dep) || dep.isRoot || !dep.name) return;
    const key = `${String(dep.name).toLowerCase()}@${String(dep.version || '').toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    selected.push(dep);
  };

  for (const dep of unknownList) addCandidate(dep);
  for (const dep of depsList) {
    if (dep && (dep.status === 'unknown' || dep.verdict === 'UNKNOWN' || isAmbiguousExpr(dep.expression))) {
      addCandidate(dep);
    }
  }
  return selected;
}

function runLegalAudit(options = {}) {
  const opts = typeof options === 'string' ? { root: options } : (isPlainObject(options) ? options : {});
  const env = opts.env || process.env;
  const homeDir = opts.homeDir || null;
  const absRoot = path.resolve(opts.root || process.cwd());

  const rootStat = assertRealOrMissingNoSymlink(absRoot, 'scan root');
  if (!rootStat || !rootStat.isDirectory()) {
    throw makeSafeError('INVALID_ROOT', 'Scan root does not exist or is not a directory');
  }

  // Read optional `.redline.json` compliance ledger without mutating any store.
  const ledger = opts._ledger !== undefined ? opts._ledger : readLedger(absRoot, env);
  const enclaveState = opts._enclaveState || resolveEnclaveState({
    enclave: opts.enclave,
    env,
    root: absRoot,
    ledger,
  });
  const enclave = enclaveState.enclave;

  // 1. Gate 2a: Transitive SPDX License & Compatibility Evaluation (`engine/spdx-compat.js`)
  const spdxReport = evaluateSpdxCompatibility({
    root: absRoot,
    targetLicense: opts.targetLicense || null,
    licensePolicy: opts.licensePolicy || (ledger && ledger.licensePolicy) || null,
    enclave,
    env,
    homeDir,
    platform: opts.platform,
    useFoundry: opts.useFoundry,
    disableExternalTools: opts.disableExternalTools,
    enableOptionalExtractors: opts.enableOptionalExtractors,
    spawnFn: opts.spawnFn,
    findExecutable: opts.findExecutable,
    toolBins: opts.toolBins,
    saveArtifact: Boolean(opts.saveArtifact && !opts.outPath),
  });

  // 2. Gate 2b: Attribution Drift, Draft Generator & Bundled Font / ML Model Scanner (`engine/attribution-audit.js`)
  // Composes `spdxReport.dependencies` directly so lockfiles are never re-parsed.
  const attributionReport = auditAttributions({
    root: absRoot,
    dependencies: spdxReport.dependencies,
    manifestsScanned: spdxReport.summary ? spdxReport.summary.manifestsScanned : [],
    licensePolicy: opts.licensePolicy || (ledger && ledger.licensePolicy) || null,
    includeTests: Boolean(opts.includeTests),
    generateAttributionsPath: opts.generateAttributionsPath || null,
    projectName: opts.projectName || path.basename(absRoot),
  });

  // 3. Gate 1a & Gate 3a: PrivacyInfo.xcprivacy, Consent-Before-Tracker / Cookies / GPC & Retention-TTL Parity
  const privacyReport = auditPrivacyControls({
    root: absRoot,
    includeTests: Boolean(opts.includeTests),
  });

  // 4. Gate 1b & Gate 3b: Core Parity & Regulatory/Platform Scanners (`hooks/scanner.js`)
  const policyParityReport = scanPolicyCodeParity(absRoot, {
    includeTests: Boolean(opts.includeTests),
  });
  const regulatoryBaseReport = scanRegulatoryAndPlatform(absRoot, {
    includeTests: Boolean(opts.includeTests),
  });

  // 5. Gate 1c: Static Code-vs-Policy Drift Detection (outbound endpoints + data stores + client storage)
  const manifestPaths = (privacyReport.applePrivacyManifest && Array.isArray(privacyReport.applePrivacyManifest.manifests))
    ? privacyReport.applePrivacyManifest.manifests.map((m) => m.file).filter(Boolean)
    : [];
  const staticDriftReport = scanStaticCodePolicyDrift(absRoot, {
    includeTests: Boolean(opts.includeTests),
    privacyManifestPaths: manifestPaths,
  });

  // 6. Merge & Deduplicate Deltas Across All 3 Gates
  const rawDeltas = [];
  const seenDeltaKeys = new Set();
  const pushDelta = (entry) => {
    const norm = normalizeDelta(entry);
    const dedupeKey = `${norm.gate}::${norm.kind}::${norm.location}::${norm.signal || ''}`;
    if (seenDeltaKeys.has(dedupeKey)) return;
    seenDeltaKeys.add(dedupeKey);
    rawDeltas.push(norm);
  };

  // --- Gate 1: Policy-Matches-Code ---
  const scannerPolicySignalMaxRank = new Map();
  for (const f of policyParityReport.findings || []) {
    if (f.signal) {
      const sigKey = String(f.signal).toLowerCase();
      const sevRank = SEVERITY_RANK[String(f.severity || 'WARN').toUpperCase()] || 0;
      const prevRank = scannerPolicySignalMaxRank.get(sigKey) || 0;
      if (sevRank > prevRank) scannerPolicySignalMaxRank.set(sigKey, sevRank);
    }
    pushDelta({
      severity: f.severity,
      gate: 'policyMatchesCode',
      kind: f.kind || 'policy-breach',
      signal: f.signal,
      category: f.category,
      location: (Array.isArray(f.locations) && f.locations[0]) || 'codebase',
      message: f.message,
    });
  }

  for (const f of staticDriftReport.findings || []) {
    // Deduplicate outbound endpoint findings for a vendor already flagged by `scanPolicyCodeParity`
    // at equal or higher severity — never suppress a Domain Floor `BLOCK` (`policy-contradiction`).
    if (
      (f.kind === 'undisclosed-outbound-endpoint' || f.kind === 'policy-contradiction') &&
      f.signal
    ) {
      const sigKey = String(f.signal).toLowerCase();
      const existingRank = scannerPolicySignalMaxRank.get(sigKey);
      const nextRank = SEVERITY_RANK[String(f.severity || 'WARN').toUpperCase()] || 0;
      if (existingRank !== undefined && existingRank >= nextRank) {
        continue;
      }
    }
    pushDelta(f);
  }

  const appleTrackingContradictions = (privacyReport.applePrivacyManifest && privacyReport.applePrivacyManifest.trackingContradictions) || [];
  const retentionFindings = (privacyReport.retentionParity && privacyReport.retentionParity.findings) || [];
  for (const f of privacyReport.findings || []) {
    if (f.kind === 'apple-privacy-tracking-contradiction') {
      pushDelta({
        severity: f.severity,
        gate: 'policyMatchesCode',
        kind: f.kind,
        domain: 'apple-app-store',
        location: f.location || 'PrivacyInfo.xcprivacy',
        message: f.message,
      });
    } else if (f.kind && String(f.kind).startsWith('retention-ttl-')) {
      pushDelta({
        severity: f.severity,
        gate: 'policyMatchesCode',
        kind: f.kind,
        domain: 'gdpr-ccpa',
        location: f.location || 'codebase',
        message: f.message,
      });
    }
  }

  // --- Gate 2: License-Clean ---
  for (const dep of spdxReport.blocked || []) {
    const loc = dep.version ? `${dep.name} (${dep.version})` : dep.name;
    pushDelta({
      severity: 'BLOCK',
      gate: 'licenseClean',
      kind: 'license-incompatible',
      signal: dep.expression,
      location: loc,
      message: `Blocked license "${dep.expression}" in ${loc} (${(dep.sources && dep.sources[0]) || 'sbom'}): ${dep.reason || 'incompatible with target license'}`,
    });
  }
  for (const dep of spdxReport.reviewRequired || []) {
    const loc = dep.version ? `${dep.name} (${dep.version})` : dep.name;
    pushDelta({
      severity: 'WARN',
      gate: 'licenseClean',
      kind: 'license-review-required',
      signal: dep.expression,
      location: loc,
      message: `Review-required license "${dep.expression}" in ${loc}: ${dep.reason || 'weak-copyleft review required'}`,
    });
  }
  for (const dep of spdxReport.unknown || []) {
    const loc = dep.version ? `${dep.name} (${dep.version})` : dep.name;
    pushDelta({
      severity: 'WARN',
      gate: 'licenseClean',
      kind: 'license-unknown',
      signal: dep.expression,
      location: loc,
      message: `Unverified or missing SPDX license "${dep.expression}" in ${loc}`,
    });
  }
  if (spdxReport.attributions && spdxReport.attributions.reuseCompliant === false) {
    pushDelta({
      severity: 'WARN',
      gate: 'licenseClean',
      kind: 'reuse-non-compliant',
      location: 'root',
      message: spdxReport.attributions.message || 'FSFE REUSE lint reported missing license or copyright headers',
    });
  }

  for (const f of attributionReport.findings || []) {
    pushDelta({
      severity: f.severity,
      gate: 'licenseClean',
      kind: f.kind,
      signal: f.license || f.package || '',
      location: f.file || f.package || 'root',
      message: f.message,
    });
  }

  // --- Gate 3: Regulatory-Ready ---
  const privacyConsentLocations = new Set();
  for (const t of (privacyReport.consentAndCookies && privacyReport.consentAndCookies.unguardedTrackers) || []) {
    if (t && t.location) privacyConsentLocations.add(t.location);
  }
  for (const t of (privacyReport.consentAndCookies && privacyReport.consentAndCookies.guardedTrackers) || []) {
    if (t && t.location) privacyConsentLocations.add(t.location);
  }
  const hasRetentionMissingInPrivacy = retentionFindings.some((f) => f.kind === 'retention-ttl-missing-for-policy');

  for (const f of privacyReport.findings || []) {
    // Already pushed to Gate 1 above (still factored into Gate 3 status below).
    if (f.kind === 'apple-privacy-tracking-contradiction' || (f.kind && String(f.kind).startsWith('retention-ttl-'))) {
      continue;
    }
    pushDelta({
      severity: f.severity,
      gate: 'regulatoryReady',
      kind: f.kind,
      domain: f.domain || (String(f.kind || '').startsWith('apple-') ? 'apple-app-store' : 'gdpr-ccpa'),
      location: f.location || 'codebase',
      message: f.message,
    });
  }

  for (const f of regulatoryBaseReport.findings || []) {
    // Prefer scope-aware `privacy-controls.js` consent-order findings at the exact same file:line.
    if (f.kind === 'missing-opt-in-consent' && f.location && privacyConsentLocations.has(f.location)) {
      continue;
    }
    if (f.kind === 'retention-ttl-missing' && hasRetentionMissingInPrivacy) {
      continue;
    }
    pushDelta({
      severity: f.severity,
      gate: 'regulatoryReady',
      kind: f.kind,
      domain: f.domain,
      location: f.location || 'codebase',
      message: f.message,
    });
  }

  // 7. Sort Deltas Strictly by Severity (`BLOCK` -> `FAIL` -> `WARN` -> `INFO`), Then Deterministically
  rawDeltas.sort((a, b) =>
    ((SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0)) ||
    a.gate.localeCompare(b.gate) ||
    a.kind.localeCompare(b.kind) ||
    a.location.localeCompare(b.location)
  );

  // 8. Enrich with Offline `compliance-rubrics` Dataset (`engine/datasets.js`)
  const allDetectedSignals = [
    ...(policyParityReport.detectedSignals || []).map((s) => ({ id: s.id, category: s.category })),
    ...(staticDriftReport.outboundEndpoints || []).map((e) => ({ id: e.vendor, category: e.category })),
  ];
  const rubricContext = {
    jurisdictions: Array.isArray(ledger && ledger.jurisdictions)
      ? ledger.jurisdictions.map((j) => String(j).toLowerCase())
      : [],
    platforms: Array.isArray(ledger && ledger.platforms)
      ? ledger.platforms.map((p) => String(p).toLowerCase())
      : [],
    compartmentTier: ledger && ledger.compartment ? String(ledger.compartment.tier || '').toLowerCase() : 'commercial',
    appleApplicable: Boolean(privacyReport.applePrivacyManifest && privacyReport.applePrivacyManifest.applicable),
    hasStripeSurface:
      allDetectedSignals.some((s) => s.id === 'stripe' || s.category === 'payment-processor') ||
      (regulatoryBaseReport.findings || []).some((f) => String(f.domain || '').includes('stripe')),
    hasAiSurface:
      allDetectedSignals.some((s) => s.category === 'ai-subprocessor') ||
      (attributionReport.models && attributionReport.models.total > 0) ||
      (regulatoryBaseReport.findings || []).some((f) => String(f.domain || '').includes('ai')),
    hasGooglePlaySurface:
      Boolean(staticDriftReport.hasDataSafety) ||
      (Array.isArray(ledger && ledger.platforms) && ledger.platforms.some((p) => /android|play/i.test(p))),
    hasHipaaSurface:
      (ledger && ledger.compartment && String(ledger.compartment.tier || '').toLowerCase() === 'hipaa') ||
      (staticDriftReport.dataStores || []).some((s) => s.dataClass === 'health-phi-store'),
  };

  const rubricEnrichment = enrichWithComplianceRubrics(rawDeltas, rubricContext, {
    env,
    homeDir,
    includeSurfaceRubrics: opts.includeSurfaceRubrics,
  });
  const deltas = rubricEnrichment.deltas;

  // 9. Compute Unified 3 Gates, Verdict & Risk
  const gateStatusFromDeltas = (gateName) => {
    const items = deltas.filter((d) => d.gate === gateName);
    if (items.some((d) => d.severity === 'BLOCK' || d.severity === 'FAIL')) return 'FAIL';
    if (items.some((d) => d.severity === 'WARN')) return 'WARN';
    return 'PASS';
  };

  const policyGate = worstGate(
    gateStatusFromDeltas('policyMatchesCode'),
    privacyReport.gates ? privacyReport.gates.policyMatchesCode : 'PASS'
  );
  const licenseGate = worstGate(
    gateStatusFromDeltas('licenseClean'),
    spdxReport.blocked && spdxReport.blocked.length > 0 ? 'FAIL' : 'PASS',
    attributionReport.gate
  );
  const regulatoryGate = worstGate(
    gateStatusFromDeltas('regulatoryReady'),
    privacyReport.gates ? privacyReport.gates.regulatoryReady : 'PASS',
    appleTrackingContradictions.length > 0 ? 'FAIL' : 'PASS'
  );

  const gates = {
    policyMatchesCode: policyGate,
    licenseClean: licenseGate,
    regulatoryReady: regulatoryGate,
  };

  const blockCount = deltas.filter((d) => d.severity === 'BLOCK').length;
  const failCount = deltas.filter((d) => d.severity === 'FAIL').length;
  const warnCount = deltas.filter((d) => d.severity === 'WARN').length;

  const hasBlock =
    blockCount > 0 ||
    gates.licenseClean === 'FAIL' ||
    appleTrackingContradictions.length > 0 ||
    (policyParityReport.contradictions && policyParityReport.contradictions.length > 0);
  const hasFail = failCount > 0 || gates.policyMatchesCode === 'FAIL' || gates.regulatoryReady === 'FAIL';
  const hasWarn = warnCount > 0 || gates.policyMatchesCode === 'WARN' || gates.licenseClean === 'WARN' || gates.regulatoryReady === 'WARN';

  const verdict = hasBlock ? 'BLOCK' : (hasFail || hasWarn ? 'HOLD' : 'CLEAR');
  const risk = hasBlock ? 'CRITICAL' : (hasFail ? 'HIGH' : (hasWarn ? 'MED' : 'LOW'));

  const counselAsks = buildCounselAsks(verdict, gates, deltas, rubricEnrichment.rubricControls);

  const onlineRequested = Boolean(opts.online);
  const externalAdapters = buildSkippedExternalAdaptersState(onlineRequested, enclaveState);
  const lawsDatasetStatus = resolveLawsDatasetStatus({
    env,
    homeDir,
    maxAgeDays: opts.lawsMaxAgeDays,
    now: opts.now,
  });

  const summary = {
    totalDeltas: deltas.length,
    blockCount,
    failCount,
    warnCount,
    spdxEvaluator: spdxReport.evaluator,
    targetLicense: spdxReport.targetLicense,
    dependenciesScanned: spdxReport.summary ? spdxReport.summary.totalDependencies : 0,
    outboundEndpoints: staticDriftReport.outboundEndpoints.length,
    dataStores: staticDriftReport.dataStores.length,
    policyDocsFound: staticDriftReport.policyDocsFound.length,
    rubricSource: rubricEnrichment.source,
    externalAdapters: externalAdapters.reason,
  };

  const fullReport = {
    ok: true,
    framing: REQUIRED_FRAMING,
    verdict,
    risk,
    enclave,
    online: false,
    gates,
    summary,
    lawsDatasetStatus,
    externalAdapters,
    rubricControls: rubricEnrichment.rubricControls,
    deltas,
    counselAsks,
    attributionsDraft: attributionReport.draft || null,
    truncated: false,
    totalDeltas: deltas.length,
    artifactPath: null,
    details: {
      spdx: spdxReport,
      attribution: attributionReport,
      privacy: privacyReport,
      policyParity: policyParityReport,
      staticDrift: staticDriftReport,
      regulatory: regulatoryBaseReport,
      rubrics: {
        source: rubricEnrichment.source,
        version: rubricEnrichment.version,
        activeDomains: rubricEnrichment.activeDomains,
      },
    },
  };

  // 10. Optional Full Report Artifact Offloading (`--out <path>` or `--save-artifact` -> `.local/redline-audit/`)
  if (!opts._skipAuditArtifactWrite) {
    fullReport.artifactPath = writeLegalAuditArtifact(absRoot, fullReport, {
      outPath: opts.outPath,
      saveArtifact: opts.saveArtifact,
    });
  }

  return fullReport;
}

function recomputeUnifiedReportState(fullReport) {
  const deltas = Array.isArray(fullReport.deltas) ? fullReport.deltas : [];
  deltas.sort((a, b) =>
    ((SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0)) ||
    String(a.gate || '').localeCompare(String(b.gate || '')) ||
    String(a.kind || '').localeCompare(String(b.kind || '')) ||
    String(a.location || '').localeCompare(String(b.location || ''))
  );
  fullReport.deltas = deltas;

  const gateStatusFromDeltas = (gateName) => {
    const items = deltas.filter((d) => d.gate === gateName);
    if (items.some((d) => d.severity === 'BLOCK' || d.severity === 'FAIL')) return 'FAIL';
    if (items.some((d) => d.severity === 'WARN')) return 'WARN';
    return 'PASS';
  };

  const details = fullReport.details || {};
  const spdxReport = details.spdx || {};
  const attributionReport = details.attribution || {};
  const privacyReport = details.privacy || {};
  const policyParityReport = details.policyParity || {};
  const appleTrackingContradictions =
    privacyReport.applePrivacyManifest && Array.isArray(privacyReport.applePrivacyManifest.trackingContradictions)
      ? privacyReport.applePrivacyManifest.trackingContradictions
      : [];

  const policyGate = worstGate(
    gateStatusFromDeltas('policyMatchesCode'),
    privacyReport.gates ? privacyReport.gates.policyMatchesCode : 'PASS'
  );
  const licenseGate = worstGate(
    gateStatusFromDeltas('licenseClean'),
    spdxReport.blocked && spdxReport.blocked.length > 0 ? 'FAIL' : 'PASS',
    attributionReport.gate
  );
  const regulatoryGate = worstGate(
    gateStatusFromDeltas('regulatoryReady'),
    privacyReport.gates ? privacyReport.gates.regulatoryReady : 'PASS',
    appleTrackingContradictions.length > 0 ? 'FAIL' : 'PASS'
  );

  fullReport.gates = {
    policyMatchesCode: policyGate,
    licenseClean: licenseGate,
    regulatoryReady: regulatoryGate,
  };

  const blockCount = deltas.filter((d) => d.severity === 'BLOCK').length;
  const failCount = deltas.filter((d) => d.severity === 'FAIL').length;
  const warnCount = deltas.filter((d) => d.severity === 'WARN').length;

  const hasBlock =
    blockCount > 0 ||
    fullReport.gates.licenseClean === 'FAIL' ||
    appleTrackingContradictions.length > 0 ||
    (policyParityReport.contradictions && policyParityReport.contradictions.length > 0);
  const hasFail =
    failCount > 0 ||
    fullReport.gates.policyMatchesCode === 'FAIL' ||
    fullReport.gates.regulatoryReady === 'FAIL';
  const hasWarn =
    warnCount > 0 ||
    fullReport.gates.policyMatchesCode === 'WARN' ||
    fullReport.gates.licenseClean === 'WARN' ||
    fullReport.gates.regulatoryReady === 'WARN';

  fullReport.verdict = hasBlock ? 'BLOCK' : (hasFail || hasWarn ? 'HOLD' : 'CLEAR');
  fullReport.risk = hasBlock ? 'CRITICAL' : (hasFail ? 'HIGH' : (hasWarn ? 'MED' : 'LOW'));
  fullReport.totalDeltas = deltas.length;
  fullReport.summary.totalDeltas = deltas.length;
  fullReport.summary.blockCount = blockCount;
  fullReport.summary.failCount = failCount;
  fullReport.summary.warnCount = warnCount;
  fullReport.counselAsks = buildCounselAsks(
    fullReport.verdict,
    fullReport.gates,
    deltas,
    fullReport.rubricControls || []
  );
}

async function runLegalAuditOnline(options = {}) {
  const opts = typeof options === 'string' ? { root: options } : (isPlainObject(options) ? options : {});
  const env = opts.env || process.env;
  const homeDir = opts.homeDir || null;
  const absRoot = path.resolve(opts.root || process.cwd());

  const ledger = readLedger(absRoot, env);
  const enclaveState = resolveEnclaveState({
    enclave: opts.enclave,
    env,
    root: absRoot,
    ledger,
  });

  const fullReport = runLegalAudit({
    ...opts,
    online: Boolean(opts.online),
    _ledger: ledger,
    _enclaveState: enclaveState,
    _skipAuditArtifactWrite: true,
  });

  if (opts.online && !enclaveState.enclave) {
    const spdx = (fullReport.details && fullReport.details.spdx) || {};
    const allDeps = Array.isArray(spdx.dependencies) ? spdx.dependencies : [];
    const unknownDeps = selectUnknownSpdxPackages(spdx);
    const effectivePolicy = opts.licensePolicy || (ledger && ledger.licensePolicy) || DEFAULT_LICENSE_POLICY;
    const targetLicense = spdx.targetLicense || 'proprietary';
    const osadlIndex = loadDataset('spdx-osadl-licenses', { env, homeDir });

    let cdResult = await lookupClearlyDefined(unknownDeps, {
      enclave: false,
      env,
      root: absRoot,
      ledger,
      fetchFn: opts.fetchFn,
      timeoutMs: opts.timeoutMs,
      baseUrl: opts.clearlyDefinedBaseUrl,
      maxBytes: opts.externalMaxBytes,
    });

    const cdEscalatedBlocked = [];
    const cdEscalatedReview = [];
    if (Array.isArray(cdResult.results) && cdResult.results.length > 0) {
      cdResult.results = cdResult.results.map((hit) => {
        if (!hit || !hit.spdx) return hit;
        const ev = evaluateExpressionLocally(hit.spdx, targetLicense, osadlIndex, effectivePolicy);
        const enriched = {
          ...hit,
          policyStatus: ev.status,
          policyVerdict: ev.verdict,
        };
        if (ev.status === 'blocked') {
          cdEscalatedBlocked.push({ hit: enriched, ev });
        } else if (ev.status === 'reviewRequired') {
          cdEscalatedReview.push({ hit: enriched, ev });
        }
        return enriched;
      });
      cdResult = fitAdapterResultToBudget(cdResult, 'results', opts.externalMaxBytes || MAX_OUTPUT_BYTES);
    }

    // Domain Floor Lock: escalate ClearlyDefined-resolved viral/incompatible & review-required SPDX into deltas & gates.
    let deltasChanged = false;
    if (cdEscalatedBlocked.length > 0 || cdEscalatedReview.length > 0) {
      deltasChanged = true;
      const resolvedLocations = new Set(
        [...cdEscalatedBlocked, ...cdEscalatedReview].map(({ hit }) => `${hit.name} (${hit.version})`.toLowerCase())
      );
      fullReport.deltas = fullReport.deltas.filter(
        (d) => !(d.kind === 'license-unknown' && resolvedLocations.has(String(d.location || '').toLowerCase()))
      );
      for (const { hit, ev } of cdEscalatedBlocked) {
        const loc = `${hit.name} (${hit.version})`;
        fullReport.deltas.push({
          severity: 'BLOCK',
          gate: 'licenseClean',
          kind: 'license-incompatible',
          location: loc,
          message: `ClearlyDefined resolved incompatible SPDX "${hit.spdx}" in ${loc} against target ${targetLicense}: ${ev.reason || 'blocked'}`,
          signal: hit.spdx,
        });
        if (Array.isArray(spdx.blocked)) {
          spdx.blocked.push({
            name: hit.name,
            version: hit.version,
            expression: hit.spdx,
            verdict: 'BLOCK',
            status: 'blocked',
            reason: ev.reason || `ClearlyDefined resolved ${hit.spdx}`,
          });
        }
        if (isPlainObject(spdx.summary)) {
          spdx.summary.blocked = (Number(spdx.summary.blocked) || 0) + 1;
          if (Number(spdx.summary.unknown) > 0) spdx.summary.unknown -= 1;
        }
      }
      for (const { hit, ev } of cdEscalatedReview) {
        const loc = `${hit.name} (${hit.version})`;
        fullReport.deltas.push({
          severity: 'WARN',
          gate: 'licenseClean',
          kind: 'license-review-required',
          location: loc,
          message: `ClearlyDefined resolved review-required SPDX "${hit.spdx}" in ${loc} against target ${targetLicense}: ${ev.reason || 'review required'}`,
          signal: hit.spdx,
        });
        if (isPlainObject(spdx.summary)) {
          spdx.summary.reviewRequired = (Number(spdx.summary.reviewRequired) || 0) + 1;
          if (Number(spdx.summary.unknown) > 0) spdx.summary.unknown -= 1;
        }
      }
    }

    const osvResult = await lookupOsvAdvisories(
      allDeps.filter((d) => d && !d.isRoot),
      {
        enclave: false,
        env,
        root: absRoot,
        ledger,
        fetchFn: opts.fetchFn,
        timeoutMs: opts.timeoutMs,
        baseUrl: opts.osvBaseUrl,
        maxBytes: opts.externalMaxBytes,
      }
    );

    if (Array.isArray(osvResult.results) && osvResult.results.length > 0) {
      deltasChanged = true;
      for (const adv of osvResult.results.slice(0, 10)) {
        const loc = `${adv.package} (${adv.version})`;
        fullReport.deltas.push({
          severity: 'WARN',
          gate: 'regulatoryReady',
          kind: 'dependency-advisory',
          location: loc,
          message: `OSV.dev advisory ${adv.id} (${adv.severity}) affecting ${loc}`,
          signal: adv.id,
        });
      }
    }

    if (deltasChanged) {
      recomputeUnifiedReportState(fullReport);
    }

    fullReport.online = true;
    fullReport.externalAdapters = {
      requested: true,
      enabled: true,
      skipped: false,
      reason: null,
      enclave: enclaveState,
      clearlyDefined: cdResult,
      osv: osvResult,
    };
    fullReport.summary.externalAdapters = 'enabled';
    fullReport.summary.clearlyDefinedResolved = cdResult.resolved || 0;
    fullReport.summary.osvAdvisories = osvResult.totalAdvisories || 0;
  } else {
    fullReport.online = false;
    fullReport.externalAdapters = buildSkippedExternalAdaptersState(Boolean(opts.online), enclaveState);
    fullReport.summary.externalAdapters = fullReport.externalAdapters.reason;
  }

  fullReport.artifactPath = writeLegalAuditArtifact(absRoot, fullReport, {
    outPath: opts.outPath,
    saveArtifact: opts.saveArtifact,
  });

  return fullReport;
}

// ---------------------------------------------------------------------------
// 7. Strict <= 8 KiB Compact JSON, Zero-Noise Digest & [REDLINE-REVIEW] Formats
// ---------------------------------------------------------------------------

function buildCompactExternalAdaptersView(ea) {
  if (!isPlainObject(ea)) return null;
  const cd = isPlainObject(ea.clearlyDefined) ? ea.clearlyDefined : {};
  const osv = isPlainObject(ea.osv) ? ea.osv : {};
  const cdResults = Array.isArray(cd.results) ? cd.results : [];
  const osvResults = Array.isArray(osv.results) ? osv.results : [];

  return {
    requested: Boolean(ea.requested),
    enabled: Boolean(ea.enabled),
    skipped: Boolean(ea.skipped),
    reason: ea.reason || null,
    ...(ea.enclave && Array.isArray(ea.enclave.reasons) && ea.enclave.reasons.length > 0
      ? { enclaveReasons: ea.enclave.reasons }
      : {}),
    clearlyDefined: {
      skipped: Boolean(cd.skipped),
      ...(cd.reason ? { reason: cd.reason } : {}),
      queried: Number(cd.queried) || 0,
      resolved: Number(cd.resolved) || 0,
      ...(cdResults.length > 0 ? { results: cdResults } : {}),
    },
    osv: {
      skipped: Boolean(osv.skipped),
      ...(osv.reason ? { reason: osv.reason } : {}),
      queried: Number(osv.queried) || 0,
      totalAdvisories: Number(osv.totalAdvisories) || 0,
      ...(osvResults.length > 0 ? { results: osvResults } : {}),
    },
  };
}

function resolveLawsDatasetStatus(options = {}) {
  try {
    const dsStatus = getDatasetsStatus({
      dataset: 'privacy-laws',
      env: options.env || process.env,
      homeDir: options.homeDir || null,
      enclave: true,
      maxAgeDays: options.maxAgeDays,
      now: options.now,
    });
    const entry = dsStatus && isPlainObject(dsStatus.datasets) ? dsStatus.datasets['privacy-laws'] : null;
    if (!isPlainObject(entry)) {
      return { syncedCount: 0, staleCount: 0, source: 'builtin-fallback' };
    }
    if (entry.status === 'verified') {
      return {
        syncedCount: Number(entry.syncedCount) || 0,
        staleCount: Number(entry.staleCount) || 0,
        source: entry.source || 'local-verified',
        ...(entry.lastSyncedAt ? { lastSyncedAt: entry.lastSyncedAt } : {}),
      };
    }
    if (entry.status === 'error') {
      return {
        syncedCount: 0,
        staleCount: 0,
        source: 'failed-closed',
        ...(entry.errorCode ? { errorCode: entry.errorCode } : {}),
      };
    }
    return {
      syncedCount: 0,
      staleCount: 0,
      source: entry.source || 'builtin-fallback',
    };
  } catch (err) {
    return {
      syncedCount: 0,
      staleCount: 0,
      source: 'failed-closed',
      errorCode: (err && err.code) || 'DATASET_ERROR',
    };
  }
}

function normalizeGateStatus(val) {
  const s = typeof val === 'string' ? val.trim().toUpperCase() : '';
  return s === 'PASS' || s === 'WARN' || s === 'FAIL' ? s : 'PASS';
}

function buildCompactBaseView(report) {
  const eaView = buildCompactExternalAdaptersView(report.externalAdapters);
  return {
    ok: report.ok !== false,
    framing: REQUIRED_FRAMING,
    verdict: report.verdict || 'HOLD',
    risk: report.risk || 'HIGH',
    enclave: Boolean(report.enclave),
    online: Boolean(report.online),
    gates: isPlainObject(report.gates)
      ? {
          policyMatchesCode: normalizeGateStatus(report.gates.policyMatchesCode),
          licenseClean: normalizeGateStatus(report.gates.licenseClean),
          regulatoryReady: normalizeGateStatus(report.gates.regulatoryReady),
        }
      : { policyMatchesCode: 'PASS', licenseClean: 'PASS', regulatoryReady: 'PASS' },
    summary: isPlainObject(report.summary) ? report.summary : {},
    ...(isPlainObject(report.lawsDatasetStatus) ? { lawsDatasetStatus: report.lawsDatasetStatus } : {}),
    ...(eaView && eaView.requested ? { externalAdapters: eaView } : {}),
    rubricControls: Array.isArray(report.rubricControls)
      ? report.rubricControls.map((r) => ({
          id: r.id,
          domain: r.domain,
          severity: r.severity,
          title: r.title,
        }))
      : [],
    deltas: Array.isArray(report.deltas) ? report.deltas : [],
    counselAsks: Array.isArray(report.counselAsks) ? report.counselAsks : [],
    ...(report.attributionsDraft ? { attributionsDraft: report.attributionsDraft } : {}),
    truncated: Boolean(report.truncated),
    totalDeltas: typeof report.totalDeltas === 'number'
      ? report.totalDeltas
      : (Array.isArray(report.deltas) ? report.deltas.length : 0),
    artifactPath: typeof report.artifactPath === 'string' ? report.artifactPath : null,
    ...(report.ok === false && report.errorCode ? { errorCode: report.errorCode } : {}),
    ...(report.ok === false && report.error ? { error: report.error } : {}),
  };
}

function formatCompactLegalAuditReport(report, maxBytes = MAX_OUTPUT_BYTES) {
  const budget = Math.max(512, Number(maxBytes) || MAX_OUTPUT_BYTES);
  const compactView = buildCompactBaseView(report || {});
  const scrubbed = scrubValue(compactView);
  scrubbed.framing = REQUIRED_FRAMING;

  let json = JSON.stringify(scrubbed);
  if (Buffer.byteLength(json, 'utf8') <= budget) {
    return { payload: scrubbed, json, bytes: Buffer.byteLength(json, 'utf8') };
  }

  const tryFit = (obj) => {
    const s = JSON.stringify(obj);
    const b = Buffer.byteLength(s, 'utf8');
    return b <= budget ? { payload: obj, json: s, bytes: b } : null;
  };

  const trimArrayField = (targetObj, fieldName) => {
    const arr = Array.isArray(targetObj[fieldName]) ? targetObj[fieldName] : [];
    let lo = 0;
    let hi = arr.length;
    let best = null;
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      const next = { ...targetObj, [fieldName]: arr.slice(0, mid), truncated: true };
      const fitted = tryFit(next);
      if (fitted) {
        best = fitted;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return best;
  };

  // Progressive trimming order:
  //   0. `externalAdapters` inline results -> 1. `counselAsks` -> 2. `rubricControls` -> 3. `deltas` (sorted BLOCK -> FAIL -> WARN so highest severity survives longest)
  const base = {
    ...scrubbed,
    truncated: true,
    deltas: Array.isArray(scrubbed.deltas) ? [...scrubbed.deltas] : [],
    rubricControls: Array.isArray(scrubbed.rubricControls) ? [...scrubbed.rubricControls] : [],
    counselAsks: Array.isArray(scrubbed.counselAsks) ? [...scrubbed.counselAsks] : [],
  };

  if (isPlainObject(base.externalAdapters)) {
    const trimmedEa = {
      ...base.externalAdapters,
      clearlyDefined: isPlainObject(base.externalAdapters.clearlyDefined)
        ? { ...base.externalAdapters.clearlyDefined, results: [] }
        : { skipped: true },
      osv: isPlainObject(base.externalAdapters.osv)
        ? { ...base.externalAdapters.osv, results: [] }
        : { skipped: true },
    };
    const eaFitted = tryFit({ ...base, externalAdapters: trimmedEa });
    if (eaFitted) return eaFitted;
    base.externalAdapters = trimmedEa;
  }

  for (const field of ['counselAsks', 'rubricControls', 'deltas']) {
    const fitted = trimArrayField(base, field);
    if (fitted) return fitted;
    base[field] = [];
  }

  // Guaranteed minimal under-budget fallback envelope preserving required keys.
  const isFailure = scrubbed.ok === false;
  const minimal = {
    ok: !isFailure,
    framing: REQUIRED_FRAMING,
    verdict: clampUtf8(String(scrubbed.verdict || (isFailure ? 'BLOCK' : 'HOLD')), 16),
    risk: clampUtf8(String(scrubbed.risk || (isFailure ? 'CRITICAL' : 'HIGH')), 16),
    gates: isPlainObject(scrubbed.gates) ? scrubbed.gates : {},
    deltas: [],
    totalDeltas: typeof scrubbed.totalDeltas === 'number' ? scrubbed.totalDeltas : 0,
    truncated: true,
    artifactPath: typeof scrubbed.artifactPath === 'string' ? clampUtf8(scrubbed.artifactPath, 96) : null,
    ...(isFailure && typeof scrubbed.errorCode === 'string'
      ? { errorCode: clampUtf8(scrubbed.errorCode, 40) }
      : {}),
    ...(isFailure && typeof scrubbed.error === 'string'
      ? { error: clampUtf8(scrubbed.error, 120) }
      : {}),
  };
  const minJson = JSON.stringify(minimal);
  if (Buffer.byteLength(minJson, 'utf8') <= budget) {
    return { payload: minimal, json: minJson, bytes: Buffer.byteLength(minJson, 'utf8') };
  }

  const bare = {
    ok: !isFailure,
    framing: REQUIRED_FRAMING,
    verdict: minimal.verdict,
    risk: minimal.risk,
    gates: minimal.gates,
    deltas: [],
    truncated: true,
    artifactPath: null,
  };
  const bareJson = JSON.stringify(bare);
  return { payload: bare, json: bareJson, bytes: Buffer.byteLength(bareJson, 'utf8') };
}

function buildToonLegalAuditPayload(report) {
  const baseView = buildCompactBaseView(report || {});
  const scrubbed = scrubValue(baseView);
  scrubbed.framing = REQUIRED_FRAMING;
  scrubbed.deltas = Array.isArray(scrubbed.deltas)
    ? scrubbed.deltas.map((d) => ({
        severity: String((d && d.severity) || 'WARN'),
        gate: String((d && d.gate) || 'policyMatchesCode'),
        kind: String((d && d.kind) || 'compliance-delta'),
        location: String((d && d.location) || 'codebase'),
        signal: String((d && (d.signal || d.domain || d.category)) || ''),
        rubricIds: Array.isArray(d && d.rubricIds) ? d.rubricIds.join('|') : '',
        message: String((d && d.message) || ''),
      }))
    : [];
  scrubbed.rubricControls = Array.isArray(scrubbed.rubricControls)
    ? scrubbed.rubricControls.map((r) => ({
        id: String((r && r.id) || ''),
        domain: String((r && r.domain) || ''),
        severity: String((r && r.severity) || ''),
        title: String((r && r.title) || ''),
      }))
    : [];
  return scrubbed;
}

function formatToonLegalAuditReport(report, maxBytes = MAX_OUTPUT_BYTES - 1) {
  const budget = Math.max(64, Number(maxBytes) || (MAX_OUTPUT_BYTES - 1));
  const payload = buildToonLegalAuditPayload(report);
  const toon = capToonPayload(payload, budget);
  return { payload, toon, bytes: Buffer.byteLength(toon, 'utf8') };
}

function buildScannerCompatibleReports(fullReport) {
  const deltas = Array.isArray(fullReport.deltas) ? fullReport.deltas : [];
  const gates = fullReport.gates || {};
  const details = fullReport.details || {};

  const policyFindings = deltas.filter((d) => d.gate === 'policyMatchesCode');
  const licenseFindings = deltas.filter((d) => d.gate === 'licenseClean');
  let regulatoryFindings = deltas.filter((d) => d.gate === 'regulatoryReady');
  if (regulatoryFindings.length === 0 && gates.regulatoryReady && gates.regulatoryReady !== 'PASS') {
    // Surface cross-gate privacy contradictions (e.g. Apple tracking contradiction or retention-TTL)
    // in Gate 3 review/digest summaries so a FAIL gate never prints "No pre-flight gaps detected".
    regulatoryFindings = policyFindings.filter(
      (d) => d.kind === 'apple-privacy-tracking-contradiction' || String(d.kind || '').startsWith('retention-ttl-')
    );
  }

  const spdx = details.spdx || {};
  const policyParity = details.policyParity || {};
  const staticDrift = details.staticDrift || {};

  const licenseReport = {
    gate: gates.licenseClean || 'PASS',
    totalScanned: (spdx.summary && spdx.summary.totalDependencies) || 0,
    counts: {
      allowed: (spdx.summary && spdx.summary.allowed) || 0,
      reviewRequired: (spdx.summary && spdx.summary.reviewRequired) || 0,
      blocked: (spdx.summary && spdx.summary.blocked) || 0,
      unknown: (spdx.summary && spdx.summary.unknown) || 0,
    },
    attribution: {
      missingAttribution: Boolean(
        (details.attribution && details.attribution.drift && details.attribution.drift.driftDetected) ||
        (spdx.attributions && spdx.attributions.missingAttribution)
      ),
    },
    findings: licenseFindings,
  };

  const policyReport = {
    gate: gates.policyMatchesCode || 'PASS',
    policyDocsFound: staticDrift.policyDocsFound || policyParity.policyDocsFound || [],
    detectedSignals: [
      ...(policyParity.detectedSignals || []),
      ...(staticDrift.outboundEndpoints || []),
      ...(staticDrift.dataStores || []),
    ],
    undisclosedSignals: policyFindings,
    contradictions: policyFindings.filter((f) => f.severity === 'BLOCK'),
    findings: policyFindings,
  };

  const regulatoryReport = {
    gate: gates.regulatoryReady || 'PASS',
    counts: {
      block: regulatoryFindings.filter((f) => f.severity === 'BLOCK').length,
      fail: regulatoryFindings.filter((f) => f.severity === 'FAIL').length,
      warn: regulatoryFindings.filter((f) => f.severity === 'WARN').length,
    },
    findings: regulatoryFindings,
  };

  return { licenseReport, policyReport, regulatoryReport };
}

function formatExternalAdaptersStatusLine(fullReport) {
  const ea = fullReport && isPlainObject(fullReport.externalAdapters) ? fullReport.externalAdapters : null;
  if (!ea || !ea.requested) return '';
  if (ea.enabled) {
    const cdResolved = (ea.clearlyDefined && Number(ea.clearlyDefined.resolved)) || 0;
    const cdQueried = (ea.clearlyDefined && Number(ea.clearlyDefined.queried)) || 0;
    const osvAdv = (ea.osv && Number(ea.osv.totalAdvisories)) || 0;
    return `External Adapters: enabled (clearlydefined=${cdResolved}/${cdQueried}, osv=${osvAdv} advisories)`;
  }
  const reasons = ea.enclave && Array.isArray(ea.enclave.reasons) && ea.enclave.reasons.length > 0
    ? ` (${ea.enclave.reasons.join(',')})`
    : '';
  return `External Adapters: ${ea.reason || 'disabled'}${reasons}`;
}

function formatLegalAuditDigest(fullReport, opts = {}) {
  const { licenseReport, policyReport, regulatoryReport } = buildScannerCompatibleReports(fullReport);
  const base = formatScanDigest(
    {
      license: licenseReport,
      policy: policyReport,
      regulatory: regulatoryReport,
    },
    opts
  );
  const statusLine = formatExternalAdaptersStatusLine(fullReport);
  if (!statusLine) return base;
  const maxBytes = Math.max(512, Number(opts.maxBytes) || MAX_OUTPUT_BYTES - 1);
  return clampUtf8(`${base}\n${statusLine}`, maxBytes);
}

function formatLegalAuditReview(fullReport, opts = {}) {
  const { licenseReport, policyReport, regulatoryReport } = buildScannerCompatibleReports(fullReport);
  const maxBytes = Math.max(512, Number(opts.maxBytes) || MAX_OUTPUT_BYTES - 1);
  const review = buildRedlineReview({
    id: opts.id || 'RL-01',
    scope: scrubString(opts.scope || 'workspace-preflight', 96) || 'workspace-preflight',
    licenseReport,
    policyReport,
    regulatoryReport,
    counselEscalations: (fullReport.counselAsks || []).map((a) => scrubString(a, 180)),
    inboxEscalated: Boolean(opts.inboxEscalated),
    askChallenged: scrubString(opts.askChallenged || '', 120),
  });
  const statusLine = formatExternalAdaptersStatusLine(fullReport);
  let text = review && typeof review.text === 'string' ? review.text : '';
  if (statusLine && text) {
    text = `${text}\n${statusLine}`;
  }
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    return {
      ...review,
      text: clampUtf8(text, maxBytes),
      truncated: true,
    };
  }
  return statusLine ? { ...review, text } : review;
}

// ---------------------------------------------------------------------------
// 8. CLI Entrypoint
// ---------------------------------------------------------------------------

function requireFlagValue(argv, index, flagName) {
  const next = argv[index + 1];
  if (next === undefined || next === '' || next.startsWith('-')) {
    throw makeSafeError('CLI_INVALID_ARGS', `Missing value for ${flagName}`);
  }
  return next;
}

function parseCliArgs(argv = []) {
  const opts = {
    root: process.cwd(),
    targetLicense: null,
    enclave: false,
    online: false,
    includeTests: false,
    outPath: null,
    saveArtifact: false,
    generateAttributionsPath: null,
    format: 'json',
    useFoundry: true,
    disableExternalTools: false,
    help: false,
  };

  const extraFormats = new Set(['digest', 'review']);
  let explicitFormat = null;
  let sawJsonFlag = false;
  let sawToonFlag = false;

  const setFormat = (rawVal) => {
    const lower = String(rawVal || '').trim().toLowerCase();
    let fmt;
    if (extraFormats.has(lower)) {
      fmt = lower;
    } else {
      try {
        fmt = parseOutputFormatFlag(lower);
      } catch {
        throw makeSafeError(
          'CLI_INVALID_ARGS',
          `Invalid --format "${scrubString(lower, 32)}". Expected: json, toon, digest, review`
        );
      }
    }
    if (
      (explicitFormat && explicitFormat !== fmt) ||
      (sawJsonFlag && fmt !== 'json') ||
      (sawToonFlag && fmt !== 'toon')
    ) {
      throw makeSafeError(
        'CLI_INVALID_ARGS',
        `Conflicting output format flags: cannot combine ${sawJsonFlag ? '--json' : (sawToonFlag ? '--toon' : `--format ${explicitFormat}`)} with --format ${fmt}`
      );
    }
    explicitFormat = fmt;
    opts.format = fmt;
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a === '--enclave') {
      opts.enclave = true;
    } else if (a === '--online') {
      opts.online = true;
    } else if (a === '--include-tests') {
      opts.includeTests = true;
    } else if (a === '--save-artifact') {
      opts.saveArtifact = true;
    } else if (a === '--json') {
      if (sawToonFlag || (explicitFormat && explicitFormat !== 'json')) {
        throw makeSafeError('CLI_INVALID_ARGS', 'Conflicting output format flags: cannot combine --json with --toon or non-json --format');
      }
      sawJsonFlag = true;
      opts.format = 'json';
    } else if (a === '--toon') {
      if (sawJsonFlag || (explicitFormat && explicitFormat !== 'toon')) {
        throw makeSafeError('CLI_INVALID_ARGS', 'Conflicting output format flags: cannot combine --toon with --json or non-toon --format');
      }
      sawToonFlag = true;
      opts.format = 'toon';
    } else if (a === '--no-foundry') {
      opts.useFoundry = false;
    } else if (a === '--no-external') {
      opts.disableExternalTools = true;
    } else if (a === '--root') {
      opts.root = requireFlagValue(argv, i, '--root');
      i += 1;
    } else if (a.startsWith('--root=')) {
      const val = a.slice('--root='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --root');
      opts.root = val;
    } else if (a === '--target-license') {
      opts.targetLicense = requireFlagValue(argv, i, '--target-license');
      i += 1;
    } else if (a.startsWith('--target-license=')) {
      const val = a.slice('--target-license='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --target-license');
      opts.targetLicense = val;
    } else if (a === '--out') {
      opts.outPath = requireFlagValue(argv, i, '--out');
      i += 1;
    } else if (a.startsWith('--out=')) {
      const val = a.slice('--out='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --out');
      opts.outPath = val;
    } else if (a === '--generate-attributions') {
      opts.generateAttributionsPath = requireFlagValue(argv, i, '--generate-attributions');
      i += 1;
    } else if (a.startsWith('--generate-attributions=')) {
      const val = a.slice('--generate-attributions='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --generate-attributions');
      opts.generateAttributionsPath = val;
    } else if (a === '--format') {
      setFormat(requireFlagValue(argv, i, '--format'));
      i += 1;
    } else if (a.startsWith('--format=')) {
      setFormat(a.slice('--format='.length));
    } else {
      throw makeSafeError('CLI_INVALID_ARGS', `Unknown option: ${scrubString(a, 64)}`);
    }
  }

  return opts;
}

function printUsage() {
  console.log([
    'RedLine Unified Deterministic License & Policy-Matches-Code Drift Engine',
    `Framing: ${REQUIRED_FRAMING} (pre-flight risk readiness only — not formal legal counsel).`,
    '',
    'Usage: node engine/legal-audit.js [options]',
    '',
    'Options:',
    '  --root <dir>                      Target repository root (default: cwd)',
    '  --target-license <spdx>           Outbound project license (e.g. MIT, Apache-2.0, proprietary)',
    '  --enclave                         Enforce zero-network offline mode across all extractors & datasets',
    '  --online                          Opt-in read-only ClearlyDefined (unknown SPDX) & OSV.dev enrichment (disabled in enclave)',
    '  --include-tests                   Include test/fixture directories in source & asset scans',
    '  --out <path>                      Write full scrubbed JSON report atomically (symlink-safe)',
    '  --save-artifact                   Write full report & raw SBOM to .local/redline-audit/',
    '  --generate-attributions <path>    Write sorted THIRD_PARTY_LICENSES draft atomically (symlink-safe)',
    '  --format <json|toon|digest|review> Output format (default: json, strictly capped <= 8 KiB)',
    '  --toon                            Shorthand for --format toon (encode-only tabular stdout <= 8 KiB)',
    '  --no-foundry                      Skip optional Crew Foundry spdx_compat_solver WASM CLI',
    '  --no-external                     Skip optional external SBOM binaries (syft/cargo-deny/reuse/trivy)',
    '  -h, --help                        Show this help text',
  ].join('\n'));
}

async function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    console.error(`[redline-legal-audit] ${err.message}`);
    process.exitCode = 2;
    return;
  }

  if (opts.help) {
    printUsage();
    process.exitCode = 0;
    return;
  }

  // Reserve 1 byte for trailing newline so CLI stdout stays strictly <= 8192 UTF-8 bytes.
  const cliMaxBytes = MAX_OUTPUT_BYTES - 1;

  try {
    const auditOpts = {
      root: opts.root,
      targetLicense: opts.targetLicense,
      enclave: opts.enclave,
      online: opts.online,
      includeTests: opts.includeTests,
      outPath: opts.outPath,
      saveArtifact: opts.saveArtifact,
      generateAttributionsPath: opts.generateAttributionsPath,
      useFoundry: opts.useFoundry,
      disableExternalTools: opts.disableExternalTools,
    };
    const fullReport = opts.online
      ? await runLegalAuditOnline(auditOpts)
      : runLegalAudit(auditOpts);

    if (opts.format === 'digest') {
      console.log(formatLegalAuditDigest(fullReport, { maxBytes: cliMaxBytes }));
    } else if (opts.format === 'review') {
      const review = formatLegalAuditReview(fullReport, {
        scope: path.basename(path.resolve(opts.root)),
        maxBytes: cliMaxBytes,
      });
      console.log(review.text);
    } else if (opts.format === 'toon') {
      const toonOut = formatToonLegalAuditReport(fullReport, cliMaxBytes);
      console.log(toonOut.toon);
    } else {
      const compact = formatCompactLegalAuditReport(fullReport, cliMaxBytes);
      console.log(compact.json);
    }
  } catch (err) {
    const code = (err && err.code) || 'LEGAL_AUDIT_ERROR';
    const cleanMsg = scrubString((err && err.message) || String(err), 200);
    const errPayload = {
      ok: false,
      framing: REQUIRED_FRAMING,
      verdict: 'BLOCK',
      risk: 'CRITICAL',
      gates: {
        policyMatchesCode: 'FAIL',
        licenseClean: 'FAIL',
        regulatoryReady: 'FAIL',
      },
      deltas: [],
      truncated: false,
      artifactPath: null,
      errorCode: code,
      error: cleanMsg,
    };
    if (opts.format === 'json') {
      const errOut = formatCompactLegalAuditReport(errPayload, cliMaxBytes);
      console.log(errOut.json);
    } else if (opts.format === 'toon') {
      const errOut = formatToonLegalAuditReport(errPayload, cliMaxBytes);
      console.log(errOut.toon);
    } else {
      console.error(`[redline-legal-audit] ${code}: ${cleanMsg}`);
    }
    process.exitCode = 1;
  }
}

if (require.main === module) {
  main().catch((err) => {
    const cleanMsg = scrubString((err && err.message) || String(err), 200);
    console.error(`[redline-legal-audit] LEGAL_AUDIT_ERROR: ${cleanMsg}`);
    process.exitCode = 1;
  });
}

module.exports = {
  MAX_OUTPUT_BYTES,
  MAX_DRIFT_SCAN_FILES,
  MAX_DRIFT_SCAN_DIRS,
  MAX_DRIFT_SCAN_DEPTH,
  discoverPolicyDocuments,
  classifyOutboundUrl,
  extractOutboundEndpointsInFile,
  classifyDataStoreName,
  extractDataStoresInFile,
  scanStaticCodePolicyDrift,
  enrichWithComplianceRubrics,
  resolveLawsDatasetStatus,
  selectUnknownSpdxPackages,
  runLegalAudit,
  runLegalAuditOnline,
  writeLegalAuditArtifact,
  formatCompactLegalAuditReport,
  buildToonLegalAuditPayload,
  formatToonLegalAuditReport,
  formatLegalAuditDigest,
  formatLegalAuditReview,
  parseCliArgs,
};
