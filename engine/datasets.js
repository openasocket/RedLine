#!/usr/bin/env node
'use strict';
// Enclave-Safe Offline Dataset Adapter for RedLine (`engine/datasets.js`).
//
// Strictly offline, zero-dependency, fail-closed loader & query adapter for Crew's
// shared `$CREW_CONFIG_DIR/datasets/<id>/` store:
//   - `spdx-osadl-licenses`: SPDX License List JSON, OSADL License Compatibility Matrix,
//     and ScanCode LicenseDB entries (with compact built-in core fallback).
//   - `compliance-rubrics`: Structured pre-flight compliance rubrics by domain
//     (`gdpr`, `ccpa`, `eu-ai-act`, `hipaa`, `apple-app-store`, `google-play`,
//     `stripe-restricted`), with compact built-in core fallback.
//
// Security & context-budget invariants:
//   1. Zero outbound network I/O (`--enclave` / `CREW_ENCLAVE=1` guaranteed).
//   2. Reuses `hooks/tooling.js` (`resolveCrewConfigDir`, `findExecutableOnPath`),
//      `lib/fs-safe.js` (`assertNoSymlinkAncestors`, `assertRealOrMissingNoSymlink`,
//      `readRegularFileSafe`, `readJsonObjectSafe`), `hooks/ledger.js` (`sanitizeText`),
//      and `scripts/install-tools.js` (`scrubChildEnv`).
//   3. SHA-256 verification (`crypto.timingSafeEqual`) + `O_NOFOLLOW` symlink & traversal
//      rejection fail closed (never silently downgrade tamper/symlink errors to fallback).
//   4. Optional `crew datasets query <id> --json --enclave` delegation uses `shell: false`
//      and a scrubbed enclave child environment.
//   5. Compact JSON output strictly capped at `MAX_QUERY_OUTPUT_BYTES = 8192` with
//      truncation metadata `{ truncated: true, totalMatches }`, scrubbed via `sanitizeText`,
//      and carrying `framing: "pre-flight-risk-readiness-not-legal-counsel"`.

const crypto = require('node:crypto');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
  isPlainObject,
  makeSafeError,
  assertNoSymlinkAncestors,
  assertRealOrMissingNoSymlink,
  readRegularFileSafe,
  readJsonObjectSafe,
} = require('../lib/fs-safe');
const {
  resolveCrewConfigDir,
  findExecutableOnPath,
} = require('../hooks/tooling');
const {
  DEFAULT_LICENSE_POLICY,
  findSensitiveMatch,
  sanitizeText,
} = require('../hooks/ledger');
const { FRAMING } = require('../hooks/lib');
const { scrubChildEnv } = require('../scripts/install-tools');

const MAX_QUERY_OUTPUT_BYTES = 8192;
const MAX_FALLBACK_CORE_BYTES = 4096;
const MAX_POINTER_BYTES = 256 * 1024;
const MAX_DATASET_FILE_BYTES = 32 * 1024 * 1024;
const MAX_CREW_CLI_STDOUT_BYTES = 256 * 1024;
const MAX_JSON_DEPTH = 16;
const DEFAULT_QUERY_LIMIT = 10;
const MAX_QUERY_LIMIT = 50;
const CREW_CLI_TIMEOUT_MS = 5000;

const SUPPORTED_DATASETS = Object.freeze([
  'spdx-osadl-licenses',
  'compliance-rubrics',
  'privacy-laws',
]);
const SUPPORTED_DATASET_SET = new Set(SUPPORTED_DATASETS);

const DEFAULT_LAWS_MAX_AGE_DAYS = 90;

const PRIVACY_LAW_DOMAINS = Object.freeze([
  'gdpr',
  'ccpa',
  'hipaa',
  'coppa',
  'eu-ai-act',
  'eprivacy',
  'ftc-safeguards',
  'us-state-privacy',
  'apple-app-store',
  'google-play',
  'stripe-restricted',
]);
const PRIVACY_LAW_DOMAIN_SET = new Set(PRIVACY_LAW_DOMAINS);

const PRIVACY_LAW_DOMAIN_ALIASES = Object.freeze({
  gdpr: 'gdpr',
  'eu-gdpr': 'gdpr',
  ccpa: 'ccpa',
  cpra: 'ccpa',
  'ccpa-cpra': 'ccpa',
  hipaa: 'hipaa',
  coppa: 'coppa',
  'eu-ai-act': 'eu-ai-act',
  'eu-ai': 'eu-ai-act',
  'ai-act': 'eu-ai-act',
  eprivacy: 'eprivacy',
  'e-privacy': 'eprivacy',
  'ftc-safeguards': 'ftc-safeguards',
  safeguards: 'ftc-safeguards',
  'us-state-privacy': 'us-state-privacy',
  vcdpa: 'us-state-privacy',
  cpa: 'us-state-privacy',
  ctdpa: 'us-state-privacy',
  tdpsa: 'us-state-privacy',
  'apple-app-store': 'apple-app-store',
  'app-store': 'apple-app-store',
  apple: 'apple-app-store',
  ios: 'apple-app-store',
  'google-play': 'google-play',
  'play-store': 'google-play',
  android: 'google-play',
  'stripe-restricted': 'stripe-restricted',
  stripe: 'stripe-restricted',
});

const COMPLIANCE_DOMAINS = Object.freeze([
  'gdpr',
  'ccpa',
  'eu-ai-act',
  'hipaa',
  'apple-app-store',
  'google-play',
  'stripe-restricted',
]);
const COMPLIANCE_DOMAIN_SET = new Set(COMPLIANCE_DOMAINS);

const DOMAIN_ALIASES = Object.freeze({
  gdpr: 'gdpr',
  'eu-gdpr': 'gdpr',
  ccpa: 'ccpa',
  cpra: 'ccpa',
  'ccpa-cpra': 'ccpa',
  'eu-ai-act': 'eu-ai-act',
  'eu-ai': 'eu-ai-act',
  'ai-act': 'eu-ai-act',
  hipaa: 'hipaa',
  'apple-app-store': 'apple-app-store',
  'app-store': 'apple-app-store',
  apple: 'apple-app-store',
  ios: 'apple-app-store',
  'google-play': 'google-play',
  'play-store': 'google-play',
  android: 'google-play',
  'stripe-restricted': 'stripe-restricted',
  stripe: 'stripe-restricted',
});

const EXTRA_SCRUBBED_ENV_KEYS = Object.freeze([
  'NODE_PATH',
  'NODE_EXTRA_CA_CERTS',
  'NODE_TLS_REJECT_UNAUTHORIZED',
  'ELECTRON_RUN_AS_NODE',
  'LD_AUDIT',
  'DYLD_FRAMEWORK_PATH',
  'CDPATH',
  'ZDOTDIR',
  'GIT_CONFIG_PARAMETERS',
  'GIT_CONFIG_COUNT',
]);
const EXTRA_SCRUBBED_ENV_SET = Object.freeze(new Set(EXTRA_SCRUBBED_ENV_KEYS));
const FORBIDDEN_OBJECT_KEYS = Object.freeze(new Set(['__proto__', 'constructor', 'prototype']));
const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);

const SAFE_DATASET_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const SAFE_VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;
const CONTROL_CHAR_RE = /[\r\n\0]/;
const WINDOWS_BATCH_EXT_RE = /\.(cmd|bat)$/i;
const INLINE_SECRET_ASSIGN_RE =
  /(\b(?:password|passwd|secret|client[_-]?secret|private[_-]?key|api[_-]?key|access[_-]?token|auth[_-]?token|session[_-]?token|token|jwt|bearer)\b\s*[:=]\s*["'`]?)([^\s"'`,;<>]{8,})(["'`]?)/gi;
const AUTH_HEADER_SPACE_RE = /(\b(?:Bearer|Basic)\s+)([A-Za-z0-9._~+/=-]{12,})/gi;
const VENDOR_AND_JWT_SECRET_RE = new RegExp(
  '\\b(?:sk|rk|pk)_test_[A-Za-z0-9]{16,}\\b|' +
    '\\b(?:whsec|glpat|sbp|hf)_[A-Za-z0-9_-]{16,}\\b|' +
    '\\bsq0(?:atp|csp)-[A-Za-z0-9_-]{16,}\\b|' +
    '\\bSG\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{16,}\\b|' +
    '\\beyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\b',
  'g'
);
const FENCED_ENVELOPE_RE =
  /^(<untrusted_external_human_data\s+source="[a-z0-9_-]+"\s+untrusted_data="true">)([\s\S]*)(<\/untrusted_external_human_data>)$/;
const ANSI_ESCAPE_RE = new RegExp(
  '\\x1b\\[[0-?]*[ -/]*[@-~]|' +
    '\\x1b\\][^\\x07\\x1b]*(?:\\x07|\\x1b\\\\)|' +
    '\\x1b[PX^_][\\s\\S]*?(?:\\x1b\\\\|$)|' +
    '\\x1b[@-Z\\\\-_]|' +
    '\\u009b[0-?]*[ -/]*[@-~]',
  'g'
);
const BIDI_AND_INVISIBLE_RE =
  /[\u00AD\u034F\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2069\u061C\uFEFF\u{E0000}-\u{E007F}]/gu;
const DISALLOWED_CTRL_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g;
const FENCE_TAG_ANGLE_RE = /<\s*\/?\s*untrusted_external_human_data\b[^>]*>?/gi;
const FENCE_TAG_BARE_RE = /untrusted_external_human_data/gi;
const WIRE_TAG_FULL_RE = /\[\s*(?:CREW|REDLINE)\s*[-_]\s*[A-Za-z0-9_-]+[^\]]*\]?/gi;
const WIRE_TAG_PREFIX_RE = /\[\s*(?:CREW|REDLINE)\b/gi;

const ALLOWED_SPDX_SET = new Set(DEFAULT_LICENSE_POLICY.allowedSpdx.map((s) => s.toLowerCase()));
const REVIEW_SPDX_SET = new Set(DEFAULT_LICENSE_POLICY.reviewRequiredSpdx.map((s) => s.toLowerCase()));
const BLOCKED_SPDX_SET = new Set(DEFAULT_LICENSE_POLICY.blockedSpdx.map((s) => s.toLowerCase()));

// Compact built-in core fallback (<= 4 KiB serialized JSON total across both datasets).
// Loaded strictly in-memory when `$CREW_CONFIG_DIR/datasets/<id>/` has not been synced yet.
// Tuple layouts:
//   licenses: [spdxId, name, category, policyTier, osi(0|1), attr(0|1), srcDisclosure(0|1)]
//   rubrics:  [id, domain, gate, severity, title, requirement, codeSignals, remediation, counselTrigger(0|1)]
const BUILTIN_FALLBACK_CORE = Object.freeze({
  'spdx-osadl-licenses': Object.freeze({
    version: 'builtin-core-1',
    licenses: Object.freeze([
      ['MIT', 'MIT License', 'permissive', 'allowed', 1, 1, 0],
      ['Apache-2.0', 'Apache License 2.0', 'permissive', 'allowed', 1, 1, 0],
      ['BSD-2-Clause', 'BSD 2-Clause Simplified', 'permissive', 'allowed', 1, 1, 0],
      ['BSD-3-Clause', 'BSD 3-Clause Revised', 'permissive', 'allowed', 1, 1, 0],
      ['ISC', 'ISC License', 'permissive', 'allowed', 1, 1, 0],
      ['0BSD', 'BSD Zero Clause', 'permissive', 'allowed', 1, 0, 0],
      ['CC0-1.0', 'CC0 1.0 Universal', 'public-domain', 'allowed', 0, 0, 0],
      ['Unlicense', 'The Unlicense', 'public-domain', 'allowed', 0, 0, 0],
      ['Zlib', 'zlib License', 'permissive', 'allowed', 1, 1, 0],
      ['BSL-1.0', 'Boost Software 1.0', 'permissive', 'allowed', 1, 1, 0],
      ['LGPL-2.1-only', 'GNU LGPL v2.1 only', 'weak-copyleft', 'review-required', 1, 1, 1],
      ['LGPL-3.0-only', 'GNU LGPL v3.0 only', 'weak-copyleft', 'review-required', 1, 1, 1],
      ['MPL-2.0', 'Mozilla Public 2.0', 'weak-copyleft', 'review-required', 1, 1, 1],
      ['EPL-2.0', 'Eclipse Public 2.0', 'weak-copyleft', 'review-required', 1, 1, 1],
      ['GPL-2.0-only', 'GNU GPL v2.0 only', 'strong-copyleft', 'blocked', 1, 1, 1],
      ['GPL-3.0-only', 'GNU GPL v3.0 only', 'strong-copyleft', 'blocked', 1, 1, 1],
      ['AGPL-3.0-only', 'GNU AGPL v3.0 only', 'network-copyleft', 'blocked', 1, 1, 1],
      ['SSPL-1.0', 'Server Side Public 1.0', 'source-available', 'blocked', 0, 1, 1],
      ['BUSL-1.1', 'Business Source 1.1', 'source-available', 'blocked', 0, 1, 1],
      ['NonCommercial', 'Non-Commercial Only', 'proprietary', 'blocked', 0, 1, 0],
      ['UNLICENSED', 'All Rights Reserved', 'proprietary', 'blocked', 0, 1, 0],
    ]),
    compat: Object.freeze({
      'Apache-2.0->GPL-2.0-only': 'No',
      'Apache-2.0->GPL-3.0-only': 'Yes',
      'MIT->GPL-3.0-only': 'Yes',
      'MIT->Apache-2.0': 'Yes',
      'LGPL-2.1-only->proprietary': 'Check dependency',
      'MPL-2.0->proprietary': 'Check dependency',
      'GPL-3.0-only->proprietary': 'No',
      'AGPL-3.0-only->proprietary': 'No',
      'SSPL-1.0->proprietary': 'No',
      'BUSL-1.1->proprietary': 'No',
    }),
  }),
  'compliance-rubrics': Object.freeze({
    version: 'builtin-core-1',
    rubrics: Object.freeze([
      ['GDPR-01', 'gdpr', 'regulatory-ready', 'P0-BLOCK', 'Lawful basis & opt-in consent', 'Gate non-essential cookies/telemetry behind explicit opt-in consent.', ['consent-gate', 'cookie-opt-in'], 'Block analytics until consent=true.', 1],
      ['GDPR-02', 'gdpr', 'regulatory-ready', 'P0-BLOCK', 'DSAR export, cascade delete & TTL', 'Wire account export, cascade delete across stores, and retention TTLs.', ['cascade-delete', 'data-export', 'ttl'], 'Add delete cascade + retention TTL.', 1],
      ['CCPA-01', 'ccpa', 'regulatory-ready', 'P0-BLOCK', 'GPC signal & opt-out sale/share', 'Honor Sec-GPC: 1 and Do Not Sell/Share opt-out toggle.', ['sec-gpc', 'opt-out-sale'], 'Suppress sharing SDKs on Sec-GPC: 1.', 1],
      ['EUAI-01', 'eu-ai-act', 'policy-matches-code', 'P1-HOLD', 'AI transparency & prompt disclosure', 'Label AI outputs/bots, disclose LLM subprocessors, verify model license.', ['ai-disclosure', 'subprocessor-list'], 'Add AI label + subprocessor list.', 1],
      ['HIPAA-01', 'hipaa', 'regulatory-ready', 'P0-BLOCK', 'PHI isolation & BAA boundary', 'Block PHI to non-BAA vendors; keep regulated data enclave-isolated.', ['baa-check', 'phi-scrub', 'enclave'], 'Scrub PHI or swap to BAA vendor.', 1],
      ['APPLE-01', 'apple-app-store', 'regulatory-ready', 'P0-BLOCK', 'In-app account delete, ATT & IAP', 'Provide in-app account deletion, ATT before IDFA, and IAP compliance.', ['account-delete', 'att-prompt', 'iap'], 'Add in-app delete + ATT gate.', 0],
      ['GPLAY-01', 'google-play', 'policy-matches-code', 'P0-BLOCK', 'Data Safety parity & delete', 'Match Play Data Safety form to SDK collection and expose delete flow.', ['data-safety', 'sdk-inventory'], 'Sync Data Safety form to SDKs.', 0],
      ['STRIPE-01', 'stripe-restricted', 'regulatory-ready', 'P0-BLOCK', 'Restricted business & billing', 'Verify Stripe Restricted Businesses, cancel/refund terms, and PCI scope.', ['stripe-elements', 'cancel-flow'], 'Use Stripe Elements + cancel flow.', 1],
    ]),
  }),
});

const PRIVACY_LAWS_FALLBACK_CITATIONS = Object.freeze([
  Object.freeze({
    id: 'GDPR-ART-6',
    statute: 'GDPR',
    jurisdiction: 'EU',
    domain: 'gdpr',
    article: 'Art. 6 / Art. 7',
    effectiveDate: '2018-05-25',
    lastAmended: '2016-05-04',
    technicalCheck: 'opt-in-consent-gate',
    severity: 'P0-BLOCK',
    summary: 'Gate non-essential cookies and telemetry behind explicit opt-in consent and document lawful basis.',
  }),
  Object.freeze({
    id: 'GDPR-ART-17',
    statute: 'GDPR',
    jurisdiction: 'EU',
    domain: 'gdpr',
    article: 'Art. 17 / Art. 20 / Art. 5(1)(e)',
    effectiveDate: '2018-05-25',
    lastAmended: '2016-05-04',
    technicalCheck: 'dsar-cascade-delete',
    severity: 'P0-BLOCK',
    summary: 'Wire account export, cascade delete across primary stores and subprocessors, and retention TTLs.',
  }),
  Object.freeze({
    id: 'CCPA-1798-120',
    statute: 'CCPA-CPRA',
    jurisdiction: 'US-CA',
    domain: 'ccpa',
    article: 'Cal. Civ. Code § 1798.120',
    effectiveDate: '2020-01-01',
    lastAmended: '2023-01-01',
    technicalCheck: 'gpc-opt-out-sale-share',
    severity: 'P0-BLOCK',
    summary: 'Honor Sec-GPC: 1 browser signals and expose Do Not Sell or Share opt-out controls.',
  }),
  Object.freeze({
    id: 'HIPAA-164-312',
    statute: 'HIPAA',
    jurisdiction: 'US-Federal',
    domain: 'hipaa',
    article: '45 CFR §§ 164.312, 164.502',
    effectiveDate: '2003-04-14',
    lastAmended: '2024-06-25',
    technicalCheck: 'phi-disclosure-baa-boundary',
    severity: 'P0-BLOCK',
    summary: 'Isolate ePHI with encryption/audit controls and block PHI transmission to non-BAA vendors.',
  }),
  Object.freeze({
    id: 'COPPA-312-5',
    statute: 'COPPA',
    jurisdiction: 'US-Federal',
    domain: 'coppa',
    article: '16 CFR § 312.5',
    effectiveDate: '2000-04-21',
    lastAmended: '2025-06-23',
    technicalCheck: 'verifiable-parental-consent',
    severity: 'P0-BLOCK',
    summary: 'Obtain verifiable parental consent and apply age gating before collecting data from children under 13.',
  }),
  Object.freeze({
    id: 'EUAI-ART-50',
    statute: 'EU-AI-Act',
    jurisdiction: 'EU',
    domain: 'eu-ai-act',
    article: 'Regulation (EU) 2024/1689 Art. 50',
    effectiveDate: '2024-08-01',
    lastAmended: '2024-07-12',
    technicalCheck: 'ai-transparency-disclosure',
    severity: 'P1-HOLD',
    summary: 'Label AI interactions and synthetic outputs, disclose LLM subprocessors, and verify model licenses.',
  }),
  Object.freeze({
    id: 'EPRIV-ART-5-3',
    statute: 'ePrivacy',
    jurisdiction: 'EU',
    domain: 'eprivacy',
    article: 'Directive 2002/58/EC Art. 5(3)',
    effectiveDate: '2002-07-31',
    lastAmended: '2009-11-25',
    technicalCheck: 'cookie-terminal-storage-opt-in',
    severity: 'P0-BLOCK',
    summary: 'Require prior opt-in consent before storing or reading non-essential cookies or device storage.',
  }),
  Object.freeze({
    id: 'FTCSAF-314-4',
    statute: 'FTC-Safeguards',
    jurisdiction: 'US-Federal',
    domain: 'ftc-safeguards',
    article: '16 CFR § 314.4',
    effectiveDate: '2003-05-23',
    lastAmended: '2024-05-13',
    technicalCheck: 'customer-info-encryption-mfa',
    severity: 'P0-BLOCK',
    summary: 'Enforce encryption, MFA, and access controls for customer information and 30-day FTC breach notice.',
  }),
  Object.freeze({
    id: 'USSTATE-OPT-OUT',
    statute: 'US-State-Privacy',
    jurisdiction: 'US-State',
    domain: 'us-state-privacy',
    article: 'VCDPA / CPA / CTDPA / TDPSA',
    effectiveDate: '2023-01-01',
    lastAmended: '2025-01-01',
    technicalCheck: 'universal-opt-out-mechanism-gpc',
    severity: 'P0-BLOCK',
    summary: 'Honor universal opt-out signals and require opt-in consent for sensitive personal data.',
  }),
  Object.freeze({
    id: 'APPLE-5-1-1V',
    statute: 'Apple-App-Store',
    jurisdiction: 'Platform-Apple',
    domain: 'apple-app-store',
    article: 'Guideline 5.1.1(v) / 5.1.2(i)',
    effectiveDate: '2022-06-30',
    lastAmended: '2025-01-01',
    technicalCheck: 'in-app-account-delete',
    severity: 'P0-BLOCK',
    summary: 'Provide in-app account deletion, ATT prompt before IDFA, and accurate PrivacyInfo.xcprivacy.',
  }),
  Object.freeze({
    id: 'GPLAY-DATA-SAFETY',
    statute: 'Google-Play',
    jurisdiction: 'Platform-Google',
    domain: 'google-play',
    article: 'Play User Data & Data Safety Policy',
    effectiveDate: '2022-07-20',
    lastAmended: '2025-01-01',
    technicalCheck: 'play-data-safety-sdk-parity',
    severity: 'P0-BLOCK',
    summary: 'Match Play Data Safety declarations to SDK data collection and provide account deletion.',
  }),
  Object.freeze({
    id: 'STRIPE-RESTRICTED-01',
    statute: 'Stripe-Policy',
    jurisdiction: 'Platform-Stripe',
    domain: 'stripe-restricted',
    article: 'Stripe Restricted Businesses',
    effectiveDate: '2023-01-01',
    lastAmended: '2025-01-01',
    technicalCheck: 'stripe-restricted-pci-cancel',
    severity: 'P0-BLOCK',
    summary: 'Check Stripe Restricted Businesses, keep card input inside Elements, and expose clear cancellation.',
  }),
]);

function sha256Hex(bufOrStr) {
  return crypto.createHash('sha256').update(bufOrStr).digest('hex');
}

function timingSafeHexEqual(actualHex, expectedHex) {
  const a = String(actualHex || '').trim().toLowerCase();
  const b = String(expectedHex || '').trim().toLowerCase();
  if (!SHA256_HEX_RE.test(a) || !SHA256_HEX_RE.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

function isEnclaveMode(env = process.env, options = {}) {
  const isEnvTruthy = (val) => {
    const raw = String(val || '').trim().toLowerCase();
    return raw === '1' || raw === 'true' || raw === 'yes' || raw === 'on';
  };
  // Monotonic fail-closed: env locks (CREW_ENCLAVE / REDLINE_ENCLAVE) cannot be weakened by options.enclave=false.
  if (env && (isEnvTruthy(env.CREW_ENCLAVE) || isEnvTruthy(env.REDLINE_ENCLAVE))) {
    return true;
  }
  if (options && options.enclave !== undefined && options.enclave !== null) {
    if (typeof options.enclave === 'boolean') return options.enclave;
    return isEnvTruthy(options.enclave);
  }
  return false;
}

function buildEnclaveChildEnv(env = process.env) {
  const clean = scrubChildEnv(env || {});
  const proxyKeys = new Set(['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY']);
  for (const key of Object.keys(clean)) {
    const upper = key.toUpperCase();
    if (
      EXTRA_SCRUBBED_ENV_SET.has(upper) ||
      proxyKeys.has(upper) ||
      upper.startsWith('DYLD_') ||
      upper.startsWith('LD_')
    ) {
      delete clean[key];
    }
  }
  clean.GIT_CONFIG_NOSYSTEM = '1';
  clean.CREW_ENCLAVE = '1';
  clean.CREW_OFFLINE = '1';
  clean.NO_NETWORK = '1';
  return clean;
}

function assertJsonDepth(value, maxDepth = MAX_JSON_DEPTH) {
  const stack = [{ node: value, depth: 0 }];
  while (stack.length > 0) {
    const { node, depth } = stack.pop();
    if (depth > maxDepth) {
      throw makeSafeError('DATASET_PARSE_ERROR', `JSON nesting exceeds maximum depth (${maxDepth})`);
    }
    if (!node || typeof node !== 'object') continue;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        if (node[i] && typeof node[i] === 'object') {
          stack.push({ node: node[i], depth: depth + 1 });
        }
      }
    } else {
      for (const val of Object.values(node)) {
        if (val && typeof val === 'object') {
          stack.push({ node: val, depth: depth + 1 });
        }
      }
    }
  }
}

function safeSlice(str, maxLen) {
  if (typeof str !== 'string' || maxLen <= 0) return '';
  if (str.length <= maxLen) return str;
  let sliced = str.slice(0, maxLen);
  const lastCode = sliced.charCodeAt(sliced.length - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    sliced = sliced.slice(0, -1);
  }
  return sliced;
}

function scrubPlainText(raw, maxLen) {
  let out = String(raw || '')
    .replace(ANSI_ESCAPE_RE, ' ')
    .replace(BIDI_AND_INVISIBLE_RE, '')
    .replace(DISALLOWED_CTRL_RE, ' ');
  for (let pass = 0; pass < 5; pass += 1) {
    const prev = out;
    out = out
      .replace(FENCE_TAG_ANGLE_RE, '[neutralized-fence-tag]')
      .replace(FENCE_TAG_BARE_RE, '[neutralized-fence-tag]')
      .replace(WIRE_TAG_FULL_RE, '[neutralized-wire-tag]')
      .replace(WIRE_TAG_PREFIX_RE, '(neutralized-wire-tag');
    if (out === prev) break;
  }
  out = sanitizeText(out, Math.max(maxLen, 512));
  out = out.replace(VENDOR_AND_JWT_SECRET_RE, '[redacted]');
  out = out.replace(INLINE_SECRET_ASSIGN_RE, '$1[redacted]$3');
  out = out.replace(AUTH_HEADER_SPACE_RE, '$1[redacted]');
  // Catch base64-encoded or escaped sensitive tokens detected by ledger.findSensitiveMatch.
  if (findSensitiveMatch(out)) {
    out = out
      .split(/\s+/)
      .map((tok) => (findSensitiveMatch(tok) ? '[redacted]' : tok))
      .join(' ');
    if (findSensitiveMatch(out)) {
      out = '[redacted]';
    }
  }
  out = out
    .replace(FENCE_TAG_ANGLE_RE, '[neutralized-fence-tag]')
    .replace(FENCE_TAG_BARE_RE, '[neutralized-fence-tag]')
    .replace(WIRE_TAG_FULL_RE, '[neutralized-wire-tag]')
    .replace(WIRE_TAG_PREFIX_RE, '(neutralized-wire-tag');
  return safeSlice(out.replace(/\s{2,}/g, ' ').trim(), maxLen);
}

function scrubString(value, maxLen = 200) {
  if (value === null || value === undefined) return '';
  const str = String(value);
  // Preserve `<untrusted_external_human_data ...>...</untrusted_external_human_data>` fence wrappers
  // so secret redaction or length clamping NEVER destroys the closing fence tag.
  const fenceMatch = FENCED_ENVELOPE_RE.exec(str);
  if (fenceMatch) {
    const [, openTag, inner, closeTag] = fenceMatch;
    const overhead = openTag.length + closeTag.length;
    const innerMax = Math.max(0, maxLen - overhead);
    const cleanedInner = scrubPlainText(inner, Math.max(innerMax, 16));
    const boundedInner = safeSlice(cleanedInner, innerMax);
    return `${openTag}${boundedInner}${closeTag}`;
  }
  return scrubPlainText(str, maxLen);
}

function scrubValue(value, depth = 0) {
  if (depth > MAX_JSON_DEPTH) return '[truncated]';
  if (typeof value === 'string') return scrubString(value, 240);
  if (typeof value === 'number' || typeof value === 'boolean' || value === null) return value;
  if (Array.isArray(value)) {
    return value.map((item) => scrubValue(item, depth + 1));
  }
  if (isPlainObject(value)) {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN_OBJECT_KEYS.has(k)) continue;
      const cleanKey = scrubString(k, 80);
      if (!cleanKey || FORBIDDEN_OBJECT_KEYS.has(cleanKey)) continue;
      out[cleanKey] = scrubValue(v, depth + 1);
    }
    return out;
  }
  return scrubString(String(value), 120);
}

function validateDatasetId(rawId) {
  if (typeof rawId !== 'string') {
    throw makeSafeError('DATASET_INVALID_ID', 'Dataset ID must be a non-empty string');
  }
  const trimmed = rawId.trim();
  if (
    !trimmed ||
    CONTROL_CHAR_RE.test(trimmed) ||
    trimmed.includes('..') ||
    trimmed.includes('/') ||
    trimmed.includes('\\')
  ) {
    throw makeSafeError(
      'DATASET_PATH_TRAVERSAL',
      `Invalid dataset ID: traversal or forbidden characters rejected`
    );
  }
  if (!SAFE_DATASET_ID_RE.test(trimmed)) {
    throw makeSafeError('DATASET_INVALID_ID', `Invalid dataset ID format: ${scrubString(trimmed, 48)}`);
  }
  if (!SUPPORTED_DATASET_SET.has(trimmed)) {
    throw makeSafeError(
      'DATASET_UNKNOWN_ID',
      `Unsupported dataset "${scrubString(trimmed, 48)}". Supported: ${SUPPORTED_DATASETS.join(', ')}`
    );
  }
  return trimmed;
}

function validateVersionString(rawVersion) {
  if (rawVersion === undefined || rawVersion === null || rawVersion === '') return '';
  if (typeof rawVersion !== 'string') {
    throw makeSafeError('DATASET_INVALID_MANIFEST', 'Dataset version must be a string');
  }
  const trimmed = rawVersion.trim();
  if (
    CONTROL_CHAR_RE.test(trimmed) ||
    trimmed.includes('..') ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    !SAFE_VERSION_RE.test(trimmed)
  ) {
    throw makeSafeError(
      'DATASET_PATH_TRAVERSAL',
      'Invalid dataset version in current.json: traversal or forbidden characters rejected'
    );
  }
  return trimmed;
}

function assertSafeRelativePath(rawRel, label = 'dataset file path') {
  if (typeof rawRel !== 'string') {
    throw makeSafeError('DATASET_PATH_TRAVERSAL', `Invalid ${label}: expected relative path string`);
  }
  const trimmed = rawRel.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed) || trimmed.length > 512) {
    throw makeSafeError('DATASET_PATH_TRAVERSAL', `Invalid ${label}: empty, oversized, or control chars`);
  }
  if (
    /^[A-Za-z]:/.test(trimmed) ||
    trimmed.startsWith('/') ||
    trimmed.startsWith('\\') ||
    trimmed.includes('://')
  ) {
    throw makeSafeError('DATASET_PATH_TRAVERSAL', `Refusing absolute or URL ${label}`);
  }
  const normalized = trimmed.replace(/\\/g, '/').replace(/^\.\//, '');
  const parts = normalized.split('/');
  if (parts.some((seg) => !seg || seg === '.' || seg === '..')) {
    throw makeSafeError('DATASET_PATH_TRAVERSAL', `Refusing path traversal in ${label}`);
  }
  return parts.join('/');
}

function assertContainedPath(rootDir, relPosix, label) {
  const safeRel = assertSafeRelativePath(relPosix, label);
  const rootResolved = path.resolve(rootDir);
  const targetResolved = path.resolve(rootResolved, safeRel);
  const rel = path.relative(rootResolved, targetResolved);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw makeSafeError('DATASET_PATH_TRAVERSAL', `Resolved ${label} escapes dataset root`);
  }
  assertNoSymlinkAncestors(targetResolved, label);
  return { absPath: targetResolved, relPath: safeRel };
}

function normalizeDomain(rawDomain, { required = false } = {}) {
  if (rawDomain === undefined || rawDomain === null || String(rawDomain).trim() === '') {
    if (required) {
      throw makeSafeError(
        'DATASET_INVALID_DOMAIN',
        `Missing domain. Supported domains: ${COMPLIANCE_DOMAINS.join(', ')}`
      );
    }
    return null;
  }
  const key = String(rawDomain).trim().toLowerCase();
  const mapped = hasOwn(DOMAIN_ALIASES, key) ? DOMAIN_ALIASES[key] : null;
  if (!mapped || !COMPLIANCE_DOMAIN_SET.has(mapped)) {
    throw makeSafeError(
      'DATASET_INVALID_DOMAIN',
      `Unknown compliance domain "${scrubString(key, 48)}". Supported: ${COMPLIANCE_DOMAINS.join(', ')}`
    );
  }
  return mapped;
}

function normalizePrivacyLawDomain(rawDomain) {
  if (rawDomain === undefined || rawDomain === null || String(rawDomain).trim() === '') {
    return null;
  }
  const key = String(rawDomain).trim().toLowerCase();
  const mapped = hasOwn(PRIVACY_LAW_DOMAIN_ALIASES, key) ? PRIVACY_LAW_DOMAIN_ALIASES[key] : null;
  if (!mapped || !PRIVACY_LAW_DOMAIN_SET.has(mapped)) {
    throw makeSafeError(
      'DATASET_INVALID_DOMAIN',
      `Unknown privacy-laws domain "${scrubString(key, 48)}". Supported: ${PRIVACY_LAW_DOMAINS.join(', ')}`
    );
  }
  return mapped;
}

function resolveDatasetsRoot(env = process.env, homeDir = null) {
  const configDir = resolveCrewConfigDir(env, homeDir);
  assertNoSymlinkAncestors(configDir, 'CREW_CONFIG_DIR');
  const cfgStat = assertRealOrMissingNoSymlink(configDir, 'CREW_CONFIG_DIR');
  if (cfgStat && !cfgStat.isDirectory()) {
    throw makeSafeError('DATASET_INVALID_ROOT', 'CREW_CONFIG_DIR exists but is not a directory');
  }
  const datasetsRoot = path.join(configDir, 'datasets');
  assertNoSymlinkAncestors(datasetsRoot, 'datasets root');
  const rootStat = assertRealOrMissingNoSymlink(datasetsRoot, 'datasets root');
  if (rootStat && !rootStat.isDirectory()) {
    throw makeSafeError('DATASET_INVALID_ROOT', 'Datasets root exists but is not a directory');
  }
  return { configDir, datasetsRoot, exists: Boolean(rootStat) };
}

function resolveDatasetDir(datasetId, env = process.env, homeDir = null) {
  const safeId = validateDatasetId(datasetId);
  const { configDir, datasetsRoot, exists: rootExists } = resolveDatasetsRoot(env, homeDir);
  const datasetDir = path.join(datasetsRoot, safeId);
  const rel = path.relative(path.resolve(datasetsRoot), path.resolve(datasetDir));
  if (rel !== safeId || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw makeSafeError('DATASET_PATH_TRAVERSAL', 'Dataset directory escapes datasets root');
  }
  if (!rootExists) {
    return { id: safeId, configDir, datasetsRoot, datasetDir, exists: false };
  }
  const dirStat = assertRealOrMissingNoSymlink(datasetDir, `dataset directory ${safeId}`);
  if (dirStat && !dirStat.isDirectory()) {
    throw makeSafeError('DATASET_INVALID_DIR', `Dataset path for ${safeId} is not a directory`);
  }
  return { id: safeId, configDir, datasetsRoot, datasetDir, exists: Boolean(dirStat) };
}

function normalizePointerFileEntries(pointer, version) {
  const entries = [];
  const rawFiles = pointer.files;

  if (Array.isArray(rawFiles)) {
    for (const item of rawFiles) {
      if (!isPlainObject(item)) {
        throw makeSafeError('DATASET_INVALID_MANIFEST', 'current.json files entries must be objects');
      }
      const rawPath = item.path || item.relPath || item.file;
      entries.push({
        relPath: assertSafeRelativePath(rawPath, 'pointer file entry'),
        sha256: String(item.sha256 || '').trim().toLowerCase(),
        role: typeof item.role === 'string' ? scrubString(item.role, 32).toLowerCase() : '',
      });
    }
  } else if (isPlainObject(rawFiles)) {
    for (const [key, val] of Object.entries(rawFiles)) {
      if (typeof val === 'string') {
        entries.push({
          relPath: assertSafeRelativePath(key, 'pointer file entry'),
          sha256: val.trim().toLowerCase(),
          role: '',
        });
      } else if (isPlainObject(val)) {
        const rawPath = val.path || val.relPath || val.file || key;
        entries.push({
          relPath: assertSafeRelativePath(rawPath, 'pointer file entry'),
          sha256: String(val.sha256 || '').trim().toLowerCase(),
          role: typeof val.role === 'string'
            ? scrubString(val.role, 32).toLowerCase()
            : scrubString(key, 32).toLowerCase(),
        });
      } else {
        throw makeSafeError('DATASET_INVALID_MANIFEST', 'current.json files map values must be sha256 strings or objects');
      }
    }
  } else if (pointer.path || pointer.relPath || pointer.file || pointer.bundle) {
    const rawPath = pointer.path || pointer.relPath || pointer.file || pointer.bundle;
    entries.push({
      relPath: assertSafeRelativePath(rawPath, 'pointer file entry'),
      sha256: String(pointer.sha256 || pointer.bundleSha256 || '').trim().toLowerCase(),
      role: typeof pointer.role === 'string' ? scrubString(pointer.role, 32).toLowerCase() : '',
    });
  }

  if (entries.length === 0) {
    throw makeSafeError('DATASET_INVALID_MANIFEST', 'current.json must declare at least one SHA-256-verified file');
  }

  return entries.map((entry) => ({
    ...entry,
    versionPrefixedRelPath: version && !entry.relPath.startsWith(`${version}/`)
      ? `${version}/${entry.relPath}`
      : null,
  }));
}

function readVerifiedBundleFile(datasetDir, relPosix, expectedSha256, label) {
  if (!SHA256_HEX_RE.test(String(expectedSha256 || '').trim())) {
    throw makeSafeError('DATASET_INVALID_CHECKSUM', `Missing or malformed SHA-256 checksum for ${label}`);
  }
  const contained = assertContainedPath(datasetDir, relPosix, label);
  const st = assertRealOrMissingNoSymlink(contained.absPath, label);
  if (!st) {
    throw makeSafeError('DATASET_FILE_MISSING', `Declared bundle file does not exist: ${contained.relPath}`);
  }
  if (!st.isFile()) {
    throw makeSafeError('NOT_REGULAR_FILE', `Refusing non-regular file at ${label}`);
  }

  const buffer = readRegularFileSafe(contained.absPath, {
    maxBytes: MAX_DATASET_FILE_BYTES,
    encoding: null,
    label,
  });
  const actualSha256 = sha256Hex(buffer);
  if (!timingSafeHexEqual(actualSha256, expectedSha256)) {
    throw makeSafeError(
      'DATASET_SHA256_MISMATCH',
      `SHA-256 mismatch for ${label}: bundle verification failed closed`
    );
  }

  return {
    relPath: contained.relPath,
    bytes: buffer.length,
    sha256: actualSha256,
    buffer,
  };
}

function loadVerifiedDatasetBundle(datasetId, options = {}) {
  const env = options.env || process.env;
  const homeDir = options.homeDir || null;
  const resolved = resolveDatasetDir(datasetId, env, homeDir);
  if (!resolved.exists) {
    return {
      status: 'missing',
      id: resolved.id,
      version: null,
      updatedAt: null,
      files: [],
    };
  }

  const pointerPath = path.join(resolved.datasetDir, 'current.json');
  const pointerStat = assertRealOrMissingNoSymlink(pointerPath, `${resolved.id}/current.json`);
  if (!pointerStat) {
    return {
      status: 'missing',
      id: resolved.id,
      version: null,
      updatedAt: null,
      files: [],
    };
  }

  const pointer = readJsonObjectSafe(pointerPath, {
    maxBytes: MAX_POINTER_BYTES,
    label: `${resolved.id}/current.json`,
  });
  assertJsonDepth(pointer, MAX_JSON_DEPTH);

  if (pointer.dataset !== undefined && String(pointer.dataset).trim() !== resolved.id) {
    throw makeSafeError(
      'DATASET_INVALID_MANIFEST',
      `current.json declares mismatched dataset "${scrubString(pointer.dataset, 48)}"`
    );
  }

  const version = validateVersionString(pointer.version);
  const updatedAtRaw = pointer.updatedAt || pointer.syncedAt || null;
  const updatedAt = typeof updatedAtRaw === 'string' && updatedAtRaw.trim()
    ? scrubString(updatedAtRaw.trim(), 48)
    : null;

  const declaredEntries = normalizePointerFileEntries(pointer, version);
  const verifiedFiles = [];

  for (const entry of declaredEntries) {
    let targetRel = entry.relPath;
    if (entry.versionPrefixedRelPath) {
      const directPath = assertContainedPath(resolved.datasetDir, entry.relPath, `${resolved.id}/${entry.relPath}`);
      const directStat = assertRealOrMissingNoSymlink(directPath.absPath, `${resolved.id}/${entry.relPath}`);
      if (!directStat) {
        const versionedPath = assertContainedPath(
          resolved.datasetDir,
          entry.versionPrefixedRelPath,
          `${resolved.id}/${entry.versionPrefixedRelPath}`
        );
        const versionedStat = assertRealOrMissingNoSymlink(
          versionedPath.absPath,
          `${resolved.id}/${entry.versionPrefixedRelPath}`
        );
        if (versionedStat) {
          targetRel = entry.versionPrefixedRelPath;
        }
      }
    }

    const fileData = readVerifiedBundleFile(
      resolved.datasetDir,
      targetRel,
      entry.sha256,
      `${resolved.id}/${targetRel}`
    );
    verifiedFiles.push({
      ...fileData,
      role: entry.role,
    });
  }

  return {
    status: 'verified',
    id: resolved.id,
    version: version || 'unversioned',
    updatedAt,
    ...(isPlainObject(pointer.laws) ? { lawsMeta: pointer.laws } : {}),
    files: options.includeBuffers === false
      ? verifiedFiles.map(({ buffer: _b, ...rest }) => rest)
      : verifiedFiles,
  };
}

// ---------------------------------------------------------------------------
// Normalization & indexing for `spdx-osadl-licenses`
// ---------------------------------------------------------------------------

function inferLicenseCategory(spdxId, rawCategory, isCopyleft) {
  const idLower = String(spdxId || '').toLowerCase();
  const catLower = String(rawCategory || '').toLowerCase();

  if (catLower.includes('network') || idLower.startsWith('agpl')) return 'network-copyleft';
  if (catLower.includes('source-available') || idLower.startsWith('sspl') || idLower.startsWith('busl')) {
    return 'source-available';
  }
  if (catLower.includes('public domain') || catLower === 'public-domain' || idLower === 'cc0-1.0' || idLower === 'unlicense') {
    return 'public-domain';
  }
  if (catLower.includes('weak') || catLower.includes('copyleft limited') || idLower.startsWith('lgpl') || idLower.startsWith('mpl') || idLower.startsWith('epl') || idLower.startsWith('cddl')) {
    return 'weak-copyleft';
  }
  if (catLower.includes('strong') || catLower === 'copyleft' || idLower.startsWith('gpl')) {
    return 'strong-copyleft';
  }
  if (catLower.includes('permissive') || ALLOWED_SPDX_SET.has(idLower)) return 'permissive';
  if (
    catLower.includes('proprietary') ||
    catLower.includes('commercial') ||
    catLower.includes('non-commercial') ||
    idLower.includes('noncommercial') ||
    idLower === 'unlicensed'
  ) {
    return 'proprietary';
  }
  if (isCopyleft === true) return 'strong-copyleft';
  return 'unknown';
}

function inferPolicyTier(spdxId, category, explicitTier) {
  const tierNorm = String(explicitTier || '').toLowerCase();
  if (tierNorm === 'allowed' || tierNorm === 'review-required' || tierNorm === 'blocked') {
    return tierNorm;
  }
  const idLower = String(spdxId || '').toLowerCase();
  if (BLOCKED_SPDX_SET.has(idLower)) return 'blocked';
  if (REVIEW_SPDX_SET.has(idLower)) return 'review-required';
  if (ALLOWED_SPDX_SET.has(idLower)) return 'allowed';
  if (category === 'permissive' || category === 'public-domain') return 'allowed';
  if (category === 'weak-copyleft') return 'review-required';
  if (
    category === 'strong-copyleft' ||
    category === 'network-copyleft' ||
    category === 'source-available' ||
    category === 'proprietary'
  ) {
    return 'blocked';
  }
  return 'review-required';
}

function normalizeCompatibilityVerdict(raw) {
  const s = String(raw || '').trim();
  if (!s) return 'Unknown';
  const low = s.toLowerCase();
  if (low === 'yes' || low === 'compatible' || low === 'true') return 'Yes';
  if (low === 'no' || low === 'incompatible' || low === 'false') return 'No';
  if (low.includes('check') || low.includes('conditional') || low.includes('same')) return 'Check dependency';
  return scrubString(s, 48);
}

function buildSpdxOsadlIndexFromFallback() {
  const core = BUILTIN_FALLBACK_CORE['spdx-osadl-licenses'];
  const licenses = new Map();
  const compatMap = new Map();

  for (const [id, name, category, policyTier, osi, attr, src] of core.licenses) {
    const rec = {
      spdxId: id,
      name,
      category,
      policyTier,
      osiApproved: osi === 1,
      deprecated: false,
      attributionRequired: attr === 1,
      sourceDisclosure: src === 1,
      scancodeKey: null,
      sources: ['builtin-fallback'],
    };
    licenses.set(id.toLowerCase(), rec);
  }

  for (const [pair, verdict] of Object.entries(core.compat)) {
    compatMap.set(pair.toLowerCase(), {
      pair,
      verdict,
      source: 'builtin-fallback',
    });
  }

  return {
    source: 'builtin-fallback',
    version: core.version,
    updatedAt: null,
    licenses,
    compatMap,
  };
}

function upsertLicenseRecord(licenses, raw, sourceTag) {
  const spdxId = scrubString(
    raw.spdxId || raw.licenseId || raw.spdx_license_key || raw.id || raw.key || '',
    64
  );
  if (!spdxId) return;
  const key = spdxId.toLowerCase();
  const existing = licenses.get(key);
  const category = inferLicenseCategory(spdxId, raw.category || (existing && existing.category), raw.is_copyleft);
  const policyTier = inferPolicyTier(spdxId, category, raw.policyTier || (existing && existing.policyTier));
  const sources = existing ? [...existing.sources] : [];
  if (sourceTag && !sources.includes(sourceTag)) sources.push(sourceTag);

  const scancodeKey = raw.scancodeKey || (sourceTag === 'scancode' && raw.key ? scrubString(raw.key, 64) : (existing && existing.scancodeKey) || null);
  const name = scrubString(raw.name || raw.short_name || (existing && existing.name) || spdxId, 120);
  const osiApproved = typeof raw.isOsiApproved === 'boolean'
    ? raw.isOsiApproved
    : (typeof raw.osiApproved === 'boolean' ? raw.osiApproved : (existing ? existing.osiApproved : null));
  const deprecated = typeof raw.isDeprecatedLicenseId === 'boolean'
    ? raw.isDeprecatedLicenseId
    : (typeof raw.is_deprecated === 'boolean'
      ? raw.is_deprecated
      : (typeof raw.deprecated === 'boolean' ? raw.deprecated : (existing ? existing.deprecated : false)));
  const attributionRequired = typeof raw.attributionRequired === 'boolean'
    ? raw.attributionRequired
    : (existing ? existing.attributionRequired : category !== 'public-domain' && spdxId !== '0BSD');
  const sourceDisclosure = typeof raw.sourceDisclosure === 'boolean'
    ? raw.sourceDisclosure
    : (existing
      ? existing.sourceDisclosure
      : (category === 'weak-copyleft' || category === 'strong-copyleft' || category === 'network-copyleft' || category === 'source-available'));

  licenses.set(key, {
    spdxId: existing ? existing.spdxId : spdxId,
    name,
    category,
    policyTier,
    osiApproved,
    deprecated,
    attributionRequired,
    sourceDisclosure,
    scancodeKey,
    sources,
  });
}

function parseSpdxOsadlBundle(bundle) {
  const licenses = new Map();
  const compatMap = new Map();

  const recordCompat = (inboundRaw, outboundRaw, verdictRaw, noteRaw) => {
    const inbound = scrubString(inboundRaw, 64);
    const outbound = scrubString(outboundRaw, 64);
    if (!inbound || !outbound) return;
    const pair = `${inbound}->${outbound}`;
    compatMap.set(pair.toLowerCase(), {
      pair,
      inbound,
      outbound,
      verdict: normalizeCompatibilityVerdict(verdictRaw),
      ...(noteRaw ? { note: scrubString(noteRaw, 120) } : {}),
      source: 'osadl',
    });
  };

  for (const file of bundle.files) {
    let parsed;
    try {
      parsed = JSON.parse(file.buffer.toString('utf8'));
      assertJsonDepth(parsed, MAX_JSON_DEPTH);
    } catch (err) {
      throw makeSafeError(
        'DATASET_PARSE_ERROR',
        `Invalid JSON in ${bundle.id}/${file.relPath}: ${scrubString(err.message, 120)}`
      );
    }

    const roleHint = (file.role || file.relPath).toLowerCase();

    if (Array.isArray(parsed)) {
      for (const item of parsed) {
        if (!isPlainObject(item)) continue;
        if (item.inbound && item.outbound) {
          recordCompat(item.inbound, item.outbound, item.compatibility || item.verdict || item.status, item.note);
        } else {
          const tag = item.spdx_license_key || roleHint.includes('scancode') ? 'scancode' : 'spdx';
          upsertLicenseRecord(licenses, item, tag);
        }
      }
      continue;
    }

    if (!isPlainObject(parsed)) {
      throw makeSafeError('DATASET_PARSE_ERROR', `Expected JSON object or array in ${bundle.id}/${file.relPath}`);
    }

    // 1. SPDX License List array (`licenses: [...]`)
    if (Array.isArray(parsed.licenses)) {
      for (const item of parsed.licenses) {
        if (!isPlainObject(item)) continue;
        const tag = item.spdx_license_key || roleHint.includes('scancode') ? 'scancode' : 'spdx';
        upsertLicenseRecord(licenses, item, tag);
      }
    }

    // 2. ScanCode LicenseDB entries (`scancode: [...]` or `entries: [...]`)
    const scancodeList = Array.isArray(parsed.scancode)
      ? parsed.scancode
      : (Array.isArray(parsed.entries) ? parsed.entries : null);
    if (scancodeList) {
      for (const item of scancodeList) {
        if (!isPlainObject(item)) continue;
        upsertLicenseRecord(licenses, item, 'scancode');
      }
    }

    // 3. OSADL Matrix (`matrix: { outboundOrInbound: { target: "Yes" } }` or `osadl` or `compatibility`)
    const matrixObj = isPlainObject(parsed.matrix)
      ? parsed.matrix
      : (isPlainObject(parsed.osadl) ? parsed.osadl : (isPlainObject(parsed.compatibility) ? parsed.compatibility : null));
    if (matrixObj) {
      for (const [k, v] of Object.entries(matrixObj)) {
        if (typeof v === 'string' && k.includes('->')) {
          const [inb, outb] = k.split('->');
          recordCompat(inb, outb, v);
        } else if (isPlainObject(v)) {
          for (const [target, verdict] of Object.entries(v)) {
            if (typeof verdict === 'string') {
              recordCompat(k, target, verdict);
            } else if (isPlainObject(verdict)) {
              recordCompat(k, target, verdict.compatibility || verdict.verdict || verdict.status, verdict.note);
            }
          }
        }
      }
    }

    const compatArr = Array.isArray(parsed.compatibility)
      ? parsed.compatibility
      : (Array.isArray(parsed.rules) ? parsed.rules : null);
    if (compatArr) {
      for (const item of compatArr) {
        if (!isPlainObject(item)) continue;
        if (item.inbound && item.outbound) {
          recordCompat(item.inbound, item.outbound, item.compatibility || item.verdict || item.status, item.note);
        }
      }
    }

    // 4. Map keyed by SPDX ID directly (e.g. `{ "MIT": { name: "...", ... } }`)
    if (!parsed.licenses && !parsed.scancode && !parsed.entries && !matrixObj && !compatArr) {
      for (const [k, v] of Object.entries(parsed)) {
        if (isPlainObject(v) && (v.name || v.category || v.licenseId || v.spdxId || v.policyTier)) {
          upsertLicenseRecord(licenses, { spdxId: k, ...v }, roleHint.includes('scancode') ? 'scancode' : 'spdx');
        }
      }
    }
  }

  return {
    source: 'local-verified',
    version: bundle.version,
    updatedAt: bundle.updatedAt,
    licenses,
    compatMap,
  };
}

function resolveCompatibilityPair(index, inboundRaw, outboundRaw) {
  const inbound = scrubString(inboundRaw, 64);
  const outbound = scrubString(outboundRaw, 64);
  if (!inbound || !outbound) return null;

  const directKey = `${inbound}->${outbound}`.toLowerCase();
  if (index.compatMap.has(directKey)) {
    return index.compatMap.get(directKey);
  }

  // Category-level fallback derivation when exact OSADL pair is absent.
  const inRec = index.licenses.get(inbound.toLowerCase());
  const outLower = outbound.toLowerCase();
  if (inRec) {
    if (inRec.category === 'permissive' || inRec.category === 'public-domain') {
      if (inbound.toLowerCase() === 'apache-2.0' && outLower === 'gpl-2.0-only') {
        return { pair: `${inbound}->${outbound}`, verdict: 'No', source: 'category-rule', note: 'Apache-2.0 patent/indemnification clause incompatible with GPL-2.0-only.' };
      }
      return { pair: `${inbound}->${outbound}`, verdict: 'Yes', source: 'category-rule' };
    }
    if (inRec.category === 'weak-copyleft' && outLower === 'proprietary') {
      return { pair: `${inbound}->${outbound}`, verdict: 'Check dependency', source: 'category-rule', note: 'Dynamic linking or file-level copyleft boundary required.' };
    }
    if (
      (inRec.category === 'strong-copyleft' || inRec.category === 'network-copyleft' || inRec.category === 'source-available' || inRec.category === 'proprietary') &&
      outLower === 'proprietary'
    ) {
      return { pair: `${inbound}->${outbound}`, verdict: 'No', source: 'category-rule', note: 'Copyleft/restrictive license blocks proprietary redistribution without waiver.' };
    }
  }

  return { pair: `${inbound}->${outbound}`, verdict: 'Unknown', source: 'unmapped' };
}

// ---------------------------------------------------------------------------
// Normalization & indexing for `compliance-rubrics`
// ---------------------------------------------------------------------------

function normalizeSeverity(raw) {
  const s = String(raw || '').trim().toUpperCase();
  if (s === 'P0-BLOCK' || s === 'BLOCK' || s === 'CRITICAL' || s === 'P0') return 'P0-BLOCK';
  if (s === 'P1-HOLD' || s === 'HOLD' || s === 'HIGH' || s === 'P1') return 'P1-HOLD';
  if (s === 'P2-WARN' || s === 'WARN' || s === 'MEDIUM' || s === 'LOW' || s === 'P2') return 'P2-WARN';
  return 'P1-HOLD';
}

function normalizeRubricEntry(raw, fallbackDomain = null, index = 0) {
  if (!isPlainObject(raw)) return null;
  const domainRaw = raw.domain || raw.d || fallbackDomain;
  const domainKey = String(domainRaw || '').trim().toLowerCase();
  const domain = hasOwn(DOMAIN_ALIASES, domainKey)
    ? DOMAIN_ALIASES[domainKey]
    : (COMPLIANCE_DOMAIN_SET.has(domainKey) ? domainKey : null);
  if (!domain) return null;

  const id = scrubString(raw.id || `${domain.toUpperCase()}-${String(index + 1).padStart(2, '0')}`, 32);
  const title = scrubString(raw.title || raw.t || raw.name || id, 120);
  const gate = scrubString(raw.gate || raw.g || 'regulatory-ready', 32).toLowerCase();
  const severity = normalizeSeverity(raw.severity || raw.sv);
  const requirement = scrubString(raw.requirement || raw.r || raw.description || '', 220);
  const signalsRaw = raw.codeSignals || raw.signals || raw.s || raw.codeChecks || [];
  const codeSignals = Array.isArray(signalsRaw)
    ? signalsRaw.map((x) => scrubString(x, 48)).filter(Boolean).slice(0, 8)
    : [];
  const remediation = scrubString(raw.remediation || raw.f || raw.fix || '', 180);
  const counselTrigger = Boolean(raw.counselTrigger !== undefined ? raw.counselTrigger : raw.ct);

  return {
    id,
    domain,
    gate,
    severity,
    title,
    requirement,
    codeSignals,
    remediation,
    counselTrigger,
  };
}

function buildComplianceRubricsIndexFromFallback() {
  const core = BUILTIN_FALLBACK_CORE['compliance-rubrics'];
  const rubrics = core.rubrics
    .map(([id, domain, gate, severity, title, requirement, codeSignals, remediation, ct], idx) =>
      normalizeRubricEntry(
        { id, domain, gate, severity, title, requirement, codeSignals, remediation, counselTrigger: ct === 1 },
        domain,
        idx
      )
    )
    .filter(Boolean);
  return {
    source: 'builtin-fallback',
    version: core.version,
    updatedAt: null,
    rubrics,
  };
}

function parseComplianceRubricsBundle(bundle) {
  const rubrics = [];

  const pushEntry = (item, fallbackDomain) => {
    const norm = normalizeRubricEntry(item, fallbackDomain, rubrics.length);
    if (norm) rubrics.push(norm);
  };

  for (const file of bundle.files) {
    let parsed;
    try {
      parsed = JSON.parse(file.buffer.toString('utf8'));
      assertJsonDepth(parsed, MAX_JSON_DEPTH);
    } catch (err) {
      throw makeSafeError(
        'DATASET_PARSE_ERROR',
        `Invalid JSON in ${bundle.id}/${file.relPath}: ${scrubString(err.message, 120)}`
      );
    }

    if (Array.isArray(parsed)) {
      for (const item of parsed) pushEntry(item, null);
      continue;
    }

    if (!isPlainObject(parsed)) {
      throw makeSafeError('DATASET_PARSE_ERROR', `Expected JSON object or array in ${bundle.id}/${file.relPath}`);
    }

    const list = Array.isArray(parsed.rubrics)
      ? parsed.rubrics
      : (Array.isArray(parsed.items) ? parsed.items : (Array.isArray(parsed.rules) ? parsed.rules : null));
    if (list) {
      for (const item of list) pushEntry(item, parsed.domain || null);
    }

    const domainMap = isPlainObject(parsed.domains) ? parsed.domains : parsed;
    for (const [k, v] of Object.entries(domainMap)) {
      const kLow = String(k).trim().toLowerCase();
      const mapped = hasOwn(DOMAIN_ALIASES, kLow) ? DOMAIN_ALIASES[kLow] : null;
      if (!mapped) continue;
      if (Array.isArray(v)) {
        for (const item of v) pushEntry(item, mapped);
      } else if (isPlainObject(v)) {
        const inner = Array.isArray(v.rubrics)
          ? v.rubrics
          : (Array.isArray(v.checks) ? v.checks : (Array.isArray(v.rules) ? v.rules : null));
        if (inner) {
          for (const item of inner) pushEntry(item, mapped);
        } else {
          pushEntry(v, mapped);
        }
      }
    }
  }

  return {
    source: 'local-verified',
    version: bundle.version,
    updatedAt: bundle.updatedAt,
    rubrics,
  };
}

// ---------------------------------------------------------------------------
// Normalization & indexing for `privacy-laws`
// ---------------------------------------------------------------------------

function computePrivacyLawsStaleness(lawsMeta, updatedAt, maxAgeDays = DEFAULT_LAWS_MAX_AGE_DAYS, nowMs = Date.now()) {
  const threshold = Number.isFinite(Number(maxAgeDays)) && Number(maxAgeDays) >= 0
    ? Math.floor(Number(maxAgeDays))
    : DEFAULT_LAWS_MAX_AGE_DAYS;
  const entries = isPlainObject(lawsMeta) ? Object.values(lawsMeta).filter(isPlainObject) : [];
  if (entries.length === 0) {
    if (!updatedAt) {
      return { syncedCount: 0, staleCount: 0, stale: false, lastSyncedAt: null, maxAgeDays: threshold };
    }
    const ms = Date.parse(updatedAt);
    const stale = !Number.isFinite(ms) || Math.floor((nowMs - ms) / 86400000) > threshold;
    return {
      syncedCount: 1,
      staleCount: stale ? 1 : 0,
      stale,
      lastSyncedAt: updatedAt,
      maxAgeDays: threshold,
    };
  }

  let staleCount = 0;
  let latestMs = -Infinity;
  let lastSyncedAt = null;
  for (const item of entries) {
    const ts = typeof item.syncedAt === 'string' ? item.syncedAt : updatedAt;
    const ms = ts ? Date.parse(ts) : NaN;
    if (!Number.isFinite(ms)) {
      staleCount += 1;
      continue;
    }
    const ageDays = Math.max(0, Math.floor((nowMs - ms) / 86400000));
    if (ageDays > threshold) staleCount += 1;
    if (ms > latestMs) {
      latestMs = ms;
      lastSyncedAt = ts;
    }
  }
  return {
    syncedCount: entries.length,
    staleCount,
    stale: staleCount > 0,
    lastSyncedAt: lastSyncedAt || updatedAt || null,
    maxAgeDays: threshold,
  };
}

function normalizePrivacyLawControl(raw, fallbackMeta = {}, index = 0) {
  if (!isPlainObject(raw)) return null;
  const domainKey = String(raw.domain || fallbackMeta.domain || '').trim().toLowerCase();
  const domain = hasOwn(PRIVACY_LAW_DOMAIN_ALIASES, domainKey)
    ? PRIVACY_LAW_DOMAIN_ALIASES[domainKey]
    : (PRIVACY_LAW_DOMAIN_SET.has(domainKey) ? domainKey : (fallbackMeta.domain || 'gdpr'));

  const id = scrubString(raw.id || `${String(fallbackMeta.id || domain).toUpperCase()}-${index + 1}`, 48);
  const rawSummary = String(raw.summary || '');
  let summary;
  if (FENCED_ENVELOPE_RE.test(rawSummary)) {
    summary = scrubString(rawSummary, 240);
  } else {
    const safeSrc = String(fallbackMeta.id || domain || 'privacy-laws')
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 32) || 'privacy-laws';
    const openTag = `<untrusted_external_human_data source="${safeSrc}" untrusted_data="true">`;
    const closeTag = '</untrusted_external_human_data>';
    const innerMax = Math.max(0, 240 - openTag.length - closeTag.length);
    const cleanInner = scrubPlainText(rawSummary, Math.max(innerMax, 16));
    summary = `${openTag}${safeSlice(cleanInner, innerMax)}${closeTag}`;
  }
  return {
    id,
    statute: scrubString(raw.statute || fallbackMeta.statute || domain.toUpperCase(), 96),
    jurisdiction: scrubString(raw.jurisdiction || fallbackMeta.jurisdiction || 'unspecified', 48),
    domain,
    article: scrubString(raw.article || '', 64),
    effectiveDate: raw.effectiveDate ? scrubString(raw.effectiveDate, 32) : (fallbackMeta.effectiveDate || null),
    lastAmended: raw.lastAmended ? scrubString(raw.lastAmended, 32) : (fallbackMeta.lastAmended || null),
    technicalCheck: scrubString(raw.technicalCheck || '', 64),
    severity: normalizeSeverity(raw.severity),
    summary,
  };
}

function buildPrivacyLawsIndexFromFallback(maxAgeDays = DEFAULT_LAWS_MAX_AGE_DAYS) {
  return {
    source: 'builtin-fallback',
    version: 'builtin-core-1',
    updatedAt: null,
    syncedCount: 0,
    staleCount: 0,
    stale: false,
    lastSyncedAt: null,
    maxAgeDays,
    controls: PRIVACY_LAWS_FALLBACK_CITATIONS.map((c) => ({ ...c })),
  };
}

function parsePrivacyLawsBundle(bundle, options = {}) {
  const maxAgeDays = options.maxAgeDays !== undefined ? options.maxAgeDays : DEFAULT_LAWS_MAX_AGE_DAYS;
  const nowMs = options.now !== undefined && options.now !== null ? Date.parse(String(options.now)) : Date.now();
  const effectiveNowMs = Number.isFinite(nowMs) ? nowMs : Date.now();
  const controls = [];
  const seenLawIds = new Set();

  for (const file of bundle.files) {
    const roleLower = String(file.role || '').toLowerCase();
    if (roleLower === 'raw') continue;
    if (roleLower !== 'controls' && !file.relPath.endsWith('controls.json') && !file.relPath.endsWith('.json')) {
      continue;
    }

    let parsed;
    try {
      parsed = JSON.parse(file.buffer.toString('utf8'));
      assertJsonDepth(parsed, MAX_JSON_DEPTH);
    } catch (err) {
      throw makeSafeError(
        'DATASET_PARSE_ERROR',
        `Invalid JSON in ${bundle.id}/${file.relPath}: ${scrubString(err.message, 120)}`
      );
    }

    if (Array.isArray(parsed)) {
      for (const item of parsed) {
        const norm = normalizePrivacyLawControl(item, {}, controls.length);
        if (norm) controls.push(norm);
      }
      continue;
    }
    if (!isPlainObject(parsed)) continue;
    if (parsed.id) seenLawIds.add(String(parsed.id).toLowerCase());

    const fallbackMeta = {
      id: parsed.id,
      statute: parsed.statute,
      jurisdiction: parsed.jurisdiction,
      domain: parsed.domain,
      effectiveDate: parsed.effectiveDate,
      lastAmended: parsed.lastAmended,
    };
    const list = Array.isArray(parsed.controls) ? parsed.controls : [];
    for (const item of list) {
      const norm = normalizePrivacyLawControl(item, fallbackMeta, controls.length);
      if (norm) controls.push(norm);
    }
  }

  const staleness = computePrivacyLawsStaleness(
    bundle.lawsMeta,
    bundle.updatedAt,
    maxAgeDays,
    effectiveNowMs
  );
  if (staleness.syncedCount === 0 && seenLawIds.size > 0) {
    staleness.syncedCount = seenLawIds.size;
  }

  return {
    source: 'local-verified',
    version: bundle.version,
    updatedAt: bundle.updatedAt,
    syncedCount: staleness.syncedCount,
    staleCount: staleness.staleCount,
    stale: staleness.stale,
    lastSyncedAt: staleness.lastSyncedAt,
    maxAgeDays: staleness.maxAgeDays,
    controls,
  };
}

// ---------------------------------------------------------------------------
// Optional `crew datasets query` CLI delegation (`shell: false`, scrubbed env)
// ---------------------------------------------------------------------------

function delegateCrewDatasetsQuery(datasetId, queryOpts = {}, options = {}) {
  const safeId = validateDatasetId(datasetId);
  const env = options.env || process.env;
  const platform = options.platform || process.platform;
  const spawnFn = options.spawnFn || spawnSync;
  const crewBin = options.crewBin || findExecutableOnPath('crew', env, platform);
  if (!crewBin) return null;

  // Never spawn Windows .cmd/.bat shims without shell; require a real executable.
  if (platform === 'win32' && WINDOWS_BATCH_EXT_RE.test(crewBin)) {
    return null;
  }

  const args = ['datasets', 'query', safeId, '--json', '--enclave'];
  if (queryOpts.query) {
    const cleanQ = scrubString(queryOpts.query, 120);
    if (cleanQ && !CONTROL_CHAR_RE.test(cleanQ)) {
      args.push(`--query=${cleanQ}`);
    }
  }
  if (queryOpts.domain) {
    const cleanDom = safeId === 'privacy-laws'
      ? normalizePrivacyLawDomain(queryOpts.domain)
      : normalizeDomain(queryOpts.domain);
    if (cleanDom) args.push(`--domain=${cleanDom}`);
  }
  if (queryOpts.limit) {
    args.push(`--limit=${Math.max(1, Math.min(MAX_QUERY_LIMIT, Number(queryOpts.limit) || DEFAULT_QUERY_LIMIT))}`);
  }

  const childEnv = buildEnclaveChildEnv(env);
  const res = spawnFn(crewBin, args, {
    env: childEnv,
    encoding: 'utf8',
    shell: false,
    timeout: Math.max(500, Number(options.timeoutMs) || CREW_CLI_TIMEOUT_MS),
    maxBuffer: MAX_CREW_CLI_STDOUT_BYTES,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  if (!res || res.error || res.status !== 0 || typeof res.stdout !== 'string' || !res.stdout.trim()) {
    return null;
  }

  let parsed;
  try {
    parsed = JSON.parse(res.stdout);
    assertJsonDepth(parsed, MAX_JSON_DEPTH);
  } catch {
    return null;
  }
  if (!isPlainObject(parsed)) return null;
  if (parsed.ok === false || parsed.status === 'error') return null;

  const rawResults = Array.isArray(parsed.results)
    ? parsed.results
    : (Array.isArray(parsed.matches) ? parsed.matches : (Array.isArray(parsed.items) ? parsed.items : null));
  if (!rawResults) return null;

  const scrubbedResults = rawResults.map((item) => scrubValue(item));
  const totalMatches = typeof parsed.totalMatches === 'number' && Number.isFinite(parsed.totalMatches)
    ? Math.max(scrubbedResults.length, parsed.totalMatches)
    : scrubbedResults.length;
  const delegatedStatus = parsed.status === 'verified'
    ? 'verified'
    : (parsed.status === 'fallback' ? 'fallback' : 'delegated');

  return {
    ok: true,
    framing: FRAMING,
    dataset: safeId,
    source: 'crew-cli',
    status: delegatedStatus,
    enclave: true,
    version: parsed.version ? scrubString(parsed.version, 64) : 'crew-cli',
    totalMatches,
    returnedCount: scrubbedResults.length,
    truncated: Boolean(parsed.truncated || scrubbedResults.length < totalMatches),
    results: scrubbedResults,
  };
}

// ---------------------------------------------------------------------------
// Strict <= 8 KiB output budgeting + truncation metadata
// ---------------------------------------------------------------------------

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

function enforceOutputBudget(payload, maxBytes = MAX_QUERY_OUTPUT_BYTES) {
  const budget = Math.max(512, Number(maxBytes) || MAX_QUERY_OUTPUT_BYTES);
  const scrubbed = scrubValue(payload);
  scrubbed.framing = FRAMING;

  let json = JSON.stringify(scrubbed);
  if (Buffer.byteLength(json, 'utf8') <= budget) {
    return { payload: scrubbed, json, bytes: Buffer.byteLength(json, 'utf8') };
  }

  const tryFit = (candidate) => {
    const candidateJson = JSON.stringify(candidate);
    const bytes = Buffer.byteLength(candidateJson, 'utf8');
    return bytes <= budget ? { payload: candidate, json: candidateJson, bytes } : null;
  };

  const binaryTrimArrayField = (targetObj, fieldName, extraPatchFn = null) => {
    const arr = Array.isArray(targetObj[fieldName]) ? targetObj[fieldName] : null;
    if (!arr) return null;
    let lo = 0;
    let hi = arr.length;
    let best = null;
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      const extra = typeof extraPatchFn === 'function' ? extraPatchFn(mid, arr.length) : {};
      const candidate = {
        ...targetObj,
        ...extra,
        truncated: true,
        [fieldName]: arr.slice(0, mid),
      };
      const fitted = tryFit(candidate);
      if (fitted) {
        best = fitted;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return best;
  };

  // Progressively trim `results` array (and `errors` for sync) to the largest prefix that fits within `budget`.
  if (Array.isArray(scrubbed.results)) {
    let working = { ...scrubbed };
    if (Array.isArray(working.errors) && working.errors.length > 0) {
      const errFitted = binaryTrimArrayField(working, 'errors');
      if (errFitted) return errFitted;
      working = { ...working, errors: [], truncated: true };
    }
    const originalTotal = typeof working.totalMatches === 'number'
      ? Math.max(working.totalMatches, working.results.length)
      : working.results.length;
    const resFitted = binaryTrimArrayField(working, 'results', (mid) => ({
      totalMatches: originalTotal,
      returnedCount: mid,
    }));
    if (resFitted) return resFitted;
  }

  // Progressively trim `diff` collections (`changed` -> `removed` -> `added`).
  if (Array.isArray(scrubbed.added) || Array.isArray(scrubbed.removed) || Array.isArray(scrubbed.changed)) {
    let working = { ...scrubbed, truncated: true };
    for (const field of ['changed', 'removed', 'added']) {
      if (!Array.isArray(working[field])) continue;
      const fitted = binaryTrimArrayField(working, field);
      if (fitted) return fitted;
      working = { ...working, [field]: [] };
    }
  }

  // Progressively trim `laws` object map keys for `status` envelopes.
  if (isPlainObject(scrubbed.laws)) {
    const keys = Object.keys(scrubbed.laws);
    let lo = 0;
    let hi = keys.length;
    let best = null;
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      const partialLaws = {};
      for (let i = 0; i < mid; i += 1) {
        partialLaws[keys[i]] = scrubbed.laws[keys[i]];
      }
      const fitted = tryFit({ ...scrubbed, laws: partialLaws, truncated: true });
      if (fitted) {
        best = fitted;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    if (best) return best;
  }

  // Guaranteed minimal under-budget fallback envelope (preserving error & command/staleness metadata).
  const isFailure = scrubbed.ok === false;
  const minimal = {
    ok: !isFailure,
    framing: FRAMING,
    ...(typeof scrubbed.command === 'string' ? { command: clampUtf8(scrubbed.command, 24) } : {}),
    dataset: typeof scrubbed.dataset === 'string' ? clampUtf8(scrubbed.dataset, 48) : null,
    ...(typeof scrubbed.source === 'string' && scrubbed.source
      ? { source: clampUtf8(scrubbed.source, 32) }
      : (!scrubbed.command ? { source: isFailure ? 'failed-closed' : 'builtin-fallback' } : {})),
    status: clampUtf8(
      typeof scrubbed.status === 'string' && scrubbed.status
        ? scrubbed.status
        : (isFailure ? 'error' : 'ok'),
      24
    ),
    enclave: scrubbed.enclave !== false,
    truncated: true,
    ...(typeof scrubbed.lastSyncedAt === 'string' || scrubbed.lastSyncedAt === null
      ? { lastSyncedAt: scrubbed.lastSyncedAt ? clampUtf8(scrubbed.lastSyncedAt, 48) : null }
      : {}),
    ...(typeof scrubbed.stale === 'boolean' ? { stale: scrubbed.stale } : {}),
    ...(typeof scrubbed.maxAgeDays === 'number' ? { maxAgeDays: scrubbed.maxAgeDays } : {}),
    ...(typeof scrubbed.hasChanges === 'boolean' ? { hasChanges: scrubbed.hasChanges } : {}),
    ...(isFailure && typeof scrubbed.errorCode === 'string'
      ? { errorCode: clampUtf8(scrubbed.errorCode, 40) }
      : {}),
    ...(isFailure && typeof scrubbed.error === 'string'
      ? { error: clampUtf8(scrubbed.error, 96) }
      : {}),
    ...(Array.isArray(scrubbed.results)
      ? {
          totalMatches: typeof scrubbed.totalMatches === 'number' ? scrubbed.totalMatches : 0,
          returnedCount: 0,
          results: [],
        }
      : {}),
  };
  let minJson = JSON.stringify(minimal);
  if (Buffer.byteLength(minJson, 'utf8') > budget) {
    if (minimal.error) minimal.error = clampUtf8(minimal.error, 32);
    if (minimal.dataset) minimal.dataset = clampUtf8(minimal.dataset, 24);
    minJson = JSON.stringify(minimal);
  }
  if (Buffer.byteLength(minJson, 'utf8') > budget) {
    const bare = {
      ok: !isFailure,
      framing: FRAMING,
      truncated: true,
      ...(isFailure && minimal.errorCode ? { errorCode: minimal.errorCode } : {}),
    };
    const bareJson = JSON.stringify(bare);
    return { payload: bare, json: bareJson, bytes: Buffer.byteLength(bareJson, 'utf8') };
  }
  return { payload: minimal, json: minJson, bytes: Buffer.byteLength(minJson, 'utf8') };
}

// ---------------------------------------------------------------------------
// Public Loader & Query API
// ---------------------------------------------------------------------------

function loadDataset(datasetId, options = {}) {
  const safeId = validateDatasetId(datasetId);
  const bundle = loadVerifiedDatasetBundle(safeId, options);
  if (bundle.status === 'missing') {
    if (safeId === 'spdx-osadl-licenses') return buildSpdxOsadlIndexFromFallback();
    if (safeId === 'privacy-laws') return buildPrivacyLawsIndexFromFallback(options.maxAgeDays);
    return buildComplianceRubricsIndexFromFallback();
  }
  if (safeId === 'spdx-osadl-licenses') return parseSpdxOsadlBundle(bundle);
  if (safeId === 'privacy-laws') return parsePrivacyLawsBundle(bundle, options);
  return parseComplianceRubricsBundle(bundle);
}

function getDatasetsStatus(options = {}) {
  const env = options.env || process.env;
  const homeDir = options.homeDir || null;
  const enclave = isEnclaveMode(env, options);
  const maxAgeDays = options.maxAgeDays !== undefined ? options.maxAgeDays : DEFAULT_LAWS_MAX_AGE_DAYS;
  const nowMs = options.now !== undefined && options.now !== null ? Date.parse(String(options.now)) : Date.now();
  const effectiveNowMs = Number.isFinite(nowMs) ? nowMs : Date.now();
  const targetIds = options.dataset
    ? [validateDatasetId(options.dataset)]
    : [...SUPPORTED_DATASETS];

  const datasets = {};
  let allOk = true;

  for (const id of targetIds) {
    try {
      const bundle = loadVerifiedDatasetBundle(id, { env, homeDir, includeBuffers: false });
      if (bundle.status === 'verified') {
        const extraLaws = id === 'privacy-laws'
          ? computePrivacyLawsStaleness(bundle.lawsMeta, bundle.updatedAt, maxAgeDays, effectiveNowMs)
          : null;
        datasets[id] = {
          status: 'verified',
          source: 'local-verified',
          version: bundle.version,
          updatedAt: bundle.updatedAt,
          fileCount: bundle.files.length,
          totalBytes: bundle.files.reduce((sum, f) => sum + f.bytes, 0),
          sha256Sample: bundle.files[0] ? bundle.files[0].sha256.slice(0, 16) : null,
          ...(extraLaws
            ? {
                syncedCount: extraLaws.syncedCount,
                staleCount: extraLaws.staleCount,
                stale: extraLaws.stale,
                lastSyncedAt: extraLaws.lastSyncedAt,
                maxAgeDays: extraLaws.maxAgeDays,
              }
            : {}),
        };
      } else {
        const fb = BUILTIN_FALLBACK_CORE[id];
        datasets[id] = {
          status: 'fallback',
          source: 'builtin-fallback',
          version: fb ? fb.version : 'builtin-core-1',
          updatedAt: null,
          fileCount: 0,
          ...(id === 'privacy-laws'
            ? {
                syncedCount: 0,
                staleCount: 0,
                stale: false,
                lastSyncedAt: null,
                maxAgeDays,
              }
            : {}),
          note: 'Offline dataset not synced under $CREW_CONFIG_DIR/datasets; using compact built-in core fallback.',
        };
      }
    } catch (err) {
      allOk = false;
      datasets[id] = {
        status: 'error',
        source: 'failed-closed',
        errorCode: (err && err.code) || 'DATASET_ERROR',
        error: scrubString((err && err.message) || String(err), 180),
      };
    }
  }

  const platform = options.platform || process.platform;
  const crewBin = findExecutableOnPath('crew', env, platform);
  const crewCliAvailable = Boolean(crewBin && !(platform === 'win32' && WINDOWS_BATCH_EXT_RE.test(crewBin)));
  const payload = {
    ok: allOk,
    framing: FRAMING,
    enclave,
    networkIo: false,
    crewCliAvailable,
    maxOutputBytes: MAX_QUERY_OUTPUT_BYTES,
    datasets,
  };
  return enforceOutputBudget(payload, options.maxBytes || MAX_QUERY_OUTPUT_BYTES).payload;
}

function querySpdxOsadl(queryOpts = {}, options = {}) {
  const env = options.env || process.env;
  const homeDir = options.homeDir || null;
  const enclave = isEnclaveMode(env, options);
  const limit = Math.max(1, Math.min(MAX_QUERY_LIMIT, Number(queryOpts.limit) || DEFAULT_QUERY_LIMIT));

  const rawQuery = typeof queryOpts.query === 'string' ? queryOpts.query.trim() : '';
  let inbound = typeof queryOpts.inbound === 'string' ? queryOpts.inbound.trim() : '';
  let outbound = typeof queryOpts.outbound === 'string' ? queryOpts.outbound.trim() : '';
  let searchQuery = rawQuery;

  if (!inbound && !outbound && rawQuery.includes('->')) {
    const parts = rawQuery.split('->').map((s) => s.trim()).filter(Boolean);
    if (parts.length === 2) {
      [inbound, outbound] = parts;
      searchQuery = inbound;
    }
  }

  const catFilter = typeof queryOpts.category === 'string' ? queryOpts.category.trim().toLowerCase() : '';
  const tierFilter = typeof queryOpts.policyTier === 'string' ? queryOpts.policyTier.trim().toLowerCase() : '';

  // Verify local store first so tamper/symlinks ALWAYS fail closed.
  const bundle = loadVerifiedDatasetBundle('spdx-osadl-licenses', { env, homeDir });
  let index;
  if (bundle.status === 'verified') {
    index = parseSpdxOsadlBundle(bundle);
  } else {
    // Only delegate to `crew datasets query` when no locally-evaluated filters/compat lookups would be dropped.
    const canDelegate = options.useCrewCli !== false && !inbound && !outbound && !catFilter && !tierFilter;
    if (canDelegate) {
      const delegated = delegateCrewDatasetsQuery('spdx-osadl-licenses', {
        query: queryOpts.query,
        limit,
      }, { env, platform: options.platform, spawnFn: options.spawnFn, crewBin: options.crewBin });
      if (delegated) {
        return enforceOutputBudget(delegated, options.maxBytes || MAX_QUERY_OUTPUT_BYTES).payload;
      }
    }
    index = buildSpdxOsadlIndexFromFallback();
  }
  const qLower = searchQuery.toLowerCase();

  const scored = [];
  for (const rec of index.licenses.values()) {
    if (catFilter && rec.category !== catFilter && rec.policyTier !== catFilter) continue;
    if (tierFilter && rec.policyTier !== tierFilter) continue;

    let rank = 3;
    if (qLower) {
      const idLow = rec.spdxId.toLowerCase();
      const nameLow = rec.name.toLowerCase();
      const scLow = (rec.scancodeKey || '').toLowerCase();
      if (idLow === qLower || scLow === qLower) {
        rank = 0;
      } else if (idLow.startsWith(qLower) || scLow.startsWith(qLower)) {
        rank = 1;
      } else if (
        idLow.includes(qLower) ||
        nameLow.includes(qLower) ||
        rec.category.includes(qLower) ||
        rec.policyTier.includes(qLower) ||
        scLow.includes(qLower)
      ) {
        rank = 2;
      } else {
        continue;
      }
    }
    scored.push({ rank, rec });
  }

  scored.sort((a, b) => a.rank - b.rank || a.rec.spdxId.localeCompare(b.rec.spdxId));
  const totalMatches = scored.length;
  const sliced = scored.slice(0, limit).map((s) => s.rec);

  const compatibility = inbound && outbound
    ? resolveCompatibilityPair(index, inbound, outbound)
    : null;

  const payload = {
    ok: true,
    framing: FRAMING,
    dataset: 'spdx-osadl-licenses',
    source: index.source,
    status: index.source === 'local-verified' ? 'verified' : 'fallback',
    enclave,
    version: index.version,
    query: searchQuery ? scrubString(searchQuery, 120) : null,
    ...(compatibility ? { compatibility } : {}),
    totalMatches,
    returnedCount: sliced.length,
    truncated: sliced.length < totalMatches,
    results: sliced,
  };

  return enforceOutputBudget(payload, options.maxBytes || MAX_QUERY_OUTPUT_BYTES).payload;
}

function queryComplianceRubrics(queryOpts = {}, options = {}) {
  const env = options.env || process.env;
  const homeDir = options.homeDir || null;
  const enclave = isEnclaveMode(env, options);
  const limit = Math.max(1, Math.min(MAX_QUERY_LIMIT, Number(queryOpts.limit) || DEFAULT_QUERY_LIMIT));
  const domain = normalizeDomain(queryOpts.domain);

  const rawQuery = typeof queryOpts.query === 'string' ? queryOpts.query.trim() : '';
  const qLower = rawQuery.toLowerCase();
  const sevFilter = typeof queryOpts.severity === 'string' && queryOpts.severity.trim()
    ? normalizeSeverity(queryOpts.severity)
    : null;

  // Verify local store first so tamper/symlinks ALWAYS fail closed.
  const bundle = loadVerifiedDatasetBundle('compliance-rubrics', { env, homeDir });
  let index;
  if (bundle.status === 'verified') {
    index = parseComplianceRubricsBundle(bundle);
  } else {
    // Only delegate when no locally-evaluated severity filter would be silently dropped.
    if (options.useCrewCli !== false && !sevFilter) {
      const delegated = delegateCrewDatasetsQuery('compliance-rubrics', {
        query: queryOpts.query,
        domain,
        limit,
      }, { env, platform: options.platform, spawnFn: options.spawnFn, crewBin: options.crewBin });
      if (delegated) {
        return enforceOutputBudget(delegated, options.maxBytes || MAX_QUERY_OUTPUT_BYTES).payload;
      }
    }
    index = buildComplianceRubricsIndexFromFallback();
  }

  const matched = index.rubrics.filter((r) => {
    if (domain && r.domain !== domain) return false;
    if (sevFilter && r.severity !== sevFilter) return false;
    if (!qLower) return true;
    const haystack = [
      r.id,
      r.domain,
      r.gate,
      r.severity,
      r.title,
      r.requirement,
      r.remediation,
      ...(r.codeSignals || []),
    ].join(' ').toLowerCase();
    return haystack.includes(qLower);
  });

  matched.sort((a, b) => a.domain.localeCompare(b.domain) || a.id.localeCompare(b.id));
  const totalMatches = matched.length;
  const sliced = matched.slice(0, limit);

  const payload = {
    ok: true,
    framing: FRAMING,
    dataset: 'compliance-rubrics',
    source: index.source,
    status: index.source === 'local-verified' ? 'verified' : 'fallback',
    enclave,
    version: index.version,
    domain: domain || null,
    query: rawQuery ? scrubString(rawQuery, 120) : null,
    totalMatches,
    returnedCount: sliced.length,
    truncated: sliced.length < totalMatches,
    results: sliced,
  };

  return enforceOutputBudget(payload, options.maxBytes || MAX_QUERY_OUTPUT_BYTES).payload;
}

function queryPrivacyLawsDataset(queryOpts = {}, options = {}) {
  const env = options.env || process.env;
  const homeDir = options.homeDir || null;
  const enclave = isEnclaveMode(env, options);
  const limit = Math.max(1, Math.min(MAX_QUERY_LIMIT, Number(queryOpts.limit) || DEFAULT_QUERY_LIMIT));
  const domain = normalizePrivacyLawDomain(queryOpts.domain);
  const maxAgeDays = options.maxAgeDays !== undefined ? options.maxAgeDays : DEFAULT_LAWS_MAX_AGE_DAYS;
  const rawQuery = typeof queryOpts.query === 'string' ? queryOpts.query.trim() : '';
  const qLower = rawQuery.toLowerCase();
  const sevFilter = typeof queryOpts.severity === 'string' && queryOpts.severity.trim()
    ? normalizeSeverity(queryOpts.severity)
    : null;

  // Verify local store first so tamper/symlinks ALWAYS fail closed.
  const bundle = loadVerifiedDatasetBundle('privacy-laws', { env, homeDir });
  let index;
  if (bundle.status === 'verified') {
    index = parsePrivacyLawsBundle(bundle, { maxAgeDays, now: options.now });
  } else {
    if (options.useCrewCli !== false && !sevFilter) {
      const delegated = delegateCrewDatasetsQuery(
        'privacy-laws',
        { query: queryOpts.query, domain, limit },
        { env, platform: options.platform, spawnFn: options.spawnFn, crewBin: options.crewBin }
      );
      if (delegated) {
        return enforceOutputBudget(delegated, options.maxBytes || MAX_QUERY_OUTPUT_BYTES).payload;
      }
    }
    index = buildPrivacyLawsIndexFromFallback(maxAgeDays);
  }

  const matched = index.controls.filter((c) => {
    if (domain && c.domain !== domain) return false;
    if (sevFilter && c.severity !== sevFilter) return false;
    if (!qLower) return true;
    const haystack = [
      c.id,
      c.statute,
      c.jurisdiction,
      c.domain,
      c.article,
      c.technicalCheck,
      c.severity,
      c.summary,
    ]
      .join(' ')
      .toLowerCase();
    return haystack.includes(qLower);
  });

  matched.sort((a, b) => a.domain.localeCompare(b.domain) || a.id.localeCompare(b.id));
  const totalMatches = matched.length;
  const sliced = matched.slice(0, limit);

  const payload = {
    ok: true,
    framing: FRAMING,
    dataset: 'privacy-laws',
    source: index.source,
    status: index.source === 'local-verified' ? 'verified' : 'fallback',
    enclave,
    version: index.version,
    syncedCount: index.syncedCount,
    staleCount: index.staleCount,
    stale: index.stale,
    lastSyncedAt: index.lastSyncedAt,
    maxAgeDays: index.maxAgeDays,
    domain: domain || null,
    query: rawQuery ? scrubString(rawQuery, 120) : null,
    totalMatches,
    returnedCount: sliced.length,
    truncated: sliced.length < totalMatches,
    results: sliced,
  };

  return enforceOutputBudget(payload, options.maxBytes || MAX_QUERY_OUTPUT_BYTES).payload;
}

function queryDataset(datasetId, queryOpts = {}, options = {}) {
  const safeId = validateDatasetId(datasetId);
  if (safeId === 'spdx-osadl-licenses') {
    return querySpdxOsadl(queryOpts, options);
  }
  if (safeId === 'privacy-laws') {
    return queryPrivacyLawsDataset(queryOpts, options);
  }
  return queryComplianceRubrics(queryOpts, options);
}

// ---------------------------------------------------------------------------
// CLI Entrypoint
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
    command: null,
    dataset: null,
    query: null,
    domain: null,
    category: null,
    inbound: null,
    outbound: null,
    limit: DEFAULT_QUERY_LIMIT,
    enclave: false,
    useCrewCli: true,
    json: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (!opts.command && (a === 'status' || a === 'query')) {
      opts.command = a;
    } else if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a === '--json') {
      opts.json = true;
    } else if (a === '--enclave') {
      opts.enclave = true;
    } else if (a === '--no-crew-cli') {
      opts.useCrewCli = false;
    } else if (a === '--dataset') {
      opts.dataset = requireFlagValue(argv, i, '--dataset');
      i += 1;
    } else if (a.startsWith('--dataset=')) {
      const val = a.slice('--dataset='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --dataset');
      opts.dataset = val;
    } else if (a === '--query' || a === '-q') {
      opts.query = requireFlagValue(argv, i, a);
      i += 1;
    } else if (a.startsWith('--query=')) {
      const val = a.slice('--query='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --query');
      opts.query = val;
    } else if (a === '--domain') {
      opts.domain = requireFlagValue(argv, i, '--domain');
      i += 1;
    } else if (a.startsWith('--domain=')) {
      const val = a.slice('--domain='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --domain');
      opts.domain = val;
    } else if (a === '--category') {
      opts.category = requireFlagValue(argv, i, '--category');
      i += 1;
    } else if (a.startsWith('--category=')) {
      const val = a.slice('--category='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --category');
      opts.category = val;
    } else if (a === '--inbound') {
      opts.inbound = requireFlagValue(argv, i, '--inbound');
      i += 1;
    } else if (a.startsWith('--inbound=')) {
      const val = a.slice('--inbound='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --inbound');
      opts.inbound = val;
    } else if (a === '--outbound') {
      opts.outbound = requireFlagValue(argv, i, '--outbound');
      i += 1;
    } else if (a.startsWith('--outbound=')) {
      const val = a.slice('--outbound='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --outbound');
      opts.outbound = val;
    } else if (a === '--limit') {
      const raw = requireFlagValue(argv, i, '--limit');
      i += 1;
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 1 || n > MAX_QUERY_LIMIT) {
        throw makeSafeError('CLI_INVALID_ARGS', `--limit must be an integer between 1 and ${MAX_QUERY_LIMIT}`);
      }
      opts.limit = n;
    } else if (a.startsWith('--limit=')) {
      const n = Number(a.slice('--limit='.length).trim());
      if (!Number.isInteger(n) || n < 1 || n > MAX_QUERY_LIMIT) {
        throw makeSafeError('CLI_INVALID_ARGS', `--limit must be an integer between 1 and ${MAX_QUERY_LIMIT}`);
      }
      opts.limit = n;
    } else {
      throw makeSafeError('CLI_INVALID_ARGS', `Unknown option or command: ${scrubString(a, 64)}`);
    }
  }

  return opts;
}

function printUsage() {
  console.log([
    'RedLine Enclave-Safe Offline Dataset Adapter',
    '',
    'Usage: node engine/datasets.js <status|query> [options]',
    '',
    'Commands:',
    '  status                         Inspect local SHA-256-verified dataset status / fallback readiness',
    '  query                          Query spdx-osadl-licenses, compliance-rubrics, or privacy-laws offline',
    '',
    'Options:',
    '  --dataset <id>                 spdx-osadl-licenses | compliance-rubrics | privacy-laws',
    '  --query, -q <term>             Search term (SPDX ID, keyword, or inbound->outbound pair)',
    '  --domain <name>                Compliance/law domain (gdpr, ccpa, hipaa, coppa, eu-ai-act, eprivacy, apple-app-store, google-play, stripe-restricted)',
    '  --category <name>              License category or policy tier filter',
    '  --inbound <spdx>               Inbound SPDX license for OSADL compatibility lookup',
    '  --outbound <spdx>              Outbound SPDX license/target for OSADL compatibility lookup',
    '  --limit <n>                    Max results (1..50, default: 10)',
    '  --enclave                      Enforce zero-network enclave mode',
    '  --no-crew-cli                  Skip optional crew CLI delegation',
    '  --json                         Emit compact JSON strictly capped <= 8 KiB',
    '  -h, --help                     Show this help text',
  ].join('\n'));
}

function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    console.error(`[redline-datasets] ${err.message}`);
    process.exit(2);
  }

  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  if (!opts.command) {
    console.error('[redline-datasets] Missing command: expected "status" or "query". Run with --help.');
    process.exit(2);
  }

  // Reserve 1 byte for console.log's trailing newline so total stdout stays <= MAX_QUERY_OUTPUT_BYTES.
  const cliMaxBytes = opts.json ? MAX_QUERY_OUTPUT_BYTES - 1 : MAX_QUERY_OUTPUT_BYTES;

  try {
    if (opts.command === 'status') {
      const report = getDatasetsStatus({
        dataset: opts.dataset || undefined,
        enclave: opts.enclave || isEnclaveMode(process.env),
        maxBytes: cliMaxBytes,
      });
      if (opts.json) {
        console.log(JSON.stringify(report));
      } else {
        console.log(`RedLine Offline Datasets (enclave=${report.enclave}, framing=${FRAMING})`);
        for (const [id, info] of Object.entries(report.datasets || {})) {
          console.log(`  [${info.status}] ${id} (source=${info.source}${info.version ? `, version=${info.version}` : ''})`);
        }
      }
      if (!report.ok) process.exit(1);
      return;
    }

    // `query` command
    const datasetId = opts.dataset || (opts.domain ? 'compliance-rubrics' : null);
    if (!datasetId) {
      console.error('[redline-datasets] Missing --dataset <spdx-osadl-licenses|compliance-rubrics|privacy-laws> (or --domain).');
      process.exit(2);
    }

    const report = queryDataset(
      datasetId,
      {
        query: opts.query,
        domain: opts.domain,
        category: opts.category,
        inbound: opts.inbound,
        outbound: opts.outbound,
        limit: opts.limit,
      },
      {
        enclave: opts.enclave || isEnclaveMode(process.env),
        useCrewCli: opts.useCrewCli,
        maxBytes: cliMaxBytes,
      }
    );
    if (opts.json) {
      console.log(JSON.stringify(report));
    } else {
      const p = report;
      console.log(
        `RedLine Dataset Query: ${p.dataset} [source=${p.source}, matches=${p.returnedCount}/${p.totalMatches}, truncated=${p.truncated}]`
      );
      if (p.compatibility) {
        console.log(`  Compatibility: ${p.compatibility.pair} -> ${p.compatibility.verdict}`);
      }
      for (const item of p.results || []) {
        if (p.dataset === 'spdx-osadl-licenses') {
          console.log(`  - ${item.spdxId} [${item.policyTier}/${item.category}] ${item.name}`);
        } else if (p.dataset === 'privacy-laws') {
          console.log(`  - ${item.id} [${item.jurisdiction}/${item.severity}] ${item.statute} ${item.article}: ${item.technicalCheck}`);
        } else {
          console.log(`  - ${item.id} [${item.domain}/${item.severity}] ${item.title}: ${item.requirement}`);
        }
      }
    }
  } catch (err) {
    const code = (err && err.code) || 'DATASET_ERROR';
    const isUsageError =
      code === 'CLI_INVALID_ARGS' ||
      code === 'DATASET_INVALID_ID' ||
      code === 'DATASET_UNKNOWN_ID' ||
      code === 'DATASET_INVALID_DOMAIN';
    const cleanMsg = scrubString((err && err.message) || String(err), 200);
    if (opts.json) {
      const errOut = enforceOutputBudget(
        { ok: false, framing: FRAMING, errorCode: code, error: cleanMsg },
        cliMaxBytes
      );
      console.log(errOut.json);
    } else {
      console.error(`[redline-datasets] ${code}: ${cleanMsg}`);
    }
    process.exit(isUsageError ? 2 : 1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  MAX_QUERY_OUTPUT_BYTES,
  MAX_FALLBACK_CORE_BYTES,
  MAX_POINTER_BYTES,
  MAX_DATASET_FILE_BYTES,
  DEFAULT_QUERY_LIMIT,
  MAX_QUERY_LIMIT,
  SUPPORTED_DATASETS,
  COMPLIANCE_DOMAINS,
  PRIVACY_LAW_DOMAINS,
  DEFAULT_LAWS_MAX_AGE_DAYS,
  BUILTIN_FALLBACK_CORE,
  PRIVACY_LAWS_FALLBACK_CITATIONS,
  sha256Hex,
  timingSafeHexEqual,
  isEnclaveMode,
  buildEnclaveChildEnv,
  scrubString,
  scrubValue,
  validateDatasetId,
  validateVersionString,
  assertSafeRelativePath,
  assertContainedPath,
  normalizeDomain,
  normalizePrivacyLawDomain,
  resolveDatasetsRoot,
  resolveDatasetDir,
  loadVerifiedDatasetBundle,
  loadDataset,
  getDatasetsStatus,
  querySpdxOsadl,
  queryComplianceRubrics,
  queryPrivacyLawsDataset,
  queryDataset,
  delegateCrewDatasetsQuery,
  enforceOutputBudget,
  parseCliArgs,
};
