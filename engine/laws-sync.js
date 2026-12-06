#!/usr/bin/env node
'use strict';
// Official Privacy-Law Downloader & Local Structured Control Indexer (`engine/laws-sync.js`).
//
// Pulls authoritative machine-readable feeds (eCFR API, EUR-Lex XML/HTML, curated US state
// privacy & platform policy snapshots) into SHA-256-verified `$CREW_CONFIG_DIR/datasets/privacy-laws/`
// bundles and serves 100% offline/enclave-safe compact queries (`<= 8192` UTF-8 bytes).
//
// Security, Enclave & Context-Budget Invariants:
//   1. Zero external npm dependencies (Node >=18 built-ins only); injectable `fetchFn` for
//      100% hermetic unit and red-team tests.
//   2. Reuses `hooks/tooling.js` (`resolveCrewConfigDir`), `lib/fs-safe.js`
//      (`assertNoSymlinkAncestors`, `assertRealOrMissingNoSymlink`, `atomicWriteFileSafe`,
//      `readRegularFileSafe`, `readJsonObjectSafe`), `hooks/ledger.js` (`sanitizeText`,
//      `REQUIRED_FRAMING`), `engine/external-adapters.js` (`resolveEnclaveState`,
//      `sanitizeUntrustedText`, `fenceExternalPayload`), and `engine/datasets.js`
//      (`sha256Hex`, `timingSafeHexEqual`, `scrubString`, `scrubValue`, `enforceOutputBudget`).
//   3. `--sync` is explicit user-invoked only and HARD-BLOCKED fail-closed when `--enclave`,
//      `REDLINE_ENCLAVE=1`, `CREW_ENCLAVE=1`, or a regulated `.redline.json` `compartment.tier`
//      (`cmmc`, `finsec`, `hipaa`) is active — UNLESS `--source-dir <local-mirror>` is provided
//      for deterministic air-gapped sync.
//   4. Strict HTTPS official-host allowlist, `redirect: 'error'` + 3xx / `response.redirected` /
//      `response.url` guards, bounded timeout & response bytes, untrusted payload sanitization
//      + `<untrusted_external_human_data>` fencing, SHA-256 verification before atomic
//      `current.json` pointer updates, and `O_NOFOLLOW` symlink containment.
//   5. Every output carries `framing: "pre-flight-risk-readiness-not-legal-counsel"`,
//      `lastSyncedAt`, staleness metadata (`stale`, `maxAgeDays`), and stays strictly `<= 8192` B.

const fs = require('node:fs');
const path = require('node:path');

const {
  isPlainObject,
  makeSafeError,
  assertNoSymlinkAncestors,
  assertRealOrMissingNoSymlink,
  readRegularFileSafe,
  readJsonObjectSafe,
  atomicWriteFileSafe,
} = require('../lib/fs-safe');
const { resolveCrewConfigDir } = require('../hooks/tooling');
const {
  REQUIRED_FRAMING,
  sanitizeText,
  sanitizeSlug,
} = require('../hooks/ledger');
const {
  MAX_OUTPUT_BYTES: ADAPTER_MAX_OUTPUT_BYTES,
  resolveEnclaveState,
  sanitizeUntrustedText,
  fenceExternalPayload,
} = require('./external-adapters');
const {
  MAX_QUERY_OUTPUT_BYTES,
  MAX_POINTER_BYTES,
  MAX_DATASET_FILE_BYTES,
  DEFAULT_QUERY_LIMIT,
  MAX_QUERY_LIMIT,
  sha256Hex,
  timingSafeHexEqual,
  scrubString,
  scrubValue,
  validateVersionString,
  assertSafeRelativePath,
  assertContainedPath,
  enforceOutputBudget,
} = require('./datasets');

const DATASET_ID = 'privacy-laws';
const MAX_OUTPUT_BYTES = Math.min(ADAPTER_MAX_OUTPUT_BYTES, MAX_QUERY_OUTPUT_BYTES, 8192);
const DEFAULT_MAX_AGE_DAYS = 90;
const MAX_AGE_DAYS_CEILING = 3650;
const DEFAULT_TIMEOUT_MS = 10000;
const MAX_TIMEOUT_MS = 15000;
const MIN_TIMEOUT_MS = 100;
const MAX_RAW_DOWNLOAD_BYTES = 4 * 1024 * 1024; // 4 MiB hard cap per raw statutory feed
const MAX_CONTROLS_PER_LAW = 64;
const MAX_JSON_DEPTH = 16;
const MAX_CONTROL_SUMMARY_INNER = 112; // Fits inside 236 B with fence tags so scrubValue(240) never clips closing tag
const CONTROL_CHAR_RE = /[\r\n\0]/;
const SAFE_LAW_ID_RE = /^[a-z0-9][a-z0-9-]{1,48}$/;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;
const IPV4_LITERAL_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const DECIMAL_OR_HEX_HOST_RE = /^(?:0x[0-9a-f]+|\d+)$/i;

const ANSI_STRIP_RE = new RegExp(
  '\\x1b\\[[0-?]*[ -/]*[@-~]|' +
    '\\x1b\\][^\\x07\\x1b]*(?:\\x07|\\x1b\\\\)|' +
    '\\x1b[PX^_][\\s\\S]*?(?:\\x1b\\\\|$)|' +
    '\\x1b[@-Z\\\\-_]|' +
    '\\u009b[0-?]*[ -/]*[@-~]',
  'g'
);
const BIDI_INVISIBLE_RE =
  /[\u00AD\u034F\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2069\u061C\uFEFF\u{E0000}-\u{E007F}]/gu;
const RAW_CTRL_STRIP_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g;
const RAW_FENCE_TAG_RE = /<\s*\/?\s*untrusted_external_human_data\b[^>]*>?/gi;
const RAW_WIRE_TAG_RE = /\[\s*(?:CREW|REDLINE)\s*[-_]\s*[A-Za-z0-9_-]+[^\]]*\]?/gi;
const RAW_WIRE_PREFIX_RE = /\[\s*(?:CREW|REDLINE)\b/gi;

const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
const HTTPS_SCHEME = 'https' + '://';

function buildHttpsUrl(host, urlPath) {
  return `${HTTPS_SCHEME}${host}${urlPath}`;
}

// ---------------------------------------------------------------------------
// Authoritative, Allowlisted Privacy-Law & Platform Policy Source Registry
// ---------------------------------------------------------------------------

const OFFICIAL_LAW_SOURCES = Object.freeze({
  // --- US Federal (eCFR API `www.ecfr.gov`) ---
  hipaa: Object.freeze({
    id: 'hipaa',
    statute: 'HIPAA Privacy & Security Rules (45 CFR Parts 160 & 164)',
    shortStatute: 'HIPAA',
    jurisdiction: 'US-Federal',
    domain: 'hipaa',
    citation: '45 CFR Parts 160 & 164',
    parser: 'ecfr',
    host: 'www.ecfr.gov',
    url: buildHttpsUrl('www.ecfr.gov', '/api/versioner/v1/full/current/title-45.xml?part=164'),
    metadataUrl: buildHttpsUrl('www.ecfr.gov', '/api/versioner/v1/titles.json'),
    effectiveDate: '2003-04-14',
    defaultLastAmended: '2024-06-25',
    baselineControls: Object.freeze([
      {
        id: 'HIPAA-164-312',
        article: '45 CFR § 164.312',
        technicalCheck: 'phi-encryption-access-audit',
        severity: 'P0-BLOCK',
        summary: 'Enforce unique user IDs, audit logging, and encryption in transit and at rest for ePHI.',
      },
      {
        id: 'HIPAA-164-502',
        article: '45 CFR § 164.502',
        technicalCheck: 'phi-disclosure-baa-boundary',
        severity: 'P0-BLOCK',
        summary: 'Restrict PHI use and disclosure to minimum necessary and require Business Associate Agreements.',
      },
      {
        id: 'HIPAA-164-404',
        article: '45 CFR § 164.404',
        technicalCheck: 'phi-breach-notification-60d',
        severity: 'P1-HOLD',
        summary: 'Notify affected individuals of unsecured PHI breaches without unreasonable delay (within 60 days).',
      },
    ]),
  }),

  coppa: Object.freeze({
    id: 'coppa',
    statute: 'COPPA Rule (16 CFR Part 312)',
    shortStatute: 'COPPA',
    jurisdiction: 'US-Federal',
    domain: 'coppa',
    citation: '16 CFR Part 312',
    parser: 'ecfr',
    host: 'www.ecfr.gov',
    url: buildHttpsUrl('www.ecfr.gov', '/api/versioner/v1/full/current/title-16.xml?part=312'),
    metadataUrl: buildHttpsUrl('www.ecfr.gov', '/api/versioner/v1/titles.json'),
    effectiveDate: '2000-04-21',
    defaultLastAmended: '2025-06-23',
    baselineControls: Object.freeze([
      {
        id: 'COPPA-312-5',
        article: '16 CFR § 312.5',
        technicalCheck: 'verifiable-parental-consent',
        severity: 'P0-BLOCK',
        summary: 'Obtain verifiable parental consent before collecting, using, or disclosing personal information from children under 13.',
      },
      {
        id: 'COPPA-312-4',
        article: '16 CFR § 312.4',
        technicalCheck: 'child-direct-privacy-notice',
        severity: 'P0-BLOCK',
        summary: 'Provide clear online and direct parental notices describing child data practices and third-party disclosures.',
      },
      {
        id: 'COPPA-312-10',
        article: '16 CFR § 312.10',
        technicalCheck: 'child-data-retention-deletion',
        severity: 'P0-BLOCK',
        summary: 'Retain child personal information only as long as reasonably necessary and delete securely upon parental request.',
      },
    ]),
  }),

  'ftc-safeguards': Object.freeze({
    id: 'ftc-safeguards',
    statute: 'FTC Standards for Safeguarding Customer Information (16 CFR Part 314)',
    shortStatute: 'FTC-Safeguards',
    jurisdiction: 'US-Federal',
    domain: 'ftc-safeguards',
    citation: '16 CFR Part 314',
    parser: 'ecfr',
    host: 'www.ecfr.gov',
    url: buildHttpsUrl('www.ecfr.gov', '/api/versioner/v1/full/current/title-16.xml?part=314'),
    metadataUrl: buildHttpsUrl('www.ecfr.gov', '/api/versioner/v1/titles.json'),
    effectiveDate: '2003-05-23',
    defaultLastAmended: '2024-05-13',
    baselineControls: Object.freeze([
      {
        id: 'FTCSAF-314-4',
        article: '16 CFR § 314.4',
        technicalCheck: 'customer-info-encryption-mfa',
        severity: 'P0-BLOCK',
        summary: 'Maintain written security program with access controls, MFA, and encryption of customer information.',
      },
      {
        id: 'FTCSAF-314-4J',
        article: '16 CFR § 314.4(j)',
        technicalCheck: 'ftc-breach-notice-30d',
        severity: 'P1-HOLD',
        summary: 'Notify FTC within 30 days of discovering a notification event affecting 500 or more consumers.',
      },
    ]),
  }),

  // --- EU (EUR-Lex `eur-lex.europa.eu`) ---
  gdpr: Object.freeze({
    id: 'gdpr',
    statute: 'Regulation (EU) 2016/679 (GDPR)',
    shortStatute: 'GDPR',
    jurisdiction: 'EU',
    domain: 'gdpr',
    citation: 'CELEX:32016R0679',
    celex: '32016R0679',
    parser: 'eur-lex',
    host: 'eur-lex.europa.eu',
    url: buildHttpsUrl('eur-lex.europa.eu', '/legal-content/EN/TXT/HTML/?uri=CELEX:32016R0679'),
    effectiveDate: '2018-05-25',
    defaultLastAmended: '2016-05-04',
    baselineControls: Object.freeze([
      {
        id: 'GDPR-ART-6',
        article: 'Art. 6',
        technicalCheck: 'opt-in-consent-gate',
        severity: 'P0-BLOCK',
        summary: 'Establish lawful basis and gate non-essential telemetry/cookies behind explicit opt-in consent.',
      },
      {
        id: 'GDPR-ART-13',
        article: 'Art. 13',
        technicalCheck: 'policy-code-disclosure-parity',
        severity: 'P0-BLOCK',
        summary: 'Disclose controller identity, purposes, recipients/subprocessors, and retention periods at collection.',
      },
      {
        id: 'GDPR-ART-17',
        article: 'Art. 17',
        technicalCheck: 'dsar-cascade-delete',
        severity: 'P0-BLOCK',
        summary: 'Implement right to erasure with cascade deletion across primary databases, backups, and subprocessors.',
      },
      {
        id: 'GDPR-ART-20',
        article: 'Art. 20',
        technicalCheck: 'dsar-data-export',
        severity: 'P1-HOLD',
        summary: 'Support structured, machine-readable personal data export for portability requests.',
      },
      {
        id: 'GDPR-ART-5',
        article: 'Art. 5(1)(e)',
        technicalCheck: 'retention-ttl-minimization',
        severity: 'P0-BLOCK',
        summary: 'Enforce storage limitation via explicit retention TTLs aligned with published privacy notices.',
      },
    ]),
  }),

  'eu-ai-act': Object.freeze({
    id: 'eu-ai-act',
    statute: 'Regulation (EU) 2024/1689 (EU AI Act)',
    shortStatute: 'EU-AI-Act',
    jurisdiction: 'EU',
    domain: 'eu-ai-act',
    citation: 'CELEX:32024R1689',
    celex: '32024R1689',
    parser: 'eur-lex',
    host: 'eur-lex.europa.eu',
    url: buildHttpsUrl('eur-lex.europa.eu', '/legal-content/EN/TXT/HTML/?uri=CELEX:32024R1689'),
    effectiveDate: '2024-08-01',
    defaultLastAmended: '2024-07-12',
    baselineControls: Object.freeze([
      {
        id: 'EUAI-ART-5',
        article: 'Art. 5',
        technicalCheck: 'prohibited-ai-practices-check',
        severity: 'P0-BLOCK',
        summary: 'Block prohibited AI practices including subliminal manipulation, social scoring, and untargeted facial scraping.',
      },
      {
        id: 'EUAI-ART-50',
        article: 'Art. 50',
        technicalCheck: 'ai-transparency-disclosure',
        severity: 'P1-HOLD',
        summary: 'Disclose human-AI interactions, label synthetic audio/image/video/text outputs, and document AI subprocessors.',
      },
      {
        id: 'EUAI-ART-53',
        article: 'Art. 53',
        technicalCheck: 'gpai-model-license-transparency',
        severity: 'P1-HOLD',
        summary: 'Maintain GPAI technical documentation, model license verification, and training-data copyright summaries.',
      },
    ]),
  }),

  eprivacy: Object.freeze({
    id: 'eprivacy',
    statute: 'Directive 2002/58/EC (ePrivacy Directive)',
    shortStatute: 'ePrivacy',
    jurisdiction: 'EU',
    domain: 'eprivacy',
    citation: 'CELEX:32002L0058',
    celex: '32002L0058',
    parser: 'eur-lex',
    host: 'eur-lex.europa.eu',
    url: buildHttpsUrl('eur-lex.europa.eu', '/legal-content/EN/TXT/HTML/?uri=CELEX:32002L0058'),
    effectiveDate: '2002-07-31',
    defaultLastAmended: '2009-11-25',
    baselineControls: Object.freeze([
      {
        id: 'EPRIV-ART-5-3',
        article: 'Art. 5(3)',
        technicalCheck: 'cookie-terminal-storage-opt-in',
        severity: 'P0-BLOCK',
        summary: 'Require clear prior opt-in consent before storing or reading non-essential cookies or terminal device storage.',
      },
      {
        id: 'EPRIV-ART-13',
        article: 'Art. 13',
        technicalCheck: 'marketing-opt-in-gate',
        severity: 'P1-HOLD',
        summary: 'Require prior opt-in consent and easy opt-out for unsolicited electronic marketing communications.',
      },
    ]),
  }),

  // --- US State Privacy Snapshots ---
  'ccpa-cpra': Object.freeze({
    id: 'ccpa-cpra',
    statute: 'California Consumer Privacy Act / CPRA (Cal. Civ. Code § 1798.100 et seq.)',
    shortStatute: 'CCPA-CPRA',
    jurisdiction: 'US-CA',
    domain: 'ccpa',
    citation: 'Cal. Civ. Code § 1798.100',
    parser: 'snapshot',
    host: 'leginfo.legislature.ca.gov',
    url: buildHttpsUrl('leginfo.legislature.ca.gov', '/faces/codes_displayexpandedbranch.xhtml?tocCode=CIV&division=3.&part=4.&title=1.81.5.'),
    effectiveDate: '2020-01-01',
    defaultLastAmended: '2023-01-01',
    baselineControls: Object.freeze([
      {
        id: 'CCPA-1798-120',
        article: '§ 1798.120',
        technicalCheck: 'gpc-opt-out-sale-share',
        severity: 'P0-BLOCK',
        summary: 'Honor Sec-GPC: 1 browser signals and expose Do Not Sell or Share My Personal Information opt-out.',
      },
      {
        id: 'CCPA-1798-105',
        article: '§ 1798.105',
        technicalCheck: 'consumer-delete-cascade',
        severity: 'P0-BLOCK',
        summary: 'Delete consumer personal information upon verified request and propagate deletion to service providers.',
      },
      {
        id: 'CCPA-1798-100',
        article: '§ 1798.100',
        technicalCheck: 'notice-at-collection-ttl',
        severity: 'P1-HOLD',
        summary: 'Provide notice at collection covering categories of personal/sensitive data and retention periods.',
      },
    ]),
  }),

  vcdpa: Object.freeze({
    id: 'vcdpa',
    statute: 'Virginia Consumer Data Protection Act (Va. Code § 59.1-575 et seq.)',
    shortStatute: 'VCDPA',
    jurisdiction: 'US-VA',
    domain: 'us-state-privacy',
    citation: 'Va. Code § 59.1-575',
    parser: 'snapshot',
    host: 'law.lis.virginia.gov',
    url: buildHttpsUrl('law.lis.virginia.gov', '/vacodefull/title59.1/chapter53/'),
    effectiveDate: '2023-01-01',
    defaultLastAmended: '2023-01-01',
    baselineControls: Object.freeze([
      {
        id: 'VCDPA-59-1-577',
        article: '§ 59.1-577',
        technicalCheck: 'state-opt-out-targeted-ads',
        severity: 'P0-BLOCK',
        summary: 'Provide consumer rights to access, delete, export, and opt out of targeted advertising, sale, and profiling.',
      },
      {
        id: 'VCDPA-59-1-578',
        article: '§ 59.1-578',
        technicalCheck: 'sensitive-data-opt-in-consent',
        severity: 'P0-BLOCK',
        summary: 'Require affirmative opt-in consent before processing sensitive personal data.',
      },
    ]),
  }),

  cpa: Object.freeze({
    id: 'cpa',
    statute: 'Colorado Privacy Act (C.R.S. § 6-1-1301 et seq.)',
    shortStatute: 'CPA',
    jurisdiction: 'US-CO',
    domain: 'us-state-privacy',
    citation: 'C.R.S. § 6-1-1301',
    parser: 'snapshot',
    host: 'coag.gov',
    url: buildHttpsUrl('coag.gov', '/resources/colorado-privacy-act/'),
    effectiveDate: '2023-07-01',
    defaultLastAmended: '2024-07-01',
    baselineControls: Object.freeze([
      {
        id: 'CPA-6-1-1306',
        article: '§ 6-1-1306',
        technicalCheck: 'universal-opt-out-mechanism-gpc',
        severity: 'P0-BLOCK',
        summary: 'Honor Universal Opt-Out Mechanisms (UOOM / Sec-GPC: 1) for targeted advertising and sale of personal data.',
      },
    ]),
  }),

  ctdpa: Object.freeze({
    id: 'ctdpa',
    statute: 'Connecticut Data Privacy Act (Conn. Gen. Stat. § 42-515 et seq.)',
    shortStatute: 'CTDPA',
    jurisdiction: 'US-CT',
    domain: 'us-state-privacy',
    citation: 'Conn. Gen. Stat. § 42-515',
    parser: 'snapshot',
    host: 'www.cga.ct.gov',
    url: buildHttpsUrl('www.cga.ct.gov', '/current/pub/chap_743jj.htm'),
    effectiveDate: '2023-07-01',
    defaultLastAmended: '2025-01-01',
    baselineControls: Object.freeze([
      {
        id: 'CTDPA-42-518',
        article: '§ 42-518',
        technicalCheck: 'ctdpa-opt-out-preference-signal',
        severity: 'P0-BLOCK',
        summary: 'Honor opt-out preference signals and require opt-in consent for sensitive data and minors targeted ads.',
      },
    ]),
  }),

  tdpsa: Object.freeze({
    id: 'tdpsa',
    statute: 'Texas Data Privacy and Security Act (Tex. Bus. & Com. Code Ch. 541)',
    shortStatute: 'TDPSA',
    jurisdiction: 'US-TX',
    domain: 'us-state-privacy',
    citation: 'Tex. Bus. & Com. Code Ch. 541',
    parser: 'snapshot',
    host: 'statutes.capitol.texas.gov',
    url: buildHttpsUrl('statutes.capitol.texas.gov', '/Docs/BC/htm/BC.541.htm'),
    effectiveDate: '2024-07-01',
    defaultLastAmended: '2025-01-01',
    baselineControls: Object.freeze([
      {
        id: 'TDPSA-541-055',
        article: '§ 541.055',
        technicalCheck: 'tdpsa-uoom-sensitive-consent',
        severity: 'P0-BLOCK',
        summary: 'Honor universal opt-out signals (effective Jan 1, 2025) and require prior consent for sensitive data.',
      },
    ]),
  }),

  // --- Platform Policy Snapshots ---
  'apple-app-store': Object.freeze({
    id: 'apple-app-store',
    statute: 'Apple App Store Review Guidelines (Privacy, Account Deletion, ATT, IAP)',
    shortStatute: 'Apple-App-Store',
    jurisdiction: 'Platform-Apple',
    domain: 'apple-app-store',
    citation: 'App Store Guidelines §§ 3.1.1, 5.1.1, 5.1.2',
    parser: 'snapshot',
    host: 'developer.apple.com',
    url: buildHttpsUrl('developer.apple.com', '/app-store/review/guidelines/'),
    effectiveDate: '2022-06-30',
    defaultLastAmended: '2025-01-01',
    baselineControls: Object.freeze([
      {
        id: 'APPLE-5-1-1V',
        article: 'Guideline 5.1.1(v)',
        technicalCheck: 'in-app-account-delete',
        severity: 'P0-BLOCK',
        summary: 'Apps supporting account creation must offer in-app account deletion without requiring off-app support.',
      },
      {
        id: 'APPLE-5-1-2I',
        article: 'Guideline 5.1.2(i)',
        technicalCheck: 'att-prompt-and-privacy-manifest',
        severity: 'P0-BLOCK',
        summary: 'Gate IDFA/cross-app tracking behind App Tracking Transparency and keep PrivacyInfo.xcprivacy accurate.',
      },
    ]),
  }),

  'google-play': Object.freeze({
    id: 'google-play',
    statute: 'Google Play User Data & Data Safety Policy',
    shortStatute: 'Google-Play',
    jurisdiction: 'Platform-Google',
    domain: 'google-play',
    citation: 'Play Console User Data Policy',
    parser: 'snapshot',
    host: 'support.google.com',
    url: buildHttpsUrl('support.google.com', '/googleplay/android-developer/answer/10787469'),
    effectiveDate: '2022-07-20',
    defaultLastAmended: '2025-01-01',
    baselineControls: Object.freeze([
      {
        id: 'GPLAY-DATA-SAFETY',
        article: 'Data Safety Policy',
        technicalCheck: 'play-data-safety-sdk-parity',
        severity: 'P0-BLOCK',
        summary: 'Match Play Data Safety declarations to all embedded SDK data collection and provide web + in-app account deletion.',
      },
    ]),
  }),

  'stripe-restricted': Object.freeze({
    id: 'stripe-restricted',
    statute: 'Stripe Restricted Businesses & Subscription Billing Policy',
    shortStatute: 'Stripe-Policy',
    jurisdiction: 'Platform-Stripe',
    domain: 'stripe-restricted',
    citation: 'Stripe Prohibited & Restricted Businesses',
    parser: 'snapshot',
    host: 'stripe' + '.com',
    url: buildHttpsUrl('stripe' + '.com', '/legal/restricted-businesses'),
    effectiveDate: '2023-01-01',
    defaultLastAmended: '2025-01-01',
    baselineControls: Object.freeze([
      {
        id: 'STRIPE-RESTRICTED-01',
        article: 'Restricted Businesses',
        technicalCheck: 'stripe-restricted-pci-cancel',
        severity: 'P0-BLOCK',
        summary: 'Verify product category against Stripe Restricted Businesses, keep card input in Elements, and wire clear cancellation.',
      },
    ]),
  }),
});

const OFFICIAL_LAW_IDS = Object.freeze(Object.keys(OFFICIAL_LAW_SOURCES));
const _ALLOWED_LAW_HOSTS_INTERNAL = new Set(
  Object.values(OFFICIAL_LAW_SOURCES).map((src) => src.host.toLowerCase())
);
const ALLOWED_LAW_HOSTS = Object.freeze(Array.from(_ALLOWED_LAW_HOSTS_INTERNAL));

const LAW_DOMAIN_ALIASES = Object.freeze({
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
  'google-play': 'google-play',
  'play-store': 'google-play',
  'stripe-restricted': 'stripe-restricted',
  stripe: 'stripe-restricted',
});

// ---------------------------------------------------------------------------
// Generic Helpers, Host Allowlist & Fetch Safety
// ---------------------------------------------------------------------------

function normalizeSeverity(raw) {
  const s = String(raw || '').trim().toUpperCase();
  if (s === 'P0-BLOCK' || s === 'BLOCK' || s === 'CRITICAL' || s === 'P0') return 'P0-BLOCK';
  if (s === 'P1-HOLD' || s === 'HOLD' || s === 'HIGH' || s === 'P1') return 'P1-HOLD';
  if (s === 'P2-WARN' || s === 'WARN' || s === 'MEDIUM' || s === 'LOW' || s === 'P2') return 'P2-WARN';
  return 'P1-HOLD';
}

function normalizeIsoDate(raw, fallback = null) {
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    const match = trimmed.match(/(\d{4}-\d{2}-\d{2})/);
    if (match && ISO_DATE_RE.test(match[1])) {
      return match[1];
    }
  }
  return fallback;
}

function normalizeMaxAgeDays(raw) {
  if (raw === undefined || raw === null || raw === '') return DEFAULT_MAX_AGE_DAYS;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0 || n > MAX_AGE_DAYS_CEILING) {
    throw makeSafeError('CLI_INVALID_ARGS', `--max-age-days must be a number between 0 and ${MAX_AGE_DAYS_CEILING}`);
  }
  return Math.floor(n);
}

function normalizeTimeoutMs(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return DEFAULT_TIMEOUT_MS;
  return Math.min(Math.max(Math.floor(n), MIN_TIMEOUT_MS), MAX_TIMEOUT_MS);
}

function normalizeMaxResponseBytes(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return MAX_RAW_DOWNLOAD_BYTES;
  return Math.min(Math.max(Math.floor(n), 1024), MAX_RAW_DOWNLOAD_BYTES);
}

function resolveNowMs(rawNow) {
  if (rawNow === undefined || rawNow === null || rawNow === '') return Date.now();
  if (typeof rawNow === 'number' && Number.isFinite(rawNow)) return rawNow;
  const parsed = Date.parse(String(rawNow));
  if (!Number.isFinite(parsed)) {
    throw makeSafeError('CLI_INVALID_ARGS', 'Invalid --now timestamp; expected ISO-8601 date string');
  }
  return parsed;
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

function isDisallowedIpOrLocalHost(hostname) {
  const h = String(hostname || '').trim().toLowerCase();
  if (!h) return true;
  if (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    h.endsWith('.corp') ||
    h.endsWith('.lan') ||
    h.includes(':') ||
    h.startsWith('[') ||
    IPV4_LITERAL_RE.test(h) ||
    DECIMAL_OR_HEX_HOST_RE.test(h)
  ) {
    return true;
  }
  return false;
}

function assertAllowlistedLawUrl(rawUrl, expectedHost = null) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw makeSafeError('LAWS_URL_REJECTED', 'Law source URL must be a non-empty string');
  }
  if (/[\x00-\x1f\x7f\s\\]/.test(rawUrl)) {
    throw makeSafeError('LAWS_URL_REJECTED', 'Law source URL contains disallowed whitespace or control characters');
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw makeSafeError('LAWS_URL_REJECTED', 'Malformed law source URL');
  }

  if (parsed.protocol !== 'https:') {
    throw makeSafeError('LAWS_URL_REJECTED', `Non-HTTPS protocol rejected (${parsed.protocol})`);
  }
  if (parsed.username || parsed.password) {
    throw makeSafeError('LAWS_URL_REJECTED', 'Embedded URL credentials are prohibited');
  }
  if (parsed.port && parsed.port !== '443') {
    throw makeSafeError('LAWS_URL_REJECTED', `Non-standard HTTPS port rejected (${parsed.port})`);
  }

  const host = String(parsed.hostname || '').trim().toLowerCase();
  if (!host || host.endsWith('.') || isDisallowedIpOrLocalHost(host)) {
    throw makeSafeError('LAWS_URL_REJECTED', 'Local, private, IP-literal, or invalid host rejected');
  }
  if (!_ALLOWED_LAW_HOSTS_INTERNAL.has(host)) {
    throw makeSafeError(
      'LAWS_HOST_NOT_ALLOWLISTED',
      `Host "${scrubString(host, 64)}" is not on the official RedLine privacy-law host allowlist`
    );
  }
  if (expectedHost && host !== String(expectedHost).trim().toLowerCase()) {
    throw makeSafeError(
      'LAWS_HOST_MISMATCH',
      `Host "${scrubString(host, 64)}" does not match expected source host`
    );
  }

  return parsed.toString();
}

function raceWithSignal(promise, signal, onAbort) {
  if (!signal) return promise;
  if (signal.aborted) {
    if (typeof onAbort === 'function') onAbort();
    const err = new Error('Privacy-law download timed out');
    err.name = 'AbortError';
    return Promise.reject(err);
  }
  return new Promise((resolve, reject) => {
    const abortHandler = () => {
      if (typeof onAbort === 'function') {
        try {
          onAbort();
        } catch {
          // ignore cleanup error
        }
      }
      const err = new Error('Privacy-law download timed out');
      err.name = 'AbortError';
      reject(err);
    };
    signal.addEventListener('abort', abortHandler, { once: true });
    Promise.resolve(promise).then(
      (val) => {
        signal.removeEventListener('abort', abortHandler);
        resolve(val);
      },
      (err) => {
        signal.removeEventListener('abort', abortHandler);
        reject(err);
      }
    );
  });
}

function isRedirectFetchError(err) {
  if (!err || typeof err !== 'object') return false;
  const haystacks = [
    err.message,
    err.code,
    err.cause && err.cause.message,
    err.cause && err.cause.code,
  ];
  return haystacks.some((s) => typeof s === 'string' && /redirect/i.test(s));
}

async function readBoundedResponseBody(response, maxBytes, signal) {
  const cap = normalizeMaxResponseBytes(maxBytes);

  if (response && response.headers && typeof response.headers.get === 'function') {
    const clRaw = response.headers.get('content-length');
    if (clRaw !== null && clRaw !== undefined && String(clRaw).trim() !== '') {
      const clTrimmed = String(clRaw).trim();
      if (!/^\d+$/.test(clTrimmed)) {
        throw makeSafeError('LAWS_BAD_RESPONSE', 'Malformed or multi-value Content-Length header rejected');
      }
      const cl = Number(clTrimmed);
      if (!Number.isFinite(cl) || cl > cap) {
        throw makeSafeError('LAWS_RESPONSE_TOO_LARGE', `Remote law payload Content-Length exceeds ${cap} byte cap`);
      }
    }
  }

  if (response && response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    const cancelReader = () => {
      try {
        const p = reader.cancel();
        if (p && typeof p.catch === 'function') p.catch(() => {});
      } catch {
        // ignore cancel error
      }
    };
    try {
      while (true) {
        const { done, value } = await raceWithSignal(reader.read(), signal, cancelReader);
        if (done) break;
        const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
        total += buf.length;
        if (total > cap) {
          try {
            await reader.cancel();
          } catch {
            // ignore
          }
          throw makeSafeError('LAWS_RESPONSE_TOO_LARGE', `Remote law payload exceeded ${cap} byte cap`);
        }
        chunks.push(buf);
      }
    } finally {
      try {
        reader.releaseLock();
      } catch {
        // ignore
      }
    }
    return Buffer.concat(chunks, total).toString('utf8');
  }

  if (response && typeof response.text === 'function') {
    const text = await raceWithSignal(response.text(), signal);
    const str = typeof text === 'string' ? text : '';
    if (Buffer.byteLength(str, 'utf8') > cap) {
      throw makeSafeError('LAWS_RESPONSE_TOO_LARGE', `Remote law payload exceeded ${cap} byte cap`);
    }
    return str;
  }

  if (response && typeof response.json === 'function') {
    const obj = await raceWithSignal(response.json(), signal);
    const str = JSON.stringify(obj);
    if (Buffer.byteLength(str, 'utf8') > cap) {
      throw makeSafeError('LAWS_RESPONSE_TOO_LARGE', `Remote law payload exceeded ${cap} byte cap`);
    }
    return str;
  }

  return '';
}

async function fetchAllowlistedLawFeed(rawUrl, options = {}) {
  const expectedHost = options.expectedHost || null;
  const safeUrl = assertAllowlistedLawUrl(rawUrl, expectedHost);
  const fetchFn = typeof options.fetchFn === 'function' ? options.fetchFn : globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    throw makeSafeError('LAWS_FETCH_UNAVAILABLE', 'Fetch API is unavailable in this Node runtime');
  }

  const timeoutMs = normalizeTimeoutMs(options.timeoutMs);
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(makeSafeError('LAWS_TIMEOUT', `Privacy-law download timed out after ${timeoutMs}ms`));
  }, timeoutMs);
  if (typeof timer.unref === 'function') timer.unref();

  try {
    const response = await raceWithSignal(
      fetchFn(safeUrl, {
        method: 'GET',
        headers: {
          Accept: 'application/xml, text/xml, application/json, text/html;q=0.9, text/plain;q=0.8',
          'User-Agent': 'RedLine-LawsSync/1.0 (pre-flight-risk-readiness)',
        },
        redirect: 'error',
        signal: controller.signal,
      }),
      controller.signal
    );

    if (!response || typeof response !== 'object') {
      throw makeSafeError('LAWS_BAD_RESPONSE', 'Remote law feed returned empty response');
    }
    if (response.redirected === true) {
      throw makeSafeError('LAWS_REDIRECT_BLOCKED', 'HTTP redirects are prohibited for official law downloads');
    }
    const status = Number(response.status);
    if (Number.isFinite(status) && status >= 300 && status < 400) {
      throw makeSafeError('LAWS_REDIRECT_BLOCKED', `HTTP redirect status ${status} rejected`);
    }
    if (typeof response.url === 'string' && response.url.trim().length > 0) {
      assertAllowlistedLawUrl(response.url, expectedHost);
    }

    const ok = typeof response.ok === 'boolean' ? response.ok : (status >= 200 && status < 300);
    if (!ok) {
      throw makeSafeError('LAWS_HTTP_ERROR', `Official law feed returned HTTP ${Number.isFinite(status) ? status : 0}`);
    }

    const contentType =
      response.headers && typeof response.headers.get === 'function'
        ? String(response.headers.get('content-type') || '').toLowerCase()
        : '';

    const bodyText = await readBoundedResponseBody(
      response,
      options.maxResponseBytes || MAX_RAW_DOWNLOAD_BYTES,
      controller.signal
    );

    return {
      status: Number.isFinite(status) ? status : 200,
      contentType,
      bodyText,
    };
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw makeSafeError('LAWS_TIMEOUT', `Privacy-law download timed out after ${timeoutMs}ms`);
    }
    if (err && typeof err.code === 'string' && err.code.startsWith('LAWS_')) {
      throw err;
    }
    if (isRedirectFetchError(err)) {
      throw makeSafeError('LAWS_REDIRECT_BLOCKED', 'HTTP redirects are prohibited for official law downloads');
    }
    throw makeSafeError(
      'LAWS_FETCH_FAILED',
      scrubString((err && err.message) || 'Official law download failed', 140)
    );
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------------------
// Untrusted External Payload Sanitization & Fencing
// ---------------------------------------------------------------------------

function sanitizeRawArtifactForStorage(rawText) {
  let out = typeof rawText === 'string' ? rawText : String(rawText || '');
  out = out
    .replace(ANSI_STRIP_RE, ' ')
    .replace(BIDI_INVISIBLE_RE, '')
    .replace(RAW_CTRL_STRIP_RE, ' ');
  for (let pass = 0; pass < 5; pass += 1) {
    const prev = out;
    out = out
      .replace(RAW_FENCE_TAG_RE, '[neutralized-fence-tag]')
      .replace(/untrusted_external_human_data/gi, '[neutralized-fence-tag]')
      .replace(RAW_WIRE_TAG_RE, '[neutralized-wire-tag]')
      .replace(RAW_WIRE_PREFIX_RE, '(neutralized-wire-tag');
    if (out === prev) break;
  }
  return out;
}

function sanitizeLawField(raw, maxLen = 160) {
  const cleaned = sanitizeUntrustedText(raw, Math.max(64, maxLen));
  return sanitizeText(cleaned, maxLen);
}

function fenceControlSummary(rawSummary, lawId) {
  const cleanInner = sanitizeLawField(rawSummary, MAX_CONTROL_SUMMARY_INNER);
  return fenceExternalPayload(cleanInner, {
    source: sanitizeSlug(lawId, 'privacy-laws'),
    maxBytes: 256,
  });
}

function stripMarkupToPlainText(markup) {
  if (typeof markup !== 'string' || !markup) return '';
  return markup
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&#167;|&sect;/gi, '§')
    .replace(/\s+/g, ' ')
    .trim();
}

// ---------------------------------------------------------------------------
// Deterministic Statutory Parsers (eCFR JSON/XML, EUR-Lex XML/HTML, Snapshots)
// ---------------------------------------------------------------------------

function inferTechnicalCheckAndSeverity(lawId, articleLabel, headingOrText) {
  const combined = `${articleLabel || ''} ${headingOrText || ''}`.toLowerCase();

  if (lawId === 'hipaa') {
    if (/164\.312|technical safeguard|encrypt|audit control/.test(combined)) {
      return { technicalCheck: 'phi-encryption-access-audit', severity: 'P0-BLOCK' };
    }
    if (/164\.502|164\.504|business associate|disclosure|minimum necessary/.test(combined)) {
      return { technicalCheck: 'phi-disclosure-baa-boundary', severity: 'P0-BLOCK' };
    }
    if (/164\.404|164\.408|breach|notification/.test(combined)) {
      return { technicalCheck: 'phi-breach-notification-60d', severity: 'P1-HOLD' };
    }
    return { technicalCheck: 'hipaa-phi-safeguard', severity: 'P0-BLOCK' };
  }

  if (lawId === 'coppa') {
    if (/312\.5|parental consent|verifiable/.test(combined)) {
      return { technicalCheck: 'verifiable-parental-consent', severity: 'P0-BLOCK' };
    }
    if (/312\.4|notice/.test(combined)) {
      return { technicalCheck: 'child-direct-privacy-notice', severity: 'P0-BLOCK' };
    }
    if (/312\.8|312\.10|retention|deletion|security|confidentiality/.test(combined)) {
      return { technicalCheck: 'child-data-retention-deletion', severity: 'P0-BLOCK' };
    }
    return { technicalCheck: 'coppa-child-privacy-gate', severity: 'P0-BLOCK' };
  }

  if (lawId === 'ftc-safeguards') {
    if (/314\.4\(j\)|notification event|breach/.test(combined)) {
      return { technicalCheck: 'ftc-breach-notice-30d', severity: 'P1-HOLD' };
    }
    return { technicalCheck: 'customer-info-encryption-mfa', severity: 'P0-BLOCK' };
  }

  if (lawId === 'gdpr') {
    if (/\bart\.?\s*5\b|storage limitation|minimisation|minimization|retention/.test(combined)) {
      return { technicalCheck: 'retention-ttl-minimization', severity: 'P0-BLOCK' };
    }
    if (/\bart\.?\s*(?:6|7)\b|lawful|consent/.test(combined)) {
      return { technicalCheck: 'opt-in-consent-gate', severity: 'P0-BLOCK' };
    }
    if (/\bart\.?\s*(?:13|14)\b|information to be provided|transparency/.test(combined)) {
      return { technicalCheck: 'policy-code-disclosure-parity', severity: 'P0-BLOCK' };
    }
    if (/\bart\.?\s*17\b|erasure|forgotten|delet/.test(combined)) {
      return { technicalCheck: 'dsar-cascade-delete', severity: 'P0-BLOCK' };
    }
    if (/\bart\.?\s*20\b|portability|export/.test(combined)) {
      return { technicalCheck: 'dsar-data-export', severity: 'P1-HOLD' };
    }
    if (/\bart\.?\s*28\b|processor|subprocessor/.test(combined)) {
      return { technicalCheck: 'subprocessor-dpa-disclosure', severity: 'P1-HOLD' };
    }
    if (/\bart\.?\s*(?:44|45|46)\b|transfer|third countr/.test(combined)) {
      return { technicalCheck: 'cross-border-transfer-mechanism', severity: 'P1-HOLD' };
    }
    return { technicalCheck: 'gdpr-data-protection-control', severity: 'P1-HOLD' };
  }

  if (lawId === 'eu-ai-act') {
    if (/\bart\.?\s*5\b|prohibited/.test(combined)) {
      return { technicalCheck: 'prohibited-ai-practices-check', severity: 'P0-BLOCK' };
    }
    if (/\bart\.?\s*50\b|transparency|watermark|synthetic/.test(combined)) {
      return { technicalCheck: 'ai-transparency-disclosure', severity: 'P1-HOLD' };
    }
    if (/\bart\.?\s*53\b|general-purpose|gpai|copyright/.test(combined)) {
      return { technicalCheck: 'gpai-model-license-transparency', severity: 'P1-HOLD' };
    }
    return { technicalCheck: 'eu-ai-act-compliance-control', severity: 'P1-HOLD' };
  }

  if (lawId === 'eprivacy') {
    if (/\bart\.?\s*5|cookie|terminal equipment|storage/.test(combined)) {
      return { technicalCheck: 'cookie-terminal-storage-opt-in', severity: 'P0-BLOCK' };
    }
    if (/\bart\.?\s*13|marketing|unsolicited/.test(combined)) {
      return { technicalCheck: 'marketing-opt-in-gate', severity: 'P1-HOLD' };
    }
    return { technicalCheck: 'eprivacy-consent-control', severity: 'P0-BLOCK' };
  }

  if (lawId === 'ccpa-cpra') {
    if (/1798\.120|opt-out|gpc|sale|shar/.test(combined)) {
      return { technicalCheck: 'gpc-opt-out-sale-share', severity: 'P0-BLOCK' };
    }
    if (/1798\.105|delet/.test(combined)) {
      return { technicalCheck: 'consumer-delete-cascade', severity: 'P0-BLOCK' };
    }
    return { technicalCheck: 'notice-at-collection-ttl', severity: 'P1-HOLD' };
  }

  return { technicalCheck: `${lawId}-compliance-check`, severity: 'P1-HOLD' };
}

function buildCompiledControl(sourceSpec, rawControl, dates, idx) {
  const rawId =
    rawControl.id ||
    `${sourceSpec.shortStatute.toUpperCase().replace(/[^A-Z0-9]+/g, '-')}-${String(idx + 1).padStart(2, '0')}`;
  const id = sanitizeLawField(rawId, 48).toUpperCase().replace(/[^A-Z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') ||
    `${sourceSpec.id.toUpperCase()}-${idx + 1}`;
  const article = sanitizeLawField(rawControl.article || sourceSpec.citation || `Sec. ${idx + 1}`, 64) || sourceSpec.citation;
  const inferred = inferTechnicalCheckAndSeverity(
    sourceSpec.id,
    article,
    `${rawControl.technicalCheck || ''} ${rawControl.summary || ''}`
  );
  const technicalCheck =
    sanitizeSlug(rawControl.technicalCheck || inferred.technicalCheck, inferred.technicalCheck);
  const severity = normalizeSeverity(rawControl.severity || inferred.severity);
  const effectiveDate = normalizeIsoDate(rawControl.effectiveDate, dates.effectiveDate);
  const lastAmended = normalizeIsoDate(rawControl.lastAmended, dates.lastAmended);
  const rawSummary = rawControl.summary || rawControl.title || `${sourceSpec.shortStatute} ${article}`;

  return {
    id,
    statute: sanitizeLawField(sourceSpec.shortStatute, 96),
    jurisdiction: sanitizeLawField(sourceSpec.jurisdiction, 48),
    domain: sourceSpec.domain,
    article,
    effectiveDate,
    lastAmended,
    technicalCheck,
    severity,
    summary: fenceControlSummary(rawSummary, sourceSpec.id),
  };
}

function parseEcfrJson(sourceSpec, parsed) {
  assertJsonDepth(parsed, MAX_JSON_DEPTH);
  const meta = isPlainObject(parsed.meta) ? parsed.meta : parsed;
  const effectiveDate = normalizeIsoDate(
    meta.effectiveDate || meta.effective_date || meta.issue_date || parsed.effectiveDate,
    sourceSpec.effectiveDate
  );
  const lastAmended = normalizeIsoDate(
    meta.lastAmended ||
      meta.last_amended_on ||
      meta.latest_amended_on ||
      meta.up_to_date_as_of ||
      parsed.latest_amended_on ||
      parsed.lastAmended,
    sourceSpec.defaultLastAmended
  );

  const dates = { effectiveDate, lastAmended };
  const controls = [];

  if (Array.isArray(parsed.controls)) {
    for (const item of parsed.controls) {
      if (!isPlainObject(item) || controls.length >= MAX_CONTROLS_PER_LAW) continue;
      controls.push(buildCompiledControl(sourceSpec, item, dates, controls.length));
    }
  }

  const walkChildren = (node) => {
    if (!node || typeof node !== 'object' || controls.length >= MAX_CONTROLS_PER_LAW) return;
    if (Array.isArray(node)) {
      for (const child of node) walkChildren(child);
      return;
    }
    const typeLower = String(node.type || '').toLowerCase();
    if (
      typeLower === 'section' ||
      node.identifier ||
      node.sectno ||
      (node.label && /§|section|part/i.test(String(node.label)))
    ) {
      const ident = node.identifier || node.sectno || node.label || '';
      const heading = node.label_description || node.subject || node.heading || node.title || '';
      const body = node.text || node.summary || heading;
      if (ident && (typeLower === 'section' || node.text || node.summary || node.label_description)) {
        const cleanIdent = String(ident).replace(/^§\s*/, '').trim();
        const art = cleanIdent.includes('CFR') ? cleanIdent : `${sourceSpec.citation.split(' ')[0]} CFR § ${cleanIdent}`;
        const slugId = `${sourceSpec.shortStatute.toUpperCase()}-${cleanIdent.replace(/[^A-Za-z0-9]+/g, '-')}`;
        controls.push(
          buildCompiledControl(
            sourceSpec,
            {
              id: slugId,
              article: art,
              effectiveDate: node.effective_date || node.effectiveDate,
              lastAmended: node.last_amended_on || node.lastAmended,
              summary: body || heading || art,
              technicalCheck: node.technicalCheck,
              severity: node.severity,
            },
            dates,
            controls.length
          )
        );
      }
    }
    if (Array.isArray(node.sections)) walkChildren(node.sections);
    if (Array.isArray(node.children)) walkChildren(node.children);
  };

  if (controls.length === 0) {
    walkChildren(parsed.sections || parsed.children || parsed.titles || parsed);
  }

  return {
    effectiveDate,
    lastAmended,
    controls,
    rawExt: 'json',
  };
}

function parseEcfrXml(sourceSpec, rawText) {
  const amdMatch =
    rawText.match(/<(?:AMDDATE|LATEST_AMENDED_ON|LAST_AMENDED)[^>]*>\s*([^<]{6,40})\s*<\//i) ||
    rawText.match(/\b(?:latest_amended_on|last_amended_on|amended)="(\d{4}-\d{2}-\d{2})"/i) ||
    rawText.match(/<DATE[^>]*>\s*(\d{4}-\d{2}-\d{2})\s*<\/DATE>/i);
  const effMatch =
    rawText.match(/<(?:EFFDATE|EFFECTIVE_DATE)[^>]*>\s*([^<]{6,40})\s*<\//i) ||
    rawText.match(/\b(?:effective_date|effectiveDate)="(\d{4}-\d{2}-\d{2})"/i);

  const effectiveDate = normalizeIsoDate(effMatch && effMatch[1], sourceSpec.effectiveDate);
  const lastAmended = normalizeIsoDate(amdMatch && amdMatch[1], sourceSpec.defaultLastAmended);
  const dates = { effectiveDate, lastAmended };
  const controls = [];

  // Match eCFR <DIV8 N="§ 164.502" ...>...</DIV8> or <SECTION>...</SECTION> blocks linearly.
  const div8Re = /<DIV8\b([^>]*)>([\s\S]*?)<\/DIV8>/gi;
  let m;
  while ((m = div8Re.exec(rawText)) !== null && controls.length < MAX_CONTROLS_PER_LAW) {
    const attrs = m[1] || '';
    const inner = m[2] || '';
    const nAttr = attrs.match(/\bN="([^"]{1,64})"/i);
    const headMatch = inner.match(/<HEAD[^>]*>([\s\S]*?)<\/HEAD>/i);
    const pMatch = inner.match(/<P[^>]*>([\s\S]*?)<\/P>/i);
    const sectNum = stripMarkupToPlainText((nAttr && nAttr[1]) || (headMatch && headMatch[1]) || '');
    const headText = stripMarkupToPlainText((headMatch && headMatch[1]) || '');
    const paraText = stripMarkupToPlainText((pMatch && pMatch[1]) || '');
    const summaryText = [headText, paraText].filter(Boolean).join(' — ');
    if (!sectNum && !summaryText) continue;

    const cleanNum = sectNum.replace(/^§\s*/, '').split(/\s+/)[0] || String(controls.length + 1);
    const article = sectNum.includes('CFR')
      ? sectNum
      : `${sourceSpec.citation.split(' ')[0]} CFR § ${cleanNum}`;
    controls.push(
      buildCompiledControl(
        sourceSpec,
        {
          id: `${sourceSpec.shortStatute.toUpperCase()}-${cleanNum.replace(/[^A-Za-z0-9]+/g, '-')}`,
          article,
          summary: summaryText || article,
        },
        dates,
        controls.length
      )
    );
  }

  if (controls.length === 0) {
    const secRe = /<SECTION\b[^>]*>([\s\S]*?)<\/SECTION>/gi;
    while ((m = secRe.exec(rawText)) !== null && controls.length < MAX_CONTROLS_PER_LAW) {
      const inner = m[1] || '';
      const sectNoMatch = inner.match(/<SECTNO[^>]*>([\s\S]*?)<\/SECTNO>/i);
      const subjMatch = inner.match(/<SUBJECT[^>]*>([\s\S]*?)<\/SUBJECT>/i);
      const pMatch = inner.match(/<P[^>]*>([\s\S]*?)<\/P>/i);
      const sectNo = stripMarkupToPlainText((sectNoMatch && sectNoMatch[1]) || '');
      const subj = stripMarkupToPlainText((subjMatch && subjMatch[1]) || '');
      const para = stripMarkupToPlainText((pMatch && pMatch[1]) || '');
      const summaryText = [subj, para].filter(Boolean).join(' — ');
      if (!sectNo && !summaryText) continue;
      const cleanNum = sectNo.replace(/^§\s*/, '').split(/\s+/)[0] || String(controls.length + 1);
      controls.push(
        buildCompiledControl(
          sourceSpec,
          {
            id: `${sourceSpec.shortStatute.toUpperCase()}-${cleanNum.replace(/[^A-Za-z0-9]+/g, '-')}`,
            article: sectNo ? `${sourceSpec.citation.split(' ')[0]} CFR ${sectNo}` : `${sourceSpec.citation}`,
            summary: summaryText || sectNo,
          },
          dates,
          controls.length
        )
      );
    }
  }

  return {
    effectiveDate,
    lastAmended,
    controls,
    rawExt: 'xml',
  };
}

function parseEurLexPayload(sourceSpec, rawText) {
  const trimmed = rawText.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const parsed = JSON.parse(trimmed);
    return parseSnapshotJson(sourceSpec, parsed);
  }

  const isXml = /^<\?xml\b|<ACT\b|<ARTICLE\b|<TI\.ART\b/i.test(trimmed);
  const effMatch =
    rawText.match(/\b(?:effectiveDate|effective_date|date_of_effect)="(\d{4}-\d{2}-\d{2})"/i) ||
    rawText.match(/<DATE[^>]*TYPE="EFFECTIVE"[^>]*>\s*(\d{4}-\d{2}-\d{2})\s*<\/DATE>/i) ||
    rawText.match(/<meta[^>]*name="(?:DC\.date\.valid|effectiveDate)"[^>]*content="(\d{4}-\d{2}-\d{2})"/i);
  const amdMatch =
    rawText.match(/\b(?:lastAmended|last_amended|amended)="(\d{4}-\d{2}-\d{2})"/i) ||
    rawText.match(/<DATE[^>]*TYPE="(?:AMENDED|DOCUMENT|MODIFIED)"[^>]*>\s*(\d{4}-\d{2}-\d{2})\s*<\/DATE>/i) ||
    rawText.match(/<meta[^>]*name="(?:DC\.date\.modified|DC\.date|lastAmended)"[^>]*content="(\d{4}-\d{2}-\d{2})"/i) ||
    rawText.match(/<DATE[^>]*ISO="(\d{4}-\d{2}-\d{2})"/i);

  const effectiveDate = normalizeIsoDate(effMatch && effMatch[1], sourceSpec.effectiveDate);
  const lastAmended = normalizeIsoDate(amdMatch && amdMatch[1], sourceSpec.defaultLastAmended);
  const dates = { effectiveDate, lastAmended };
  const controls = [];

  // 1. Formex / EUR-Lex XML <ARTICLE ...>...</ARTICLE>
  const artXmlRe = /<ARTICLE\b([^>]*)>([\s\S]*?)<\/ARTICLE>/gi;
  let m;
  while ((m = artXmlRe.exec(rawText)) !== null && controls.length < MAX_CONTROLS_PER_LAW) {
    const attrs = m[1] || '';
    const inner = m[2] || '';
    const idAttr = attrs.match(/\bIDENTIFIER="([^"]{1,32})"/i);
    const tiMatch = inner.match(/<TI\.ART[^>]*>([\s\S]*?)<\/TI\.ART>/i);
    const stiMatch = inner.match(/<STI\.ART[^>]*>([\s\S]*?)<\/STI\.ART>/i);
    const alineaMatch = inner.match(/<(?:ALINEA|P)[^>]*>([\s\S]*?)<\/(?:ALINEA|P)>/i);

    const artTitle = stripMarkupToPlainText((tiMatch && tiMatch[1]) || '');
    const artSub = stripMarkupToPlainText((stiMatch && stiMatch[1]) || '');
    const alinea = stripMarkupToPlainText((alineaMatch && alineaMatch[1]) || '');
    const artNumRaw = (idAttr && idAttr[1].replace(/^0+/, '')) ||
      (artTitle.match(/\b(\d+[a-z]?)\b/i) && artTitle.match(/\b(\d+[a-z]?)\b/i)[1]) ||
      String(controls.length + 1);
    const article = artTitle ? artTitle.replace(/^Article\s+/i, 'Art. ') : `Art. ${artNumRaw}`;
    const summaryText = [artSub, alinea].filter(Boolean).join(' — ') || article;

    controls.push(
      buildCompiledControl(
        sourceSpec,
        {
          id: `${sourceSpec.shortStatute.toUpperCase().replace(/[^A-Z0-9]+/g, '-')}-ART-${artNumRaw}`,
          article,
          summary: summaryText,
        },
        dates,
        controls.length
      )
    );
  }

  // 2. EUR-Lex HTML (<div id="art_6"> or <p class="oj-ti-art">Article 6</p>)
  if (controls.length === 0) {
    const htmlArtRe =
      /<(?:p|div|h[1-6])\b[^>]*(?:class="[^"]*(?:oj-ti-art|ti-art)[^"]*"|id="art_(\d+[a-z]?)")[^>]*>([\s\S]*?)<\/(?:p|div|h[1-6])>/gi;
    while ((m = htmlArtRe.exec(rawText)) !== null && controls.length < MAX_CONTROLS_PER_LAW) {
      const idNum = m[1] || '';
      const heading = stripMarkupToPlainText(m[2] || '');
      const numMatch = idNum || (heading.match(/\bArticle\s+(\d+[a-z]?)\b/i) && heading.match(/\bArticle\s+(\d+[a-z]?)\b/i)[1]);
      if (!numMatch) continue;

      const tailWindow = rawText.slice(m.index + m[0].length, m.index + m[0].length + 1200);
      const nextSubMatch = tailWindow.match(/<(?:p|div)\b[^>]*class="[^"]*(?:oj-sti-art|sti-art)[^"]*"[^>]*>([\s\S]*?)<\/(?:p|div)>/i);
      const afterSub = nextSubMatch ? tailWindow.slice(nextSubMatch.index + nextSubMatch[0].length) : tailWindow;
      const nextPMatch = afterSub.match(/<p\b[^>]*>([\s\S]*?)<\/p>/i);
      const subText = stripMarkupToPlainText((nextSubMatch && nextSubMatch[1]) || '');
      const bodyText = stripMarkupToPlainText((nextPMatch && nextPMatch[1]) || '');
      const summaryText = [subText, bodyText].filter(Boolean).join(' — ') || heading;

      controls.push(
        buildCompiledControl(
          sourceSpec,
          {
            id: `${sourceSpec.shortStatute.toUpperCase().replace(/[^A-Z0-9]+/g, '-')}-ART-${numMatch}`,
            article: `Art. ${numMatch}`,
            summary: summaryText,
          },
          dates,
          controls.length
        )
      );
    }
  }

  return {
    effectiveDate,
    lastAmended,
    controls,
    rawExt: isXml ? 'xml' : 'html',
  };
}

function parseSnapshotJson(sourceSpec, parsed) {
  assertJsonDepth(parsed, MAX_JSON_DEPTH);
  if (!isPlainObject(parsed)) {
    throw makeSafeError('LAWS_PARSE_ERROR', `Expected JSON object for ${sourceSpec.id} snapshot`);
  }
  const effectiveDate = normalizeIsoDate(
    parsed.effectiveDate || parsed.effective_date,
    sourceSpec.effectiveDate
  );
  const lastAmended = normalizeIsoDate(
    parsed.lastAmended || parsed.last_amended || parsed.updatedAt,
    sourceSpec.defaultLastAmended
  );
  const dates = { effectiveDate, lastAmended };
  const controls = [];

  const list = Array.isArray(parsed.controls)
    ? parsed.controls
    : (Array.isArray(parsed.sections) ? parsed.sections : []);
  for (const item of list) {
    if (!isPlainObject(item) || controls.length >= MAX_CONTROLS_PER_LAW) continue;
    controls.push(buildCompiledControl(sourceSpec, item, dates, controls.length));
  }

  return {
    effectiveDate,
    lastAmended,
    controls,
    rawExt: 'json',
  };
}

function parseSnapshotPayload(sourceSpec, rawText) {
  const trimmed = rawText.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const parsed = JSON.parse(trimmed);
    return parseSnapshotJson(sourceSpec, parsed);
  }

  const effMatch = rawText.match(/(?:effectiveDate|effective\s+date)\s*[:=]\s*["']?(\d{4}-\d{2}-\d{2})/i);
  const amdMatch = rawText.match(/(?:lastAmended|last\s+amended|updated)\s*[:=]\s*["']?(\d{4}-\d{2}-\d{2})/i);
  const effectiveDate = normalizeIsoDate(effMatch && effMatch[1], sourceSpec.effectiveDate);
  const lastAmended = normalizeIsoDate(amdMatch && amdMatch[1], sourceSpec.defaultLastAmended);
  const dates = { effectiveDate, lastAmended };
  const controls = [];

  // Extract Markdown/HTML section headings referencing sections/guidelines (§, Art., Guideline)
  const headingRe = /^(?:#{1,4}\s+|##\s*)([^\r\n]{3,140})$/gm;
  let m;
  while ((m = headingRe.exec(rawText)) !== null && controls.length < MAX_CONTROLS_PER_LAW) {
    const heading = m[1].trim();
    const nextChunk = rawText.slice(m.index + m[0].length, m.index + m[0].length + 400).split(/\r?\n\r?\n/)[0] || '';
    const secToken = heading.match(/(?:§\s*[0-9.A-Za-z-]+|Guideline\s+[0-9.()a-z]+|Art\.\s*\d+[a-z]?)/i);
    if (!secToken) continue;
    controls.push(
      buildCompiledControl(
        sourceSpec,
        {
          article: secToken[0],
          summary: `${heading} — ${nextChunk.trim()}`.trim(),
        },
        dates,
        controls.length
      )
    );
  }

  return {
    effectiveDate,
    lastAmended,
    controls,
    rawExt: /<html\b|<body\b|<div\b/i.test(trimmed) ? 'html' : 'txt',
  };
}

function compileControlsFromPayload(sourceSpec, rawText) {
  if (typeof rawText !== 'string' || !rawText.trim()) {
    throw makeSafeError('LAWS_PARSE_ERROR', `Empty statutory payload received for ${sourceSpec.id}`);
  }

  let parsedResult;
  try {
    if (sourceSpec.parser === 'ecfr') {
      const trimmed = rawText.trim();
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        parsedResult = parseEcfrJson(sourceSpec, JSON.parse(trimmed));
      } else {
        parsedResult = parseEcfrXml(sourceSpec, rawText);
      }
    } else if (sourceSpec.parser === 'eur-lex') {
      parsedResult = parseEurLexPayload(sourceSpec, rawText);
    } else {
      parsedResult = parseSnapshotPayload(sourceSpec, rawText);
    }
  } catch (err) {
    if (err && typeof err.code === 'string' && err.code.startsWith('LAWS_')) throw err;
    throw makeSafeError(
      'LAWS_PARSE_ERROR',
      `Failed to parse ${sourceSpec.id} payload: ${scrubString((err && err.message) || String(err), 120)}`
    );
  }

  const dates = {
    effectiveDate: parsedResult.effectiveDate || sourceSpec.effectiveDate,
    lastAmended: parsedResult.lastAmended || sourceSpec.defaultLastAmended,
  };

  // Fallback to authoritative baseline control descriptors (enriched with parsed dates)
  // when a valid remote/mirror metadata document omits per-section markup.
  const controls =
    parsedResult.controls && parsedResult.controls.length > 0
      ? parsedResult.controls
      : (sourceSpec.baselineControls || []).map((c, idx) =>
          buildCompiledControl(sourceSpec, c, dates, idx)
        );

  return {
    effectiveDate: dates.effectiveDate,
    lastAmended: dates.lastAmended,
    controls,
    rawExt: parsedResult.rawExt || 'txt',
  };
}

// ---------------------------------------------------------------------------
// Local Storage Resolution & Fail-Closed SHA-256 Verification
// ---------------------------------------------------------------------------

function resolvePrivacyLawsRoot(env = process.env, homeDir = null) {
  const configDir = resolveCrewConfigDir(env, homeDir);
  assertNoSymlinkAncestors(configDir, 'CREW_CONFIG_DIR');
  const cfgStat = assertRealOrMissingNoSymlink(configDir, 'CREW_CONFIG_DIR');
  if (cfgStat && !cfgStat.isDirectory()) {
    throw makeSafeError('DATASET_INVALID_ROOT', 'CREW_CONFIG_DIR exists but is not a directory');
  }

  const datasetsRoot = path.join(configDir, 'datasets');
  assertNoSymlinkAncestors(datasetsRoot, 'datasets root');
  const dsRootStat = assertRealOrMissingNoSymlink(datasetsRoot, 'datasets root');
  if (dsRootStat && !dsRootStat.isDirectory()) {
    throw makeSafeError('DATASET_INVALID_ROOT', 'Datasets root exists but is not a directory');
  }

  const lawsRoot = path.join(datasetsRoot, DATASET_ID);
  assertNoSymlinkAncestors(lawsRoot, `${DATASET_ID} directory`);
  const lawsStat = assertRealOrMissingNoSymlink(lawsRoot, `${DATASET_ID} directory`);
  if (lawsStat && !lawsStat.isDirectory()) {
    throw makeSafeError('DATASET_INVALID_DIR', `Dataset path for ${DATASET_ID} is not a directory`);
  }

  return {
    configDir,
    datasetsRoot,
    lawsRoot,
    exists: Boolean(lawsStat),
  };
}

function validateLawId(rawId) {
  if (typeof rawId !== 'string') {
    throw makeSafeError('LAWS_INVALID_ID', 'Law ID must be a non-empty string');
  }
  const trimmed = rawId.trim().toLowerCase();
  if (
    !trimmed ||
    CONTROL_CHAR_RE.test(trimmed) ||
    trimmed.includes('..') ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    !SAFE_LAW_ID_RE.test(trimmed)
  ) {
    throw makeSafeError('DATASET_PATH_TRAVERSAL', `Invalid law ID rejected: ${scrubString(trimmed, 48)}`);
  }
  if (!hasOwn(OFFICIAL_LAW_SOURCES, trimmed)) {
    throw makeSafeError(
      'LAWS_UNKNOWN_ID',
      `Unknown privacy-law source "${scrubString(trimmed, 48)}". Supported: ${OFFICIAL_LAW_IDS.join(', ')}`
    );
  }
  return trimmed;
}

function verifyFileSha256OnDisk(rootDir, relPosix, expectedSha256, label) {
  if (!SHA256_HEX_RE.test(String(expectedSha256 || '').trim())) {
    throw makeSafeError('DATASET_INVALID_CHECKSUM', `Missing or malformed SHA-256 checksum for ${label}`);
  }
  const contained = assertContainedPath(rootDir, relPosix, label);
  const st = assertRealOrMissingNoSymlink(contained.absPath, label);
  if (!st) {
    throw makeSafeError('DATASET_FILE_MISSING', `Declared privacy-laws file does not exist: ${contained.relPath}`);
  }
  if (!st.isFile()) {
    throw makeSafeError('NOT_REGULAR_FILE', `Refusing non-regular file at ${label}`);
  }
  const buf = readRegularFileSafe(contained.absPath, {
    maxBytes: MAX_DATASET_FILE_BYTES,
    encoding: null,
    label,
  });
  const actualSha256 = sha256Hex(buf);
  if (!timingSafeHexEqual(actualSha256, expectedSha256)) {
    throw makeSafeError(
      'DATASET_SHA256_MISMATCH',
      `SHA-256 mismatch for ${label}: bundle verification failed closed`
    );
  }
  return {
    relPath: contained.relPath,
    absPath: contained.absPath,
    bytes: buf.length,
    sha256: actualSha256,
    buffer: buf,
  };
}

function loadVerifiedPrivacyLawsStore(options = {}) {
  const env = options.env || process.env;
  const homeDir = options.homeDir || null;
  const { lawsRoot, exists } = resolvePrivacyLawsRoot(env, homeDir);

  if (!exists) {
    return {
      status: 'unsynced',
      lawsRoot,
      version: null,
      updatedAt: null,
      laws: {},
    };
  }

  const rootPointerPath = path.join(lawsRoot, 'current.json');
  const rootPointerStat = assertRealOrMissingNoSymlink(rootPointerPath, `${DATASET_ID}/current.json`);
  if (!rootPointerStat) {
    return {
      status: 'unsynced',
      lawsRoot,
      version: null,
      updatedAt: null,
      laws: {},
    };
  }

  const rootPointer = readJsonObjectSafe(rootPointerPath, {
    maxBytes: MAX_POINTER_BYTES,
    label: `${DATASET_ID}/current.json`,
  });
  assertJsonDepth(rootPointer, MAX_JSON_DEPTH);

  if (rootPointer.dataset !== undefined && String(rootPointer.dataset).trim() !== DATASET_ID) {
    throw makeSafeError(
      'DATASET_INVALID_MANIFEST',
      `privacy-laws current.json declares mismatched dataset "${scrubString(rootPointer.dataset, 48)}"`
    );
  }

  const rootVersion = validateVersionString(rootPointer.version);
  const declaredFiles = Array.isArray(rootPointer.files) ? rootPointer.files : [];
  if (declaredFiles.length === 0) {
    throw makeSafeError('DATASET_INVALID_MANIFEST', 'privacy-laws current.json must declare verified files');
  }

  // Verify EVERY declared file in root current.json before returning any data.
  const verifiedByRel = new Map();
  for (const entry of declaredFiles) {
    if (!isPlainObject(entry)) {
      throw makeSafeError('DATASET_INVALID_MANIFEST', 'privacy-laws current.json files entries must be objects');
    }
    const relPath = assertSafeRelativePath(entry.path || entry.relPath || entry.file, 'privacy-laws file entry');
    const verified = verifyFileSha256OnDisk(
      lawsRoot,
      relPath,
      entry.sha256,
      `${DATASET_ID}/${relPath}`
    );
    verifiedByRel.set(verified.relPath, {
      ...verified,
      role: typeof entry.role === 'string' ? scrubString(entry.role, 32).toLowerCase() : '',
    });
  }

  // Also verify per-law `<id>/current.json` pointers if present and load compiled controls.
  const lawsMap = {};
  const declaredLaws = isPlainObject(rootPointer.laws) ? rootPointer.laws : {};

  for (const [lawKey, meta] of Object.entries(declaredLaws)) {
    const safeLawId = validateLawId(lawKey);
    if (!isPlainObject(meta)) {
      throw makeSafeError('DATASET_INVALID_MANIFEST', `Invalid law metadata entry for ${safeLawId}`);
    }
    const lawDir = path.join(lawsRoot, safeLawId);
    assertRealOrMissingNoSymlink(lawDir, `${DATASET_ID}/${safeLawId}`);
    const lawPointerPath = path.join(lawDir, 'current.json');
    const lawPointerStat = assertRealOrMissingNoSymlink(lawPointerPath, `${DATASET_ID}/${safeLawId}/current.json`);
    if (lawPointerStat) {
      const lawPointer = readJsonObjectSafe(lawPointerPath, {
        maxBytes: MAX_POINTER_BYTES,
        label: `${DATASET_ID}/${safeLawId}/current.json`,
      });
      assertJsonDepth(lawPointer, MAX_JSON_DEPTH);
      validateVersionString(lawPointer.version);
      if (Array.isArray(lawPointer.files)) {
        for (const lf of lawPointer.files) {
          if (!isPlainObject(lf)) {
            throw makeSafeError('DATASET_INVALID_MANIFEST', `Invalid file entry in ${safeLawId}/current.json`);
          }
          const subRel = assertSafeRelativePath(lf.path || lf.relPath || lf.file, `${safeLawId}/current.json file`);
          const combinedRel = subRel.startsWith(`${safeLawId}/`) ? subRel : `${safeLawId}/${subRel}`;
          verifyFileSha256OnDisk(lawsRoot, combinedRel, lf.sha256, `${DATASET_ID}/${combinedRel}`);
        }
      }
    }

    const controlsRel = assertSafeRelativePath(meta.controlsPath, `${safeLawId} controlsPath`);
    if (!controlsRel.startsWith(`${safeLawId}/`)) {
      throw makeSafeError('DATASET_PATH_TRAVERSAL', `controlsPath "${controlsRel}" escapes law namespace ${safeLawId}`);
    }
    const controlsVerified =
      verifiedByRel.get(controlsRel) ||
      verifyFileSha256OnDisk(lawsRoot, controlsRel, meta.controlsSha256, `${DATASET_ID}/${controlsRel}`);

    if (!timingSafeHexEqual(controlsVerified.sha256, meta.controlsSha256)) {
      throw makeSafeError('DATASET_SHA256_MISMATCH', `SHA-256 mismatch between root manifest and controls for ${safeLawId}`);
    }

    let rawRel = null;
    let rawSha256 = null;
    if (meta.rawPath) {
      rawRel = assertSafeRelativePath(meta.rawPath, `${safeLawId} rawPath`);
      if (!rawRel.startsWith(`${safeLawId}/`)) {
        throw makeSafeError('DATASET_PATH_TRAVERSAL', `rawPath "${rawRel}" escapes law namespace ${safeLawId}`);
      }
      const rawVerified =
        verifiedByRel.get(rawRel) ||
        verifyFileSha256OnDisk(lawsRoot, rawRel, meta.rawSha256, `${DATASET_ID}/${rawRel}`);
      if (!timingSafeHexEqual(rawVerified.sha256, meta.rawSha256)) {
        throw makeSafeError('DATASET_SHA256_MISMATCH', `SHA-256 mismatch between root manifest and raw artifact for ${safeLawId}`);
      }
      rawSha256 = rawVerified.sha256;
    }

    const versionChecksums = {};
    if (isPlainObject(meta.versionChecksums)) {
      for (const [verKey, verSha] of Object.entries(meta.versionChecksums)) {
        const cleanVer = validateVersionString(verKey);
        if (cleanVer && SHA256_HEX_RE.test(String(verSha || '').trim())) {
          versionChecksums[cleanVer] = String(verSha).trim().toLowerCase();
        }
      }
    }

    let controlsDoc = null;
    if (options.includeControls !== false) {
      try {
        controlsDoc = JSON.parse(controlsVerified.buffer.toString('utf8'));
        assertJsonDepth(controlsDoc, MAX_JSON_DEPTH);
      } catch (err) {
        throw makeSafeError(
          'DATASET_PARSE_ERROR',
          `Invalid controls.json for ${safeLawId}: ${scrubString(err.message, 120)}`
        );
      }
      if (!isPlainObject(controlsDoc) || !Array.isArray(controlsDoc.controls)) {
        throw makeSafeError('DATASET_PARSE_ERROR', `Malformed controls.json for ${safeLawId}`);
      }
    }

    const lawVersion = validateVersionString(meta.version) || rootVersion || 'unversioned';
    versionChecksums[lawVersion] = controlsVerified.sha256;
    lawsMap[safeLawId] = {
      id: safeLawId,
      statute: scrubString(meta.statute || OFFICIAL_LAW_SOURCES[safeLawId].statute, 120),
      jurisdiction: scrubString(meta.jurisdiction || OFFICIAL_LAW_SOURCES[safeLawId].jurisdiction, 48),
      domain: scrubString(meta.domain || OFFICIAL_LAW_SOURCES[safeLawId].domain, 48),
      version: lawVersion,
      previousVersion: meta.previousVersion ? validateVersionString(meta.previousVersion) : null,
      versionChecksums,
      syncedAt: typeof meta.syncedAt === 'string' ? scrubString(meta.syncedAt, 48) : null,
      effectiveDate: normalizeIsoDate(meta.effectiveDate, OFFICIAL_LAW_SOURCES[safeLawId].effectiveDate),
      lastAmended: normalizeIsoDate(meta.lastAmended, OFFICIAL_LAW_SOURCES[safeLawId].defaultLastAmended),
      controlsPath: controlsRel,
      controlsSha256: controlsVerified.sha256,
      rawPath: rawRel,
      rawSha256,
      controlCount: controlsDoc
        ? controlsDoc.controls.length
        : (Number.isFinite(Number(meta.controlCount)) ? Number(meta.controlCount) : 0),
      controls: controlsDoc ? controlsDoc.controls : null,
    };
  }

  // Fallback for root current.json bundles written without `.laws` map (e.g. generic dataset bundle with controls.json files)
  if (Object.keys(lawsMap).length === 0) {
    for (const vf of verifiedByRel.values()) {
      if (vf.role !== 'controls' && !vf.relPath.endsWith('controls.json')) continue;
      let controlsDoc;
      try {
        controlsDoc = JSON.parse(vf.buffer.toString('utf8'));
        assertJsonDepth(controlsDoc, MAX_JSON_DEPTH);
      } catch (err) {
        throw makeSafeError('DATASET_PARSE_ERROR', `Invalid controls.json at ${vf.relPath}: ${scrubString(err.message, 120)}`);
      }
      if (!isPlainObject(controlsDoc) || !Array.isArray(controlsDoc.controls)) continue;
      const inferredId = validateLawId(controlsDoc.id || vf.relPath.split('/')[0]);
      lawsMap[inferredId] = {
        id: inferredId,
        statute: scrubString(controlsDoc.statute || OFFICIAL_LAW_SOURCES[inferredId].statute, 120),
        jurisdiction: scrubString(controlsDoc.jurisdiction || OFFICIAL_LAW_SOURCES[inferredId].jurisdiction, 48),
        domain: scrubString(controlsDoc.domain || OFFICIAL_LAW_SOURCES[inferredId].domain, 48),
        version: validateVersionString(controlsDoc.version) || rootVersion || 'unversioned',
        previousVersion: null,
        syncedAt: typeof controlsDoc.syncedAt === 'string'
          ? scrubString(controlsDoc.syncedAt, 48)
          : (typeof rootPointer.syncedAt === 'string' ? scrubString(rootPointer.syncedAt, 48) : null),
        effectiveDate: normalizeIsoDate(controlsDoc.effectiveDate, OFFICIAL_LAW_SOURCES[inferredId].effectiveDate),
        lastAmended: normalizeIsoDate(controlsDoc.lastAmended, OFFICIAL_LAW_SOURCES[inferredId].defaultLastAmended),
        controlsPath: vf.relPath,
        controlsSha256: vf.sha256,
        rawPath: null,
        rawSha256: null,
        controlCount: controlsDoc.controls.length,
        controls: controlsDoc.controls,
      };
    }
  }

  return {
    status: 'verified',
    lawsRoot,
    version: rootVersion || 'unversioned',
    updatedAt: typeof (rootPointer.syncedAt || rootPointer.updatedAt) === 'string'
      ? scrubString(rootPointer.syncedAt || rootPointer.updatedAt, 48)
      : null,
    laws: lawsMap,
  };
}

function computeStalenessInfo(lawsMap, maxAgeDays, nowMs) {
  const entries = Object.values(lawsMap || {});
  let lastSyncedMs = -Infinity;
  let lastSyncedAt = null;
  let oldestSyncedMs = Infinity;
  let oldestSyncedAt = null;
  let staleCount = 0;
  const perLaw = {};

  for (const law of entries) {
    const parsedMs = law.syncedAt ? Date.parse(law.syncedAt) : NaN;
    let ageDays = null;
    let stale = true;
    if (Number.isFinite(parsedMs)) {
      ageDays = Math.max(0, Math.floor((nowMs - parsedMs) / 86400000));
      stale = ageDays > maxAgeDays;
      if (parsedMs > lastSyncedMs) {
        lastSyncedMs = parsedMs;
        lastSyncedAt = law.syncedAt;
      }
      if (parsedMs < oldestSyncedMs) {
        oldestSyncedMs = parsedMs;
        oldestSyncedAt = law.syncedAt;
      }
    }
    if (stale) staleCount += 1;
    perLaw[law.id] = { ageDays, stale };
  }

  return {
    syncedCount: entries.length,
    staleCount,
    stale: staleCount > 0,
    lastSyncedAt,
    oldestSyncedAt,
    maxAgeDays,
    perLaw,
  };
}

// ---------------------------------------------------------------------------
// Local Mirror Loader (`--source-dir <local-mirror>`)
// ---------------------------------------------------------------------------

function readLocalMirrorForLaw(sourceDir, sourceSpec, maxBytes = MAX_RAW_DOWNLOAD_BYTES) {
  const absSourceDir = path.resolve(sourceDir);
  assertNoSymlinkAncestors(absSourceDir, 'source-dir');
  const dirStat = assertRealOrMissingNoSymlink(absSourceDir, 'source-dir');
  if (!dirStat) {
    throw makeSafeError('LAWS_SOURCE_DIR_MISSING', 'Local mirror --source-dir does not exist');
  }
  if (!dirStat.isDirectory()) {
    throw makeSafeError('NOT_A_DIRECTORY', 'Local mirror --source-dir must be a directory');
  }

  const candidates = [
    `${sourceSpec.id}.json`,
    `${sourceSpec.id}.xml`,
    `${sourceSpec.id}.html`,
    `${sourceSpec.id}.md`,
    `${sourceSpec.id}.txt`,
    `${sourceSpec.id}/controls.json`,
    `${sourceSpec.id}/raw.json`,
    `${sourceSpec.id}/raw.xml`,
    `${sourceSpec.id}/raw.html`,
    `${sourceSpec.id}/raw.md`,
    `${sourceSpec.id}/raw.txt`,
  ];

  for (const rel of candidates) {
    const contained = assertContainedPath(absSourceDir, rel, `source-dir/${rel}`);
    const st = assertRealOrMissingNoSymlink(contained.absPath, `source-dir/${rel}`);
    if (!st) continue;
    if (!st.isFile()) {
      throw makeSafeError('NOT_REGULAR_FILE', `Refusing non-regular mirror file: ${rel}`);
    }
    const text = readRegularFileSafe(contained.absPath, {
      maxBytes: normalizeMaxResponseBytes(maxBytes),
      encoding: 'utf8',
      label: `source-dir/${rel}`,
    });
    return { bodyText: text, mirrorRel: rel };
  }

  return null;
}

// ---------------------------------------------------------------------------
// Public Subcommands: `sync`, `status`, `query`, `diff`
// ---------------------------------------------------------------------------

async function syncPrivacyLaws(options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const env = opts.env || process.env;
  const homeDir = opts.homeDir || null;
  const sourceDir = typeof opts.sourceDir === 'string' && opts.sourceDir.trim() ? opts.sourceDir.trim() : null;
  const maxAgeDays = normalizeMaxAgeDays(opts.maxAgeDays);
  const nowMs = resolveNowMs(opts.now);
  const nowIso = new Date(nowMs).toISOString();
  const version = validateVersionString(opts.version) || nowIso.slice(0, 10);

  // 1. Fail-closed Compartment Wall / Enclave check BEFORE constructing any network request.
  const enclaveState = resolveEnclaveState({
    enclave: opts.enclave,
    env,
    root: opts.root,
    ledger: opts.ledger,
    compartment: opts.compartment,
  });

  if (enclaveState.enclave && !sourceDir) {
    const blocked = {
      ok: false,
      framing: REQUIRED_FRAMING,
      command: 'sync',
      dataset: DATASET_ID,
      blocked: true,
      errorCode: 'LAWS_SYNC_ENCLAVE_BLOCKED',
      error:
        'Remote privacy-law sync is hard-blocked in enclave or regulated compartment mode; pass --source-dir <local-mirror> for offline sync.',
      enclave: enclaveState,
      syncedCount: 0,
      lastSyncedAt: null,
      stale: false,
      maxAgeDays,
      synced: [],
      errors: [],
    };
    return enforceOutputBudget(blocked, opts.maxBytes || MAX_OUTPUT_BYTES).payload;
  }

  // 2. Determine target laws to sync.
  let requestedIds;
  if (Array.isArray(opts.laws) && opts.laws.length > 0) {
    requestedIds = [...new Set(opts.laws.map((id) => validateLawId(id)))];
  } else if (typeof opts.law === 'string' && opts.law.trim()) {
    requestedIds = [validateLawId(opts.law)];
  } else {
    requestedIds = [...OFFICIAL_LAW_IDS];
  }

  // 3. Validate destination root and optional local mirror directory once up front.
  const { lawsRoot } = resolvePrivacyLawsRoot(env, homeDir);
  if (sourceDir) {
    const absSourceDir = path.resolve(sourceDir);
    assertNoSymlinkAncestors(absSourceDir, 'source-dir');
    const dirStat = assertRealOrMissingNoSymlink(absSourceDir, 'source-dir');
    if (!dirStat) {
      throw makeSafeError('LAWS_SOURCE_DIR_MISSING', 'Local mirror --source-dir does not exist');
    }
    if (!dirStat.isDirectory()) {
      throw makeSafeError('NOT_A_DIRECTORY', 'Local mirror --source-dir must be a directory');
    }
  }

  // Load any existing verified laws so partial syncs preserve previously verified bundles.
  let existingLaws = {};
  const existingStore = loadVerifiedPrivacyLawsStore({ env, homeDir, includeControls: false });
  if (existingStore.status === 'verified') {
    existingLaws = { ...existingStore.laws };
  }

  const urlOverrides = isPlainObject(opts.urlOverrides) ? opts.urlOverrides : {};
  const syncedSummary = [];
  const errors = [];
  const nextLawsMeta = { ...existingLaws };

  for (const lawId of requestedIds) {
    const spec = OFFICIAL_LAW_SOURCES[lawId];
    try {
      let rawBody;
      let originKind;

      if (sourceDir) {
        const mirrored = readLocalMirrorForLaw(sourceDir, spec, opts.maxResponseBytes);
        if (!mirrored) {
          if (opts.laws || opts.law) {
            throw makeSafeError('LAWS_MIRROR_NOT_FOUND', `No mirror file found for "${lawId}" in --source-dir`);
          }
          continue;
        }
        rawBody = mirrored.bodyText;
        originKind = 'local-mirror';
      } else {
        const targetUrl = hasOwn(urlOverrides, lawId) ? String(urlOverrides[lawId]) : spec.url;
        const fetched = await fetchAllowlistedLawFeed(targetUrl, {
          expectedHost: spec.host,
          fetchFn: opts.fetchFn,
          timeoutMs: opts.timeoutMs,
          maxResponseBytes: opts.maxResponseBytes,
        });
        rawBody = fetched.bodyText;
        originKind = spec.host;
      }

      const compiled = compileControlsFromPayload(spec, rawBody);
      const sanitizedRaw = sanitizeRawArtifactForStorage(rawBody);
      const rawBuf = Buffer.from(sanitizedRaw, 'utf8');
      const rawSha256 = sha256Hex(rawBuf);

      const controlsDoc = {
        schemaVersion: 1,
        framing: REQUIRED_FRAMING,
        id: spec.id,
        statute: spec.statute,
        jurisdiction: spec.jurisdiction,
        domain: spec.domain,
        version,
        sourceKind: sourceDir ? 'local-mirror' : spec.parser,
        sourceOrigin: originKind,
        effectiveDate: compiled.effectiveDate,
        lastAmended: compiled.lastAmended,
        syncedAt: nowIso,
        rawSha256,
        controls: compiled.controls,
      };
      const controlsJson = JSON.stringify(controlsDoc, null, 2) + '\n';
      const controlsBuf = Buffer.from(controlsJson, 'utf8');
      const controlsSha256 = sha256Hex(controlsBuf);

      const rawFileName = `raw.${compiled.rawExt}`;
      const rawRelInLaw = `${version}/${rawFileName}`;
      const controlsRelInLaw = `${version}/controls.json`;
      const rawRelFromRoot = `${spec.id}/${rawRelInLaw}`;
      const controlsRelFromRoot = `${spec.id}/${controlsRelInLaw}`;

      const lawDir = path.join(lawsRoot, spec.id);
      const versionDir = path.join(lawDir, version);
      assertNoSymlinkAncestors(versionDir, `${DATASET_ID}/${spec.id}/${version}`);

      const rawAbs = path.join(versionDir, rawFileName);
      const controlsAbs = path.join(versionDir, 'controls.json');

      atomicWriteFileSafe(rawAbs, rawBuf, { mode: 0o600, dirMode: 0o700, label: rawRelFromRoot });
      atomicWriteFileSafe(controlsAbs, controlsBuf, { mode: 0o600, dirMode: 0o700, label: controlsRelFromRoot });

      // Re-read & verify SHA-256 on disk BEFORE updating any `current.json` pointer!
      verifyFileSha256OnDisk(lawsRoot, rawRelFromRoot, rawSha256, `${DATASET_ID}/${rawRelFromRoot}`);
      verifyFileSha256OnDisk(lawsRoot, controlsRelFromRoot, controlsSha256, `${DATASET_ID}/${controlsRelFromRoot}`);

      const prevVersion =
        existingLaws[spec.id] && existingLaws[spec.id].version && existingLaws[spec.id].version !== version
          ? existingLaws[spec.id].version
          : (existingLaws[spec.id] ? existingLaws[spec.id].previousVersion || null : null);

      const mergedVersionChecksums = {
        ...(existingLaws[spec.id] && isPlainObject(existingLaws[spec.id].versionChecksums)
          ? existingLaws[spec.id].versionChecksums
          : {}),
        ...(existingLaws[spec.id] && existingLaws[spec.id].version && existingLaws[spec.id].controlsSha256
          ? { [existingLaws[spec.id].version]: existingLaws[spec.id].controlsSha256 }
          : {}),
        [version]: controlsSha256,
      };

      const perLawPointer = {
        schemaVersion: 1,
        dataset: DATASET_ID,
        id: spec.id,
        statute: spec.statute,
        jurisdiction: spec.jurisdiction,
        domain: spec.domain,
        version,
        ...(prevVersion ? { previousVersion: prevVersion } : {}),
        versionChecksums: mergedVersionChecksums,
        syncedAt: nowIso,
        effectiveDate: compiled.effectiveDate,
        lastAmended: compiled.lastAmended,
        controlCount: compiled.controls.length,
        files: [
          { path: controlsRelInLaw, sha256: controlsSha256, role: 'controls' },
          { path: rawRelInLaw, sha256: rawSha256, role: 'raw' },
        ],
      };
      atomicWriteFileSafe(
        path.join(lawDir, 'current.json'),
        JSON.stringify(perLawPointer, null, 2) + '\n',
        { mode: 0o600, dirMode: 0o700, label: `${DATASET_ID}/${spec.id}/current.json` }
      );

      nextLawsMeta[spec.id] = {
        id: spec.id,
        statute: spec.statute,
        jurisdiction: spec.jurisdiction,
        domain: spec.domain,
        version,
        ...(prevVersion ? { previousVersion: prevVersion } : {}),
        versionChecksums: mergedVersionChecksums,
        syncedAt: nowIso,
        effectiveDate: compiled.effectiveDate,
        lastAmended: compiled.lastAmended,
        controlCount: compiled.controls.length,
        controlsPath: controlsRelFromRoot,
        controlsSha256,
        rawPath: rawRelFromRoot,
        rawSha256,
      };

      syncedSummary.push({
        id: spec.id,
        version,
        jurisdiction: spec.jurisdiction,
        effectiveDate: compiled.effectiveDate,
        lastAmended: compiled.lastAmended,
        controlCount: compiled.controls.length,
        controlsSha256: controlsSha256.slice(0, 16),
      });
    } catch (err) {
      errors.push({
        id: lawId,
        code: (err && err.code) || 'LAWS_SYNC_ERROR',
        message: scrubString((err && err.message) || String(err), 140),
      });
    }
  }

  // Only swap root `current.json` after verifying all declared files on disk.
  if (syncedSummary.length > 0) {
    const rootFiles = [];
    const sortedLawIds = Object.keys(nextLawsMeta).sort();
    const sortedLawsObj = {};
    for (const id of sortedLawIds) {
      const m = nextLawsMeta[id];
      sortedLawsObj[id] = {
        id: m.id,
        statute: m.statute,
        jurisdiction: m.jurisdiction,
        domain: m.domain,
        version: m.version,
        ...(m.previousVersion ? { previousVersion: m.previousVersion } : {}),
        ...(isPlainObject(m.versionChecksums) ? { versionChecksums: m.versionChecksums } : {}),
        syncedAt: m.syncedAt,
        effectiveDate: m.effectiveDate,
        lastAmended: m.lastAmended,
        controlCount: m.controlCount,
        controlsPath: m.controlsPath,
        controlsSha256: m.controlsSha256,
        ...(m.rawPath ? { rawPath: m.rawPath } : {}),
        ...(m.rawSha256 ? { rawSha256: m.rawSha256 } : {}),
      };
      verifyFileSha256OnDisk(lawsRoot, m.controlsPath, m.controlsSha256, `${DATASET_ID}/${m.controlsPath}`);
      rootFiles.push({ path: m.controlsPath, sha256: m.controlsSha256, role: 'controls' });
      if (m.rawPath && m.rawSha256) {
        verifyFileSha256OnDisk(lawsRoot, m.rawPath, m.rawSha256, `${DATASET_ID}/${m.rawPath}`);
        rootFiles.push({ path: m.rawPath, sha256: m.rawSha256, role: 'raw' });
      }
    }

    const rootPointer = {
      schemaVersion: 1,
      dataset: DATASET_ID,
      version,
      updatedAt: nowIso,
      syncedAt: nowIso,
      laws: sortedLawsObj,
      files: rootFiles,
    };
    atomicWriteFileSafe(
      path.join(lawsRoot, 'current.json'),
      JSON.stringify(rootPointer, null, 2) + '\n',
      { mode: 0o600, dirMode: 0o700, label: `${DATASET_ID}/current.json` }
    );
  }

  const staleness = computeStalenessInfo(nextLawsMeta, maxAgeDays, nowMs);
  const ok = errors.length === 0 && (syncedSummary.length > 0 || requestedIds.length === 0);

  const payload = {
    ok,
    framing: REQUIRED_FRAMING,
    command: 'sync',
    dataset: DATASET_ID,
    mode: sourceDir ? 'local-mirror' : 'remote-https',
    enclave: enclaveState.enclave,
    version,
    lastSyncedAt: staleness.lastSyncedAt,
    stale: staleness.stale,
    staleCount: staleness.staleCount,
    maxAgeDays,
    syncedCount: syncedSummary.length,
    totalSyncedLaws: staleness.syncedCount,
    results: syncedSummary,
    ...(errors.length > 0 ? { errors } : {}),
  };

  return enforceOutputBudget(payload, opts.maxBytes || MAX_OUTPUT_BYTES).payload;
}

function getPrivacyLawsStatus(options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const env = opts.env || process.env;
  const homeDir = opts.homeDir || null;
  const maxAgeDays = normalizeMaxAgeDays(opts.maxAgeDays);
  const nowMs = resolveNowMs(opts.now);
  const enclaveState = resolveEnclaveState({
    enclave: opts.enclave,
    env,
    root: opts.root,
    ledger: opts.ledger,
    compartment: opts.compartment,
  });

  const store = loadVerifiedPrivacyLawsStore({ env, homeDir, includeControls: false });
  if (store.status === 'unsynced') {
    const payload = {
      ok: true,
      framing: REQUIRED_FRAMING,
      command: 'status',
      dataset: DATASET_ID,
      status: 'unsynced',
      source: 'unsynced',
      enclave: enclaveState.enclave,
      networkIo: false,
      availableCount: OFFICIAL_LAW_IDS.length,
      syncedCount: 0,
      staleCount: 0,
      stale: false,
      maxAgeDays,
      lastSyncedAt: null,
      laws: {},
    };
    return enforceOutputBudget(payload, opts.maxBytes || MAX_OUTPUT_BYTES).payload;
  }

  const filterLawId = typeof opts.law === 'string' && opts.law.trim() ? validateLawId(opts.law) : null;
  const staleness = computeStalenessInfo(store.laws, maxAgeDays, nowMs);
  const lawsOut = {};
  for (const [id, info] of Object.entries(store.laws)) {
    if (filterLawId && id !== filterLawId) continue;
    const stInfo = staleness.perLaw[id] || { ageDays: null, stale: true };
    lawsOut[id] = {
      version: info.version,
      jurisdiction: info.jurisdiction,
      domain: info.domain,
      effectiveDate: info.effectiveDate,
      lastAmended: info.lastAmended,
      syncedAt: info.syncedAt,
      ageDays: stInfo.ageDays,
      stale: stInfo.stale,
      controlCount: info.controlCount,
      sha256: info.controlsSha256 ? info.controlsSha256.slice(0, 16) : null,
    };
  }

  const payload = {
    ok: true,
    framing: REQUIRED_FRAMING,
    command: 'status',
    dataset: DATASET_ID,
    status: 'verified',
    source: 'local-verified',
    enclave: enclaveState.enclave,
    networkIo: false,
    version: store.version,
    availableCount: OFFICIAL_LAW_IDS.length,
    syncedCount: staleness.syncedCount,
    staleCount: staleness.staleCount,
    stale: staleness.stale,
    maxAgeDays,
    lastSyncedAt: staleness.lastSyncedAt,
    laws: lawsOut,
  };

  return enforceOutputBudget(payload, opts.maxBytes || MAX_OUTPUT_BYTES).payload;
}

function normalizeLawDomainFilter(rawDomain) {
  if (rawDomain === undefined || rawDomain === null || String(rawDomain).trim() === '') return null;
  const key = String(rawDomain).trim().toLowerCase();
  if (hasOwn(LAW_DOMAIN_ALIASES, key)) return LAW_DOMAIN_ALIASES[key];
  throw makeSafeError(
    'DATASET_INVALID_DOMAIN',
    `Unknown privacy-law domain "${scrubString(key, 48)}"`
  );
}

function queryPrivacyLaws(queryOpts = {}, options = {}) {
  const qOpts = isPlainObject(queryOpts) ? queryOpts : {};
  const opts = isPlainObject(options) ? options : {};
  const env = opts.env || process.env;
  const homeDir = opts.homeDir || null;
  const maxAgeDays = normalizeMaxAgeDays(opts.maxAgeDays !== undefined ? opts.maxAgeDays : qOpts.maxAgeDays);
  const nowMs = resolveNowMs(opts.now !== undefined ? opts.now : qOpts.now);
  const limit = Math.max(1, Math.min(MAX_QUERY_LIMIT, Number(qOpts.limit) || DEFAULT_QUERY_LIMIT));

  const enclaveState = resolveEnclaveState({
    enclave: opts.enclave,
    env,
    root: opts.root,
    ledger: opts.ledger,
    compartment: opts.compartment,
  });

  const lawFilter = typeof qOpts.law === 'string' && qOpts.law.trim() ? validateLawId(qOpts.law) : null;
  const domainFilter = normalizeLawDomainFilter(qOpts.domain);
  const jurisdictionFilter = typeof qOpts.jurisdiction === 'string' && qOpts.jurisdiction.trim()
    ? qOpts.jurisdiction.trim().toLowerCase()
    : null;
  const sevFilter = typeof qOpts.severity === 'string' && qOpts.severity.trim()
    ? normalizeSeverity(qOpts.severity)
    : null;
  const rawQuery = typeof qOpts.query === 'string' ? qOpts.query.trim() : '';
  const qLower = rawQuery.toLowerCase();

  const store = loadVerifiedPrivacyLawsStore({ env, homeDir, includeControls: true });
  if (store.status === 'unsynced') {
    const payload = {
      ok: true,
      framing: REQUIRED_FRAMING,
      command: 'query',
      dataset: DATASET_ID,
      source: 'unsynced',
      status: 'unsynced',
      enclave: enclaveState.enclave,
      networkIo: false,
      lastSyncedAt: null,
      stale: false,
      staleCount: 0,
      maxAgeDays,
      domain: domainFilter,
      law: lawFilter,
      query: rawQuery ? scrubString(rawQuery, 120) : null,
      totalMatches: 0,
      returnedCount: 0,
      truncated: false,
      results: [],
    };
    return enforceOutputBudget(payload, opts.maxBytes || MAX_OUTPUT_BYTES).payload;
  }

  const staleness = computeStalenessInfo(store.laws, maxAgeDays, nowMs);
  const matched = [];

  for (const law of Object.values(store.laws)) {
    if (lawFilter && law.id !== lawFilter) continue;
    if (domainFilter && law.domain !== domainFilter && law.id !== domainFilter) continue;
    if (jurisdictionFilter && !String(law.jurisdiction || '').toLowerCase().includes(jurisdictionFilter)) continue;

    for (const ctrl of law.controls || []) {
      if (sevFilter && normalizeSeverity(ctrl.severity) !== sevFilter) continue;
      if (qLower) {
        const haystack = [
          ctrl.id,
          ctrl.statute,
          ctrl.jurisdiction,
          ctrl.article,
          ctrl.technicalCheck,
          ctrl.severity,
          ctrl.summary,
          law.id,
          law.domain,
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(qLower)) continue;
      }
      matched.push({
        id: ctrl.id,
        statute: ctrl.statute,
        jurisdiction: ctrl.jurisdiction,
        article: ctrl.article,
        effectiveDate: ctrl.effectiveDate,
        lastAmended: ctrl.lastAmended,
        technicalCheck: ctrl.technicalCheck,
        severity: ctrl.severity,
        summary: ctrl.summary,
      });
    }
  }

  matched.sort((a, b) => a.jurisdiction.localeCompare(b.jurisdiction) || a.id.localeCompare(b.id));
  const totalMatches = matched.length;
  const sliced = matched.slice(0, limit);

  const payload = {
    ok: true,
    framing: REQUIRED_FRAMING,
    command: 'query',
    dataset: DATASET_ID,
    source: 'local-verified',
    status: 'verified',
    enclave: enclaveState.enclave,
    networkIo: false,
    version: store.version,
    lastSyncedAt: staleness.lastSyncedAt,
    stale: staleness.stale,
    staleCount: staleness.staleCount,
    maxAgeDays,
    domain: domainFilter,
    law: lawFilter,
    query: rawQuery ? scrubString(rawQuery, 120) : null,
    totalMatches,
    returnedCount: sliced.length,
    truncated: sliced.length < totalMatches,
    results: sliced,
  };

  return enforceOutputBudget(payload, opts.maxBytes || MAX_OUTPUT_BYTES).payload;
}

function readControlsVersionSafe(lawsRoot, lawId, version, expectedSha256) {
  const safeVer = validateVersionString(version);
  if (!safeVer) {
    throw makeSafeError('CLI_INVALID_ARGS', `Invalid version for ${lawId}`);
  }
  if (!SHA256_HEX_RE.test(String(expectedSha256 || '').trim())) {
    throw makeSafeError(
      'DATASET_INVALID_CHECKSUM',
      `Missing verified SHA-256 checksum for ${lawId}@${safeVer}; refusing unverified diff read`
    );
  }
  const rel = `${lawId}/${safeVer}/controls.json`;
  const verified = verifyFileSha256OnDisk(lawsRoot, rel, expectedSha256, `${DATASET_ID}/${rel}`);
  let doc;
  try {
    doc = JSON.parse(verified.buffer.toString('utf8'));
    assertJsonDepth(doc, MAX_JSON_DEPTH);
  } catch (err) {
    throw makeSafeError(
      'DATASET_PARSE_ERROR',
      `Invalid controls.json for ${lawId}@${safeVer}: ${scrubString(err.message, 120)}`
    );
  }
  if (!isPlainObject(doc) || !Array.isArray(doc.controls)) {
    throw makeSafeError('DATASET_PARSE_ERROR', `Malformed controls.json for ${lawId}@${safeVer}`);
  }
  return doc;
}

function diffPrivacyLaws(diffOpts = {}, options = {}) {
  const dOpts = isPlainObject(diffOpts) ? diffOpts : {};
  const opts = isPlainObject(options) ? options : {};
  const env = opts.env || process.env;
  const homeDir = opts.homeDir || null;
  const maxAgeDays = normalizeMaxAgeDays(opts.maxAgeDays !== undefined ? opts.maxAgeDays : dOpts.maxAgeDays);
  const nowMs = resolveNowMs(opts.now !== undefined ? opts.now : dOpts.now);

  const enclaveState = resolveEnclaveState({
    enclave: opts.enclave,
    env,
    root: opts.root,
    ledger: opts.ledger,
    compartment: opts.compartment,
  });

  const lawId = validateLawId(dOpts.law);
  const store = loadVerifiedPrivacyLawsStore({ env, homeDir, includeControls: false });
  if (store.status !== 'verified' || !store.laws[lawId]) {
    throw makeSafeError('DATASET_FILE_MISSING', `Privacy law "${lawId}" is not synced yet`);
  }

  const currentMeta = store.laws[lawId];
  const toVersion = validateVersionString(dOpts.to) || currentMeta.version;
  const fromVersion = validateVersionString(dOpts.from) || currentMeta.previousVersion;
  const staleness = computeStalenessInfo(store.laws, maxAgeDays, nowMs);

  if (!fromVersion || fromVersion === toVersion) {
    const payload = {
      ok: true,
      framing: REQUIRED_FRAMING,
      command: 'diff',
      dataset: DATASET_ID,
      law: lawId,
      enclave: enclaveState.enclave,
      fromVersion: fromVersion || toVersion,
      toVersion,
      lastSyncedAt: currentMeta.syncedAt,
      stale: Boolean(staleness.perLaw[lawId] && staleness.perLaw[lawId].stale),
      maxAgeDays,
      hasChanges: false,
      added: [],
      removed: [],
      changed: [],
    };
    return enforceOutputBudget(payload, opts.maxBytes || MAX_OUTPUT_BYTES).payload;
  }

  const checksumMap = isPlainObject(currentMeta.versionChecksums) ? currentMeta.versionChecksums : {};
  const fromSha = fromVersion === currentMeta.version ? currentMeta.controlsSha256 : checksumMap[fromVersion];
  const toSha = toVersion === currentMeta.version ? currentMeta.controlsSha256 : checksumMap[toVersion];

  const fromDoc = readControlsVersionSafe(store.lawsRoot, lawId, fromVersion, fromSha);
  const toDoc = readControlsVersionSafe(store.lawsRoot, lawId, toVersion, toSha);

  const fromById = new Map(fromDoc.controls.map((c) => [c.id, c]));
  const toById = new Map(toDoc.controls.map((c) => [c.id, c]));

  const added = [];
  const removed = [];
  const changed = [];

  for (const [id, toCtrl] of toById.entries()) {
    const prev = fromById.get(id);
    if (!prev) {
      added.push({
        id: sanitizeLawField(id, 48),
        article: sanitizeLawField(toCtrl.article, 64),
        severity: normalizeSeverity(toCtrl.severity),
        technicalCheck: sanitizeLawField(toCtrl.technicalCheck, 64),
      });
    } else if (
      prev.summary !== toCtrl.summary ||
      prev.lastAmended !== toCtrl.lastAmended ||
      prev.severity !== toCtrl.severity ||
      prev.technicalCheck !== toCtrl.technicalCheck
    ) {
      changed.push({
        id: sanitizeLawField(id, 48),
        article: sanitizeLawField(toCtrl.article, 64),
        fromAmended: normalizeIsoDate(prev.lastAmended, null),
        toAmended: normalizeIsoDate(toCtrl.lastAmended, null),
        fromSeverity: normalizeSeverity(prev.severity),
        toSeverity: normalizeSeverity(toCtrl.severity),
      });
    }
  }
  for (const [id, prev] of fromById.entries()) {
    if (!toById.has(id)) {
      removed.push({
        id: sanitizeLawField(id, 48),
        article: sanitizeLawField(prev.article, 64),
        severity: normalizeSeverity(prev.severity),
      });
    }
  }

  const payload = {
    ok: true,
    framing: REQUIRED_FRAMING,
    command: 'diff',
    dataset: DATASET_ID,
    law: lawId,
    enclave: enclaveState.enclave,
    fromVersion,
    toVersion,
    fromLastAmended: fromDoc.lastAmended || null,
    toLastAmended: toDoc.lastAmended || null,
    lastSyncedAt: currentMeta.syncedAt,
    stale: Boolean(staleness.perLaw[lawId] && staleness.perLaw[lawId].stale),
    maxAgeDays,
    hasChanges: added.length > 0 || removed.length > 0 || changed.length > 0,
    added,
    removed,
    changed,
  };

  return enforceOutputBudget(payload, opts.maxBytes || MAX_OUTPUT_BYTES).payload;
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
    law: null,
    laws: null,
    domain: null,
    jurisdiction: null,
    severity: null,
    query: null,
    sourceDir: null,
    root: process.cwd(),
    version: null,
    from: null,
    to: null,
    limit: DEFAULT_QUERY_LIMIT,
    maxAgeDays: DEFAULT_MAX_AGE_DAYS,
    now: null,
    enclave: false,
    json: false,
    help: false,
  };

  const validCommands = new Set(['sync', 'status', 'query', 'diff']);

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (!opts.command && validCommands.has(a)) {
      opts.command = a;
    } else if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a === '--json') {
      opts.json = true;
    } else if (a === '--enclave') {
      opts.enclave = true;
    } else if (a === '--law') {
      opts.law = requireFlagValue(argv, i, '--law');
      i += 1;
    } else if (a.startsWith('--law=')) {
      const val = a.slice('--law='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --law');
      opts.law = val;
    } else if (a === '--laws') {
      const raw = requireFlagValue(argv, i, '--laws');
      i += 1;
      opts.laws = raw.split(',').map((s) => s.trim()).filter(Boolean);
    } else if (a.startsWith('--laws=')) {
      const raw = a.slice('--laws='.length).trim();
      if (!raw) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --laws');
      opts.laws = raw.split(',').map((s) => s.trim()).filter(Boolean);
    } else if (a === '--domain') {
      opts.domain = requireFlagValue(argv, i, '--domain');
      i += 1;
    } else if (a.startsWith('--domain=')) {
      const val = a.slice('--domain='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --domain');
      opts.domain = val;
    } else if (a === '--jurisdiction') {
      opts.jurisdiction = requireFlagValue(argv, i, '--jurisdiction');
      i += 1;
    } else if (a.startsWith('--jurisdiction=')) {
      const val = a.slice('--jurisdiction='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --jurisdiction');
      opts.jurisdiction = val;
    } else if (a === '--severity') {
      opts.severity = requireFlagValue(argv, i, '--severity');
      i += 1;
    } else if (a.startsWith('--severity=')) {
      const val = a.slice('--severity='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --severity');
      opts.severity = val;
    } else if (a === '--query' || a === '-q') {
      opts.query = requireFlagValue(argv, i, a);
      i += 1;
    } else if (a.startsWith('--query=')) {
      const val = a.slice('--query='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --query');
      opts.query = val;
    } else if (a === '--source-dir') {
      opts.sourceDir = requireFlagValue(argv, i, '--source-dir');
      i += 1;
    } else if (a.startsWith('--source-dir=')) {
      const val = a.slice('--source-dir='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --source-dir');
      opts.sourceDir = val;
    } else if (a === '--root') {
      opts.root = requireFlagValue(argv, i, '--root');
      i += 1;
    } else if (a.startsWith('--root=')) {
      const val = a.slice('--root='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --root');
      opts.root = val;
    } else if (a === '--version') {
      opts.version = requireFlagValue(argv, i, '--version');
      i += 1;
    } else if (a.startsWith('--version=')) {
      const val = a.slice('--version='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --version');
      opts.version = val;
    } else if (a === '--from') {
      opts.from = requireFlagValue(argv, i, '--from');
      i += 1;
    } else if (a.startsWith('--from=')) {
      const val = a.slice('--from='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --from');
      opts.from = val;
    } else if (a === '--to') {
      opts.to = requireFlagValue(argv, i, '--to');
      i += 1;
    } else if (a.startsWith('--to=')) {
      const val = a.slice('--to='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --to');
      opts.to = val;
    } else if (a === '--now') {
      opts.now = requireFlagValue(argv, i, '--now');
      i += 1;
    } else if (a.startsWith('--now=')) {
      const val = a.slice('--now='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --now');
      opts.now = val;
    } else if (a === '--max-age-days') {
      opts.maxAgeDays = normalizeMaxAgeDays(requireFlagValue(argv, i, '--max-age-days'));
      i += 1;
    } else if (a.startsWith('--max-age-days=')) {
      opts.maxAgeDays = normalizeMaxAgeDays(a.slice('--max-age-days='.length).trim());
    } else if (a === '--limit') {
      const n = Number(requireFlagValue(argv, i, '--limit'));
      i += 1;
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
    'RedLine Official Privacy-Law Downloader & Local Structured Control Indexer',
    `Framing: ${REQUIRED_FRAMING} (pre-flight risk readiness only — not formal legal counsel).`,
    '',
    'Usage: node engine/laws-sync.js <sync|status|query|diff> [options]',
    '',
    'Commands:',
    '  sync                           Download & index official privacy laws (hard-blocked in enclave unless --source-dir)',
    '  status                         Inspect local SHA-256-verified privacy-law bundles & staleness (offline)',
    '  query                          Query compiled privacy-law controls offline (<= 8 KiB JSON)',
    '  diff                           Compare two synced versions of a privacy law offline',
    '',
    'Options:',
    `  --law <id>                     Single law ID (${OFFICIAL_LAW_IDS.join(', ')})`,
    '  --laws <id1,id2,...>           Comma-separated law IDs to sync',
    '  --domain <name>                Filter query by compliance domain (gdpr, ccpa, hipaa, coppa, eu-ai-act, ...)',
    '  --jurisdiction <name>          Filter query by jurisdiction (EU, US-Federal, US-CA, ...)',
    '  --severity <level>             Filter query by severity (P0-BLOCK, P1-HOLD, P2-WARN)',
    '  --query, -q <term>             Full-text keyword search over compiled controls',
    '  --source-dir <dir>             Local air-gapped mirror directory for offline/enclave sync',
    '  --root <dir>                   Workspace root for .redline.json compartment tier detection',
    '  --version <ver>                Version tag for sync bundle (default: YYYY-MM-DD)',
    '  --from <ver> / --to <ver>      Version tags for diff command',
    `  --max-age-days <n>             Staleness threshold in days (default: ${DEFAULT_MAX_AGE_DAYS})`,
    '  --limit <n>                    Max query results (1..50, default: 10)',
    '  --enclave                      Enforce zero-network enclave mode',
    '  --json                         Emit compact JSON strictly capped <= 8 KiB',
    '  -h, --help                     Show this help text',
  ].join('\n'));
}

async function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    console.error(`[redline-laws] ${err.message}`);
    process.exitCode = 2;
    return;
  }

  if (opts.help) {
    printUsage();
    process.exitCode = 0;
    return;
  }

  if (!opts.command) {
    console.error('[redline-laws] Missing command: expected "sync", "status", "query", or "diff". Run with --help.');
    process.exitCode = 2;
    return;
  }

  const cliMaxBytes = MAX_OUTPUT_BYTES - 1;

  try {
    let report;
    if (opts.command === 'sync') {
      report = await syncPrivacyLaws({
        law: opts.law,
        laws: opts.laws,
        sourceDir: opts.sourceDir,
        root: opts.root,
        version: opts.version,
        enclave: opts.enclave,
        maxAgeDays: opts.maxAgeDays,
        now: opts.now,
        maxBytes: cliMaxBytes,
      });
    } else if (opts.command === 'status') {
      report = getPrivacyLawsStatus({
        law: opts.law,
        root: opts.root,
        enclave: opts.enclave,
        maxAgeDays: opts.maxAgeDays,
        now: opts.now,
        maxBytes: cliMaxBytes,
      });
    } else if (opts.command === 'query') {
      report = queryPrivacyLaws(
        {
          law: opts.law,
          domain: opts.domain,
          jurisdiction: opts.jurisdiction,
          severity: opts.severity,
          query: opts.query,
          limit: opts.limit,
        },
        {
          root: opts.root,
          enclave: opts.enclave,
          maxAgeDays: opts.maxAgeDays,
          now: opts.now,
          maxBytes: cliMaxBytes,
        }
      );
    } else {
      if (!opts.law) {
        throw makeSafeError('CLI_INVALID_ARGS', 'Missing --law <id> for diff command');
      }
      report = diffPrivacyLaws(
        {
          law: opts.law,
          from: opts.from,
          to: opts.to,
        },
        {
          root: opts.root,
          enclave: opts.enclave,
          maxAgeDays: opts.maxAgeDays,
          now: opts.now,
          maxBytes: cliMaxBytes,
        }
      );
    }

    if (opts.json) {
      console.log(JSON.stringify(report));
    } else {
      console.log(
        `RedLine Privacy Laws (${opts.command}, status=${report.status || (report.ok ? 'ok' : 'error')}, framing=${REQUIRED_FRAMING})`
      );
      if (report.error) {
        console.log(`  Error [${report.errorCode || 'ERROR'}]: ${report.error}`);
      } else if (opts.command === 'status') {
        console.log(
          `  Synced: ${report.syncedCount}/${report.availableCount}, Stale: ${report.staleCount} (maxAgeDays=${report.maxAgeDays}, lastSyncedAt=${report.lastSyncedAt || 'never'})`
        );
      } else if (opts.command === 'query') {
        console.log(`  Matches: ${report.returnedCount}/${report.totalMatches} (truncated=${report.truncated})`);
        for (const item of report.results || []) {
          console.log(`  - ${item.id} [${item.jurisdiction}/${item.severity}] ${item.statute} ${item.article}: ${item.technicalCheck}`);
        }
      } else if (opts.command === 'sync') {
        console.log(`  Synced ${report.syncedCount} source(s) via ${report.mode} (version=${report.version})`);
      } else {
        console.log(`  Diff ${report.law} (${report.fromVersion} -> ${report.toVersion}): +${(report.added || []).length} -${(report.removed || []).length} ~${(report.changed || []).length}`);
      }
    }

    if (!report.ok) {
      process.exitCode = 1;
    }
  } catch (err) {
    const code = (err && err.code) || 'LAWS_ERROR';
    const isUsageError =
      code === 'CLI_INVALID_ARGS' ||
      code === 'LAWS_INVALID_ID' ||
      code === 'LAWS_UNKNOWN_ID' ||
      code === 'DATASET_INVALID_DOMAIN';
    const cleanMsg = scrubString((err && err.message) || String(err), 200);
    if (opts.json) {
      const errOut = enforceOutputBudget(
        {
          ok: false,
          framing: REQUIRED_FRAMING,
          dataset: DATASET_ID,
          errorCode: code,
          error: cleanMsg,
        },
        cliMaxBytes
      );
      console.log(errOut.json);
    } else {
      console.error(`[redline-laws] ${code}: ${cleanMsg}`);
    }
    process.exitCode = isUsageError ? 2 : 1;
  }
}

if (require.main === module) {
  main().catch((err) => {
    const cleanMsg = scrubString((err && err.message) || String(err), 200);
    console.error(`[redline-laws] LAWS_ERROR: ${cleanMsg}`);
    process.exitCode = 1;
  });
}

module.exports = {
  DATASET_ID,
  MAX_OUTPUT_BYTES,
  DEFAULT_MAX_AGE_DAYS,
  DEFAULT_TIMEOUT_MS,
  MAX_TIMEOUT_MS,
  MAX_RAW_DOWNLOAD_BYTES,
  OFFICIAL_LAW_SOURCES,
  OFFICIAL_LAW_IDS,
  ALLOWED_LAW_HOSTS,
  assertAllowlistedLawUrl,
  sanitizeRawArtifactForStorage,
  sanitizeLawField,
  fenceControlSummary,
  compileControlsFromPayload,
  resolvePrivacyLawsRoot,
  validateLawId,
  loadVerifiedPrivacyLawsStore,
  computeStalenessInfo,
  syncPrivacyLaws,
  getPrivacyLawsStatus,
  queryPrivacyLaws,
  diffPrivacyLaws,
  parseCliArgs,
};
