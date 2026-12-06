#!/usr/bin/env node
'use strict';
// Exportable, Versioned Web-Privacy Rules Data Blob Generator (`engine/web-rules-blob.js`).
//
// Produces a deterministic (`schemaVersion: 1`) structured JSON ruleset consumable by:
//   - `engine/web-scanner.js` (RedLine 3-pass privacy web scanner)
//   - TinFoil DAST / SARIF correlation pipelines
//   - Hipster UX/DX browser verifiers
//   - Playwright / Lighthouse CI privacy gates
//
// Security & Context-Budget Invariants:
//   - 100% offline / zero network I/O (safe under `--enclave`, `REDLINE_ENCLAVE=1`,
//     `CREW_ENCLAVE=1`, and regulated `.redline.json` compartments).
//   - Optional enrichment reads ONLY SHA-256-verified local `$CREW_CONFIG_DIR/datasets/`
//     bundles via `engine/datasets.js` + `lib/fs-safe.js` (failing closed on tamper/symlink).
//   - Full blob writes (`--out <path>` or `.local/redline-web/web-privacy-rules.json`) use
//     `lib/fs-safe.js` `atomicWriteFileSafe` (`O_CREAT | O_EXCL | O_NOFOLLOW` + symlink rejection).
//   - CLI stdout is strictly compact structured JSON capped at `<= 8192` UTF-8 bytes.
//   - Every output carries `framing: "pre-flight-risk-readiness-not-legal-counsel"`.

const crypto = require('node:crypto');
const path = require('node:path');

const {
  isPlainObject,
  makeSafeError,
  assertNoSymlinkAncestors,
  assertRealOrMissingNoSymlink,
  atomicWriteFileSafe,
  readJsonObjectSafe,
} = require('../lib/fs-safe');
const {
  REQUIRED_FRAMING,
  sanitizeText,
} = require('../hooks/ledger');
const {
  MAX_QUERY_OUTPUT_BYTES,
  sha256Hex,
  timingSafeHexEqual,
  isEnclaveMode,
  scrubString,
  resolveDatasetsRoot,
  loadDataset,
  queryDataset,
  enforceOutputBudget,
} = require('./datasets');
const {
  resolveEnclaveState,
  sanitizeUntrustedText,
} = require('./external-adapters');

const SCHEMA_VERSION = 1;
const RULESET_NAME = 'redline-web-privacy-rules';
const RULESET_VERSION = '1.0.0';
const MAX_STDOUT_BYTES = Math.min(MAX_QUERY_OUTPUT_BYTES, 8192);
const DEFAULT_ARTIFACT_REL = path.join('.local', 'redline-web', 'web-privacy-rules.json');
const MAX_ENRICHMENT_FILE_BYTES = 2 * 1024 * 1024; // 2 MiB max optional local tracker bundle
const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;
const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
const sig = (...parts) => parts.join('');

// ---------------------------------------------------------------------------
// 1. Canonical Tracker & SDK Signatures
// ---------------------------------------------------------------------------

const BUILTIN_TRACKER_SIGNATURES = Object.freeze([
  Object.freeze({
    id: 'posthog',
    name: 'PostHog',
    vendor: 'PostHog Inc.',
    category: 'analytics',
    essential: false,
    requiresConsent: true,
    gpcSuppressible: true,
    hosts: Object.freeze(['app.posthog.com', 'us.posthog.com', 'eu.posthog.com', 'us.i.posthog.com', 'eu.i.posthog.com', 'cdn.posthog.com', 'posthog.com']),
    scriptPatterns: Object.freeze(['posthog-js', sig('posthog', '.init'), '/static/array.js', 'i.posthog.com']),
    cookiePrefixes: Object.freeze(['ph_', '__ph_opt_in_out_']),
    storageKeys: Object.freeze(['ph_', 'posthog']),
    policyKeywords: Object.freeze(['posthog']),
  }),
  Object.freeze({
    id: 'segment',
    name: 'Twilio Segment',
    vendor: 'Twilio Segment',
    category: 'analytics',
    essential: false,
    requiresConsent: true,
    gpcSuppressible: true,
    hosts: Object.freeze(['cdn.segment.com', 'api.segment.io', 'segment.io', 'segment.com']),
    scriptPatterns: Object.freeze(['analytics.min.js', 'cdn.segment.com/analytics.js', 'analytics.load(']),
    cookiePrefixes: Object.freeze(['ajs_anonymous_id', 'ajs_user_id', 'ajs_group_id', 'ajs_']),
    storageKeys: Object.freeze(['ajs_anonymous_id', 'ajs_user_traits']),
    policyKeywords: Object.freeze(['segment', 'twilio segment']),
  }),
  Object.freeze({
    id: 'mixpanel',
    name: 'Mixpanel',
    vendor: 'Mixpanel Inc.',
    category: 'analytics',
    essential: false,
    requiresConsent: true,
    gpcSuppressible: true,
    hosts: Object.freeze(['cdn.mxpnl.com', 'api.mixpanel.com', 'api-js.mixpanel.com', 'api-eu.mixpanel.com', 'mixpanel.com']),
    scriptPatterns: Object.freeze(['mixpanel-2-latest.min.js', sig('mixpanel', '.init('), 'cdn.mxpnl.com']),
    cookiePrefixes: Object.freeze(['mp_']),
    storageKeys: Object.freeze(['mp_']),
    policyKeywords: Object.freeze(['mixpanel']),
  }),
  Object.freeze({
    id: 'amplitude',
    name: 'Amplitude',
    vendor: 'Amplitude Inc.',
    category: 'analytics',
    essential: false,
    requiresConsent: true,
    gpcSuppressible: true,
    hosts: Object.freeze(['cdn.amplitude.com', 'api.amplitude.com', 'api2.amplitude.com', 'api.eu.amplitude.com', 'amplitude.com']),
    scriptPatterns: Object.freeze(['cdn.amplitude.com/libs/amplitude', sig('amplitude', '.getInstance'), sig('amplitude', '.init(')]),
    cookiePrefixes: Object.freeze(['amp_', 'amplitude_id_']),
    storageKeys: Object.freeze(['amp_', 'amplitude_']),
    policyKeywords: Object.freeze(['amplitude']),
  }),
  Object.freeze({
    id: 'google-analytics',
    name: 'Google Analytics / gtag',
    vendor: 'Google LLC',
    category: 'analytics',
    essential: false,
    requiresConsent: true,
    gpcSuppressible: true,
    hosts: Object.freeze([sig('www.', 'google-', 'analytics.com'), sig('google-', 'analytics.com'), 'analytics.google.com', sig('www.', 'google', 'tagmanager.com'), sig('google', 'tagmanager.com')]),
    scriptPatterns: Object.freeze([sig('gtag', '/js'), sig('google', 'tagmanager.com/gtm.js'), sig('google-', 'analytics.com/analytics.js'), sig('gtag(', "'config'"), sig('gtag(', '"config"')]),
    cookiePrefixes: Object.freeze(['_ga', '_gid', '_gat', '_gcl_']),
    storageKeys: Object.freeze(['_ga']),
    policyKeywords: Object.freeze(['google analytics', 'google tag manager', 'gtag']),
  }),
  Object.freeze({
    id: 'doubleclick',
    name: 'Google DoubleClick / AdSense',
    vendor: 'Google LLC',
    category: 'advertising',
    essential: false,
    requiresConsent: true,
    gpcSuppressible: true,
    hosts: Object.freeze(['doubleclick.net', 'stats.g.doubleclick.net', 'googleads.g.doubleclick.net', 'googlesyndication.com', 'googleadservices.com']),
    scriptPatterns: Object.freeze(['doubleclick.net', 'googlesyndication.com/pagead', 'googleadservices.com/pagead']),
    cookiePrefixes: Object.freeze(['IDE', 'DSID', 'test_cookie', '_gcl_au', '_gcl_aw']),
    storageKeys: Object.freeze(['_gcl_ls']),
    policyKeywords: Object.freeze(['doubleclick', 'google ads', 'google adsense']),
  }),
  Object.freeze({
    id: 'meta-pixel',
    name: 'Meta / Facebook Pixel',
    vendor: 'Meta Platforms, Inc.',
    category: 'advertising',
    essential: false,
    requiresConsent: true,
    gpcSuppressible: true,
    hosts: Object.freeze(['connect.facebook.net', 'www.facebook.com', 'facebook.com', 'graph.facebook.com']),
    scriptPatterns: Object.freeze(['connect.facebook.net/en_US/fbevents.js', 'fbevents.js', sig('fbq(', "'init'"), sig('fbq(', '"init"')]),
    cookiePrefixes: Object.freeze(['_fbp', '_fbc', 'fr']),
    storageKeys: Object.freeze(['_fbp']),
    policyKeywords: Object.freeze(['meta pixel', 'facebook pixel', 'meta platforms', 'facebook']),
  }),
  Object.freeze({
    id: 'hotjar',
    name: 'Hotjar',
    vendor: 'Contentsquare / Hotjar',
    category: 'session-replay',
    essential: false,
    requiresConsent: true,
    gpcSuppressible: true,
    hosts: Object.freeze(['static.hotjar.com', 'script.hotjar.com', 'vars.hotjar.com', 'in.hotjar.com', 'hotjar.com']),
    scriptPatterns: Object.freeze(['static.hotjar.com/c/hotjar-', 'hotjar.com/c/hotjar']),
    cookiePrefixes: Object.freeze(['_hj', '_hjid', '_hjSession']),
    storageKeys: Object.freeze(['_hj']),
    policyKeywords: Object.freeze(['hotjar', 'contentsquare']),
  }),
  Object.freeze({
    id: 'fullstory',
    name: 'FullStory',
    vendor: 'FullStory Inc.',
    category: 'session-replay',
    essential: false,
    requiresConsent: true,
    gpcSuppressible: true,
    hosts: Object.freeze(['edge.fullstory.com', 'rs.fullstory.com', 'fullstory.com']),
    scriptPatterns: Object.freeze(['edge.fullstory.com/s/fs.js', 'fullstory.com/s/fs.js', 'FS.identify']),
    cookiePrefixes: Object.freeze(['fs_uid', 'fs_lua']),
    storageKeys: Object.freeze(['fs_uid']),
    policyKeywords: Object.freeze(['fullstory']),
  }),
  Object.freeze({
    id: 'clarity',
    name: 'Microsoft Clarity',
    vendor: 'Microsoft Corporation',
    category: 'session-replay',
    essential: false,
    requiresConsent: true,
    gpcSuppressible: true,
    hosts: Object.freeze(['www.clarity.ms', 'clarity.ms']),
    scriptPatterns: Object.freeze(['clarity.ms/tag/']),
    cookiePrefixes: Object.freeze(['_clck', '_clsk', 'CLID']),
    storageKeys: Object.freeze(['_clck']),
    policyKeywords: Object.freeze(['microsoft clarity', 'clarity']),
  }),
  Object.freeze({
    id: 'tiktok-pixel',
    name: 'TikTok Pixel',
    vendor: 'TikTok Pte. Ltd.',
    category: 'advertising',
    essential: false,
    requiresConsent: true,
    gpcSuppressible: true,
    hosts: Object.freeze(['analytics.tiktok.com', 'business-api.tiktok.com']),
    scriptPatterns: Object.freeze(['analytics.tiktok.com/i18n/pixel', 'ttq.load(']),
    cookiePrefixes: Object.freeze(['_ttp', '_tt_']),
    storageKeys: Object.freeze(['_ttp']),
    policyKeywords: Object.freeze(['tiktok']),
  }),
  Object.freeze({
    id: 'linkedin-insight',
    name: 'LinkedIn Insight Tag',
    vendor: 'LinkedIn Corporation',
    category: 'advertising',
    essential: false,
    requiresConsent: true,
    gpcSuppressible: true,
    hosts: Object.freeze(['snap.licdn.com', 'px.ads.linkedin.com']),
    scriptPatterns: Object.freeze(['snap.licdn.com/li.lms-analytics/insight.min.js', '_linkedin_partner_id']),
    cookiePrefixes: Object.freeze(['li_fat_id', 'li_sugr', 'bcookie']),
    storageKeys: Object.freeze(['li_fat_id']),
    policyKeywords: Object.freeze(['linkedin']),
  }),
  Object.freeze({
    id: 'sentry',
    name: 'Sentry',
    vendor: 'Functional Software, Inc.',
    category: 'crash-monitoring',
    essential: false,
    requiresConsent: false,
    gpcSuppressible: false,
    hosts: Object.freeze(['browser.sentry-cdn.com', 'js.sentry-cdn.com', 'ingest.sentry.io', 'ingest.us.sentry.io', 'ingest.de.sentry.io', 'sentry.io']),
    scriptPatterns: Object.freeze(['browser.sentry-cdn.com', 'js.sentry-cdn.com', sig('Sentry', '.init(')]),
    cookiePrefixes: Object.freeze([]),
    storageKeys: Object.freeze(['sentryReplaySession']),
    policyKeywords: Object.freeze(['sentry']),
  }),
  Object.freeze({
    id: 'datadog',
    name: 'Datadog RUM',
    vendor: 'Datadog, Inc.',
    category: 'crash-monitoring',
    essential: false,
    requiresConsent: true,
    gpcSuppressible: false,
    hosts: Object.freeze(['www.datadoghq-browser-agent.com', 'browser-intake-datadoghq.com', 'browser-intake-us5-datadoghq.com', 'browser-intake-datadoghq.eu', 'datadoghq.com']),
    scriptPatterns: Object.freeze(['datadog-rum', 'datadoghq-browser-agent.com', 'DD_RUM.init']),
    cookiePrefixes: Object.freeze(['_dd_s', 'dd_cookie_test_']),
    storageKeys: Object.freeze(['_dd_s']),
    policyKeywords: Object.freeze(['datadog']),
  }),
  Object.freeze({
    id: 'intercom',
    name: 'Intercom',
    vendor: 'Intercom, Inc.',
    category: 'support-chat',
    essential: false,
    requiresConsent: true,
    gpcSuppressible: false,
    hosts: Object.freeze(['widget.intercom.io', 'js.intercomcdn.com', 'api-iam.intercom.io', 'intercom.io']),
    scriptPatterns: Object.freeze(['widget.intercom.io/widget/', 'js.intercomcdn.com']),
    cookiePrefixes: Object.freeze(['intercom-id-', 'intercom-session-', 'intercom-device-id-']),
    storageKeys: Object.freeze(['intercom-state']),
    policyKeywords: Object.freeze(['intercom']),
  }),
  Object.freeze({
    id: 'hubspot',
    name: 'HubSpot Tracking',
    vendor: 'HubSpot, Inc.',
    category: 'advertising',
    essential: false,
    requiresConsent: true,
    gpcSuppressible: true,
    hosts: Object.freeze(['js.hs-scripts.com', 'js.hs-analytics.net', 'track.hubspot.com', 'forms.hsforms.com']),
    scriptPatterns: Object.freeze(['js.hs-scripts.com', 'js.hs-analytics.net']),
    cookiePrefixes: Object.freeze(['hubspotutk', '__hstc', '__hssc', '__hssrc']),
    storageKeys: Object.freeze(['hubspot']),
    policyKeywords: Object.freeze(['hubspot']),
  }),
  Object.freeze({
    id: 'stripe',
    name: 'Stripe.js',
    vendor: 'Stripe, Inc.',
    category: 'payments',
    essential: true,
    requiresConsent: false,
    gpcSuppressible: false,
    hosts: Object.freeze(['js.stripe.com', 'm.stripe.network', 'r.stripe.com', 'api.stripe.com']),
    scriptPatterns: Object.freeze(['js.stripe.com/v3', 'Stripe(']),
    cookiePrefixes: Object.freeze(['__stripe_mid', '__stripe_sid']),
    storageKeys: Object.freeze([]),
    policyKeywords: Object.freeze(['stripe']),
  }),
  Object.freeze({
    id: 'ai-widget',
    name: 'Embedded AI Assistant / LLM Widget',
    vendor: 'Third-Party AI Provider',
    category: 'ai-widget',
    essential: false,
    requiresConsent: false,
    gpcSuppressible: false,
    hosts: Object.freeze(['api.openai.com', 'api.anthropic.com', 'generativelanguage.googleapis.com', 'cdn.botpress.cloud', 'widget.kapa.ai', 'chatbase.co']),
    scriptPatterns: Object.freeze(['widget.kapa.ai', 'chatbase.co/embed', 'cdn.botpress.cloud/webchat']),
    cookiePrefixes: Object.freeze([]),
    storageKeys: Object.freeze([]),
    policyKeywords: Object.freeze(['openai', 'anthropic', 'artificial intelligence', 'ai assistant', 'generative ai', 'llm']),
  }),
]);

// ---------------------------------------------------------------------------
// 2. Cookie Classification & Security Rules
// ---------------------------------------------------------------------------

const COOKIE_RULES = Object.freeze({
  trackingPrefixes: Object.freeze([
    Object.freeze({ prefix: '_ga', trackerId: 'google-analytics', category: 'analytics', essential: false }),
    Object.freeze({ prefix: '_gid', trackerId: 'google-analytics', category: 'analytics', essential: false }),
    Object.freeze({ prefix: '_gat', trackerId: 'google-analytics', category: 'analytics', essential: false }),
    Object.freeze({ prefix: '_gcl_', trackerId: 'doubleclick', category: 'advertising', essential: false }),
    Object.freeze({ prefix: '_fbp', trackerId: 'meta-pixel', category: 'advertising', essential: false }),
    Object.freeze({ prefix: '_fbc', trackerId: 'meta-pixel', category: 'advertising', essential: false }),
    Object.freeze({ prefix: 'ph_', trackerId: 'posthog', category: 'analytics', essential: false }),
    Object.freeze({ prefix: 'ajs_', trackerId: 'segment', category: 'analytics', essential: false }),
    Object.freeze({ prefix: 'mp_', trackerId: 'mixpanel', category: 'analytics', essential: false }),
    Object.freeze({ prefix: 'amp_', trackerId: 'amplitude', category: 'analytics', essential: false }),
    Object.freeze({ prefix: 'amplitude_id_', trackerId: 'amplitude', category: 'analytics', essential: false }),
    Object.freeze({ prefix: '_hj', trackerId: 'hotjar', category: 'session-replay', essential: false }),
    Object.freeze({ prefix: 'fs_uid', trackerId: 'fullstory', category: 'session-replay', essential: false }),
    Object.freeze({ prefix: '_clck', trackerId: 'clarity', category: 'session-replay', essential: false }),
    Object.freeze({ prefix: '_clsk', trackerId: 'clarity', category: 'session-replay', essential: false }),
    Object.freeze({ prefix: '_tt_', trackerId: 'tiktok-pixel', category: 'advertising', essential: false }),
    Object.freeze({ prefix: '_ttp', trackerId: 'tiktok-pixel', category: 'advertising', essential: false }),
    Object.freeze({ prefix: 'li_fat_id', trackerId: 'linkedin-insight', category: 'advertising', essential: false }),
    Object.freeze({ prefix: 'hubspotutk', trackerId: 'hubspot', category: 'advertising', essential: false }),
    Object.freeze({ prefix: '__hstc', trackerId: 'hubspot', category: 'advertising', essential: false }),
    Object.freeze({ prefix: 'intercom-id-', trackerId: 'intercom', category: 'support-chat', essential: false }),
    Object.freeze({ prefix: '_dd_s', trackerId: 'datadog', category: 'crash-monitoring', essential: false }),
  ]),
  authSessionPatterns: Object.freeze([
    '^__host-',
    '^__secure-',
    'session',
    'sessid',
    '^sid$',
    'connect\\.sid',
    'phpsessid',
    'jsessionid',
    'auth[_-]?token',
    'access[_-]?token',
    'refresh[_-]?token',
    'id[_-]?token',
    '^jwt$',
    'csrf',
    'xsrf',
  ]),
  securityRequirements: Object.freeze({
    requireHttpOnlyForAuth: true,
    requireSecureOnHttps: true,
    allowedSameSiteValues: Object.freeze(['Strict', 'Lax']),
    requireSecureForSameSiteNone: true,
    maxNonEssentialLifetimeDays: 395,
    maxSessionLifetimeDays: 30,
  }),
});

// ---------------------------------------------------------------------------
// 3. Privacy Signal & Header Checks
// ---------------------------------------------------------------------------

const PRIVACY_SIGNAL_RULES = Object.freeze({
  gpc: Object.freeze({
    requestHeaderName: 'Sec-GPC',
    requestHeaderValue: '1',
    wellKnownPath: '/.well-known/gpc.json',
    expectedFields: Object.freeze({ gpc: true }),
    suppressCategories: Object.freeze(['advertising', 'analytics', 'session-replay']),
  }),
  headers: Object.freeze({
    referrerPolicy: Object.freeze({
      header: 'referrer-policy',
      recommended: Object.freeze(['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin']),
      unsafe: Object.freeze(['unsafe-url', 'no-referrer-when-downgrade']),
      ruleId: 'REDLINE-WEB-008',
    }),
    permissionsPolicy: Object.freeze({
      header: 'permissions-policy',
      sensitiveDirectives: Object.freeze(['geolocation', 'camera', 'microphone', 'browsing-topics', 'interest-cohort', 'payment', 'usb']),
      ruleId: 'REDLINE-WEB-009',
    }),
    contentSecurityPolicy: Object.freeze({
      header: 'content-security-policy',
      egressDirectives: Object.freeze(['default-src', 'script-src', 'connect-src', 'img-src', 'frame-src']),
      riskyTokens: Object.freeze(['*', 'http:', 'unsafe-inline', 'unsafe-eval']),
      ruleId: 'REDLINE-WEB-010',
    }),
  }),
});

// ---------------------------------------------------------------------------
// 4. Policy Surface Discovery Patterns
// ---------------------------------------------------------------------------

const POLICY_SURFACE_RULES = Object.freeze({
  privacyPolicy: Object.freeze({
    paths: Object.freeze(['/privacy', '/privacy-policy', '/legal/privacy', '/legal/privacy-policy', '/privacy.html']),
    hrefPatterns: Object.freeze(['privacy[-_ ]?policy', '/privacy(?:$|[/?#])', 'privacy[-_ ]?notice']),
    linkTextPatterns: Object.freeze(['privacy policy', 'privacy notice', 'privacy statement', 'your privacy']),
  }),
  cookiePolicy: Object.freeze({
    paths: Object.freeze(['/cookies', '/cookie-policy', '/legal/cookies', '/legal/cookie-policy']),
    hrefPatterns: Object.freeze(['cookie[-_ ]?policy', '/cookies(?:$|[/?#])', 'cookie[-_ ]?notice']),
    linkTextPatterns: Object.freeze(['cookie policy', 'cookie notice', 'cookie settings', 'cookie preferences']),
  }),
  termsOfService: Object.freeze({
    paths: Object.freeze(['/terms', '/terms-of-service', '/tos', '/legal/terms', '/legal/terms-of-service']),
    hrefPatterns: Object.freeze(['terms[-_ ]?(?:of[-_ ]?(?:service|use))?', '/tos(?:$|[/?#])']),
    linkTextPatterns: Object.freeze(['terms of service', 'terms of use', 'terms & conditions', 'terms and conditions']),
  }),
  doNotSellOrShare: Object.freeze({
    paths: Object.freeze(['/do-not-sell', '/do-not-sell-or-share', '/your-privacy-choices', '/privacy-choices', '/ccpa', '/opt-out']),
    hrefPatterns: Object.freeze(['do[-_ ]?not[-_ ]?sell', 'privacy[-_ ]?choices', 'opt[-_ ]?out', '/ccpa']),
    linkTextPatterns: Object.freeze(['do not sell', 'do not share', 'your privacy choices', 'limit the use of my sensitive']),
  }),
  dsarAndDeletion: Object.freeze({
    paths: Object.freeze(['/dsar', '/data-request', '/privacy-request', '/delete-account', '/account/delete', '/data-deletion']),
    hrefPatterns: Object.freeze(['dsar', 'data[-_ ]?(?:request|deletion|export)', 'delete[-_ ]?account', 'privacy[-_ ]?request']),
    linkTextPatterns: Object.freeze(['delete account', 'delete my data', 'data deletion', 'data subject request', 'download my data', 'dsar']),
  }),
  contradictionClaims: Object.freeze({
    noTrackingPatterns: Object.freeze([
      '\\b(?:no|zero|never\\s+use|do\\s+not\\s+use|don\'t\\s+use)\\s+(?:third[- ]?party\\s+)?(?:tracking|trackers|analytics|advertising\\s+pixels?)\\b',
      '\\bwe\\s+do\\s+not\\s+track\\s+(?:you|users|visitors)\\b',
      '\\bzero\\s+tracking\\b',
      '\\bwithout\\s+any\\s+tracking\\b',
    ]),
    noCookiesPatterns: Object.freeze([
      '\\b(?:no|zero|never\\s+use|do\\s+not\\s+use|don\'t\\s+use)\\s+(?:(?:tracking|analytics|third[- ]?party)\\s+(?:or|and)\\s+|tracking\\s+|third[- ]?party\\s+)?cookies\\b',
      '\\bcookie[- ]?free\\b',
      '\\bzero\\s+cookies\\b',
    ]),
    aiDisclosurePatterns: Object.freeze([
      '\\bai[- ]?generated\\b',
      '\\bgenerated\\s+by\\s+ai\\b',
      '\\bpowered\\s+by\\s+(?:ai|artificial\\s+intelligence)\\b',
      '\\bai\\s+(?:assistant|disclosure|disclaimer|transparency)\\b',
      '\\bsynthetic\\s+content\\b',
    ]),
    minorsSurfacePatterns: Object.freeze([
      '\\bcoppa\\b',
      '\\bunder[- ]?13\\b',
      '\\bchildren(?:\'s)?\\s+(?:privacy|app|game|mode)\\b',
      '\\bkids\\s+mode\\b',
    ]),
    ageGatePatterns: Object.freeze([
      '\\bparental\\s+consent\\b',
      '\\bage\\s+(?:gate|verification|check)\\b',
      '\\bdate\\s+of\\s+birth\\b',
      '\\bverify\\s+your\\s+age\\b',
    ]),
  }),
});

// ---------------------------------------------------------------------------
// 5. Statutory Rule Definitions (`REDLINE-WEB-001` .. `REDLINE-WEB-012`)
// ---------------------------------------------------------------------------

const WEB_PRIVACY_RULES = Object.freeze([
  Object.freeze({
    id: 'REDLINE-WEB-001',
    name: 'Pre-Consent Non-Essential Tracker Egress',
    gate: 'regulatory-ready',
    pass: 'pass-1-pre-consent',
    severity: 'BLOCK',
    sarifLevel: 'error',
    domainFloor: true,
    cwe: Object.freeze(['CWE-359']),
    rubricIds: Object.freeze(['GDPR-01']),
    lawControlIds: Object.freeze(['GDPR-ART-6']),
    statutes: Object.freeze(['GDPR Art. 6/7', 'ePrivacy Directive Art. 5(3)', 'CCPA/CPRA']),
    shortDescription: 'Non-essential third-party tracker or analytics SDK fired prior to user consent.',
    remediation: 'Gate analytics, ad-pixel, and session-replay scripts behind an explicit opt-in consent state before loading or transmitting network beacons.',
    counselTrigger: true,
  }),
  Object.freeze({
    id: 'REDLINE-WEB-002',
    name: 'Pre-Consent Tracking Cookie or Storage Write',
    gate: 'regulatory-ready',
    pass: 'pass-1-pre-consent',
    severity: 'BLOCK',
    sarifLevel: 'error',
    domainFloor: true,
    cwe: Object.freeze(['CWE-359']),
    rubricIds: Object.freeze(['GDPR-01']),
    lawControlIds: Object.freeze(['GDPR-ART-6']),
    statutes: Object.freeze(['ePrivacy Directive Art. 5(3)', 'GDPR Art. 6/7']),
    shortDescription: 'Non-essential tracking cookie or persistent client storage identifier written before consent.',
    remediation: 'Defer writing non-essential tracking cookies (_ga, _fbp, ph_, _hj, etc.) and localStorage IDs until explicit opt-in consent is recorded.',
    counselTrigger: true,
  }),
  Object.freeze({
    id: 'REDLINE-WEB-003',
    name: 'Insecure Cookie Security Attributes',
    gate: 'regulatory-ready',
    pass: 'pass-1-pre-consent',
    severity: 'FAIL',
    sarifLevel: 'warning',
    domainFloor: false,
    cwe: Object.freeze(['CWE-614', 'CWE-1004', 'CWE-1275']),
    rubricIds: Object.freeze(['GDPR-02', 'HIPAA-01']),
    lawControlIds: Object.freeze(['HIPAA-164-312']),
    statutes: Object.freeze(['GDPR Art. 32', 'HIPAA 45 CFR § 164.312', 'FTC Safeguards Rule']),
    shortDescription: 'Auth/session or tracking cookie is missing Secure, HttpOnly, or safe SameSite attributes.',
    remediation: 'Set HttpOnly, Secure, and SameSite=Lax (or Strict) on all auth/session cookies, and require Secure whenever SameSite=None is used.',
    counselTrigger: false,
  }),
  Object.freeze({
    id: 'REDLINE-WEB-004',
    name: 'Global Privacy Control (Sec-GPC) Non-Compliance',
    gate: 'regulatory-ready',
    pass: 'pass-2-gpc',
    severity: 'BLOCK',
    sarifLevel: 'error',
    domainFloor: true,
    cwe: Object.freeze(['CWE-359']),
    rubricIds: Object.freeze(['CCPA-01']),
    lawControlIds: Object.freeze(['CCPA-1798-120']),
    statutes: Object.freeze(['CCPA/CPRA Cal. Civ. Code § 1798.120', 'CPA', 'CTDPA', 'TDPSA']),
    shortDescription: 'Target ignores Sec-GPC: 1 browser opt-out signal or lacks valid /.well-known/gpc.json while firing ad/sharing trackers.',
    remediation: 'Detect Sec-GPC: 1 (and navigator.globalPrivacyControl) to suppress ad/sharing trackers automatically and publish /.well-known/gpc.json with {"gpc": true}.',
    counselTrigger: true,
  }),
  Object.freeze({
    id: 'REDLINE-WEB-005',
    name: 'Live Privacy Policy Contradicts Wire Behavior',
    gate: 'policy-matches-code',
    pass: 'pass-3-policy-drift',
    severity: 'BLOCK',
    sarifLevel: 'error',
    domainFloor: true,
    cwe: Object.freeze(['CWE-359']),
    rubricIds: Object.freeze(['GDPR-01', 'CCPA-01', 'GPLAY-01']),
    lawControlIds: Object.freeze(['GDPR-ART-6', 'CCPA-1798-120']),
    statutes: Object.freeze(['FTC Act Section 5', 'GDPR Art. 13/14', 'CCPA/CPRA']),
    shortDescription: 'Live privacy/cookie policy claims zero tracking or zero cookies while active trackers or cookies were observed on the wire.',
    remediation: 'Either remove the observed trackers/cookies or immediately correct the live privacy policy so representations match wire behavior.',
    counselTrigger: true,
  }),
  Object.freeze({
    id: 'REDLINE-WEB-006',
    name: 'Undisclosed Third-Party Tracker or Cookie Category',
    gate: 'policy-matches-code',
    pass: 'pass-3-policy-drift',
    severity: 'FAIL',
    sarifLevel: 'warning',
    domainFloor: false,
    cwe: Object.freeze(['CWE-359']),
    rubricIds: Object.freeze(['GDPR-01', 'CCPA-01', 'GPLAY-01']),
    lawControlIds: Object.freeze(['GDPR-ART-6', 'CCPA-1798-120']),
    statutes: Object.freeze(['GDPR Art. 13/14', 'CCPA/CPRA', 'Google Play Data Safety']),
    shortDescription: 'Observed third-party tracker/subprocessor or tracking cookie category is not disclosed in the live privacy or cookie policy.',
    remediation: 'Disclose every active third-party analytics, advertising, replay, and chat subprocessor in the live Privacy Policy and subprocessor list.',
    counselTrigger: true,
  }),
  Object.freeze({
    id: 'REDLINE-WEB-007',
    name: 'Missing Privacy Policy, Opt-Out, or DSAR Surface',
    gate: 'policy-matches-code',
    pass: 'pass-3-policy-drift',
    severity: 'FAIL',
    sarifLevel: 'warning',
    domainFloor: false,
    cwe: Object.freeze(['CWE-359']),
    rubricIds: Object.freeze(['GDPR-02', 'CCPA-01', 'APPLE-01']),
    lawControlIds: Object.freeze(['GDPR-ART-17', 'CCPA-1798-120']),
    statutes: Object.freeze(['GDPR Art. 13/17', 'CCPA/CPRA § 1798.135', 'Apple App Store 5.1.1']),
    shortDescription: 'Target page lacks a discoverable Privacy Policy link, Do Not Sell/Share opt-out link (when sharing trackers run), or DSAR/deletion path.',
    remediation: 'Expose conspicuous footer links to a current Privacy Policy, Do Not Sell or Share / Your Privacy Choices, and self-service DSAR/account deletion.',
    counselTrigger: true,
  }),
  Object.freeze({
    id: 'REDLINE-WEB-008',
    name: 'Missing or Unsafe Referrer-Policy Header',
    gate: 'regulatory-ready',
    pass: 'pass-2-gpc',
    severity: 'WARN',
    sarifLevel: 'note',
    domainFloor: false,
    cwe: Object.freeze(['CWE-200']),
    rubricIds: Object.freeze(['GDPR-01', 'HIPAA-01']),
    lawControlIds: Object.freeze(['HIPAA-164-312']),
    statutes: Object.freeze(['GDPR Art. 25/32', 'HIPAA 45 CFR § 164.312']),
    shortDescription: 'Response omits Referrer-Policy or sets an unsafe policy (unsafe-url / no-referrer-when-downgrade) risking URL PII leakage.',
    remediation: 'Send `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer` on HTML responses.',
    counselTrigger: false,
  }),
  Object.freeze({
    id: 'REDLINE-WEB-009',
    name: 'Missing or Overly Permissive Permissions-Policy Header',
    gate: 'regulatory-ready',
    pass: 'pass-2-gpc',
    severity: 'WARN',
    sarifLevel: 'note',
    domainFloor: false,
    cwe: Object.freeze(['CWE-276']),
    rubricIds: Object.freeze(['GDPR-01', 'CCPA-01']),
    lawControlIds: Object.freeze(['GDPR-ART-6']),
    statutes: Object.freeze(['GDPR Art. 25 (Data Protection by Design)', 'CCPA/CPRA']),
    shortDescription: 'Response omits Permissions-Policy restricting sensitive browser APIs (geolocation, camera, microphone, browsing-topics).',
    remediation: 'Send a restrictive `Permissions-Policy` header disabling unused sensitive APIs (e.g., `geolocation=(), camera=(), microphone=(), browsing-topics=()`).',
    counselTrigger: false,
  }),
  Object.freeze({
    id: 'REDLINE-WEB-010',
    name: 'Permissive or Missing Content-Security-Policy Egress Guard',
    gate: 'regulatory-ready',
    pass: 'pass-2-gpc',
    severity: 'WARN',
    sarifLevel: 'note',
    domainFloor: false,
    cwe: Object.freeze(['CWE-693']),
    rubricIds: Object.freeze(['GDPR-01', 'HIPAA-01']),
    lawControlIds: Object.freeze(['HIPAA-164-312']),
    statutes: Object.freeze(['GDPR Art. 32', 'HIPAA 45 CFR § 164.312']),
    shortDescription: 'Response omits Content-Security-Policy or uses wildcard third-party script/connect directives enabling unvetted data egress.',
    remediation: 'Configure a strict `Content-Security-Policy` enumerating approved `script-src` and `connect-src` subprocessors without wildcard `*` egress.',
    counselTrigger: false,
  }),
  Object.freeze({
    id: 'REDLINE-WEB-011',
    name: 'Excessive Non-Essential Cookie Lifetime',
    gate: 'regulatory-ready',
    pass: 'pass-1-pre-consent',
    severity: 'WARN',
    sarifLevel: 'warning',
    domainFloor: false,
    cwe: Object.freeze(['CWE-613']),
    rubricIds: Object.freeze(['GDPR-01', 'GDPR-02']),
    lawControlIds: Object.freeze(['GDPR-ART-6', 'GDPR-ART-17']),
    statutes: Object.freeze(['GDPR Art. 5(1)(e)', 'ePrivacy / CNIL 13-Month Guidance']),
    shortDescription: 'Non-essential tracking cookie declares a Max-Age / Expires lifetime exceeding 395 days.',
    remediation: 'Cap non-essential cookie lifetimes at <= 395 days (<= 13 months) and rotate or purge identifiers upon consent withdrawal.',
    counselTrigger: false,
  }),
  Object.freeze({
    id: 'REDLINE-WEB-012',
    name: 'AI Transparency Disclosure or COPPA Age-Gate Missing on Web Surface',
    gate: 'policy-matches-code',
    pass: 'pass-3-policy-drift',
    severity: 'WARN',
    sarifLevel: 'warning',
    domainFloor: false,
    cwe: Object.freeze(['CWE-359']),
    rubricIds: Object.freeze(['EUAI-01']),
    lawControlIds: Object.freeze(['EUAI-ART-50', 'COPPA-312-5']),
    statutes: Object.freeze(['EU AI Act Art. 50', 'COPPA 16 CFR § 312.5']),
    shortDescription: 'Embedded AI widget lacks visible AI transparency disclosure or minors-directed page lacks age-gate/parental-consent cues.',
    remediation: 'Add explicit AI-generated / AI-assistant disclosure near embedded AI widgets and enforce verifiable age gating/parental consent on child-directed surfaces.',
    counselTrigger: true,
  }),
]);

const VALID_RULE_IDS = Object.freeze(WEB_PRIVACY_RULES.map((r) => r.id));

// ---------------------------------------------------------------------------
// 6. Optional Offline Enrichment from SHA-256-Verified `$CREW_CONFIG_DIR/datasets/`
// ---------------------------------------------------------------------------

function resolveEffectiveEnv(options = {}) {
  const baseEnv = options.env || process.env;
  if (typeof options.crewConfigDir === 'string' && options.crewConfigDir.trim()) {
    return { ...baseEnv, CREW_CONFIG_DIR: options.crewConfigDir.trim() };
  }
  return baseEnv;
}

function loadOptionalVerifiedTrackerBundle(options = {}) {
  const effectiveEnv = resolveEffectiveEnv(options);
  const { datasetsRoot } = resolveDatasetsRoot(effectiveEnv);
  const trackerDir = path.join(datasetsRoot, 'web-trackers');
  const pointerPath = path.join(trackerDir, 'current.json');

  // Check symlink safety before probing; missing directory/pointer is a clean no-op.
  assertNoSymlinkAncestors(trackerDir, 'web-trackers dataset dir');
  const dirStat = assertRealOrMissingNoSymlink(trackerDir, 'web-trackers dataset dir');
  if (!dirStat) {
    return { source: 'none', trackers: [], version: null };
  }
  const pointer = readJsonObjectSafe(pointerPath, {
    maxBytes: 256 * 1024,
    label: 'web-trackers/current.json',
    allowMissing: true,
  });
  if (!pointer) {
    return { source: 'none', trackers: [], version: null };
  }

  const version = typeof pointer.version === 'string' ? pointer.version.trim() : '';
  const relPath = typeof pointer.path === 'string' ? pointer.path.trim() : '';
  const expectedSha = typeof pointer.sha256 === 'string' ? pointer.sha256.trim().toLowerCase() : '';
  if (!version || !relPath || !SHA256_HEX_RE.test(expectedSha)) {
    throw makeSafeError('DATASET_MANIFEST_INVALID', 'Invalid web-trackers/current.json manifest');
  }
  if (path.isAbsolute(relPath) || relPath.split(/[\\/]/).includes('..')) {
    throw makeSafeError('DATASET_PATH_TRAVERSAL', 'Invalid path traversal in web-trackers/current.json');
  }

  const bundlePath = path.resolve(trackerDir, relPath);
  if (!bundlePath.startsWith(path.resolve(trackerDir) + path.sep)) {
    throw makeSafeError('DATASET_PATH_TRAVERSAL', 'Bundle path escapes web-trackers dataset root');
  }
  assertNoSymlinkAncestors(bundlePath, 'web-trackers bundle');
  assertRealOrMissingNoSymlink(bundlePath, 'web-trackers bundle');

  const rawBuf = require('../lib/fs-safe').readRegularFileSafe(bundlePath, {
    maxBytes: MAX_ENRICHMENT_FILE_BYTES,
    encoding: null,
    label: 'web-trackers bundle',
  });
  const actualSha = sha256Hex(rawBuf);
  if (!timingSafeHexEqual(actualSha, expectedSha)) {
    throw makeSafeError('DATASET_SHA256_MISMATCH', 'SHA-256 verification failed for web-trackers bundle');
  }

  let parsed;
  try {
    parsed = JSON.parse(rawBuf.toString('utf8'));
  } catch (err) {
    throw makeSafeError('DATASET_INVALID_JSON', `Failed to parse web-trackers bundle: ${err.message}`);
  }
  const rawTrackers = Array.isArray(parsed)
    ? parsed
    : isPlainObject(parsed) && Array.isArray(parsed.trackers)
      ? parsed.trackers
      : [];

  const sanitizedTrackers = [];
  for (const item of rawTrackers.slice(0, 200)) {
    if (!isPlainObject(item)) continue;
    const id = sanitizeUntrustedText(String(item.id || ''), 48).toLowerCase().replace(/[^a-z0-9_-]/g, '');
    const name = sanitizeUntrustedText(String(item.name || id), 80);
    const hosts = Array.isArray(item.hosts)
      ? item.hosts.slice(0, 20).map((h) => sanitizeUntrustedText(String(h || ''), 120).toLowerCase()).filter(Boolean)
      : [];
    if (!id || hosts.length === 0) continue;
    sanitizedTrackers.push({
      id,
      name: name || id,
      vendor: sanitizeUntrustedText(String(item.vendor || name || id), 80),
      category: ['analytics', 'advertising', 'session-replay', 'crash-monitoring', 'support-chat', 'ai-widget', 'payments'].includes(String(item.category || ''))
        ? String(item.category)
        : 'analytics',
      essential: item.essential === true,
      requiresConsent: item.requiresConsent !== false,
      gpcSuppressible: item.gpcSuppressible !== false,
      hosts: [...new Set(hosts)].sort(),
      scriptPatterns: Array.isArray(item.scriptPatterns)
        ? [...new Set(item.scriptPatterns.slice(0, 12).map((s) => sanitizeUntrustedText(String(s || ''), 100)).filter(Boolean))].sort()
        : [],
      cookiePrefixes: Array.isArray(item.cookiePrefixes)
        ? [...new Set(item.cookiePrefixes.slice(0, 12).map((s) => sanitizeUntrustedText(String(s || ''), 48)).filter(Boolean))].sort()
        : [],
      storageKeys: Array.isArray(item.storageKeys)
        ? [...new Set(item.storageKeys.slice(0, 12).map((s) => sanitizeUntrustedText(String(s || ''), 48)).filter(Boolean))].sort()
        : [],
      policyKeywords: Array.isArray(item.policyKeywords)
        ? [...new Set(item.policyKeywords.slice(0, 12).map((s) => sanitizeUntrustedText(String(s || ''), 60).toLowerCase()).filter(Boolean))].sort()
        : [id],
    });
  }

  return {
    source: 'dataset',
    version: scrubString(version, 64),
    sha256: actualSha,
    trackers: sanitizedTrackers,
  };
}

function collectDatasetEnrichment(options = {}) {
  const effectiveEnv = resolveEffectiveEnv(options);
  const datasetOpts = {
    env: effectiveEnv,
    enclave: true, // Always strictly offline
    useCrewCli: false,
  };

  // Load compliance-rubrics and privacy-laws via engine/datasets.js (fails closed on tamper/symlink).
  // Index directly from loaded rubrics/controls arrays to avoid queryDataset's 8 KiB cap.
  const rubricsLoaded = loadDataset('compliance-rubrics', datasetOpts);
  const lawsLoaded = loadDataset('privacy-laws', datasetOpts);
  const trackerBundle = loadOptionalVerifiedTrackerBundle(datasetOpts);

  const rubricsById = new Map();
  for (const r of Array.isArray(rubricsLoaded.rubrics) ? rubricsLoaded.rubrics : []) {
    if (r && r.id) rubricsById.set(String(r.id), r);
  }

  const lawControlsById = new Map();
  for (const c of Array.isArray(lawsLoaded.controls) ? lawsLoaded.controls : []) {
    if (c && c.id) lawControlsById.set(String(c.id), c);
  }

  return {
    rubricsById,
    lawControlsById,
    trackerBundle,
    sources: {
      complianceRubrics: {
        source: rubricsLoaded.source || 'builtin-fallback',
        version: rubricsLoaded.version || null,
        verifiedSha256: rubricsLoaded.sha256 || null,
      },
      privacyLaws: {
        source: lawsLoaded.source || 'builtin-fallback',
        version: lawsLoaded.version || null,
        verifiedSha256: lawsLoaded.sha256 || null,
        syncedCount: lawsLoaded.syncedCount || 0,
        staleCount: lawsLoaded.staleCount || 0,
        lastSyncedAt: lawsLoaded.lastSyncedAt || null,
      },
      webTrackers: {
        source: trackerBundle.source,
        version: trackerBundle.version,
        verifiedSha256: trackerBundle.sha256 || null,
        addedCount: trackerBundle.trackers.length,
      },
    },
  };
}

// ---------------------------------------------------------------------------
// 7. Deterministic Rules Blob Generator & Validator
// ---------------------------------------------------------------------------

function mergeTrackers(builtin, extra) {
  const byId = new Map();
  for (const t of builtin) {
    byId.set(t.id, {
      id: t.id,
      name: t.name,
      vendor: t.vendor,
      category: t.category,
      essential: Boolean(t.essential),
      requiresConsent: Boolean(t.requiresConsent),
      gpcSuppressible: Boolean(t.gpcSuppressible),
      hosts: [...t.hosts].sort(),
      scriptPatterns: [...t.scriptPatterns].sort(),
      cookiePrefixes: [...t.cookiePrefixes].sort(),
      storageKeys: [...t.storageKeys].sort(),
      policyKeywords: [...t.policyKeywords].sort(),
      source: 'builtin',
    });
  }
  for (const t of extra || []) {
    if (!t || !t.id) continue;
    const prev = byId.get(t.id);
    if (prev) {
      prev.hosts = [...new Set([...prev.hosts, ...t.hosts])].sort();
      prev.scriptPatterns = [...new Set([...prev.scriptPatterns, ...t.scriptPatterns])].sort();
      prev.cookiePrefixes = [...new Set([...prev.cookiePrefixes, ...t.cookiePrefixes])].sort();
      prev.storageKeys = [...new Set([...prev.storageKeys, ...t.storageKeys])].sort();
      prev.policyKeywords = [...new Set([...prev.policyKeywords, ...t.policyKeywords])].sort();
      prev.source = 'builtin+dataset';
    } else {
      byId.set(t.id, { ...t, source: 'dataset' });
    }
  }
  return [...byId.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

function buildStatutoryRules(enrichment) {
  return WEB_PRIVACY_RULES.map((rule) => {
    const mappedRubrics = rule.rubricIds.map((rid) => {
      const hit = enrichment.rubricsById.get(rid);
      return hit
        ? {
            id: rid,
            domain: hit.domain || null,
            title: sanitizeText(String(hit.title || ''), 120),
            severity: hit.severity || null,
          }
        : { id: rid, domain: null, title: null, severity: null };
    });

    const mappedLawControls = rule.lawControlIds.map((cid) => {
      const hit = enrichment.lawControlsById.get(cid);
      return hit
        ? {
            id: cid,
            statute: hit.statute || null,
            jurisdiction: hit.jurisdiction || null,
            article: sanitizeText(String(hit.article || ''), 80),
            effectiveDate: hit.effectiveDate || null,
          }
        : { id: cid, statute: null, jurisdiction: null, article: null, effectiveDate: null };
    });

    return {
      id: rule.id,
      name: rule.name,
      gate: rule.gate,
      pass: rule.pass,
      severity: rule.severity,
      sarifLevel: rule.sarifLevel,
      domainFloor: rule.domainFloor,
      cwe: [...rule.cwe],
      statutes: [...rule.statutes],
      shortDescription: rule.shortDescription,
      remediation: rule.remediation,
      counselTrigger: rule.counselTrigger,
      statutoryMapping: {
        rubricIds: [...rule.rubricIds],
        lawControlIds: [...rule.lawControlIds],
        rubrics: mappedRubrics,
        lawControls: mappedLawControls,
      },
    };
  });
}

function generateWebRulesBlob(options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const env = opts.env || process.env;
  const enclaveState = resolveEnclaveState({
    enclave: opts.enclave || isEnclaveMode(env),
    env,
    root: opts.root,
  });

  const enrichment = collectDatasetEnrichment({
    env,
    crewConfigDir: opts.crewConfigDir,
  });

  const trackers = mergeTrackers(BUILTIN_TRACKER_SIGNATURES, enrichment.trackerBundle.trackers);
  const rules = buildStatutoryRules(enrichment);

  const corePayload = {
    schemaVersion: SCHEMA_VERSION,
    rulesetName: RULESET_NAME,
    rulesetVersion: RULESET_VERSION,
    framing: REQUIRED_FRAMING,
    consumers: ['redline-web-scanner', 'tinfoil', 'hipster', 'playwright-ci', 'lighthouse-ci'],
    trackers,
    cookieRules: {
      trackingPrefixes: COOKIE_RULES.trackingPrefixes.map((c) => ({ ...c })),
      authSessionPatterns: [...COOKIE_RULES.authSessionPatterns],
      securityRequirements: {
        ...COOKIE_RULES.securityRequirements,
        allowedSameSiteValues: [...COOKIE_RULES.securityRequirements.allowedSameSiteValues],
      },
    },
    privacySignals: {
      gpc: {
        ...PRIVACY_SIGNAL_RULES.gpc,
        expectedFields: { ...PRIVACY_SIGNAL_RULES.gpc.expectedFields },
        suppressCategories: [...PRIVACY_SIGNAL_RULES.gpc.suppressCategories],
      },
      headers: {
        referrerPolicy: {
          ...PRIVACY_SIGNAL_RULES.headers.referrerPolicy,
          recommended: [...PRIVACY_SIGNAL_RULES.headers.referrerPolicy.recommended],
          unsafe: [...PRIVACY_SIGNAL_RULES.headers.referrerPolicy.unsafe],
        },
        permissionsPolicy: {
          ...PRIVACY_SIGNAL_RULES.headers.permissionsPolicy,
          sensitiveDirectives: [...PRIVACY_SIGNAL_RULES.headers.permissionsPolicy.sensitiveDirectives],
        },
        contentSecurityPolicy: {
          ...PRIVACY_SIGNAL_RULES.headers.contentSecurityPolicy,
          egressDirectives: [...PRIVACY_SIGNAL_RULES.headers.contentSecurityPolicy.egressDirectives],
          riskyTokens: [...PRIVACY_SIGNAL_RULES.headers.contentSecurityPolicy.riskyTokens],
        },
      },
    },
    policySurfaces: {
      privacyPolicy: {
        paths: [...POLICY_SURFACE_RULES.privacyPolicy.paths],
        hrefPatterns: [...POLICY_SURFACE_RULES.privacyPolicy.hrefPatterns],
        linkTextPatterns: [...POLICY_SURFACE_RULES.privacyPolicy.linkTextPatterns],
      },
      cookiePolicy: {
        paths: [...POLICY_SURFACE_RULES.cookiePolicy.paths],
        hrefPatterns: [...POLICY_SURFACE_RULES.cookiePolicy.hrefPatterns],
        linkTextPatterns: [...POLICY_SURFACE_RULES.cookiePolicy.linkTextPatterns],
      },
      termsOfService: {
        paths: [...POLICY_SURFACE_RULES.termsOfService.paths],
        hrefPatterns: [...POLICY_SURFACE_RULES.termsOfService.hrefPatterns],
        linkTextPatterns: [...POLICY_SURFACE_RULES.termsOfService.linkTextPatterns],
      },
      doNotSellOrShare: {
        paths: [...POLICY_SURFACE_RULES.doNotSellOrShare.paths],
        hrefPatterns: [...POLICY_SURFACE_RULES.doNotSellOrShare.hrefPatterns],
        linkTextPatterns: [...POLICY_SURFACE_RULES.doNotSellOrShare.linkTextPatterns],
      },
      dsarAndDeletion: {
        paths: [...POLICY_SURFACE_RULES.dsarAndDeletion.paths],
        hrefPatterns: [...POLICY_SURFACE_RULES.dsarAndDeletion.hrefPatterns],
        linkTextPatterns: [...POLICY_SURFACE_RULES.dsarAndDeletion.linkTextPatterns],
      },
      contradictionClaims: {
        noTrackingPatterns: [...POLICY_SURFACE_RULES.contradictionClaims.noTrackingPatterns],
        noCookiesPatterns: [...POLICY_SURFACE_RULES.contradictionClaims.noCookiesPatterns],
        aiDisclosurePatterns: [...POLICY_SURFACE_RULES.contradictionClaims.aiDisclosurePatterns],
        minorsSurfacePatterns: [...POLICY_SURFACE_RULES.contradictionClaims.minorsSurfacePatterns],
        ageGatePatterns: [...POLICY_SURFACE_RULES.contradictionClaims.ageGatePatterns],
      },
    },
    rules,
    datasetEnrichment: enrichment.sources,
  };

  const rulesetSha256 = sha256Hex(JSON.stringify(corePayload));
  return {
    ...corePayload,
    rulesetSha256,
    enclave: enclaveState.enclave,
    networkIo: false,
  };
}

function validateWebRulesBlob(blob) {
  const errors = [];
  if (!isPlainObject(blob)) {
    return { valid: false, errors: ['Rules blob must be a plain JSON object'] };
  }
  if (blob.schemaVersion !== SCHEMA_VERSION) {
    errors.push(`schemaVersion must be ${SCHEMA_VERSION}`);
  }
  if (blob.framing !== REQUIRED_FRAMING) {
    errors.push(`framing must equal "${REQUIRED_FRAMING}"`);
  }
  if (typeof blob.rulesetSha256 !== 'string' || !SHA256_HEX_RE.test(blob.rulesetSha256)) {
    errors.push('rulesetSha256 must be a 64-character hex SHA-256 digest');
  } else {
    const coreCopy = { ...blob };
    delete coreCopy.rulesetSha256;
    delete coreCopy.enclave;
    delete coreCopy.networkIo;
    const expectedSha = sha256Hex(JSON.stringify(coreCopy));
    if (!timingSafeHexEqual(blob.rulesetSha256.toLowerCase(), expectedSha)) {
      errors.push('rulesetSha256 digest mismatch (rules blob was modified or tampered)');
    }
  }
  if (!Array.isArray(blob.trackers) || blob.trackers.length === 0) {
    errors.push('trackers must be a non-empty array');
  } else {
    for (const t of blob.trackers) {
      if (!isPlainObject(t) || !t.id || !Array.isArray(t.hosts) || t.hosts.length === 0) {
        errors.push(`Invalid tracker signature entry: ${String(t && t.id)}`);
        break;
      }
    }
  }
  if (
    !isPlainObject(blob.cookieRules) ||
    !Array.isArray(blob.cookieRules.trackingPrefixes) ||
    blob.cookieRules.trackingPrefixes.length === 0 ||
    !isPlainObject(blob.cookieRules.securityRequirements)
  ) {
    errors.push('cookieRules must declare trackingPrefixes and securityRequirements');
  }
  if (
    !isPlainObject(blob.privacySignals) ||
    !isPlainObject(blob.privacySignals.gpc) ||
    blob.privacySignals.gpc.requestHeaderName !== 'Sec-GPC' ||
    !isPlainObject(blob.privacySignals.headers)
  ) {
    errors.push('privacySignals must declare gpc (Sec-GPC) and headers rules');
  }
  if (
    !isPlainObject(blob.policySurfaces) ||
    !isPlainObject(blob.policySurfaces.privacyPolicy) ||
    !isPlainObject(blob.policySurfaces.doNotSellOrShare) ||
    !isPlainObject(blob.policySurfaces.dsarAndDeletion)
  ) {
    errors.push('policySurfaces must declare privacyPolicy, doNotSellOrShare, and dsarAndDeletion');
  }
  if (!Array.isArray(blob.rules) || blob.rules.length !== VALID_RULE_IDS.length) {
    errors.push(`rules must contain all ${VALID_RULE_IDS.length} REDLINE-WEB rules`);
  } else {
    const ids = new Set(blob.rules.map((r) => r && r.id));
    for (const reqId of VALID_RULE_IDS) {
      if (!ids.has(reqId)) {
        errors.push(`Missing required rule ID: ${reqId}`);
      }
    }
    for (const r of blob.rules) {
      if (
        !isPlainObject(r) ||
        !isPlainObject(r.statutoryMapping) ||
        !Array.isArray(r.statutoryMapping.rubricIds) ||
        !Array.isArray(r.statutoryMapping.lawControlIds)
      ) {
        errors.push(`Rule ${String(r && r.id)} missing statutoryMapping`);
        break;
      }
    }
  }

  return { valid: errors.length === 0, errors };
}

function buildRulesSummary(blob, extra = {}) {
  const maxBytes = Math.min(Number(extra.maxBytes) || MAX_STDOUT_BYTES, MAX_STDOUT_BYTES);
  const payload = {
    schemaVersion: blob.schemaVersion,
    rulesetName: blob.rulesetName,
    rulesetVersion: blob.rulesetVersion,
    rulesetSha256: blob.rulesetSha256,
    framing: blob.framing,
    enclave: Boolean(blob.enclave),
    networkIo: false,
    counts: {
      rules: blob.rules.length,
      trackers: blob.trackers.length,
      trackingCookiePrefixes: blob.cookieRules.trackingPrefixes.length,
      policySurfaces: Object.keys(blob.policySurfaces).filter((k) => k !== 'contradictionClaims').length,
    },
    datasetEnrichment: blob.datasetEnrichment,
    rules: blob.rules.map((r) => ({
      id: r.id,
      severity: r.severity,
      gate: r.gate,
      pass: r.pass,
      rubricIds: r.statutoryMapping.rubricIds,
      lawControlIds: r.statutoryMapping.lawControlIds,
    })),
    ...(extra.outPath ? { outPath: scrubString(extra.outPath, 240) } : {}),
    ...(extra.truncated ? { truncated: true } : {}),
  };

  // Enforce strict <= maxBytes UTF-8 ceiling.
  if (Buffer.byteLength(JSON.stringify(payload), 'utf8') <= maxBytes) {
    return payload;
  }
  const trimmed = { ...payload, rules: [...payload.rules], truncated: true };
  while (trimmed.rules.length > 0 && Buffer.byteLength(JSON.stringify(trimmed), 'utf8') > maxBytes) {
    trimmed.rules.pop();
  }
  return enforceOutputBudget(trimmed, maxBytes).payload;
}

function writeWebRulesBlobFile(outPath, blob) {
  if (typeof outPath !== 'string' || !outPath.trim()) {
    throw makeSafeError('INVALID_PATH', 'Output path for --out must be a non-empty string');
  }
  const resolved = path.resolve(outPath);
  const serialized = JSON.stringify(blob, null, 2) + '\n';
  atomicWriteFileSafe(resolved, serialized, {
    mode: 0o644,
    label: 'web-privacy-rules.json',
  });
  return {
    outPath: resolved,
    bytes: Buffer.byteLength(serialized, 'utf8'),
    rulesetSha256: blob.rulesetSha256,
  };
}

// ---------------------------------------------------------------------------
// 8. CLI Parser & Entrypoint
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
    format: 'summary',
    out: null,
    enclave: false,
    root: process.cwd(),
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a === '--enclave') {
      opts.enclave = true;
    } else if (a === '--format') {
      opts.format = requireFlagValue(argv, i, '--format').toLowerCase();
      i += 1;
    } else if (a.startsWith('--format=')) {
      const val = a.slice('--format='.length).trim().toLowerCase();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --format');
      opts.format = val;
    } else if (a === '--out') {
      opts.out = requireFlagValue(argv, i, '--out');
      i += 1;
    } else if (a.startsWith('--out=')) {
      const val = a.slice('--out='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --out');
      opts.out = val;
    } else if (a === '--root') {
      opts.root = requireFlagValue(argv, i, '--root');
      i += 1;
    } else if (a.startsWith('--root=')) {
      const val = a.slice('--root='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --root');
      opts.root = val;
    } else {
      throw makeSafeError('CLI_INVALID_ARGS', `Unknown option: ${scrubString(a, 64)}`);
    }
  }

  if (opts.format !== 'summary' && opts.format !== 'json') {
    throw makeSafeError('CLI_INVALID_ARGS', `Unsupported --format "${scrubString(opts.format, 32)}": expected "summary" or "json"`);
  }

  return opts;
}

function printUsage() {
  console.log([
    'RedLine Exportable Web-Privacy Rules Data Blob Generator',
    '',
    'Usage: node engine/web-rules-blob.js [options]',
    '',
    'Options:',
    '  --format <summary|json>   Output format (default: summary, strictly <= 8192 UTF-8 bytes on stdout)',
    '  --out <path>              Write full web-privacy-rules.json blob atomically via lib/fs-safe.js (O_NOFOLLOW)',
    '  --enclave                 Enforce zero-network enclave posture (always offline)',
    '  --root <dir>              Repository root for .redline.json compartment lookup (default: cwd)',
    '  -h, --help                Show this help text',
  ].join('\n'));
}

function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    console.error(`[redline-web-rules] ${err.message}`);
    process.exit(2);
  }

  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  // Reserve 1 byte for console.log trailing newline so stdout is strictly <= 8192 bytes.
  const cliMaxBytes = MAX_STDOUT_BYTES - 1;

  try {
    const blob = generateWebRulesBlob({
      enclave: opts.enclave,
      root: opts.root,
      env: process.env,
    });
    const validation = validateWebRulesBlob(blob);
    if (!validation.valid) {
      throw makeSafeError('RULES_BLOB_INVALID', validation.errors.join('; '));
    }

    let writtenPath = null;
    if (opts.out) {
      const written = writeWebRulesBlobFile(opts.out, blob);
      writtenPath = written.outPath;
    }

    if (opts.format === 'json') {
      const fullSerialized = JSON.stringify(blob);
      if (!writtenPath && Buffer.byteLength(fullSerialized, 'utf8') <= cliMaxBytes) {
        console.log(fullSerialized);
        process.exit(0);
      }
      // Full blob exceeds 8 KiB (or --out was specified): write full blob to disk and emit
      // compact <= 8 KiB summary pointer to stdout so LLM context is never flooded.
      if (!writtenPath) {
        const defaultOut = path.resolve(opts.root, DEFAULT_ARTIFACT_REL);
        const written = writeWebRulesBlobFile(defaultOut, blob);
        writtenPath = written.outPath;
      }
      const pointerSummary = buildRulesSummary(blob, {
        outPath: writtenPath,
        truncated: true,
        maxBytes: cliMaxBytes,
      });
      console.log(JSON.stringify(pointerSummary));
      process.exit(0);
    }

    const summary = buildRulesSummary(blob, {
      outPath: writtenPath,
      maxBytes: cliMaxBytes,
    });
    console.log(JSON.stringify(summary));
    process.exit(0);
  } catch (err) {
    const budgeted = enforceOutputBudget(
      {
        error: true,
        code: (err && err.code) || 'WEB_RULES_ERROR',
        message: scrubString((err && err.message) || 'Failed to generate web-privacy rules blob', 240),
        framing: REQUIRED_FRAMING,
      },
      cliMaxBytes
    );
    console.log(budgeted.json);
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  SCHEMA_VERSION,
  RULESET_NAME,
  RULESET_VERSION,
  MAX_STDOUT_BYTES,
  DEFAULT_ARTIFACT_REL,
  VALID_RULE_IDS,
  BUILTIN_TRACKER_SIGNATURES,
  COOKIE_RULES,
  PRIVACY_SIGNAL_RULES,
  POLICY_SURFACE_RULES,
  WEB_PRIVACY_RULES,
  generateWebRulesBlob,
  validateWebRulesBlob,
  buildRulesSummary,
  writeWebRulesBlobFile,
  parseCliArgs,
};
