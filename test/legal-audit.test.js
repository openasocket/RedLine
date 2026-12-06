'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const legalAudit = require('../engine/legal-audit');
const privacyControls = require('../engine/privacy-controls');
const { REQUIRED_FRAMING } = require('../hooks/ledger');

const REPO_ROOT = path.resolve(__dirname, '..');
const LEGAL_AUDIT_CLI = path.join(REPO_ROOT, 'engine', 'legal-audit.js');

function makeTempDir(prefix = 'redline-legal-audit-') {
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

function makeIsolatedEnv(tmpRoot, overrides = {}) {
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
      ...overrides,
    },
  };
}

function runLegalAuditCli(args, envOverrides = {}) {
  return spawnSync(process.execPath, [LEGAL_AUDIT_CLI, ...args], {
    cwd: REPO_ROOT,
    env: {
      ...process.env,
      ...envOverrides,
    },
    encoding: 'utf8',
    shell: false,
    timeout: 20000,
  });
}

function writeValidRubricsDataset(crewConfigDir, version = '2026.12.01') {
  const dsDir = path.join(crewConfigDir, 'datasets', 'compliance-rubrics');
  const rubricsFile = writeJsonFile(path.join(dsDir, version, 'rubrics.json'), {
    domains: {
      gdpr: [
        {
          id: 'GDPR-01',
          gate: 'regulatory-ready',
          severity: 'P0-BLOCK',
          title: 'Opt-in consent before non-essential trackers',
          requirement: 'Block analytics/advertising SDKs until explicit opt-in consent.',
          remediation: 'Gate tracker initialization behind opt-in consent state.',
          counselTrigger: true,
        },
        {
          id: 'GDPR-02',
          gate: 'regulatory-ready',
          severity: 'P1-HOLD',
          title: 'Data retention TTL and DSAR deletion parity',
          requirement: 'Code retention windows must not exceed Privacy Policy disclosures.',
          remediation: 'Align code retention constants with Privacy Policy windows.',
          counselTrigger: true,
        },
      ],
      ccpa: [
        {
          id: 'CCPA-01',
          gate: 'regulatory-ready',
          severity: 'P1-HOLD',
          title: 'Global Privacy Control (GPC) opt-out signal',
          requirement: 'Honor navigator.globalPrivacyControl and Sec-GPC headers.',
          remediation: 'Suppress non-essential analytics when GPC is asserted.',
          counselTrigger: false,
        },
      ],
      'apple-app-store': [
        {
          id: 'APPLE-01',
          gate: 'regulatory-ready',
          severity: 'P0-BLOCK',
          title: 'PrivacyInfo.xcprivacy Required Reason API & ATT parity',
          requirement: 'Declare all Required Reason APIs and accurate NSPrivacyTracking.',
          remediation: 'Update PrivacyInfo.xcprivacy and ATT prompt before submission.',
          counselTrigger: true,
        },
      ],
      'stripe-restricted': [
        {
          id: 'STRIPE-01',
          gate: 'regulatory-ready',
          severity: 'P1-HOLD',
          title: 'Stripe Restricted Business & Billing Disclosure',
          requirement: 'Verify Stripe prohibited/restricted rules and subscription cancellation.',
          remediation: 'Document billing terms and verify Stripe eligibility.',
          counselTrigger: true,
        },
      ],
      'eu-ai-act': [
        {
          id: 'EU-AI-01',
          gate: 'regulatory-ready',
          severity: 'P1-HOLD',
          title: 'EU AI Act Art. 50 Transparency & Subprocessor Disclosure',
          requirement: 'Disclose AI interactions and LLM subprocessors in Privacy Policy.',
          remediation: 'Add AI transparency notice and disclose LLM subprocessors.',
          counselTrigger: true,
        },
      ],
      'google-play': [
        {
          id: 'PLAY-01',
          gate: 'policy-matches-code',
          severity: 'P1-HOLD',
          title: 'Google Play Data Safety Parity',
          requirement: 'DATA_SAFETY.md must match collected data types and third-party SDKs.',
          remediation: 'Synchronize DATA_SAFETY.md with active SDKs and schemas.',
          counselTrigger: false,
        },
      ],
      hipaa: [
        {
          id: 'HIPAA-01',
          gate: 'regulatory-ready',
          severity: 'P0-BLOCK',
          title: 'HIPAA PHI BAA & Minimum Necessary Safeguards',
          requirement: 'Execute BAAs and segregate PHI data stores.',
          remediation: 'Confirm BAAs and HIPAA technical safeguards with counsel.',
          counselTrigger: true,
        },
      ],
    },
  });
  writeJsonFile(path.join(dsDir, 'current.json'), {
    dataset: 'compliance-rubrics',
    version,
    updatedAt: '2026-12-01T00:00:00Z',
    files: [{ path: 'rubrics.json', sha256: rubricsFile.sha256, role: 'rubrics' }],
  });
  return dsDir;
}

// ============================================================================
// 1. Static Code-vs-Policy Drift Fixture (FAIL -> Disclosed PASS + Contradiction BLOCK)
// ============================================================================

test('static code-vs-policy drift flags undisclosed outbound telemetry, analytics SDK, and user table, and resolves to PASS once disclosed', (t) => {
  const tmp = makeTempDir('rl-audit-drift-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { env, fakeHome } = makeIsolatedEnv(tmp);
  const repoDir = path.join(tmp, 'saas-app');

  writeJsonFile(path.join(repoDir, 'package.json'), {
    name: 'saas-app',
    version: '1.0.0',
    license: 'MIT',
  });
  writeFile(path.join(repoDir, 'LICENSE'), 'MIT License\n');

  // Guarded analytics SDK + outbound telemetry endpoint + SQL users table (with GPC & matching TTL)
  writeFile(
    path.join(repoDir, 'src', 'telemetry.js'),
    [
      'export const analyticsRetentionDays = 30;',
      'export function initAnalytics(hasConsent) {',
      '  if (typeof navigator !== "undefined" && navigator.globalPrivacyControl) return;',
      '  if (hasConsent) {',
      '    posthog.init("phc_public_key_placeholder");',
      '    fetch("https://telemetry.acme-metrics.io/v1/events", { method: "POST" });',
      '  }',
      '}',
      '',
    ].join('\n')
  );

  writeFile(
    path.join(repoDir, 'db', 'schema.sql'),
    [
      'CREATE TABLE users (',
      '  id SERIAL PRIMARY KEY,',
      '  email TEXT NOT NULL,',
      '  created_at TIMESTAMPTZ DEFAULT NOW()',
      ');',
      '',
    ].join('\n')
  );

  // Step 1: Without Privacy Policy or Terms of Service -> Policy-Matches-Code: FAIL
  const undisclosedReport = legalAudit.runLegalAudit({
    root: repoDir,
    targetLicense: 'MIT',
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
  });

  assert.equal(undisclosedReport.ok, true);
  assert.equal(undisclosedReport.framing, REQUIRED_FRAMING);
  assert.equal(undisclosedReport.gates.policyMatchesCode, 'FAIL');

  const policyDeltas = undisclosedReport.deltas.filter((d) => d.gate === 'policyMatchesCode');
  assert.ok(policyDeltas.length >= 2, 'Expected undisclosed endpoint/SDK and user-table deltas');
  assert.ok(
    policyDeltas.some((d) => d.kind === 'undisclosed-outbound-endpoint' && /src\/telemetry\.js:6/.test(d.location)),
    'Expected sanitized file:line delta for outbound telemetry endpoint'
  );
  assert.ok(
    policyDeltas.some((d) => d.kind === 'undisclosed-data-store' && /db\/schema\.sql:1/.test(d.location)),
    'Expected sanitized file:line delta for SQL users table'
  );

  // Step 2: Add contradictory Privacy Policy ("zero tracking / no personal data") -> BLOCK
  writeFile(
    path.join(repoDir, 'PRIVACY.md'),
    '# Privacy Policy\n\nWe perform zero tracking and zero telemetry, and we do not collect any personal data.\n'
  );
  const contradictionReport = legalAudit.runLegalAudit({
    root: repoDir,
    targetLicense: 'MIT',
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
  });
  assert.equal(contradictionReport.gates.policyMatchesCode, 'FAIL');
  assert.equal(contradictionReport.verdict, 'BLOCK');
  assert.equal(contradictionReport.risk, 'CRITICAL');
  assert.ok(
    contradictionReport.deltas.some((d) => d.severity === 'BLOCK' && /contradict/i.test(d.kind + ' ' + d.message)),
    'Expected BLOCK delta on policy contradiction'
  );

  // Step 3: Replace with accurate Privacy Policy + Terms of Service matching all active surfaces -> Policy-Matches-Code: PASS
  writeFile(
    path.join(repoDir, 'PRIVACY.md'),
    [
      '# Privacy Policy',
      '',
      'We collect user account personal data (including email) stored in our users database.',
      'With explicit opt-in consent, we use PostHog analytics and our outbound telemetry endpoint at telemetry.acme-metrics.io.',
      'We honor Global Privacy Control (GPC) signals under CCPA/CPRA.',
      'Analytics data is retained for 30 days and automatically purged thereafter.',
      '',
    ].join('\n')
  );
  writeFile(
    path.join(repoDir, 'TERMS.md'),
    '# Terms of Service\n\nAccount usage is governed by our Privacy Policy.\n'
  );

  const disclosedReport = legalAudit.runLegalAudit({
    root: repoDir,
    targetLicense: 'MIT',
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
  });

  assert.equal(disclosedReport.gates.policyMatchesCode, 'PASS');
  assert.equal(disclosedReport.details.staticDrift.gate, 'PASS');
  assert.equal(disclosedReport.details.staticDrift.findings.length, 0);
});

// ============================================================================
// 2. Apple PrivacyInfo.xcprivacy Cross-Verification & Adversarial Plist Safety
// ============================================================================

test('PrivacyInfo.xcprivacy cross-verifier catches undeclared UserDefaults and NSPrivacyTracking=false contradiction, and passes when properly declared', (t) => {
  const tmp = makeTempDir('rl-audit-apple-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { env, fakeHome } = makeIsolatedEnv(tmp);
  const iosRepo = path.join(tmp, 'ios-app');

  writeFile(
    path.join(iosRepo, 'ios', 'AppDelegate.swift'),
    [
      'import Foundation',
      'import FBSDKCoreKit',
      '',
      'func savePreference() {',
      '  UserDefaults.standard.set(true, forKey: "onboarded")',
      '}',
      '',
    ].join('\n')
  );

  // Manifest with NSPrivacyTracking = false and empty NSPrivacyAccessedAPITypes
  writeFile(
    path.join(iosRepo, 'ios', 'PrivacyInfo.xcprivacy'),
    [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      '<plist version="1.0">',
      '<dict>',
      '  <key>NSPrivacyTracking</key>',
      '  <false/>',
      '  <key>NSPrivacyTrackingDomains</key>',
      '  <array/>',
      '  <key>NSPrivacyCollectedDataTypes</key>',
      '  <array/>',
      '  <key>NSPrivacyAccessedAPITypes</key>',
      '  <array/>',
      '</dict>',
      '</plist>',
      '',
    ].join('\n')
  );

  const failingReport = legalAudit.runLegalAudit({
    root: iosRepo,
    targetLicense: 'proprietary',
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
  });

  assert.equal(failingReport.framing, REQUIRED_FRAMING);
  assert.equal(failingReport.verdict, 'BLOCK');
  assert.equal(failingReport.gates.regulatoryReady, 'FAIL');
  assert.equal(failingReport.gates.policyMatchesCode, 'FAIL');

  const appleAudit = failingReport.details.privacy.applePrivacyManifest;
  assert.equal(appleAudit.applicable, true);
  assert.equal(appleAudit.gate, 'FAIL');
  assert.equal(appleAudit.undeclaredApis.length, 1);
  assert.equal(appleAudit.undeclaredApis[0].category, 'NSPrivacyAccessedAPICategoryUserDefaults');
  assert.equal(appleAudit.trackingContradictions.length, 1);
  assert.equal(appleAudit.trackingContradictions[0].sdk, 'facebook-sdk');
  assert.ok(
    failingReport.deltas.some((d) => d.kind === 'apple-required-reason-api-undeclared' && d.severity === 'FAIL')
  );
  assert.ok(
    failingReport.deltas.some((d) => d.kind === 'apple-privacy-tracking-contradiction' && d.severity === 'BLOCK')
  );

  // Fix manifest + add ATT call -> Apple PrivacyInfo cross-verification passes cleanly
  writeFile(
    path.join(iosRepo, 'ios', 'AppDelegate.swift'),
    [
      'import Foundation',
      'import AppTrackingTransparency',
      'import FBSDKCoreKit',
      '',
      'func bootApp() {',
      '  ATTrackingManager.requestTrackingAuthorization { _ in }',
      '  UserDefaults.standard.set(true, forKey: "onboarded")',
      '}',
      '',
    ].join('\n')
  );
  writeFile(
    path.join(iosRepo, 'ios', 'PrivacyInfo.xcprivacy'),
    [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<plist version="1.0">',
      '<dict>',
      '  <key>NSPrivacyTracking</key>',
      '  <true/>',
      '  <key>NSPrivacyTrackingDomains</key>',
      '  <array><string>graph.facebook.com</string></array>',
      '  <key>NSPrivacyCollectedDataTypes</key>',
      '  <array>',
      '    <dict>',
      '      <key>NSPrivacyCollectedDataType</key><string>NSPrivacyCollectedDataTypeDeviceID</string>',
      '      <key>NSPrivacyCollectedDataTypeLinked</key><false/>',
      '      <key>NSPrivacyCollectedDataTypeTracking</key><true/>',
      '      <key>NSPrivacyCollectedDataTypePurposes</key><array><string>NSPrivacyCollectedDataTypePurposeThirdPartyAdvertising</string></array>',
      '    </dict>',
      '  </array>',
      '  <key>NSPrivacyAccessedAPITypes</key>',
      '  <array>',
      '    <dict>',
      '      <key>NSPrivacyAccessedAPIType</key><string>NSPrivacyAccessedAPICategoryUserDefaults</string>',
      '      <key>NSPrivacyAccessedAPITypeReasons</key><array><string>CA92.1</string></array>',
      '    </dict>',
      '  </array>',
      '</dict>',
      '</plist>',
      '',
    ].join('\n')
  );

  const passingPrivacy = privacyControls.auditPrivacyControls({ root: iosRepo });
  assert.equal(passingPrivacy.applePrivacyManifest.gate, 'PASS');
  assert.equal(passingPrivacy.applePrivacyManifest.undeclaredApis.length, 0);
  assert.equal(passingPrivacy.applePrivacyManifest.trackingContradictions.length, 0);
  assert.equal(passingPrivacy.applePrivacyManifest.invalidReasonCodes.length, 0);
});

test('parseXmlPlist rejects XXE <!ENTITY>, excessive nesting depth, and drops prototype pollution keys', () => {
  const xxe = '<!DOCTYPE plist [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><plist><dict><key>a</key><string>&xxe;</string></dict></plist>';
  const xxeRes = privacyControls.parseXmlPlist(xxe);
  assert.equal(xxeRes.ok, false);
  assert.ok(xxeRes.errors.some((e) => /ENTITY/i.test(e)));

  let deepXml = '<plist>';
  for (let i = 0; i < 25; i += 1) deepXml += '<array>';
  deepXml += '<string>x</string>';
  for (let i = 0; i < 25; i += 1) deepXml += '</array>';
  deepXml += '</plist>';
  const deepRes = privacyControls.parseXmlPlist(deepXml);
  assert.equal(deepRes.ok, false);
  assert.ok(deepRes.errors.some((e) => /depth/i.test(e)));

  const protoXml = '<plist><dict><key>__proto__</key><dict><key>polluted</key><true/></dict><key>NSPrivacyTracking</key><false/></dict></plist>';
  const protoRes = privacyControls.parseXmlPlist(protoXml);
  assert.equal(protoRes.ok, true);
  assert.equal(({}).polluted, undefined);
  assert.equal(Object.prototype.hasOwnProperty.call(protoRes.value, '__proto__'), false);
  assert.equal(protoRes.value.NSPrivacyTracking, false);
});

// ============================================================================
// 3. Consent-Before-Tracker Order, Cookies/GPC & Numeric Retention-TTL Parity
// ============================================================================

test('consent-before-tracker flags top-level unguarded posthog.init() even when cookieConsent appears later, and retention-TTL catches 365d vs 30d contradiction', (t) => {
  const tmp = makeTempDir('rl-audit-consent-ttl-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { env, fakeHome } = makeIsolatedEnv(tmp);
  const repoDir = path.join(tmp, 'web-app');

  writeFile(
    path.join(repoDir, 'PRIVACY.md'),
    [
      '# Privacy Policy',
      '',
      'We use PostHog analytics with opt-in consent.',
      'User telemetry and application records are retained for 30 days and then deleted.',
      'California residents (CCPA/CPRA) may opt out via Global Privacy Control.',
      '',
    ].join('\n')
  );

  writeFile(
    path.join(repoDir, 'src', 'app.js'),
    [
      '// Top-level unguarded tracker call BEFORE any consent check',
      'posthog.init("phc_project_public_key");',
      '',
      '// Retention constant contradicting 30-day policy claim',
      'export const retentionDays = 365;',
      '',
      '// Insecure session cookie missing HttpOnly, Secure, SameSite',
      'export function setAuthCookie(res, val) {',
      '  res.cookie("session_id", val, { maxAge: 86400000 });',
      '}',
      '',
      '// Consent check appears later in the file and does NOT guard posthog.init above',
      'export function renderBanner(cookieConsent) {',
      '  return cookieConsent ? "accepted" : "show-banner";',
      '}',
      '',
    ].join('\n')
  );

  const report = legalAudit.runLegalAudit({
    root: repoDir,
    targetLicense: 'MIT',
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
  });

  assert.equal(report.framing, REQUIRED_FRAMING);
  assert.equal(report.gates.policyMatchesCode, 'FAIL');
  assert.equal(report.gates.regulatoryReady, 'FAIL');

  const consent = report.details.privacy.consentAndCookies;
  assert.equal(consent.unguardedTrackers.length, 1);
  assert.equal(consent.unguardedTrackers[0].tracker, 'posthog');
  assert.equal(consent.unguardedTrackers[0].location, 'src/app.js:2');
  assert.equal(consent.unguardedTrackers[0].laterConsentCueInFile, true);
  assert.equal(consent.insecureCookies.length, 1);
  assert.equal(consent.insecureCookies[0].cookieName, 'session_id');
  assert.equal(consent.gpc.required, true);
  assert.equal(consent.gpc.honored, false);

  const retention = report.details.privacy.retentionParity;
  assert.equal(retention.gate, 'FAIL');
  assert.equal(retention.contradictions.length, 1);
  assert.equal(retention.contradictions[0].codeDays, 365);
  assert.equal(retention.contradictions[0].policyDays, 30);

  assert.ok(report.deltas.some((d) => d.kind === 'tracker-before-consent' && d.severity === 'FAIL'));
  assert.ok(report.deltas.some((d) => d.kind === 'retention-ttl-exceeds-policy' && d.severity === 'FAIL'));
  assert.ok(report.deltas.some((d) => d.kind === 'cookie-missing-security-flags' && d.severity === 'FAIL'));
  assert.ok(report.deltas.some((d) => d.kind === 'gpc-signal-not-honored' && d.severity === 'WARN'));

  // Fix all four controls -> privacyControls passes completely
  writeFile(
    path.join(repoDir, 'src', 'app.js'),
    [
      'export const retentionDays = 30;',
      '',
      'export function initAnalytics(hasConsent) {',
      '  if (typeof navigator !== "undefined" && navigator.globalPrivacyControl) return;',
      '  if (hasConsent) {',
      '    posthog.init("phc_project_public_key");',
      '  }',
      '}',
      '',
      'export function setAuthCookie(res, val) {',
      '  res.cookie("session_id", val, { httpOnly: true, secure: true, sameSite: "lax" });',
      '}',
      '',
    ].join('\n')
  );

  const fixedPrivacy = privacyControls.auditPrivacyControls({ root: repoDir });
  assert.equal(fixedPrivacy.gate, 'PASS');
  assert.equal(fixedPrivacy.consentAndCookies.guardedTrackers.length, 1);
  assert.equal(fixedPrivacy.consentAndCookies.unguardedTrackers.length, 0);
  assert.equal(fixedPrivacy.consentAndCookies.insecureCookies.length, 0);
  assert.equal(fixedPrivacy.consentAndCookies.gpc.honored, true);
  assert.equal(fixedPrivacy.retentionParity.contradictions.length, 0);
});

// ============================================================================
// 4. Rubric Enrichment from engine/datasets.js (`compliance-rubrics`)
// ============================================================================

test('compliance-rubrics enrichment surfaces GDPR, CCPA, Apple App Store, Stripe, EU AI Act, Google Play, and HIPAA controls deterministically', (t) => {
  const tmp = makeTempDir('rl-audit-rubrics-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { crewConfigDir, env, fakeHome } = makeIsolatedEnv(tmp);
  writeValidRubricsDataset(crewConfigDir);

  const repoDir = path.join(tmp, 'multi-domain-app');
  writeFile(path.join(repoDir, 'DATA_SAFETY.md'), '# Google Play Data Safety\n\nNo disclosures yet.\n');
  writeFile(
    path.join(repoDir, 'ios', 'App.swift'),
    'import Foundation\nfunc f() { UserDefaults.standard.set(1, forKey: "k") }\n'
  );
  writeFile(
    path.join(repoDir, 'src', 'services.js'),
    [
      'posthog.init("phc_key");',
      'export async function callProviders() {',
      '  await fetch("https://api.openai.com/v1/chat/completions", { method: "POST" });',
      '  await fetch("https://api.stripe.com/v1/charges", { method: "POST" });',
      '}',
      '',
    ].join('\n')
  );
  writeFile(
    path.join(repoDir, 'db', 'patients.sql'),
    'CREATE TABLE patients (id SERIAL PRIMARY KEY, diagnosis TEXT, patient_id TEXT);\n'
  );

  const report = legalAudit.runLegalAudit({
    root: repoDir,
    targetLicense: 'proprietary',
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
  });

  assert.equal(report.framing, REQUIRED_FRAMING);
  assert.equal(report.summary.rubricSource, 'local-verified');

  const controlIds = new Set(report.rubricControls.map((r) => r.id));
  for (const expectedId of ['GDPR-01', 'CCPA-01', 'APPLE-01', 'STRIPE-01', 'EU-AI-01', 'PLAY-01', 'HIPAA-01']) {
    assert.ok(controlIds.has(expectedId), `Expected rubric control ${expectedId} to be surfaced`);
  }

  // Verify deltas themselves carry deterministic rubricIds annotations
  const trackerDelta = report.deltas.find((d) => d.kind === 'tracker-before-consent');
  assert.ok(trackerDelta && Array.isArray(trackerDelta.rubricIds));
  assert.ok(trackerDelta.rubricIds.includes('GDPR-01'));
  assert.ok(trackerDelta.rubricIds.includes('CCPA-01'));

  const appleDelta = report.deltas.find((d) => d.kind === 'apple-privacy-manifest-missing');
  assert.ok(appleDelta && Array.isArray(appleDelta.rubricIds) && appleDelta.rubricIds.includes('APPLE-01'));

  // Also verify builtin fallback works deterministically when no local dataset is installed
  const bareIso = makeIsolatedEnv(path.join(tmp, 'bare'));
  const fallbackReport = legalAudit.runLegalAudit({
    root: repoDir,
    targetLicense: 'proprietary',
    env: bareIso.env,
    homeDir: bareIso.fakeHome,
    enclave: true,
    disableExternalTools: true,
  });
  assert.equal(fallbackReport.summary.rubricSource, 'builtin-fallback');
  const fallbackIds = new Set(fallbackReport.rubricControls.map((r) => r.id));
  for (const expectedId of ['GDPR-01', 'CCPA-01', 'APPLE-01', 'STRIPE-01', 'EUAI-01', 'GPLAY-01', 'HIPAA-01']) {
    assert.ok(fallbackIds.has(expectedId), `Expected builtin fallback rubric ${expectedId}`);
  }
});

// ============================================================================
// 5. Strict <= 8192 B Stdout Cap on 200+ Findings, --out Atomic Write & Symlink Rejection
// ============================================================================

test('CLI stdout stays <= 8192 UTF-8 bytes with truncated:true on 220+ findings while --out writes full report atomically and rejects symlinks', (t) => {
  const tmp = makeTempDir('rl-audit-budget-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { env } = makeIsolatedEnv(tmp);
  const repoDir = path.join(tmp, 'huge-findings-repo');

  const packages = {
    '': { name: 'huge-findings-repo', version: '1.0.0', license: 'MIT' },
  };
  for (let i = 0; i < 120; i += 1) {
    packages[`node_modules/gpl-pkg-${String(i).padStart(3, '0')}`] = {
      version: '1.0.0',
      license: 'GPL-3.0-only',
    };
  }
  for (let i = 0; i < 100; i += 1) {
    packages[`node_modules/mpl-pkg-${String(i).padStart(3, '0')}`] = {
      version: '2.0.0',
      license: 'MPL-2.0',
    };
  }
  writeJsonFile(path.join(repoDir, 'package.json'), { name: 'huge-findings-repo', version: '1.0.0', license: 'MIT' });
  writeJsonFile(path.join(repoDir, 'package-lock.json'), {
    name: 'huge-findings-repo',
    version: '1.0.0',
    lockfileVersion: 3,
    packages,
  });

  const outFile = path.join(repoDir, '.local', 'redline-audit', 'full-report.json');
  const cli = runLegalAuditCli(
    ['--root', repoDir, '--enclave', '--no-external', '--out', outFile, '--format', 'json'],
    env
  );
  assert.equal(cli.status, 0, cli.stderr);

  const stdoutBytes = Buffer.byteLength(cli.stdout, 'utf8');
  assert.ok(stdoutBytes <= legalAudit.MAX_OUTPUT_BYTES, `Expected stdout <= 8192 B, got ${stdoutBytes}`);

  const compact = JSON.parse(cli.stdout);
  assert.equal(compact.ok, true);
  assert.equal(compact.framing, REQUIRED_FRAMING);
  assert.equal(compact.verdict, 'BLOCK');
  assert.equal(compact.risk, 'CRITICAL');
  assert.equal(compact.truncated, true);
  assert.ok(compact.totalDeltas >= 220, `Expected >= 220 total deltas, got ${compact.totalDeltas}`);
  assert.equal(compact.artifactPath, '.local/redline-audit/full-report.json');

  // Highest severity (BLOCK) must be prioritized in surviving compact deltas
  assert.ok(compact.deltas.length > 0);
  assert.equal(compact.deltas[0].severity, 'BLOCK');

  // Full --out artifact must contain ALL 220+ deltas with distinct package names preserved (no false email redaction)
  assert.ok(fs.existsSync(outFile));
  const fullOnDisk = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  assert.equal(fullOnDisk.framing, REQUIRED_FRAMING);
  assert.equal(fullOnDisk.truncated, false);
  assert.ok(fullOnDisk.deltas.length >= 220);
  const blockedDeltas = fullOnDisk.deltas.filter((d) => d.kind === 'license-incompatible');
  assert.equal(blockedDeltas.length, 120, 'All 120 blocked packages must remain distinct without collapsing');
  assert.ok(blockedDeltas.some((d) => d.location === 'gpl-pkg-000 (1.0.0)'));
  assert.ok(blockedDeltas.some((d) => d.location === 'gpl-pkg-119 (1.0.0)'));

  // Verify --save-artifact writes to .local/redline-audit/<timestamp>.json
  const saveCli = runLegalAuditCli(['--root', repoDir, '--enclave', '--no-external', '--save-artifact', '--format', 'json'], env);
  assert.equal(saveCli.status, 0, saveCli.stderr);
  assert.ok(Buffer.byteLength(saveCli.stdout, 'utf8') <= legalAudit.MAX_OUTPUT_BYTES);
  const savedParsed = JSON.parse(saveCli.stdout);
  assert.ok(savedParsed.artifactPath && savedParsed.artifactPath.startsWith('.local/redline-audit/'));
  assert.ok(fs.existsSync(path.join(repoDir, savedParsed.artifactPath)));

  // Verify --format digest and --format review
  const digestCli = runLegalAuditCli(['--root', repoDir, '--enclave', '--no-external', '--format', 'digest'], env);
  assert.equal(digestCli.status, 0, digestCli.stderr);
  assert.ok(digestCli.stdout.trim().length > 0);

  const reviewCli = runLegalAuditCli(['--root', repoDir, '--enclave', '--no-external', '--format', 'review'], env);
  assert.equal(reviewCli.status, 0, reviewCli.stderr);
  assert.ok(reviewCli.stdout.includes('[REDLINE-REVIEW'));
  assert.ok(reviewCli.stdout.includes('framing=pre-flight-not-legal-counsel'));
  assert.ok(/not formal legal counsel/i.test(reviewCli.stdout));

  // Adversarial: --out targeting a symlink MUST fail closed without modifying victim
  const victim = path.join(tmp, 'victim.json');
  writeFile(victim, '{"untouched":true}\n');
  const symlinkOut = path.join(repoDir, 'evil-out.json');
  fs.symlinkSync(victim, symlinkOut);

  const symCli = runLegalAuditCli(
    ['--root', repoDir, '--enclave', '--no-external', '--out', symlinkOut, '--format', 'json'],
    env
  );
  assert.notEqual(symCli.status, 0, 'CLI must fail closed when --out is a symlink');
  assert.ok(Buffer.byteLength(symCli.stdout, 'utf8') <= legalAudit.MAX_OUTPUT_BYTES);
  const symJson = JSON.parse(symCli.stdout);
  assert.equal(symJson.ok, false);
  assert.equal(symJson.framing, REQUIRED_FRAMING);
  assert.equal(fs.readFileSync(victim, 'utf8'), '{"untouched":true}\n');

  // Adversarial: --out inside a symlinked ancestor directory MUST fail closed
  const outsideDir = path.join(tmp, 'outside-dir');
  fs.mkdirSync(outsideDir, { recursive: true });
  const linkDir = path.join(repoDir, 'linked-dir');
  fs.symlinkSync(outsideDir, linkDir);

  const symDirCli = runLegalAuditCli(
    ['--root', repoDir, '--enclave', '--no-external', '--out', path.join(linkDir, 'report.json'), '--format', 'json'],
    env
  );
  assert.notEqual(symDirCli.status, 0, 'CLI must fail closed on symlinked ancestor directory');
  assert.ok(!fs.existsSync(path.join(outsideDir, 'report.json')));
});

// ============================================================================
// 6. Secret & PII Scrubbing + Framing Invariant Across Compact & Full Artifacts
// ============================================================================

test('secrets, credentials, query tokens, and personal emails in scanned fixtures are scrubbed before emission and framing is invariant', (t) => {
  const tmp = makeTempDir('rl-audit-scrub-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { env, fakeHome } = makeIsolatedEnv(tmp);
  const repoDir = path.join(tmp, 'leaky-repo');

  // Construct synthetic secret tokens dynamically so this test file never stores static provider tokens
  const fakeStripeKey = ['sk', 'live', 'TEST0123456789abcdefghijkl'].join('_');
  const fakeGhToken = ['ghp', 'A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8'].join('_');
  const fakeOpenAiKey = ['sk', 'proj', 'XYZ1234567890abcdefghijklmno'].join('-');
  const fakeEmail = 'ceo-private@secret-corp.example';

  writeJsonFile(path.join(repoDir, 'package.json'), {
    name: 'leaky-repo',
    version: '1.0.0',
    license: 'MIT',
  });
  writeJsonFile(path.join(repoDir, 'package-lock.json'), {
    name: 'leaky-repo',
    version: '1.0.0',
    lockfileVersion: 3,
    packages: {
      '': { name: 'leaky-repo', version: '1.0.0', license: 'MIT' },
      // Embed secret & email into dependency license expression to test delta scrubbing end-to-end
      'node_modules/bad-dep': {
        version: '1.0.0',
        license: `Custom api_key=${fakeStripeKey} ${fakeGhToken} ${fakeEmail}`,
      },
    },
  });

  writeFile(
    path.join(repoDir, 'src', 'ai.js'),
    [
      `export const AI_ENDPOINT = "https://admin:${fakeOpenAiKey}@api.openai.com/v1/chat/completions?api_key=${fakeStripeKey}&email=${fakeEmail}";`,
      `export const AUTH_HEADER = "Bearer ${fakeGhToken}";`,
      'export async function ask(prompt) {',
      '  return fetch(AI_ENDPOINT, { method: "POST", headers: { Authorization: AUTH_HEADER }, body: prompt });',
      '}',
      '',
    ].join('\n')
  );

  const outFile = path.join(repoDir, '.local', 'redline-audit', 'scrubbed-report.json');
  const fullReport = legalAudit.runLegalAudit({
    root: repoDir,
    targetLicense: 'MIT',
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
    outPath: outFile,
  });

  const compact = legalAudit.formatCompactLegalAuditReport(fullReport);
  const artifactRaw = fs.readFileSync(outFile, 'utf8');

  assert.equal(compact.payload.framing, REQUIRED_FRAMING);
  assert.equal(JSON.parse(artifactRaw).framing, REQUIRED_FRAMING);
  assert.ok(compact.bytes <= legalAudit.MAX_OUTPUT_BYTES);

  for (const leak of [fakeStripeKey, fakeGhToken, fakeOpenAiKey, fakeEmail]) {
    assert.ok(!compact.json.includes(leak), `Compact stdout JSON leaked sensitive string: ${leak}`);
    assert.ok(!artifactRaw.includes(leak), `Full --out artifact leaked sensitive string: ${leak}`);
  }

  // Verify outbound endpoint hostClass is sanitized to bare hostname only (no creds/query)
  const openaiEp = fullReport.details.staticDrift.outboundEndpoints.find((e) => e.vendor === 'openai');
  assert.ok(openaiEp, 'Expected OpenAI outbound endpoint to be detected');
  assert.equal(openaiEp.hostClass, 'api.openai.com');
});

// ---------------------------------------------------------------------------
// 8. Phase 2 hardening regressions: prototype lookup, consent/TTL edge cases,
//    BLOCK dedupe preservation, ReDoS timing, review byte cap & --help framing
// ---------------------------------------------------------------------------

test('Phase 2 hardening: PrivacyInfo proto-key safety, braced/GPC consent, object-literal TTL, BLOCK dedupe & <= 8 KiB review cap', (t) => {
  const tmp = makeTempDir('redline-p2-hardening-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { env, fakeHome } = makeIsolatedEnv(tmp);
  const repoDir = path.join(tmp, 'hardening-app');

  writeJsonFile(path.join(repoDir, 'package.json'), {
    name: 'hardening-app',
    version: '1.0.0',
    license: 'MIT',
  });

  // Policy explicitly claiming "do not collect any telemetry" and 30-day retention
  writeFile(
    path.join(repoDir, 'PRIVACY_POLICY.md'),
    [
      '# Privacy Policy',
      'We do not collect any telemetry or tracking data.',
      'We retain user logs for 30 days and delete them automatically.',
      '',
    ].join('\n')
  );

  // PrivacyInfo.xcprivacy using prototype key `toString` as NSPrivacyAccessedAPIType
  writeFile(
    path.join(repoDir, 'ios', 'PrivacyInfo.xcprivacy'),
    [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<plist version="1.0"><dict>',
      '  <key>NSPrivacyTracking</key><false/>',
      '  <key>NSPrivacyAccessedAPITypes</key>',
      '  <array><dict>',
      '    <key>NSPrivacyAccessedAPIType</key><string>toString</string>',
      '    <key>NSPrivacyAccessedAPITypeReasons</key><array><string>CA92.1</string></array>',
      '  </dict></array>',
      '</dict></plist>',
      '',
    ].join('\n')
  );

  // Source exercising:
  // 1. Single-line braced consent guard (valid — must NOT flag tracker-before-consent)
  // 2. GPC-only early return without opt-in consent (must STILL flag tracker-before-consent)
  // 3. Single-line object-literal Mongoose TTL (31536000s = 365d vs 30d policy -> contradiction)
  // 4. Division TTL expression (720 / 24 = 30d -> matches 30d policy)
  // 5. Outbound posthog endpoint + posthog SDK (contradiction BLOCK must survive dedupe)
  // 6. Benign www.facebook.com link (must NOT trigger meta-pixel)
  // 7. ReDoS-shaped long colon/whitespace line (must finish fast)
  writeFile(
    path.join(repoDir, 'src', 'controls.js'),
    [
      'export const SOCIAL_LINK = "https://www.facebook.com/acme-corp";',
      'export const PH_ENDPOINT = "https://app.posthog.com/capture";',
      'export function goodGuarded(hasConsent) {',
      '  if (hasConsent) { mixpanel.init("mp_key"); }',
      '}',
      'export function gpcOnlyNotOptIn() {',
      '  if (navigator.globalPrivacyControl) return;',
      '  posthog.init("phc_key");',
      '}',
      'schema.index({ createdAt: 1 }, { expireAfterSeconds: 31536000 });',
      'export const okRetentionDays = 720 / 24;',
      `const redosProbe = { retentionDays: ${' '.repeat(4000)}30 };`,
      '',
    ].join('\n')
  );

  const t0 = Date.now();
  const report = legalAudit.runLegalAudit({
    root: repoDir,
    targetLicense: 'MIT',
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
  });
  assert.ok(Date.now() - t0 < 1500, 'Retention/privacy audit must resist ReDoS backtracking');

  // Prototype key `toString` in PrivacyInfo.xcprivacy did not throw
  assert.equal(report.details.privacy.applePrivacyManifest.manifests.length, 1);

  // Braced inline consent guard for mixpanel is guarded; GPC-only posthog is unguarded
  const consent = report.details.privacy.consentAndCookies;
  assert.ok(consent.guardedTrackers.some((g) => g.tracker === 'mixpanel'));
  assert.ok(consent.unguardedTrackers.some((u) => u.tracker === 'posthog'));

  // Object-literal expireAfterSeconds: 31536000 (365d) caught; division 720/24 = 30d evaluated properly
  const retention = report.details.privacy.retentionParity;
  assert.ok(retention.codeConstants.some((c) => c.identifier === 'expireAfterSeconds' && c.days === 365));
  assert.ok(retention.codeConstants.some((c) => c.identifier === 'okRetentionDays' && c.days === 30));
  assert.ok(retention.contradictions.some((c) => c.codeDays === 365 && c.policyDays === 30));

  // Benign www.facebook.com link did not trigger meta-pixel
  assert.ok(!report.details.staticDrift.outboundEndpoints.some((e) => e.vendor === 'meta-pixel'));

  // Domain Floor BLOCK (`policy-contradiction`) for posthog survived deduplication
  assert.equal(report.verdict, 'BLOCK');
  assert.ok(report.deltas.some((d) => d.kind === 'policy-contradiction' && d.severity === 'BLOCK'));

  // `--format review` stays <= 8192 UTF-8 bytes even with multi-byte UTF-8 findings
  const bigReport = {
    ...report,
    counselAsks: Array.from({ length: 40 }, (_, i) => `Counsel review item #${i}: ${'§日本語データ保護規制準拠'.repeat(10)}`),
  };
  const review = legalAudit.formatLegalAuditReview(bigReport, { scope: 'hardening-app' });
  assert.ok(
    Buffer.byteLength(review.text, 'utf8') < legalAudit.MAX_OUTPUT_BYTES,
    `formatLegalAuditReview exceeded 8 KiB (${Buffer.byteLength(review.text, 'utf8')} B)`
  );

  // CLI `--help` surfaces REQUIRED_FRAMING
  const helpRun = spawnSync(process.execPath, [LEGAL_AUDIT_CLI, '--help'], {
    encoding: 'utf8',
    shell: false,
    timeout: 5000,
  });
  assert.equal(helpRun.status, 0);
  assert.ok(helpRun.stdout.includes(REQUIRED_FRAMING), '--help must include REQUIRED_FRAMING');
});
