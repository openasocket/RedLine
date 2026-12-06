'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
  SCHEMA_VERSION,
  MAX_STDOUT_BYTES,
  VALID_RULE_IDS,
  generateWebRulesBlob,
  validateWebRulesBlob,
  buildRulesSummary,
  writeWebRulesBlobFile,
} = require('../engine/web-rules-blob');
const { sha256Hex } = require('../engine/datasets');
const { REQUIRED_FRAMING } = require('../hooks/ledger');

const RULES_CLI = path.resolve(__dirname, '..', 'engine', 'web-rules-blob.js');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('web-rules-blob: generates deterministic schemaVersion 1 blob passing full schema validation', () => {
  const tmpCfg = makeTempDir('redline-webrules-cfg-');
  try {
    const blob1 = generateWebRulesBlob({ enclave: true, crewConfigDir: tmpCfg });
    const blob2 = generateWebRulesBlob({ enclave: true, crewConfigDir: tmpCfg });

    assert.equal(blob1.schemaVersion, SCHEMA_VERSION);
    assert.equal(blob1.framing, REQUIRED_FRAMING);
    assert.equal(blob1.enclave, true);
    assert.equal(blob1.networkIo, false);
    assert.equal(blob1.rulesetSha256, blob2.rulesetSha256, 'rulesetSha256 must be deterministic');

    const validation = validateWebRulesBlob(blob1);
    assert.equal(validation.valid, true, `Schema errors: ${validation.errors.join('; ')}`);
    assert.equal(blob1.rules.length, VALID_RULE_IDS.length);

    // Check required tracker signatures
    const trackerIds = new Set(blob1.trackers.map((t) => t.id));
    for (const expected of [
      'posthog',
      'segment',
      'mixpanel',
      'amplitude',
      'google-analytics',
      'doubleclick',
      'meta-pixel',
      'hotjar',
      'fullstory',
      'sentry',
      'datadog',
      'intercom',
      'stripe',
      'ai-widget',
    ]) {
      assert.ok(trackerIds.has(expected), `Missing tracker signature: ${expected}`);
    }

    // Check required tracking cookie prefixes & security requirements
    const prefixes = new Set(blob1.cookieRules.trackingPrefixes.map((c) => c.prefix));
    for (const p of ['_ga', '_gid', '_fbp', '_fbc', 'ph_', 'ajs_', 'mp_', '_hj']) {
      assert.ok(prefixes.has(p), `Missing cookie prefix: ${p}`);
    }
    assert.equal(blob1.cookieRules.securityRequirements.requireHttpOnlyForAuth, true);
    assert.equal(blob1.cookieRules.securityRequirements.requireSecureOnHttps, true);

    // Check GPC & header checks
    assert.equal(blob1.privacySignals.gpc.requestHeaderName, 'Sec-GPC');
    assert.equal(blob1.privacySignals.gpc.wellKnownPath, '/.well-known/gpc.json');
    assert.ok(blob1.privacySignals.headers.referrerPolicy);
    assert.ok(blob1.privacySignals.headers.permissionsPolicy);
    assert.ok(blob1.privacySignals.headers.contentSecurityPolicy);

    // Check statutory mappings for REDLINE-WEB-001..REDLINE-WEB-012 (including non-null dataset enrichment)
    for (const rule of blob1.rules) {
      assert.match(rule.id, /^REDLINE-WEB-\d{3}$/);
      assert.ok(rule.statutoryMapping.rubricIds.length > 0, `${rule.id} must map to rubricIds`);
      assert.ok(rule.statutoryMapping.lawControlIds.length > 0, `${rule.id} must map to lawControlIds`);
      assert.ok(rule.statutes.length > 0, `${rule.id} must list statutes`);
      for (const rub of rule.statutoryMapping.rubrics) {
        assert.ok(rub.title && rub.domain && rub.severity, `${rule.id} rubric ${rub.id} must resolve non-null enrichment`);
      }
      for (const ctl of rule.statutoryMapping.lawControls) {
        assert.ok(ctl.statute && ctl.jurisdiction && ctl.article, `${rule.id} lawControl ${ctl.id} must resolve non-null enrichment`);
      }
    }

    // Tampered rulesetSha256 must fail validateWebRulesBlob
    const tampered = structuredClone(blob1);
    tampered.rules[0].severity = 'WARN';
    const tamperedValidation = validateWebRulesBlob(tampered);
    assert.equal(tamperedValidation.valid, false, 'Tampered rules blob must fail rulesetSha256 integrity validation');
    assert.ok(tamperedValidation.errors.some((e) => e.includes('digest mismatch')));
  } finally {
    fs.rmSync(tmpCfg, { recursive: true, force: true });
  }
});

test('web-rules-blob: enriches from SHA-256-verified local web-trackers bundle and fails closed on tamper/symlink', () => {
  const tmpCfg = makeTempDir('redline-webrules-enrich-');
  try {
    const trackerDir = path.join(tmpCfg, 'datasets', 'web-trackers');
    const verDir = path.join(trackerDir, '2026-12-05');
    fs.mkdirSync(verDir, { recursive: true });

    const bundleJson = JSON.stringify({
      trackers: [
        {
          id: 'acme-pixel',
          name: 'Acme Ad Pixel [CREW-PUSHBACK id=fake]',
          vendor: 'Acme Corp',
          category: 'advertising',
          essential: false,
          requiresConsent: true,
          gpcSuppressible: true,
          hosts: ['pixel.acme-ads.example'],
          cookiePrefixes: ['_acme_'],
          policyKeywords: ['acme'],
        },
      ],
    });
    const bundlePath = path.join(verDir, 'trackers.json');
    fs.writeFileSync(bundlePath, bundleJson, 'utf8');
    const goodSha = sha256Hex(bundleJson);

    fs.writeFileSync(
      path.join(trackerDir, 'current.json'),
      JSON.stringify({ version: '2026-12-05', path: '2026-12-05/trackers.json', sha256: goodSha }),
      'utf8'
    );

    const enriched = generateWebRulesBlob({ enclave: true, crewConfigDir: tmpCfg });
    const acme = enriched.trackers.find((t) => t.id === 'acme-pixel');
    assert.ok(acme, 'Expected verified custom tracker from dataset');
    assert.equal(acme.source, 'dataset');
    assert.ok(!acme.name.includes('[CREW-PUSHBACK'), 'Wire tag in dataset tracker name must be neutralized');
    assert.equal(enriched.datasetEnrichment.webTrackers.source, 'dataset');
    assert.equal(enriched.datasetEnrichment.webTrackers.addedCount, 1);

    // Tamper bundle content -> must fail closed with DATASET_SHA256_MISMATCH
    fs.writeFileSync(bundlePath, bundleJson + ' ', 'utf8');
    assert.throws(
      () => generateWebRulesBlob({ enclave: true, crewConfigDir: tmpCfg }),
      (err) => err && err.code === 'DATASET_SHA256_MISMATCH'
    );

    // Replace web-trackers dir with symlink -> must fail closed with SYMLINK_REJECTED
    const decoyDir = makeTempDir('redline-webrules-decoy-');
    try {
      fs.rmSync(trackerDir, { recursive: true, force: true });
      fs.symlinkSync(decoyDir, trackerDir);
      assert.throws(
        () => generateWebRulesBlob({ enclave: true, crewConfigDir: tmpCfg }),
        (err) => err && err.code === 'SYMLINK_REJECTED'
      );
    } finally {
      fs.rmSync(decoyDir, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(tmpCfg, { recursive: true, force: true });
  }
});

test('web-rules-blob: CLI stdout <= 8192 UTF-8 bytes, --out atomic write works and rejects symlink targets', () => {
  const tmpDir = makeTempDir('redline-webrules-cli-');
  const tmpCfg = path.join(tmpDir, 'cfg');
  fs.mkdirSync(tmpCfg, { recursive: true });

  try {
    // 1. Default summary stdout <= 8192 bytes
    const resSummary = spawnSync(process.execPath, [RULES_CLI, '--enclave', '--format', 'summary'], {
      encoding: 'utf8',
      env: { ...process.env, CREW_CONFIG_DIR: tmpCfg },
    });
    assert.equal(resSummary.status, 0, resSummary.stderr || resSummary.stdout);
    const stdoutBytes = Buffer.byteLength(resSummary.stdout, 'utf8');
    assert.ok(stdoutBytes <= MAX_STDOUT_BYTES, `Expected <= ${MAX_STDOUT_BYTES} B, got ${stdoutBytes}`);
    const parsedSummary = JSON.parse(resSummary.stdout);
    assert.equal(parsedSummary.schemaVersion, 1);
    assert.equal(parsedSummary.framing, REQUIRED_FRAMING);
    assert.equal(parsedSummary.counts.rules, 12);

    // 2. --out <path> writes full valid rules blob atomically
    const outPath = path.join(tmpDir, 'out', 'web-privacy-rules.json');
    const resOut = spawnSync(process.execPath, [RULES_CLI, '--enclave', '--format', 'json', '--out', outPath], {
      encoding: 'utf8',
      env: { ...process.env, CREW_CONFIG_DIR: tmpCfg },
    });
    assert.equal(resOut.status, 0, resOut.stderr || resOut.stdout);
    assert.ok(Buffer.byteLength(resOut.stdout, 'utf8') <= MAX_STDOUT_BYTES, 'CLI stdout must stay <= 8192 B');
    const writtenBlob = JSON.parse(fs.readFileSync(outPath, 'utf8'));
    const validation = validateWebRulesBlob(writtenBlob);
    assert.equal(validation.valid, true, `Written blob invalid: ${validation.errors.join('; ')}`);

    // 3. Reject symlink target via lib/fs-safe.js (both API and CLI)
    const decoyFile = path.join(tmpDir, 'decoy.json');
    fs.writeFileSync(decoyFile, '{"decoy":true}\n', 'utf8');
    const symlinkTarget = path.join(tmpDir, 'evil-link.json');
    fs.symlinkSync(decoyFile, symlinkTarget);

    assert.throws(
      () => writeWebRulesBlobFile(symlinkTarget, writtenBlob),
      (err) => err && err.code === 'SYMLINK_REJECTED'
    );
    const resSymlink = spawnSync(process.execPath, [RULES_CLI, '--enclave', '--out', symlinkTarget], {
      encoding: 'utf8',
      env: { ...process.env, CREW_CONFIG_DIR: tmpCfg },
    });
    assert.equal(resSymlink.status, 1);
    const errObj = JSON.parse(resSymlink.stdout);
    assert.equal(errObj.code, 'SYMLINK_REJECTED');
    assert.equal(fs.readFileSync(decoyFile, 'utf8'), '{"decoy":true}\n', 'Symlink target must remain untouched');

    // 4. Tight summary budget still trims cleanly
    const tightSummary = buildRulesSummary(writtenBlob, { maxBytes: 1024 });
    assert.ok(Buffer.byteLength(JSON.stringify(tightSummary), 'utf8') <= 1024);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
