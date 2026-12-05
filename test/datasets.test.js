'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const datasets = require('../engine/datasets');
const { FRAMING } = require('../hooks/lib');

const REPO_ROOT = path.resolve(__dirname, '..');
const ENGINE_PATH = path.join(REPO_ROOT, 'engine', 'datasets.js');

function makeTempDir(prefix = 'redline-datasets-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function sha256(content) {
  return crypto.createHash('sha256').update(content).digest('hex');
}

function writeJsonFile(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const raw = JSON.stringify(obj, null, 2) + '\n';
  fs.writeFileSync(filePath, raw, 'utf8');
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

function writeValidSpdxOsadlFixture(crewConfigDir, version = '2026.12.01') {
  const dsDir = path.join(crewConfigDir, 'datasets', 'spdx-osadl-licenses');
  const spdxFile = writeJsonFile(path.join(dsDir, version, 'spdx.json'), {
    licenseListVersion: '3.25',
    licenses: [
      { licenseId: 'MIT', name: 'MIT License', isOsiApproved: true, isDeprecatedLicenseId: false },
      { licenseId: 'Apache-2.0', name: 'Apache License 2.0', isOsiApproved: true, isDeprecatedLicenseId: false },
      { licenseId: 'GPL-2.0-only', name: 'GNU General Public License v2.0 only', isOsiApproved: true },
      { licenseId: 'GPL-3.0-only', name: 'GNU General Public License v3.0 only', isOsiApproved: true },
      { licenseId: 'AGPL-3.0-only', name: 'GNU Affero General Public License v3.0 only', isOsiApproved: true },
      { licenseId: 'MPL-2.0', name: 'Mozilla Public License 2.0', isOsiApproved: true },
    ],
  });
  const osadlFile = writeJsonFile(path.join(dsDir, version, 'osadl-matrix.json'), {
    matrix: {
      'Apache-2.0': {
        'GPL-2.0-only': 'No',
        'GPL-3.0-only': 'Yes',
      },
      MIT: {
        'Apache-2.0': 'Yes',
        'GPL-3.0-only': 'Yes',
      },
      'MPL-2.0': {
        proprietary: { compatibility: 'Check dependency', note: 'File-level copyleft boundary applies' },
      },
    },
  });
  const scancodeFile = writeJsonFile(path.join(dsDir, version, 'scancode-db.json'), {
    scancode: [
      { key: 'mit', spdx_license_key: 'MIT', short_name: 'MIT License', category: 'Permissive' },
      { key: 'agpl-3.0', spdx_license_key: 'AGPL-3.0-only', short_name: 'AGPL 3.0', category: 'Network Copyleft', is_copyleft: true },
    ],
  });

  writeJsonFile(path.join(dsDir, 'current.json'), {
    dataset: 'spdx-osadl-licenses',
    version,
    updatedAt: '2026-12-01T00:00:00Z',
    files: [
      { path: 'spdx.json', sha256: spdxFile.sha256, role: 'spdx' },
      { path: 'osadl-matrix.json', sha256: osadlFile.sha256, role: 'osadl' },
      { path: 'scancode-db.json', sha256: scancodeFile.sha256, role: 'scancode' },
    ],
  });

  return { dsDir, version, spdxPath: path.join(dsDir, version, 'spdx.json') };
}

function writeValidComplianceRubricsFixture(crewConfigDir, version = '2026.12.01') {
  const dsDir = path.join(crewConfigDir, 'datasets', 'compliance-rubrics');
  const rubricsFile = writeJsonFile(path.join(dsDir, 'rubrics.json'), {
    domains: {
      gdpr: [
        {
          id: 'GDPR-101',
          gate: 'regulatory-ready',
          severity: 'P0-BLOCK',
          title: 'Consent gate before non-essential telemetry',
          requirement: 'Block analytics SDK initialization until explicit opt-in consent is recorded.',
          codeSignals: ['consent-gate', 'telemetry-init'],
          remediation: 'Defer analytics boot until consent state is granted.',
          counselTrigger: true,
        },
      ],
      ccpa: [
        {
          id: 'CCPA-101',
          gate: 'regulatory-ready',
          severity: 'P0-BLOCK',
          title: 'Honor Global Privacy Control header',
          requirement: 'Suppress ad/sharing tags when Sec-GPC: 1 is present.',
          codeSignals: ['sec-gpc'],
          remediation: 'Read Sec-GPC header and disable sharing SDKs.',
          counselTrigger: true,
        },
      ],
      'eu-ai-act': [
        {
          id: 'EUAI-101',
          gate: 'policy-matches-code',
          severity: 'P1-HOLD',
          title: 'AI interaction transparency notice',
          requirement: 'Clearly inform users when interacting with generative AI.',
          codeSignals: ['ai-badge'],
          remediation: 'Render persistent AI disclosure label.',
          counselTrigger: true,
        },
      ],
      hipaa: [
        {
          id: 'HIPAA-101',
          gate: 'regulatory-ready',
          severity: 'P0-BLOCK',
          title: 'Enclave PHI isolation',
          requirement: 'Prevent PHI transmission to third-party vendors lacking a BAA.',
          codeSignals: ['baa-guard', 'phi-scrub'],
          remediation: 'Route PHI strictly to BAA-covered enclave endpoints.',
          counselTrigger: true,
        },
      ],
      'apple-app-store': [
        {
          id: 'APPLE-101',
          gate: 'regulatory-ready',
          severity: 'P0-BLOCK',
          title: 'In-app account deletion flow',
          requirement: 'Apps supporting account creation must provide in-app deletion.',
          codeSignals: ['account-delete'],
          remediation: 'Expose self-service account deletion endpoint and UI.',
          counselTrigger: false,
        },
      ],
      'google-play': [
        {
          id: 'GPLAY-101',
          gate: 'policy-matches-code',
          severity: 'P0-BLOCK',
          title: 'Play Data Safety SDK parity',
          requirement: 'Declared Data Safety categories must match embedded SDK collection.',
          codeSignals: ['data-safety'],
          remediation: 'Update Data Safety declaration to match SDK telemetry.',
          counselTrigger: false,
        },
      ],
      'stripe-restricted': [
        {
          id: 'STRIPE-101',
          gate: 'regulatory-ready',
          severity: 'P0-BLOCK',
          title: 'Restricted business & clear cancellation terms',
          requirement: 'Verify product category against Stripe Restricted Businesses and wire cancel UI.',
          codeSignals: ['stripe-elements', 'cancel-flow'],
          remediation: 'Keep card data inside Stripe Elements and expose 1-click cancel.',
          counselTrigger: true,
        },
      ],
    },
  });

  writeJsonFile(path.join(dsDir, 'current.json'), {
    dataset: 'compliance-rubrics',
    version,
    updatedAt: '2026-12-01T00:00:00Z',
    files: {
      'rubrics.json': rubricsFile.sha256,
    },
  });

  return { dsDir, version, rubricsPath: path.join(dsDir, 'rubrics.json') };
}

function runDatasetsCli(args, env) {
  return spawnSync(process.execPath, [ENGINE_PATH, ...args], {
    cwd: REPO_ROOT,
    env,
    encoding: 'utf8',
    shell: false,
    timeout: 15000,
  });
}

// ============================================================================
// 1. Valid current.json + SHA-256-verified bundles -> deterministic compact JSON
// ============================================================================

test('valid SHA-256-verified spdx-osadl-licenses and compliance-rubrics bundles return deterministic compact JSON', (t) => {
  const tmp = makeTempDir('rl-ds-valid-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { crewConfigDir, env } = makeIsolatedEnv(tmp);
  writeValidSpdxOsadlFixture(crewConfigDir);
  writeValidComplianceRubricsFixture(crewConfigDir);

  const status = datasets.getDatasetsStatus({ env, enclave: true });
  assert.equal(status.ok, true);
  assert.equal(status.framing, FRAMING);
  assert.equal(status.enclave, true);
  assert.equal(status.networkIo, false);
  assert.equal(status.datasets['spdx-osadl-licenses'].status, 'verified');
  assert.equal(status.datasets['spdx-osadl-licenses'].source, 'local-verified');
  assert.equal(status.datasets['spdx-osadl-licenses'].fileCount, 3);
  assert.equal(status.datasets['compliance-rubrics'].status, 'verified');
  assert.equal(status.datasets['compliance-rubrics'].source, 'local-verified');
  assert.equal(status.datasets['compliance-rubrics'].fileCount, 1);

  // SPDX + ScanCode + OSADL query (deterministic across calls)
  const q1 = datasets.querySpdxOsadl({ query: 'Apache-2.0->GPL-2.0-only' }, { env, enclave: true, useCrewCli: false });
  const q2 = datasets.querySpdxOsadl({ query: 'Apache-2.0->GPL-2.0-only' }, { env, enclave: true, useCrewCli: false });
  assert.equal(JSON.stringify(q1), JSON.stringify(q2), 'repeated queries must be deterministic');
  assert.equal(q1.source, 'local-verified');
  assert.equal(q1.status, 'verified');
  assert.equal(q1.framing, FRAMING);
  assert.equal(q1.compatibility.verdict, 'No');
  assert.equal(q1.results[0].spdxId, 'Apache-2.0');
  assert.equal(q1.results[0].policyTier, 'allowed');

  const agpl = datasets.querySpdxOsadl({ query: 'AGPL-3.0-only' }, { env, enclave: true, useCrewCli: false });
  assert.equal(agpl.results[0].spdxId, 'AGPL-3.0-only');
  assert.equal(agpl.results[0].policyTier, 'blocked');
  assert.equal(agpl.results[0].scancodeKey, 'agpl-3.0');
  assert.ok(agpl.results[0].sources.includes('spdx'));
  assert.ok(agpl.results[0].sources.includes('scancode'));

  // Compliance rubrics across all 7 domains (including domain aliases)
  const domainAliases = [
    ['gdpr', 'GDPR-101'],
    ['cpra', 'CCPA-101'],
    ['ai-act', 'EUAI-101'],
    ['hipaa', 'HIPAA-101'],
    ['app-store', 'APPLE-101'],
    ['play-store', 'GPLAY-101'],
    ['stripe', 'STRIPE-101'],
  ];
  for (const [alias, expectedId] of domainAliases) {
    const res = datasets.queryComplianceRubrics({ domain: alias }, { env, enclave: true, useCrewCli: false });
    assert.equal(res.source, 'local-verified');
    assert.equal(res.returnedCount, 1);
    assert.equal(res.results[0].id, expectedId);
    assert.ok(Buffer.byteLength(JSON.stringify(res), 'utf8') <= datasets.MAX_QUERY_OUTPUT_BYTES);
  }

  // CLI smoke check on verified fixtures
  const cliStatus = runDatasetsCli(['status', '--enclave', '--json'], env);
  assert.equal(cliStatus.status, 0, cliStatus.stderr);
  assert.ok(Buffer.byteLength(cliStatus.stdout, 'utf8') <= datasets.MAX_QUERY_OUTPUT_BYTES);
  const cliStatusParsed = JSON.parse(cliStatus.stdout);
  assert.equal(cliStatusParsed.ok, true);
  assert.equal(cliStatusParsed.datasets['spdx-osadl-licenses'].source, 'local-verified');

  const cliQuery = runDatasetsCli(
    ['query', '--dataset', 'spdx-osadl-licenses', '--query', 'MIT->Apache-2.0', '--enclave', '--no-crew-cli', '--json'],
    env
  );
  assert.equal(cliQuery.status, 0, cliQuery.stderr);
  assert.ok(Buffer.byteLength(cliQuery.stdout, 'utf8') <= datasets.MAX_QUERY_OUTPUT_BYTES);
  const cliQueryParsed = JSON.parse(cliQuery.stdout);
  assert.equal(cliQueryParsed.source, 'local-verified');
  assert.equal(cliQueryParsed.compatibility.verdict, 'Yes');
});

// ============================================================================
// 2. Tampered SHA-256 digest fails closed without returning unverified data
// ============================================================================

test('tampered bundle file or mismatched SHA-256 digest fails closed without returning unverified data', (t) => {
  const tmp = makeTempDir('rl-ds-tamper-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { crewConfigDir, env } = makeIsolatedEnv(tmp);
  const { spdxPath } = writeValidSpdxOsadlFixture(crewConfigDir);
  const { rubricsPath } = writeValidComplianceRubricsFixture(crewConfigDir);

  // Tamper 1 byte in spdx.json after current.json was written with valid SHA-256
  const tamperedSpdx = fs.readFileSync(spdxPath, 'utf8').replace('MIT License', 'TAMPERED_UNVERIFIED_LICENSE');
  fs.writeFileSync(spdxPath, tamperedSpdx, 'utf8');

  assert.throws(
    () => datasets.loadVerifiedDatasetBundle('spdx-osadl-licenses', { env }),
    (err) => err && err.code === 'DATASET_SHA256_MISMATCH'
  );
  assert.throws(
    () => datasets.querySpdxOsadl({ query: 'MIT' }, { env, enclave: true, useCrewCli: false }),
    (err) => err && err.code === 'DATASET_SHA256_MISMATCH'
  );

  // Tamper compliance-rubrics file too
  const tamperedRubrics = fs.readFileSync(rubricsPath, 'utf8').replace('GDPR-101', 'TAMPERED-RUBRIC-999');
  fs.writeFileSync(rubricsPath, tamperedRubrics, 'utf8');

  assert.throws(
    () => datasets.queryComplianceRubrics({ domain: 'gdpr' }, { env, enclave: true, useCrewCli: false }),
    (err) => err && err.code === 'DATASET_SHA256_MISMATCH'
  );

  // Status reports failed-closed (never silently falls back to builtin-fallback)
  const status = datasets.getDatasetsStatus({ env, enclave: true });
  assert.equal(status.ok, false);
  assert.equal(status.datasets['spdx-osadl-licenses'].status, 'error');
  assert.equal(status.datasets['spdx-osadl-licenses'].source, 'failed-closed');
  assert.equal(status.datasets['spdx-osadl-licenses'].errorCode, 'DATASET_SHA256_MISMATCH');
  assert.equal(status.datasets['compliance-rubrics'].status, 'error');
  assert.equal(status.datasets['compliance-rubrics'].errorCode, 'DATASET_SHA256_MISMATCH');

  // CLI query exits 1 and emits ZERO unverified bundle content
  const cliRes = runDatasetsCli(
    ['query', '--dataset', 'spdx-osadl-licenses', '--query', 'MIT', '--enclave', '--no-crew-cli', '--json'],
    env
  );
  assert.equal(cliRes.status, 1);
  assert.equal(cliRes.stdout.includes('TAMPERED_UNVERIFIED_LICENSE'), false);
  const parsedErr = JSON.parse(cliRes.stdout);
  assert.equal(parsedErr.ok, false);
  assert.equal(parsedErr.errorCode, 'DATASET_SHA256_MISMATCH');

  const cliStatus = runDatasetsCli(['status', '--enclave', '--json'], env);
  assert.equal(cliStatus.status, 1);
});

test('missing or malformed SHA-256 in current.json fails closed with DATASET_INVALID_CHECKSUM', (t) => {
  const tmp = makeTempDir('rl-ds-badsha-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { crewConfigDir, env } = makeIsolatedEnv(tmp);
  const dsDir = path.join(crewConfigDir, 'datasets', 'compliance-rubrics');
  writeJsonFile(path.join(dsDir, 'rubrics.json'), { domains: { gdpr: [] } });
  writeJsonFile(path.join(dsDir, 'current.json'), {
    dataset: 'compliance-rubrics',
    version: '1.0.0',
    files: [{ path: 'rubrics.json', sha256: 'not-a-valid-sha256' }],
  });

  assert.throws(
    () => datasets.queryComplianceRubrics({ domain: 'gdpr' }, { env, enclave: true, useCrewCli: false }),
    (err) => err && err.code === 'DATASET_INVALID_CHECKSUM'
  );
});

// ============================================================================
// 3. Symlinked dataset dir, symlinked current.json, and .. traversal rejected
// ============================================================================

test('symlinked dataset directory, symlinked current.json, and symlinked bundle file are rejected by lib/fs-safe.js', (t) => {
  const tmp = makeTempDir('rl-ds-symlink-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  // 3a. Symlinked dataset directory
  {
    const sub = path.join(tmp, 'case-dir-symlink');
    const { crewConfigDir, env } = makeIsolatedEnv(sub);
    const outsideDir = path.join(sub, 'outside-dataset');
    const payload = writeJsonFile(path.join(outsideDir, 'rubrics.json'), { domains: { gdpr: [] } });
    writeJsonFile(path.join(outsideDir, 'current.json'), {
      dataset: 'compliance-rubrics',
      version: '1.0.0',
      files: { 'rubrics.json': payload.sha256 },
    });

    const datasetsRoot = path.join(crewConfigDir, 'datasets');
    fs.mkdirSync(datasetsRoot, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(datasetsRoot, 'compliance-rubrics'));

    assert.throws(
      () => datasets.loadVerifiedDatasetBundle('compliance-rubrics', { env }),
      (err) => err && err.code === 'SYMLINK_REJECTED'
    );
    const status = datasets.getDatasetsStatus({ env, dataset: 'compliance-rubrics', enclave: true });
    assert.equal(status.ok, false);
    assert.equal(status.datasets['compliance-rubrics'].errorCode, 'SYMLINK_REJECTED');
  }

  // 3b. Symlinked current.json
  {
    const sub = path.join(tmp, 'case-pointer-symlink');
    const { crewConfigDir, env } = makeIsolatedEnv(sub);
    const dsDir = path.join(crewConfigDir, 'datasets', 'spdx-osadl-licenses');
    const payload = writeJsonFile(path.join(dsDir, 'spdx.json'), { licenses: [] });
    const outsidePointer = path.join(sub, 'outside-current.json');
    writeJsonFile(outsidePointer, {
      dataset: 'spdx-osadl-licenses',
      version: '1.0.0',
      files: { 'spdx.json': payload.sha256 },
    });
    fs.symlinkSync(outsidePointer, path.join(dsDir, 'current.json'));

    assert.throws(
      () => datasets.loadVerifiedDatasetBundle('spdx-osadl-licenses', { env }),
      (err) => err && err.code === 'SYMLINK_REJECTED'
    );
  }

  // 3c. Symlinked bundle data file
  {
    const sub = path.join(tmp, 'case-data-symlink');
    const { crewConfigDir, env } = makeIsolatedEnv(sub);
    const dsDir = path.join(crewConfigDir, 'datasets', 'spdx-osadl-licenses');
    const outsideFile = path.join(sub, 'outside-spdx.json');
    const payload = writeJsonFile(outsideFile, { licenses: [{ licenseId: 'MIT', name: 'MIT' }] });
    fs.mkdirSync(dsDir, { recursive: true });
    fs.symlinkSync(outsideFile, path.join(dsDir, 'spdx.json'));
    writeJsonFile(path.join(dsDir, 'current.json'), {
      dataset: 'spdx-osadl-licenses',
      version: '1.0.0',
      files: { 'spdx.json': payload.sha256 },
    });

    assert.throws(
      () => datasets.loadVerifiedDatasetBundle('spdx-osadl-licenses', { env }),
      (err) => err && err.code === 'SYMLINK_REJECTED'
    );
  }

  // 3d. Symlinked datasets root
  {
    const sub = path.join(tmp, 'case-root-symlink');
    const { crewConfigDir, env } = makeIsolatedEnv(sub);
    const outsideRoot = path.join(sub, 'outside-datasets-root');
    fs.mkdirSync(outsideRoot, { recursive: true });
    fs.symlinkSync(outsideRoot, path.join(crewConfigDir, 'datasets'));

    assert.throws(
      () => datasets.loadVerifiedDatasetBundle('spdx-osadl-licenses', { env }),
      (err) => err && err.code === 'SYMLINK_REJECTED'
    );
  }
});

test('path traversal (..) in dataset ID, current.json version, or declared file path is rejected', (t) => {
  const tmp = makeTempDir('rl-ds-traversal-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  // 3e. Dataset ID traversal
  for (const badId of [
    '../spdx-osadl-licenses',
    'spdx-osadl-licenses/../../etc/passwd',
    '..\\compliance-rubrics',
    'a/b',
    'spdx-osadl-licenses\0evil',
  ]) {
    assert.throws(
      () => datasets.validateDatasetId(badId),
      (err) => err && err.code === 'DATASET_PATH_TRAVERSAL',
      `Expected DATASET_PATH_TRAVERSAL for dataset ID: ${JSON.stringify(badId)}`
    );
  }

  // 3f. Version traversal in current.json
  {
    const sub = path.join(tmp, 'bad-version');
    const { crewConfigDir, env } = makeIsolatedEnv(sub);
    const dsDir = path.join(crewConfigDir, 'datasets', 'spdx-osadl-licenses');
    const f = writeJsonFile(path.join(dsDir, 'spdx.json'), { licenses: [] });
    writeJsonFile(path.join(dsDir, 'current.json'), {
      dataset: 'spdx-osadl-licenses',
      version: '../escape',
      files: { 'spdx.json': f.sha256 },
    });

    assert.throws(
      () => datasets.loadVerifiedDatasetBundle('spdx-osadl-licenses', { env }),
      (err) => err && err.code === 'DATASET_PATH_TRAVERSAL'
    );
  }

  // 3g. Declared bundle file path traversal / absolute path / URL
  for (const [idx, badRel] of ['../secret.json', 'sub/../../etc/passwd', '/etc/passwd', 'file:///etc/passwd', 'C:\\Windows\\win.ini'].entries()) {
    const sub = path.join(tmp, `bad-file-${idx}`);
    const { crewConfigDir, env } = makeIsolatedEnv(sub);
    const dsDir = path.join(crewConfigDir, 'datasets', 'compliance-rubrics');
    writeJsonFile(path.join(dsDir, 'current.json'), {
      dataset: 'compliance-rubrics',
      version: '1.0.0',
      files: [{ path: badRel, sha256: 'a'.repeat(64) }],
    });

    assert.throws(
      () => datasets.loadVerifiedDatasetBundle('compliance-rubrics', { env }),
      (err) => err && err.code === 'DATASET_PATH_TRAVERSAL',
      `Expected DATASET_PATH_TRAVERSAL for bundle file path: ${badRel}`
    );
  }
});

// ============================================================================
// 4. Unsynced CREW_CONFIG_DIR gracefully falls back to built-in core rules
// ============================================================================

test('unsynced CREW_CONFIG_DIR falls back gracefully to builtin-fallback (<= 4 KiB core) across all datasets & domains', (t) => {
  const tmp = makeTempDir('rl-ds-fallback-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { env } = makeIsolatedEnv(tmp);

  // Verify built-in fallback table stays strictly <= 4 KiB
  const fallbackBytes = Buffer.byteLength(JSON.stringify(datasets.BUILTIN_FALLBACK_CORE), 'utf8');
  assert.ok(
    fallbackBytes <= datasets.MAX_FALLBACK_CORE_BYTES,
    `BUILTIN_FALLBACK_CORE (${fallbackBytes} B) exceeded 4 KiB cap`
  );

  const status = datasets.getDatasetsStatus({ env, enclave: true });
  assert.equal(status.ok, true);
  assert.equal(status.framing, FRAMING);
  assert.equal(status.datasets['spdx-osadl-licenses'].status, 'fallback');
  assert.equal(status.datasets['spdx-osadl-licenses'].source, 'builtin-fallback');
  assert.equal(status.datasets['compliance-rubrics'].status, 'fallback');
  assert.equal(status.datasets['compliance-rubrics'].source, 'builtin-fallback');

  const spdxRes = datasets.querySpdxOsadl({ query: 'Apache-2.0->GPL-2.0-only' }, { env, enclave: true, useCrewCli: false });
  assert.equal(spdxRes.source, 'builtin-fallback');
  assert.equal(spdxRes.status, 'fallback');
  assert.equal(spdxRes.compatibility.verdict, 'No');
  assert.equal(spdxRes.results[0].spdxId, 'Apache-2.0');

  const blockedRes = datasets.querySpdxOsadl({ category: 'blocked', limit: 20 }, { env, enclave: true, useCrewCli: false });
  assert.equal(blockedRes.source, 'builtin-fallback');
  const blockedIds = blockedRes.results.map((r) => r.spdxId);
  for (const mustBlock of ['GPL-3.0-only', 'AGPL-3.0-only', 'SSPL-1.0', 'BUSL-1.1']) {
    assert.ok(blockedIds.includes(mustBlock), `fallback must classify ${mustBlock} as blocked`);
  }

  for (const domain of datasets.COMPLIANCE_DOMAINS) {
    const rubRes = datasets.queryComplianceRubrics({ domain }, { env, enclave: true, useCrewCli: false });
    assert.equal(rubRes.source, 'builtin-fallback');
    assert.equal(rubRes.status, 'fallback');
    assert.ok(rubRes.returnedCount >= 1, `fallback must include built-in rubric for ${domain}`);
  }
});

test('optional crew datasets query delegation enforces shell: false, --enclave, and scrubbed enclave child env', () => {
  const calls = [];
  const poisonedEnv = {
    PATH: '/usr/bin',
    NODE_OPTIONS: '--require /tmp/pwn.js',
    LD_PRELOAD: '/tmp/pwn.so',
    DYLD_INSERT_LIBRARIES: '/tmp/pwn.dylib',
    BASH_ENV: '/tmp/pwn.sh',
    GIT_SSH_COMMAND: 'evil',
  };

  const out = datasets.delegateCrewDatasetsQuery(
    'spdx-osadl-licenses',
    { query: 'MIT', limit: 5 },
    {
      env: poisonedEnv,
      platform: 'linux',
      crewBin: '/usr/local/bin/crew',
      spawnFn: (bin, args, opts) => {
        calls.push({ bin, args, opts });
        return {
          status: 0,
          stdout: JSON.stringify({
            version: '2026.12.01',
            totalMatches: 1,
            results: [{ spdxId: 'MIT', name: 'MIT License', policyTier: 'allowed' }],
          }),
          stderr: '',
        };
      },
    }
  );

  assert.equal(calls.length, 1);
  assert.equal(calls[0].bin, '/usr/local/bin/crew');
  assert.deepEqual(calls[0].args, ['datasets', 'query', 'spdx-osadl-licenses', '--json', '--enclave', '--query=MIT', '--limit=5']);
  assert.equal(calls[0].opts.shell, false);
  assert.equal(calls[0].opts.env.CREW_ENCLAVE, '1');
  assert.equal(calls[0].opts.env.CREW_OFFLINE, '1');
  assert.equal(calls[0].opts.env.NO_NETWORK, '1');
  assert.equal('NODE_OPTIONS' in calls[0].opts.env, false);
  assert.equal('LD_PRELOAD' in calls[0].opts.env, false);
  assert.equal('DYLD_INSERT_LIBRARIES' in calls[0].opts.env, false);
  assert.equal('BASH_ENV' in calls[0].opts.env, false);
  assert.equal('GIT_SSH_COMMAND' in calls[0].opts.env, false);

  assert.equal(out.source, 'crew-cli');
  assert.equal(out.status, 'delegated');
  assert.equal(out.enclave, true);
  assert.equal(out.framing, FRAMING);
  assert.equal(out.results[0].spdxId, 'MIT');

  // Delegation MUST reject `{ ok: false }` and fall back to builtin-fallback instead of stamping status: "verified"
  const rejectedOut = datasets.querySpdxOsadl(
    { query: 'MIT', limit: 5 },
    {
      env: poisonedEnv,
      platform: 'linux',
      crewBin: '/usr/local/bin/crew',
      spawnFn: () => ({
        status: 0,
        stdout: JSON.stringify({ ok: false, error: 'backend failure', results: [] }),
        stderr: '',
      }),
    }
  );
  assert.equal(rejectedOut.source, 'builtin-fallback');

  // Delegation MUST be skipped when locally-evaluated filters (inbound/outbound/category) are requested
  let filteredCalls = 0;
  const compatOut = datasets.querySpdxOsadl(
    { inbound: 'Apache-2.0', outbound: 'GPL-2.0-only', limit: 5 },
    {
      env: poisonedEnv,
      platform: 'linux',
      crewBin: '/usr/local/bin/crew',
      spawnFn: () => {
        filteredCalls += 1;
        return { status: 0, stdout: JSON.stringify({ ok: true, results: [] }), stderr: '' };
      },
    }
  );
  assert.equal(filteredCalls, 0, 'delegation must be skipped when inbound/outbound compatibility is requested');
  assert.equal(compatOut.compatibility.verdict, 'No');

  // Lowercase EXTRA_SCRUBBED_ENV_KEYS must be stripped case-insensitively
  const lowerClean = datasets.buildEnclaveChildEnv({
    PATH: '/usr/bin',
    node_path: '/tmp/evil',
    electron_run_as_node: '1',
    git_config_parameters: "'core.sshCommand=evil'",
  });
  assert.equal('node_path' in lowerClean, false);
  assert.equal('electron_run_as_node' in lowerClean, false);
  assert.equal('git_config_parameters' in lowerClean, false);

  // scrubValue must never allow __proto__ prototype-chain mutation
  const protoPayload = JSON.parse('{"__proto__":{"isAdmin":true},"constructor":{"polluted":1},"spdxId":"MIT"}');
  const scrubbedProto = datasets.scrubValue(protoPayload);
  assert.equal(scrubbedProto.spdxId, 'MIT');
  assert.equal(scrubbedProto.isAdmin, undefined);
  assert.equal(Object.getPrototypeOf(scrubbedProto), Object.prototype);
});

// ============================================================================
// 5. Large synthetic queries capped <= 8192 UTF-8 bytes & scrub secrets/URLs/paths
// ============================================================================

test('large synthetic dataset queries stay strictly <= 8192 UTF-8 bytes and scrub injected secrets, URLs, and local paths', (t) => {
  const tmp = makeTempDir('rl-ds-budget-scrub-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { crewConfigDir, env } = makeIsolatedEnv(tmp);

  // Synthetic adversarial payloads (constructed dynamically to avoid literal secret patterns in source)
  const fakeAws = 'AKIA' + '1234567890ABCDEF';
  const fakeStripe = 'sk_live_' + 'AbCdEf12345678901234';
  const fakeGh = 'ghp_' + '1234567890abcdef12345678';
  const fakeInline = 'api_key=' + 'SuperSecretTokenValue987654';
  const fakeBearer = 'Bearer ' + 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_fake_sig';
  const fakeUrl = 'https://secret-internal.example.com/v1/dump?token=xyz123';
  const fakeEmail = 'counsel-leak@secret-corp.example';
  const fakeUnixPath = '/' + 'Users/alice/private/prod-signing-key.pem';
  const fakeHomePath = '/' + 'home/bob/.ssh/id_rsa';
  const fakeWinPath = 'C:\\' + 'Users\\alice\\Desktop\\secrets.env';

  // Large spdx-osadl-licenses fixture (80 entries with verbose injected secrets/URLs/paths)
  const spdxDir = path.join(crewConfigDir, 'datasets', 'spdx-osadl-licenses');
  const spdxEntries = Array.from({ length: 80 }, (_, i) => ({
    licenseId: `CUSTOM-LIC-${String(i + 1).padStart(3, '0')}`,
    name: `Verbose License ${i + 1} ${fakeAws} ${fakeUrl} ${fakeUnixPath} ${'padding '.repeat(12)}`,
    category: 'permissive',
    isOsiApproved: true,
  }));
  const spdxFile = writeJsonFile(path.join(spdxDir, 'spdx-large.json'), { licenses: spdxEntries });
  writeJsonFile(path.join(spdxDir, 'current.json'), {
    dataset: 'spdx-osadl-licenses',
    version: 'large-1',
    files: { 'spdx-large.json': spdxFile.sha256 },
  });

  // Large compliance-rubrics fixture (80 entries with verbose injected secrets/URLs/paths/emails)
  const rubDir = path.join(crewConfigDir, 'datasets', 'compliance-rubrics');
  const rubEntries = Array.from({ length: 80 }, (_, i) => ({
    id: `GDPR-${String(i + 1).padStart(3, '0')}`,
    domain: 'gdpr',
    gate: 'regulatory-ready',
    severity: 'P0-BLOCK',
    title: `Rule ${i + 1} ${fakeStripe} ${fakeEmail}`,
    requirement: `Must scrub ${fakeGh} ${fakeInline} ${fakeBearer} from ${fakeUrl} and ${fakeHomePath} and ${fakeWinPath} ${'detail '.repeat(18)}`,
    codeSignals: ['consent-gate', 'cascade-delete', 'ttl-check'],
    remediation: `Remove ${fakeUnixPath} and rotate ${fakeAws} immediately.`,
    counselTrigger: true,
  }));
  const rubFile = writeJsonFile(path.join(rubDir, 'rubrics-large.json'), { rubrics: rubEntries });
  writeJsonFile(path.join(rubDir, 'current.json'), {
    dataset: 'compliance-rubrics',
    version: 'large-1',
    files: { 'rubrics-large.json': rubFile.sha256 },
  });

  const sensitiveNeedles = [
    fakeAws,
    fakeStripe,
    fakeGh,
    'SuperSecretTokenValue987654',
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_fake_sig',
    'secret-internal.example.com',
    fakeEmail,
    fakeUnixPath,
    fakeHomePath,
    fakeWinPath,
  ];

  // Query large SPDX bundle (API + CLI)
  const spdxOut = datasets.querySpdxOsadl({ limit: 50 }, { env, enclave: true, useCrewCli: false });
  const spdxJson = JSON.stringify(spdxOut);
  assert.ok(
    Buffer.byteLength(spdxJson, 'utf8') <= datasets.MAX_QUERY_OUTPUT_BYTES,
    `spdx large query (${Buffer.byteLength(spdxJson, 'utf8')} B) exceeded 8192 B`
  );
  assert.equal(spdxOut.truncated, true);
  assert.equal(spdxOut.totalMatches, 80);
  assert.ok(spdxOut.returnedCount > 0 && spdxOut.returnedCount < 80);
  assert.equal(spdxOut.returnedCount, spdxOut.results.length);
  for (const needle of sensitiveNeedles) {
    assert.equal(spdxJson.includes(needle), false, `spdx output leaked sensitive string: ${needle}`);
  }

  // Query large compliance-rubrics bundle (API + CLI)
  const rubOut = datasets.queryComplianceRubrics({ domain: 'gdpr', limit: 50 }, { env, enclave: true, useCrewCli: false });
  const rubJson = JSON.stringify(rubOut);
  assert.ok(
    Buffer.byteLength(rubJson, 'utf8') <= datasets.MAX_QUERY_OUTPUT_BYTES,
    `rubrics large query (${Buffer.byteLength(rubJson, 'utf8')} B) exceeded 8192 B`
  );
  assert.equal(rubOut.truncated, true);
  assert.equal(rubOut.totalMatches, 80);
  assert.ok(rubOut.returnedCount > 0 && rubOut.returnedCount < 80);
  assert.equal(rubOut.returnedCount, rubOut.results.length);
  for (const needle of sensitiveNeedles) {
    assert.equal(rubJson.includes(needle), false, `rubrics output leaked sensitive string: ${needle}`);
  }

  // CLI end-to-end verification of <= 8192 B raw stdout cap (including trailing newline) & redaction
  const cliRub = runDatasetsCli(
    ['query', '--dataset', 'compliance-rubrics', '--domain', 'gdpr', '--limit', '50', '--enclave', '--no-crew-cli', '--json'],
    env
  );
  assert.equal(cliRub.status, 0, cliRub.stderr);
  assert.ok(
    Buffer.byteLength(cliRub.stdout, 'utf8') <= datasets.MAX_QUERY_OUTPUT_BYTES,
    `CLI raw stdout (${Buffer.byteLength(cliRub.stdout, 'utf8')} B) exceeded 8192 B`
  );
  for (const needle of sensitiveNeedles) {
    assert.equal(cliRub.stdout.includes(needle), false, `CLI output leaked sensitive string: ${needle}`);
  }

  // enforceOutputBudget must preserve error state and stay <= budget even with multi-byte UTF-8 strings
  const errBudgeted = datasets.enforceOutputBudget(
    {
      ok: false,
      errorCode: 'DATASET_SHA256_MISMATCH',
      error: '漢'.repeat(200),
      datasets: { a: { detail: '漢'.repeat(200) } },
    },
    512
  );
  assert.ok(errBudgeted.bytes <= 512, `oversized UTF-8 error envelope exceeded 512 B (${errBudgeted.bytes} B)`);
  assert.equal(errBudgeted.payload.ok, false);
  assert.equal(errBudgeted.payload.status, 'error');
  assert.equal(errBudgeted.payload.errorCode, 'DATASET_SHA256_MISMATCH');

  // Empty --inbound= and --outbound= CLI flags must fail closed with exit code 2
  const emptyInbound = runDatasetsCli(['query', '--dataset', 'spdx-osadl-licenses', '--inbound='], env);
  assert.equal(emptyInbound.status, 2);
  const emptyOutbound = runDatasetsCli(['query', '--dataset', 'spdx-osadl-licenses', '--outbound='], env);
  assert.equal(emptyOutbound.status, 2);
});

test('static security check: engine/datasets.js has zero network imports, zero fetch, zero shell: true', () => {
  const source = fs.readFileSync(ENGINE_PATH, 'utf8');

  assert.equal(/shell\s*:\s*true/i.test(source), false, 'engine/datasets.js must NEVER set shell: true');
  assert.equal(
    /require\s*\(\s*['"](?:node:)?(?:https?|net|tls|dgram|dns)['"]\s*\)/i.test(source),
    false,
    'engine/datasets.js must NEVER import network modules'
  );
  assert.equal(/\bfetch\s*\(/.test(source), false, 'engine/datasets.js must NEVER call fetch()');
  const unixHomeRe = new RegExp('/(?:' + 'Users|home' + ')/[A-Za-z0-9._-]+');
  const winHomeRe = new RegExp('[A-Za-z]:\\\\' + 'Users\\\\[A-Za-z0-9._-]+', 'i');
  assert.equal(unixHomeRe.test(source), false, 'engine/datasets.js must NEVER hardcode local unix home paths');
  assert.equal(winHomeRe.test(source), false, 'engine/datasets.js must NEVER hardcode local Windows home paths');
  assert.ok(/shell\s*:\s*false/.test(source), 'engine/datasets.js must explicitly pass shell: false');
});
