'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const spdxCompat = require('../engine/spdx-compat');
const attributionAudit = require('../engine/attribution-audit');
const { REQUIRED_FRAMING } = require('../hooks/ledger');

const REPO_ROOT = path.resolve(__dirname, '..');
const SPDX_CLI_PATH = path.join(REPO_ROOT, 'engine', 'spdx-compat.js');
const ATTR_CLI_PATH = path.join(REPO_ROOT, 'engine', 'attribution-audit.js');

function makeTempDir(prefix = 'redline-spdx-test-') {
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

function writeValidSpdxOsadlDataset(crewConfigDir, version = '2026.12.01') {
  const dsDir = path.join(crewConfigDir, 'datasets', 'spdx-osadl-licenses');
  const spdxFile = writeJsonFile(path.join(dsDir, version, 'spdx.json'), {
    licenseListVersion: '3.25',
    licenses: [
      { licenseId: 'MIT', name: 'MIT License', isOsiApproved: true },
      { licenseId: 'Apache-2.0', name: 'Apache License 2.0', isOsiApproved: true },
      { licenseId: 'BSD-3-Clause', name: 'BSD 3-Clause License', isOsiApproved: true },
      { licenseId: 'GPL-2.0-only', name: 'GNU General Public License v2.0 only', isOsiApproved: true },
      { licenseId: 'GPL-3.0-only', name: 'GNU General Public License v3.0 only', isOsiApproved: true },
      { licenseId: 'AGPL-3.0-only', name: 'GNU Affero General Public License v3.0 only', isOsiApproved: true },
      { licenseId: 'LGPL-3.0-only', name: 'GNU Lesser General Public License v3.0 only', isOsiApproved: true },
      { licenseId: 'MPL-2.0', name: 'Mozilla Public License 2.0', isOsiApproved: true },
    ],
  });
  const osadlFile = writeJsonFile(path.join(dsDir, version, 'osadl-matrix.json'), {
    matrix: {
      'Apache-2.0': {
        'GPL-2.0-only': 'No',
        'GPL-3.0-only': 'Yes',
        MIT: 'Yes',
      },
      MIT: {
        'Apache-2.0': 'Yes',
        'GPL-3.0-only': 'Yes',
        proprietary: 'Yes',
      },
      'MPL-2.0': {
        MIT: { compatibility: 'Check dependency', note: 'File-level weak copyleft boundary' },
        proprietary: { compatibility: 'Check dependency', note: 'File-level weak copyleft boundary' },
      },
      'LGPL-3.0-only': {
        MIT: { compatibility: 'Check dependency', note: 'Dynamic linking / relinking obligation' },
      },
    },
  });
  const scancodeFile = writeJsonFile(path.join(dsDir, version, 'scancode-db.json'), {
    scancode: [
      { key: 'mit', spdx_license_key: 'MIT', short_name: 'MIT License', category: 'Permissive' },
      { key: 'gpl-3.0', spdx_license_key: 'GPL-3.0-only', short_name: 'GPL 3.0', category: 'Copyleft', is_copyleft: true },
      { key: 'agpl-3.0', spdx_license_key: 'AGPL-3.0-only', short_name: 'AGPL 3.0', category: 'Network Copyleft', is_copyleft: true },
      { key: 'sspl-1.0', spdx_license_key: 'SSPL-1.0', short_name: 'SSPL 1.0', category: 'Source-Available' },
      { key: 'busl-1.1', spdx_license_key: 'BUSL-1.1', short_name: 'BUSL 1.1', category: 'Source-Available' },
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
  return dsDir;
}

function makeLockfileFixture(repoDir, rootLicense, deps) {
  writeJsonFile(path.join(repoDir, 'package.json'), {
    name: 'fixture-app',
    version: '1.0.0',
    ...(rootLicense ? { license: rootLicense } : {}),
  });
  const packages = {
    '': { name: 'fixture-app', version: '1.0.0', ...(rootLicense ? { license: rootLicense } : {}) },
  };
  for (const dep of deps) {
    const pkgKey = dep.pathKey || `node_modules/${dep.name}`;
    packages[pkgKey] = {
      version: dep.version || '1.0.0',
      ...(dep.license !== undefined ? { license: dep.license } : {}),
    };
  }
  writeJsonFile(path.join(repoDir, 'package-lock.json'), {
    name: 'fixture-app',
    version: '1.0.0',
    lockfileVersion: 3,
    packages,
  });
}

function runCli(scriptPath, args, envOverrides = {}) {
  return spawnSync(process.execPath, [scriptPath, ...args], {
    cwd: REPO_ROOT,
    env: {
      ...process.env,
      ...envOverrides,
    },
    encoding: 'utf8',
    shell: false,
    timeout: 15000,
  });
}

// ============================================================================
// 1. Transitive Viral Copyleft, Source-Available, NonCommercial & UNLICENSED -> BLOCK
// ============================================================================

test('transitive GPL-3.0-only, AGPL-3.0-only, SSPL-1.0, BUSL-1.1, NonCommercial, and UNLICENSED trigger BLOCK against MIT and proprietary targets', (t) => {
  const tmp = makeTempDir('rl-spdx-viral-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { env, fakeHome } = makeIsolatedEnv(tmp);
  const blockedFixtures = [
    { name: 'viral-gpl', version: '1.0.0', license: 'GPL-3.0-only', pathKey: 'node_modules/a/node_modules/viral-gpl' },
    { name: 'viral-agpl', version: '2.1.0', license: 'AGPL-3.0-only', pathKey: 'node_modules/b/node_modules/viral-agpl' },
    { name: 'db-sspl', version: '3.0.0', license: 'SSPL-1.0', pathKey: 'node_modules/db-sspl' },
    { name: 'engine-busl', version: '1.2.3', license: 'BUSL-1.1', pathKey: 'node_modules/engine-busl' },
    { name: 'model-nc', version: '0.4.0', license: 'NonCommercial', pathKey: 'node_modules/model-nc' },
    { name: 'secret-unlicensed', version: '0.1.0', license: 'UNLICENSED', pathKey: 'node_modules/secret-unlicensed' },
  ];

  for (const targetLicense of ['MIT', 'proprietary']) {
    const repoDir = path.join(tmp, `repo-${targetLicense.toLowerCase()}`);
    makeLockfileFixture(repoDir, targetLicense === 'proprietary' ? null : targetLicense, [
      { name: 'safe-mit', version: '1.0.0', license: 'MIT' },
      ...blockedFixtures,
    ]);

    const report = spdxCompat.evaluateSpdxCompatibility({
      root: repoDir,
      targetLicense,
      env,
      homeDir: fakeHome,
      enclave: true,
      disableExternalTools: true,
    });

    assert.equal(report.ok, true);
    assert.equal(report.framing, REQUIRED_FRAMING);
    assert.equal(report.targetLicense, targetLicense);
    assert.equal(report.gate, 'FAIL');
    assert.equal(report.summary.blocked, blockedFixtures.length, `${targetLicense}: expected all 6 blocked`);

    const blockedNames = new Set(report.blocked.map((d) => d.name));
    for (const fixture of blockedFixtures) {
      assert.ok(blockedNames.has(fixture.name), `${targetLicense}: expected ${fixture.name} (${fixture.license}) to be BLOCK`);
      const entry = report.blocked.find((d) => d.name === fixture.name);
      assert.equal(entry.verdict, 'BLOCK');
      assert.equal(entry.status, 'blocked');
    }

    const safe = report.dependencies.find((d) => d.name === 'safe-mit');
    assert.ok(safe);
    assert.equal(safe.verdict, 'ALLOW');
    assert.equal(safe.status, 'allowed');
  }
});

// ============================================================================
// 2. Compound SPDX Golden Vectors (OR / AND / WITH / Weak Copyleft / OSADL)
// ============================================================================

test('compound SPDX golden vectors resolve OR election, AND blocking, weak copyleft REVIEW, and WITH exceptions', (t) => {
  const tmp = makeTempDir('rl-spdx-vectors-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { env, fakeHome } = makeIsolatedEnv(tmp);
  const repoDir = path.join(tmp, 'repo');
  makeLockfileFixture(repoDir, 'MIT', [
    { name: 'dual-mit-or-gpl', version: '1.0.0', license: '(MIT OR GPL-3.0-only)' },
    { name: 'conj-mit-and-gpl', version: '1.0.0', license: '(MIT AND GPL-3.0-only)' },
    { name: 'nested-permissive-or-agpl', version: '1.0.0', license: '((Apache-2.0 AND MIT) OR AGPL-3.0-only)' },
    { name: 'weak-mpl', version: '2.0.0', license: 'MPL-2.0' },
    { name: 'weak-lgpl', version: '3.0.0', license: 'LGPL-3.0-only' },
    { name: 'commons-clause-dep', version: '1.0.0', license: 'Apache-2.0 WITH Commons-Clause' },
    { name: 'llvm-exc-dep', version: '1.0.0', license: 'Apache-2.0 WITH LLVM-exception' },
    { name: 'mystery-pkg', version: '0.1.0', license: 'Custom-Mystery-License-99' },
  ]);

  const report = spdxCompat.evaluateSpdxCompatibility({
    root: repoDir,
    targetLicense: 'MIT',
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
  });

  assert.equal(report.framing, REQUIRED_FRAMING);
  assert.equal(report.gate, 'FAIL');

  const byName = new Map(report.dependencies.map((d) => [d.name, d]));

  // (MIT OR GPL-3.0-only) elects MIT (ALLOW)
  assert.equal(byName.get('dual-mit-or-gpl').verdict, 'ALLOW');
  assert.equal(byName.get('dual-mit-or-gpl').status, 'allowed');
  assert.equal(byName.get('dual-mit-or-gpl').elected, 'MIT');

  // (MIT AND GPL-3.0-only) triggers BLOCK
  assert.equal(byName.get('conj-mit-and-gpl').verdict, 'BLOCK');
  assert.equal(byName.get('conj-mit-and-gpl').status, 'blocked');

  // ((Apache-2.0 AND MIT) OR AGPL-3.0-only) elects permissive branch
  assert.equal(byName.get('nested-permissive-or-agpl').verdict, 'ALLOW');
  assert.equal(byName.get('nested-permissive-or-agpl').status, 'allowed');

  // MPL-2.0 and LGPL-3.0-only trigger REVIEW
  assert.equal(byName.get('weak-mpl').verdict, 'REVIEW');
  assert.equal(byName.get('weak-mpl').status, 'reviewRequired');
  assert.equal(byName.get('weak-lgpl').verdict, 'REVIEW');
  assert.equal(byName.get('weak-lgpl').status, 'reviewRequired');

  // Apache-2.0 WITH Commons-Clause triggers BLOCK; WITH LLVM-exception is ALLOW
  assert.equal(byName.get('commons-clause-dep').verdict, 'BLOCK');
  assert.equal(byName.get('llvm-exc-dep').verdict, 'ALLOW');

  // Unknown SPDX identifier triggers UNKNOWN
  assert.equal(byName.get('mystery-pkg').verdict, 'UNKNOWN');
  assert.equal(byName.get('mystery-pkg').status, 'unknown');
});

test('Apache-2.0 inbound into GPL-2.0-only outbound target triggers BLOCK via OSADL rule', (t) => {
  const tmp = makeTempDir('rl-spdx-osadl-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { crewConfigDir, env, fakeHome } = makeIsolatedEnv(tmp);
  writeValidSpdxOsadlDataset(crewConfigDir);

  const repoDir = path.join(tmp, 'repo');
  makeLockfileFixture(repoDir, 'GPL-2.0-only', [
    { name: 'apache-dep', version: '2.0.0', license: 'Apache-2.0' },
    { name: 'mit-dep', version: '1.0.0', license: 'MIT' },
  ]);

  const report = spdxCompat.evaluateSpdxCompatibility({
    root: repoDir,
    targetLicense: 'GPL-2.0-only',
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
  });

  assert.equal(report.evaluator, 'osadl-local');
  assert.equal(report.datasetSource, 'local-verified');
  assert.equal(report.gate, 'FAIL');
  const apacheDep = report.blocked.find((d) => d.name === 'apache-dep');
  assert.ok(apacheDep, 'Apache-2.0 should be BLOCK against GPL-2.0-only');
  assert.equal(apacheDep.verdict, 'BLOCK');
});

// ============================================================================
// 3. Mocked syft + cargo-deny + reuse + trivy + Foundry WASM & Fallback / Security
// ============================================================================

test('mocked syft SPDX-JSON, cargo-deny JSON, and crew spdx_compat_solver WASM merge cleanly with shell:false and scrubbed env', (t) => {
  const tmp = makeTempDir('rl-spdx-mocked-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { env, fakeHome } = makeIsolatedEnv(tmp, {
    LD_PRELOAD: '/tmp/evil.so',
    DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib',
    NODE_OPTIONS: '--require=/tmp/hook.js',
    BASH_ENV: '/tmp/evil.sh',
    HTTP_PROXY: 'http://proxy.internal:8080',
    HTTPS_PROXY: 'https://proxy.internal:8443',
  });

  const repoDir = path.join(tmp, 'polyglot-repo');
  makeLockfileFixture(repoDir, 'MIT', [
    { name: 'shared-pkg', version: '1.0.0', license: 'NOASSERTION' },
    { name: 'local-mit', version: '1.2.3', license: 'MIT' },
  ]);
  writeFile(path.join(repoDir, 'Cargo.toml'), '[package]\nname = "polyglot"\nversion = "0.1.0"\nlicense = "MIT"\n');

  const spawnCalls = [];
  const fakeSpawn = (binPath, args, opts) => {
    spawnCalls.push({ binPath, args: [...args], opts: { shell: opts.shell, env: { ...opts.env } } });

    if (binPath === '/mock/bin/syft') {
      return {
        status: 0,
        stdout: JSON.stringify({
          spdxVersion: 'SPDX-2.3',
          SPDXID: 'SPDXRef-DOCUMENT',
          packages: [
            { SPDXID: 'SPDXRef-DOCUMENT', name: '.' },
            {
              SPDXID: 'SPDXRef-pkg-shared',
              name: 'shared-pkg',
              versionInfo: '1.0.0',
              licenseConcluded: 'Apache-2.0',
              externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:npm/shared-pkg' }],
            },
            {
              SPDXID: 'SPDXRef-pkg-syft-only',
              name: 'transitive-dual',
              versionInfo: '4.0.0',
              licenseDeclared: '(MIT OR GPL-3.0-only)',
            },
          ],
        }),
        stderr: '',
      };
    }

    if (binPath === '/mock/bin/cargo-deny') {
      // Real cargo-deny exits 1 on violations while outputting NDJSON diagnostics
      const ndjson = [
        JSON.stringify({
          type: 'diagnostic',
          fields: {
            code: 'rejected',
            message: 'failed to satisfy license requirements',
            graphs: [{ Krate: { name: 'rust-gpl-crate', version: '0.9.1' } }],
            labels: [{ span: 'GPL-3.0-only', message: 'license GPL-3.0-only rejected' }],
          },
        }),
        JSON.stringify({
          type: 'diagnostic',
          fields: {
            crate: { name: 'rust-mpl-crate', version: '0.2.0' },
            license: 'MPL-2.0',
          },
        }),
      ].join('\n');
      return { status: 1, stdout: ndjson, stderr: '' };
    }

    if (binPath === '/mock/bin/crew') {
      const reqPayload = JSON.parse(args[4]);
      const results = reqPayload.pairs.map((p) => {
        if (p.expression === 'GPL-3.0-only') {
          return { expression: p.expression, verdict: 'BLOCK', reason: 'WASM solver: GPL-3.0-only incompatible with MIT' };
        }
        if (p.expression === 'MPL-2.0') {
          return { expression: p.expression, verdict: 'REVIEW', reason: 'WASM solver: MPL-2.0 file-level review' };
        }
        if (p.expression === '(MIT OR GPL-3.0-only)') {
          return { expression: p.expression, verdict: 'ALLOW', elected: 'MIT', reason: 'WASM solver: elected MIT' };
        }
        return { expression: p.expression, verdict: 'ALLOW', elected: p.expression, reason: 'WASM solver: compatible' };
      });
      return {
        status: 0,
        stdout: JSON.stringify({ ok: true, output: { results } }),
        stderr: '',
      };
    }

    return { status: 1, stdout: '', stderr: 'unexpected binary' };
  };

  const report = spdxCompat.evaluateSpdxCompatibility({
    root: repoDir,
    targetLicense: 'MIT',
    env,
    homeDir: fakeHome,
    enclave: true,
    spawnFn: fakeSpawn,
    toolBins: {
      syft: '/mock/bin/syft',
      'cargo-deny': '/mock/bin/cargo-deny',
      crew: '/mock/bin/crew',
      trivy: null,
      reuse: null,
    },
  });

  // Verify security invariants on EVERY recorded child process invocation
  assert.equal(spawnCalls.length, 3);
  for (const call of spawnCalls) {
    assert.equal(call.opts.shell, false, `${call.binPath}: shell MUST be false`);
    assert.ok(Array.isArray(call.args), `${call.binPath}: args MUST be an array`);
    assert.equal(call.opts.env.LD_PRELOAD, undefined, `${call.binPath}: LD_PRELOAD must be scrubbed`);
    assert.equal(call.opts.env.DYLD_INSERT_LIBRARIES, undefined, `${call.binPath}: DYLD_INSERT_LIBRARIES must be scrubbed`);
    assert.equal(call.opts.env.NODE_OPTIONS, undefined, `${call.binPath}: NODE_OPTIONS must be scrubbed`);
    assert.equal(call.opts.env.BASH_ENV, undefined, `${call.binPath}: BASH_ENV must be scrubbed`);
    assert.equal(call.opts.env.HTTP_PROXY, undefined, `${call.binPath}: HTTP_PROXY must be scrubbed in enclave mode`);
    assert.equal(call.opts.env.HTTPS_PROXY, undefined, `${call.binPath}: HTTPS_PROXY must be scrubbed in enclave mode`);
    assert.equal(call.opts.env.CREW_ENCLAVE, '1', `${call.binPath}: CREW_ENCLAVE must be forced to 1`);
    assert.equal(call.opts.env.CARGO_NET_OFFLINE, 'true');
    assert.equal(call.opts.env.SYFT_JAVA_USE_NETWORK, 'false');
  }
  assert.deepEqual(spawnCalls[0].args, ['scan', `dir:${repoDir}`, '-o', 'spdx-json', '-q']);
  assert.ok(spawnCalls[1].args.includes('--offline'), 'cargo-deny must pass --offline in enclave mode');
  assert.deepEqual(spawnCalls[2].args.slice(0, 4), ['tool', 'run', 'spdx_compat_solver', '--input-json']);

  assert.equal(report.ok, true);
  assert.equal(report.framing, REQUIRED_FRAMING);
  assert.equal(report.evaluator, 'foundry-wasm');
  assert.deepEqual(report.extractorsUsed, ['builtin-scanner', 'syft', 'cargo-deny']);
  assert.equal(report.gate, 'FAIL');

  const byName = new Map(report.dependencies.map((d) => [d.name, d]));
  // shared-pkg had NOASSERTION in lockfile and Apache-2.0 in syft -> concrete SPDX wins
  assert.equal(byName.get('shared-pkg').expression, 'Apache-2.0');
  assert.equal(byName.get('shared-pkg').verdict, 'ALLOW');
  assert.equal(byName.get('shared-pkg').purl, 'pkg:npm/shared-pkg');
  assert.deepEqual(byName.get('shared-pkg').extractors, ['builtin-scanner', 'syft']);

  // transitive-dual from syft resolved via Foundry WASM
  assert.equal(byName.get('transitive-dual').verdict, 'ALLOW');
  assert.equal(byName.get('transitive-dual').elected, 'MIT');

  // rust-gpl-crate & rust-mpl-crate merged from cargo-deny
  assert.equal(byName.get('rust-gpl-crate').verdict, 'BLOCK');
  assert.equal(byName.get('rust-mpl-crate').verdict, 'REVIEW');
  assert.equal(report.blocked.length, 1);
  assert.equal(report.reviewRequired.length, 1);
  assert.equal(report.attributions.requiresNotice, true, 'Apache-2.0 dep should require NOTICE/THIRD_PARTY_LICENSES');
  assert.equal(report.attributions.missingAttribution, true);
});

test('missing external binaries fall back deterministically to osadl-local and builtin-core without invoking spawnFn', (t) => {
  const tmp = makeTempDir('rl-spdx-fallback-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const repoDir = path.join(tmp, 'repo');
  makeLockfileFixture(repoDir, 'MIT', [
    { name: 'lodash', version: '4.17.21', license: 'MIT' },
    { name: 'mpl-helper', version: '1.0.0', license: 'MPL-2.0' },
  ]);

  let spawnCount = 0;
  const failIfSpawned = () => {
    spawnCount += 1;
    throw new Error('spawnFn must not be called when no external binaries exist');
  };

  // Case A: no local dataset -> builtin-core
  const isoA = makeIsolatedEnv(path.join(tmp, 'iso-a'));
  const reportBuiltin = spdxCompat.evaluateSpdxCompatibility({
    root: repoDir,
    targetLicense: 'MIT',
    env: isoA.env,
    homeDir: isoA.fakeHome,
    enclave: true,
    spawnFn: failIfSpawned,
    findExecutable: () => null,
  });

  assert.equal(spawnCount, 0);
  assert.equal(reportBuiltin.evaluator, 'builtin-core');
  assert.equal(reportBuiltin.datasetSource, 'builtin-fallback');
  assert.deepEqual(reportBuiltin.extractorsUsed, ['builtin-scanner']);
  assert.equal(reportBuiltin.gate, 'WARN');

  // Case B: verified local dataset -> osadl-local
  const isoB = makeIsolatedEnv(path.join(tmp, 'iso-b'));
  writeValidSpdxOsadlDataset(isoB.crewConfigDir);
  const reportOsadl = spdxCompat.evaluateSpdxCompatibility({
    root: repoDir,
    targetLicense: 'MIT',
    env: isoB.env,
    homeDir: isoB.fakeHome,
    enclave: true,
    spawnFn: failIfSpawned,
    findExecutable: () => null,
  });

  assert.equal(spawnCount, 0);
  assert.equal(reportOsadl.evaluator, 'osadl-local');
  assert.equal(reportOsadl.datasetSource, 'local-verified');
  assert.deepEqual(reportOsadl.extractorsUsed, ['builtin-scanner']);
  assert.equal(reportOsadl.reviewRequired.length, 1);
  assert.equal(reportOsadl.reviewRequired[0].name, 'mpl-helper');
});

test('resolveToolBinary rejects Windows .cmd/.bat shims and control characters, and raw SBOM --out rejects symlinks', (t) => {
  const tmp = makeTempDir('rl-spdx-sec-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  assert.equal(
    spdxCompat.resolveToolBinary('syft', { platform: 'win32', toolBins: { syft: 'C:\\tools\\syft.cmd' } }),
    null
  );
  assert.equal(
    spdxCompat.resolveToolBinary('crew', { platform: 'win32', toolBins: { crew: 'C:\\tools\\crew.bat' } }),
    null
  );
  assert.equal(
    spdxCompat.resolveToolBinary('syft', { platform: 'win32', toolBins: { syft: 'C:\\tools\\syft.exe' } }),
    'C:\\tools\\syft.exe'
  );
  assert.equal(
    spdxCompat.resolveToolBinary('syft', { toolBins: { syft: '/usr/bin/syft\n--evil' } }),
    null
  );

  // Symlink target rejection on rawSbomOutPath
  const { env, fakeHome } = makeIsolatedEnv(tmp);
  const repoDir = path.join(tmp, 'repo');
  makeLockfileFixture(repoDir, 'MIT', [{ name: 'pkg-a', version: '1.0.0', license: 'MIT' }]);
  const victim = path.join(tmp, 'victim.txt');
  writeFile(victim, 'ORIGINAL_CONTENT');
  const symlinkOut = path.join(repoDir, 'out-link.json');
  fs.symlinkSync(victim, symlinkOut);

  assert.throws(
    () =>
      spdxCompat.evaluateSpdxCompatibility({
        root: repoDir,
        env,
        homeDir: fakeHome,
        enclave: true,
        disableExternalTools: true,
        rawSbomOutPath: symlinkOut,
      }),
    (err) => err && /SYMLINK/i.test(String(err.code || err.message))
  );
  assert.equal(fs.readFileSync(victim, 'utf8'), 'ORIGINAL_CONTENT');
});

test('formatCompactSpdxReport enforces <= 8192 UTF-8 byte cap on 250 dependencies and preserves blocked summary', (t) => {
  const tmp = makeTempDir('rl-spdx-budget-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { env, fakeHome } = makeIsolatedEnv(tmp);
  const repoDir = path.join(tmp, 'huge-repo');
  const deps = [];
  for (let i = 0; i < 245; i += 1) {
    deps.push({ name: `permissive-package-${String(i).padStart(3, '0')}`, version: '1.2.3', license: 'MIT' });
  }
  for (let i = 0; i < 5; i += 1) {
    deps.push({ name: `blocked-gpl-${i}`, version: '9.9.9', license: 'GPL-3.0-only' });
  }
  makeLockfileFixture(repoDir, 'MIT', deps);

  const report = spdxCompat.evaluateSpdxCompatibility({
    root: repoDir,
    targetLicense: 'MIT',
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
  });

  const compact = spdxCompat.formatCompactSpdxReport(report);
  assert.ok(compact.bytes <= spdxCompat.MAX_OUTPUT_BYTES, `Expected <= 8192 bytes, got ${compact.bytes}`);
  assert.equal(compact.payload.truncated, true);
  assert.equal(compact.payload.framing, REQUIRED_FRAMING);
  assert.equal(compact.payload.summary.blocked, 5);
  assert.equal(compact.payload.blocked.length, 5, 'Blocked entries should be preserved before permissive dependencies');

  // Verify live CLI respects <= 8192 bytes on stdout including trailing newline
  const cli = runCli(SPDX_CLI_PATH, ['--root', repoDir, '--enclave', '--no-external', '--json'], env);
  assert.equal(cli.status, 0, cli.stderr);
  assert.ok(Buffer.byteLength(cli.stdout, 'utf8') <= 8192, `CLI stdout exceeded 8192 bytes: ${Buffer.byteLength(cli.stdout, 'utf8')}`);
  const parsedCli = JSON.parse(cli.stdout);
  assert.equal(parsedCli.framing, REQUIRED_FRAMING);
  assert.equal(parsedCli.truncated, true);
});

// ============================================================================
// 4. Attribution Drift, --generate-attributions Atomic Write & Symlink Rejection
// ============================================================================

test('attribution drift flags missing Apache-2.0/BSD/MIT/MPL deps and stale entries, and --generate-attributions round-trips cleanly', (t) => {
  const tmp = makeTempDir('rl-attr-drift-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const repoDir = path.join(tmp, 'repo');
  makeLockfileFixture(repoDir, 'MIT', [
    { name: 'apache-sdk', version: '2.4.0', license: 'Apache-2.0' },
    { name: 'bsd3-util', version: '1.1.0', license: 'BSD-3-Clause' },
    { name: 'mit-core', version: '3.0.1', license: 'MIT' },
    { name: 'mpl-mod', version: '0.8.0', license: 'MPL-2.0' },
    { name: 'cc0-data', version: '1.0.0', license: 'CC0-1.0' },
  ]);

  // Existing THIRD_PARTY_LICENSES covers mit-core only and has one removed stale entry.
  writeFile(
    path.join(repoDir, 'THIRD_PARTY_LICENSES.txt'),
    [
      'Third-Party Licenses',
      '',
      'Package: mit-core',
      'Version: 3.0.1',
      'License: MIT',
      '',
      'Package: removed-legacy-lib',
      'Version: 0.9.0',
      'License: Apache-2.0',
      '',
    ].join('\n')
  );

  const report = attributionAudit.auditAttributions({ root: repoDir });
  assert.equal(report.ok, true);
  assert.equal(report.framing, REQUIRED_FRAMING);
  assert.equal(report.gate, 'WARN');
  assert.equal(report.drift.driftDetected, true);

  const missingNames = report.drift.missingFromAttribution.map((d) => d.name);
  assert.deepEqual(missingNames, ['apache-sdk', 'bsd3-util', 'mpl-mod']);
  assert.ok(!missingNames.includes('fixture-app'), 'Root package itself must be excluded');
  assert.ok(!missingNames.includes('cc0-data'), 'CC0-1.0 does not mandate attribution');

  const staleNames = report.drift.staleAttributionEntries.map((s) => s.name);
  assert.deepEqual(staleNames, ['removed-legacy-lib']);

  // Generate deterministic sorted draft to an explicit file (never mutating tracked THIRD_PARTY_LICENSES.txt)
  const draftOut = path.join(repoDir, '.local', 'redline-audit', 'THIRD_PARTY_LICENSES.generated.txt');
  const draftA = attributionAudit.generateAttributionsDraft({ root: repoDir, outPath: draftOut });
  const draftB = attributionAudit.generateAttributionsDraft({ root: repoDir, outPath: draftOut });
  assert.equal(draftA.text, draftB.text, 'Draft generation must be byte-for-byte deterministic');
  assert.equal(draftA.framing, REQUIRED_FRAMING);
  assert.equal(fs.readFileSync(draftOut, 'utf8'), draftA.text);

  // Tracked THIRD_PARTY_LICENSES.txt must NOT be auto-mutated
  assert.ok(fs.readFileSync(path.join(repoDir, 'THIRD_PARTY_LICENSES.txt'), 'utf8').includes('removed-legacy-lib'));

  // Copying generated draft into a clean repo with the same dependencies should produce zero drift on round-trip
  const cleanRepo = path.join(tmp, 'clean-roundtrip');
  makeLockfileFixture(cleanRepo, 'MIT', [
    { name: 'apache-sdk', version: '2.4.0', license: 'Apache-2.0' },
    { name: 'bsd3-util', version: '1.1.0', license: 'BSD-3-Clause' },
    { name: 'mit-core', version: '3.0.1', license: 'MIT' },
    { name: 'mpl-mod', version: '0.8.0', license: 'MPL-2.0' },
    { name: 'cc0-data', version: '1.0.0', license: 'CC0-1.0' },
  ]);
  writeFile(path.join(cleanRepo, 'THIRD_PARTY_LICENSES.txt'), draftA.text);
  const cleanDrift = attributionAudit.auditAttributions({ root: cleanRepo });
  assert.equal(cleanDrift.drift.missingFromAttribution.length, 0);
  assert.equal(cleanDrift.drift.staleAttributionEntries.length, 0);
  assert.equal(cleanDrift.drift.driftDetected, false);
  assert.equal(cleanDrift.gate, 'PASS');
});

test('--generate-attributions rejects symlink file targets and symlink ancestor directories', (t) => {
  const tmp = makeTempDir('rl-attr-symlink-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const repoDir = path.join(tmp, 'repo');
  makeLockfileFixture(repoDir, 'MIT', [{ name: 'apache-sdk', version: '1.0.0', license: 'Apache-2.0' }]);

  const outsideTarget = path.join(tmp, 'outside-secret.txt');
  writeFile(outsideTarget, 'DO_NOT_OVERWRITE');

  // 1. Direct symlink file target
  const linkFile = path.join(repoDir, 'draft-link.txt');
  fs.symlinkSync(outsideTarget, linkFile);

  assert.throws(
    () => attributionAudit.generateAttributionsDraft({ root: repoDir, outPath: linkFile }),
    (err) => err && /SYMLINK/i.test(String(err.code || err.message))
  );
  assert.equal(fs.readFileSync(outsideTarget, 'utf8'), 'DO_NOT_OVERWRITE');

  // 2. Symlink ancestor directory
  const outsideDir = path.join(tmp, 'outside-dir');
  fs.mkdirSync(outsideDir, { recursive: true });
  const linkDir = path.join(repoDir, 'linked-out-dir');
  fs.symlinkSync(outsideDir, linkDir);

  const cli = runCli(ATTR_CLI_PATH, [
    '--root',
    repoDir,
    '--generate-attributions',
    path.join(linkDir, 'THIRD_PARTY_LICENSES.txt'),
    '--json',
  ]);
  assert.notEqual(cli.status, 0, 'CLI must exit non-zero on symlink ancestor');
  const parsed = JSON.parse(cli.stdout);
  assert.equal(parsed.ok, false);
  assert.equal(parsed.framing, REQUIRED_FRAMING);
  assert.ok(!fs.existsSync(path.join(outsideDir, 'THIRD_PARTY_LICENSES.txt')));
});

// ============================================================================
// 5. Bundled Font & ML Model Weight Asset License Scanner
// ============================================================================

test('bundled .woff2 fonts and ML model manifests (CC-BY-NC-4.0, RAIL-M, Llama-Community, UNLICENSED, bare .gguf) are classified accurately', (t) => {
  const tmp = makeTempDir('rl-attr-assets-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const repoDir = path.join(tmp, 'asset-repo');
  fs.mkdirSync(repoDir, { recursive: true });

  // Font 1: bundled .woff2 WITHOUT sibling notice -> WARN font-missing-license
  writeFile(path.join(repoDir, 'assets', 'fonts-unlicensed', 'BrandSans.woff2'), 'wOF2-mock-font');

  // Font 2: bundled .woff2 WITH sibling OFL.txt -> allowed
  writeFile(path.join(repoDir, 'assets', 'fonts-ofl', 'Inter.woff2'), 'wOF2-mock-font');
  writeFile(
    path.join(repoDir, 'assets', 'fonts-ofl', 'OFL.txt'),
    'SIL Open Font License, Version 1.1\nCopyright (c) 2025 Font Authors\n'
  );

  // Font 3: bundled .ttf WITH commercial-only notice -> BLOCK font-license-restricted
  writeFile(path.join(repoDir, 'assets', 'fonts-commercial', 'PaidFont.ttf'), 'ttf-mock');
  writeFile(
    path.join(repoDir, 'assets', 'fonts-commercial', 'LICENSE.txt'),
    'Proprietary font. Commercial license required for production use.'
  );

  // Model 1: CC-BY-NC-4.0 MODEL_CARD.md -> BLOCK
  writeFile(
    path.join(repoDir, 'models', 'vision-nc', 'MODEL_CARD.md'),
    '---\nlicense: CC-BY-NC-4.0\n---\n# Vision Model\nNon-commercial research weights.\n'
  );
  writeFile(path.join(repoDir, 'models', 'vision-nc', 'weights.safetensors'), 'mock-weights');

  // Model 2: RAIL-M MODEL_CARD.md -> BLOCK
  writeFile(
    path.join(repoDir, 'models', 'diffusion-rail', 'MODEL_CARD.md'),
    '---\nlicense_name: CreativeML-OpenRAIL-M\n---\nGoverned by RAIL-M use restrictions.\n'
  );

  // Model 3: Llama-Community MAU threshold MODEL_CARD.md -> BLOCK with mauThreshold
  writeFile(
    path.join(repoDir, 'models', 'llama-local', 'MODEL_CARD.md'),
    '---\nlicense_name: Llama-3.1-Community\n---\nLlama Community License applies; 700 million monthly active users cap.\n'
  );

  // Model 4: UNLICENSED ML config.json -> BLOCK
  writeJsonFile(path.join(repoDir, 'models', 'proprietary-llm', 'config.json'), {
    model_type: 'llama',
    architectures: ['LlamaForCausalLM'],
    license: 'UNLICENSED',
  });

  // Model 5: Bare .gguf without sibling manifest -> WARN model-missing-license
  writeFile(path.join(repoDir, 'weights', 'orphan-model', 'model.gguf'), 'GGUF-mock');

  // Model 6: Permissive Apache-2.0 MODEL_CARD.md + .onnx weight -> allowed
  writeFile(
    path.join(repoDir, 'models', 'clean-embedder', 'MODEL_CARD.md'),
    '---\nlicense: Apache-2.0\n---\nPermissive embedding model.\n'
  );
  writeFile(path.join(repoDir, 'models', 'clean-embedder', 'embedder.onnx'), 'ONNX-mock');

  // Test fixture inside tests/ should be skipped by default
  writeFile(path.join(repoDir, 'tests', 'fixtures', 'ignored.woff2'), 'wOF2-test');

  const report = attributionAudit.auditAttributions({ root: repoDir });
  assert.equal(report.framing, REQUIRED_FRAMING);
  assert.equal(report.gate, 'FAIL');

  // Fonts assertions
  assert.equal(report.fonts.total, 3, 'tests/fixtures/ignored.woff2 must be skipped by default');
  assert.equal(report.fonts.allowed, 1);
  assert.equal(report.fonts.missingLicense.length, 1);
  assert.equal(report.fonts.missingLicense[0].file, 'assets/fonts-unlicensed/BrandSans.woff2');
  assert.equal(report.fonts.blocked.length, 1);
  assert.equal(report.fonts.blocked[0].file, 'assets/fonts-commercial/PaidFont.ttf');

  // Models assertions
  assert.equal(report.models.blocked.length, 4);
  const blockedByFile = new Map(report.models.blocked.map((m) => [m.file, m]));

  assert.equal(blockedByFile.get('models/vision-nc/MODEL_CARD.md').detectedLicense, 'CC-BY-NC-4.0');
  assert.ok(blockedByFile.get('models/vision-nc/MODEL_CARD.md').restrictions.includes('NonCommercial'));

  assert.equal(blockedByFile.get('models/diffusion-rail/MODEL_CARD.md').detectedLicense, 'RAIL-M');
  assert.ok(blockedByFile.get('models/diffusion-rail/MODEL_CARD.md').restrictions.includes('RAIL-M'));

  const llamaEntry = blockedByFile.get('models/llama-local/MODEL_CARD.md');
  assert.equal(llamaEntry.detectedLicense, 'Llama-Community');
  assert.ok(llamaEntry.restrictions.includes('Llama-Community'));
  assert.ok(llamaEntry.restrictions.includes('MAU-threshold'));
  assert.ok(llamaEntry.mauThreshold && /700\s*million/i.test(llamaEntry.mauThreshold));

  assert.equal(blockedByFile.get('models/proprietary-llm/config.json').detectedLicense, 'UNLICENSED');

  assert.equal(report.models.missingLicense.length, 1);
  assert.equal(report.models.missingLicense[0].file, 'weights/orphan-model/model.gguf');
  assert.ok(report.models.allowed >= 1);

  // Compact report fits within 8 KiB
  const compact = attributionAudit.formatCompactAttributionReport(report);
  assert.ok(compact.bytes <= attributionAudit.MAX_OUTPUT_BYTES);
  assert.equal(compact.payload.framing, REQUIRED_FRAMING);
});

// ---------------------------------------------------------------------------
// 11. Adversarial SPDX fail-closed, custom policy precedence, SBOM scrubbing & ReDoS guards
// ---------------------------------------------------------------------------

test('SPDX parser fails closed on trailing tokens/deep parens, honors custom licensePolicy, scrubs raw SBOM, and resists ReDoS', (t) => {
  const tmp = makeTempDir('redline-spdx-hardening-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { env, fakeHome } = makeIsolatedEnv(tmp);
  const repoDir = path.join(tmp, 'hardening-repo');

  writeJsonFile(path.join(repoDir, 'package.json'), {
    name: 'hardening-repo',
    version: '1.0.0',
    license: 'MIT',
  });
  writeJsonFile(path.join(repoDir, 'package-lock.json'), {
    name: 'hardening-repo',
    version: '1.0.0',
    lockfileVersion: 3,
    packages: {
      '': { name: 'hardening-repo', version: '1.0.0', license: 'MIT' },
      'node_modules/trailing-bypass-1': { version: '1.0.0', license: 'MIT ) AND GPL-3.0-only' },
      'node_modules/trailing-bypass-2': { version: '1.0.0', license: 'MIT GPL-3.0-only' },
      'node_modules/deep-parens': {
        version: '1.0.0',
        license: '('.repeat(400) + 'MIT' + ')'.repeat(400),
      },
      'node_modules/after-deep-gpl': { version: '1.0.0', license: 'GPL-3.0-only' },
    },
  });

  const report = spdxCompat.evaluateSpdxCompatibility({
    root: repoDir,
    targetLicense: 'MIT',
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
  });

  const byName = new Map(report.dependencies.map((d) => [d.name, d]));
  assert.equal(byName.get('trailing-bypass-1').verdict, 'BLOCK', 'Trailing GPL after unbalanced ) must BLOCK');
  assert.equal(byName.get('trailing-bypass-2').verdict, 'BLOCK', 'Trailing GPL without operator must BLOCK');
  assert.equal(byName.get('deep-parens').verdict, 'UNKNOWN', 'Deeply nested parens must fail closed to UNKNOWN');
  assert.equal(byName.get('after-deep-gpl').verdict, 'BLOCK', 'Deep parens entry must not abort subsequent lockfile entries');

  // Explicit licensePolicy.blockedSpdx & reviewRequiredSpdx override OSADL/dataset defaults
  const customRepo = path.join(tmp, 'custom-policy-repo');
  writeJsonFile(path.join(customRepo, 'package.json'), {
    name: 'custom-policy-repo',
    version: '1.0.0',
    license: 'Apache-2.0',
  });
  writeJsonFile(path.join(customRepo, 'package-lock.json'), {
    name: 'custom-policy-repo',
    version: '1.0.0',
    lockfileVersion: 3,
    packages: {
      '': { name: 'custom-policy-repo', version: '1.0.0', license: 'Apache-2.0' },
      'node_modules/mit-blocked-dep': { version: '1.0.0', license: 'MIT' },
      'node_modules/bsd-review-dep': { version: '1.0.0', license: 'BSD-3-Clause' },
    },
  });

  const customReport = spdxCompat.evaluateSpdxCompatibility({
    root: customRepo,
    targetLicense: 'Apache-2.0',
    licensePolicy: {
      allowedSpdx: ['Apache-2.0'],
      reviewRequiredSpdx: ['BSD-3-Clause'],
      blockedSpdx: ['MIT'],
    },
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
  });
  const customByName = new Map(customReport.dependencies.map((d) => [d.name, d]));
  assert.equal(customByName.get('mit-blocked-dep').verdict, 'BLOCK');
  assert.equal(customByName.get('bsd-review-dep').verdict, 'REVIEW');

  // Raw syft SBOM written to --out must scrub home paths, emails, and embedded credentials
  const sbomOut = path.join(customRepo, '.local', 'redline-audit', 'scrubbed-sbom.spdx.json');
  const fakeEmail = 'dev-private@internal.example';
  const fakeCredUrl = 'https://user:supersecretpass123@registry.internal.example/pkg.tgz';
  const fakeLocalPath = ['', 'Users', 'alice', 'private-project', 'node_modules', 'clean-pkg'].join('/');
  const fakeHomePrefix = ['', 'Users', 'alice', ''].join('/');
  const syftPayload = {
    spdxVersion: 'SPDX-2.3',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: 'custom-policy-repo',
    creationInfo: { creators: [`Person: ${fakeEmail}`] },
    packages: [
      {
        SPDXID: 'SPDXRef-Package-1',
        name: 'clean-pkg',
        versionInfo: '1.0.0',
        licenseConcluded: 'Apache-2.0',
        downloadLocation: fakeCredUrl,
        sourceInfo: fakeLocalPath,
      },
    ],
  };

  spdxCompat.evaluateSpdxCompatibility({
    root: customRepo,
    targetLicense: 'Apache-2.0',
    env,
    homeDir: fakeHome,
    enclave: true,
    useFoundry: false,
    toolBins: { syft: '/usr/local/bin/syft', 'cargo-deny': null, reuse: null, trivy: null },
    spawnFn: () => ({ status: 0, stdout: JSON.stringify(syftPayload), stderr: '' }),
    rawSbomOutPath: sbomOut,
  });

  const writtenSbom = fs.readFileSync(sbomOut, 'utf8');
  assert.ok(!writtenSbom.includes(fakeEmail), 'Raw SBOM artifact must scrub emails');
  assert.ok(!writtenSbom.includes('supersecretpass123'), 'Raw SBOM artifact must scrub credentialed URLs');
  assert.ok(!writtenSbom.includes(fakeHomePrefix), 'Raw SBOM artifact must scrub local home paths');

  // Lockfile-free repo with THIRD_PARTY_LICENSES.txt should NOT emit false stale attribution warnings
  const noLockRepo = path.join(tmp, 'no-lock-repo');
  writeJsonFile(path.join(noLockRepo, 'package.json'), {
    name: 'no-lock-repo',
    version: '1.0.0',
    license: 'MIT',
  });
  fs.writeFileSync(
    path.join(noLockRepo, 'THIRD_PARTY_LICENSES.txt'),
    'Package: example-apache-lib\nLicense: Apache-2.0\n',
    'utf8'
  );
  const noLockAttr = attributionAudit.auditAttributions({
    root: noLockRepo,
    dependencies: [],
    manifestsScanned: ['package.json'],
    env,
  });
  assert.equal(noLockAttr.drift.staleAttributionEntries.length, 0);

  // Model card ReDoS guard: 5 KiB whitespace-padded license line completes rapidly (< 500 ms)
  const redosRepo = path.join(tmp, 'redos-model-repo');
  fs.mkdirSync(path.join(redosRepo, 'models', 'perf'), { recursive: true });
  fs.writeFileSync(
    path.join(redosRepo, 'models', 'perf', 'MODEL_CARD.md'),
    `---\nlicense: MIT${' '.repeat(5000)}# trailing comment\n---\n`,
    'utf8'
  );
  const t0 = Date.now();
  attributionAudit.scanBundledFontsAndModels(redosRepo, { env });
  assert.ok(Date.now() - t0 < 500, 'Model card regex must not catastrophically backtrack');
});
