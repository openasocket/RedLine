'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const spdxCompat = require('../engine/spdx-compat');
const attributionAudit = require('../engine/attribution-audit');
const { REQUIRED_FRAMING } = require('../hooks/ledger');

function makeTempDir(prefix = 'redline-t1-spdx-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function writeFile(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, 'utf8');
}

function makeIsolatedEnv(tmpRoot) {
  const crewConfigDir = path.join(tmpRoot, 'crew-config');
  const fakeHome = path.join(tmpRoot, 'home');
  fs.mkdirSync(crewConfigDir, { recursive: true });
  fs.mkdirSync(fakeHome, { recursive: true });
  return {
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

function seedMultiLockfilePolyglotRepo(repoDir) {
  writeFile(
    path.join(repoDir, 'package.json'),
    JSON.stringify({ name: 'polyglot-app', version: '1.0.0', license: 'MIT' }, null, 2) + '\n'
  );
  writeFile(path.join(repoDir, 'LICENSE'), 'MIT License\n');

  // 1. npm package-lock.json (dual-licensed MIT OR Apache-2.0 + strong copyleft AGPL-3.0-only)
  writeFile(
    path.join(repoDir, 'package-lock.json'),
    JSON.stringify(
      {
        name: 'polyglot-app',
        version: '1.0.0',
        lockfileVersion: 3,
        packages: {
          '': { name: 'polyglot-app', version: '1.0.0', license: 'MIT' },
          'node_modules/npm-dual-lib': { version: '2.1.0', license: 'MIT OR Apache-2.0' },
          'node_modules/npm-agpl-dep': { version: '0.9.0', license: 'AGPL-3.0-only' },
        },
      },
      null,
      2
    ) + '\n'
  );

  // 2. yarn.lock (Yarn v1 space syntax + Yarn berry colon syntax, dual-licensed + GPL-3.0-only)
  writeFile(
    path.join(repoDir, 'yarn.lock'),
    [
      '# yarn lockfile v1',
      '"yarn-dual-util@^1.4.0":',
      '  version "1.4.2"',
      '  license "MIT OR Apache-2.0"',
      '',
      '"@corp/yarn-gpl-tool@^3.0.0":',
      '  version: "3.0.1"',
      '  license: "GPL-3.0-only"',
      '',
    ].join('\n')
  );

  // 3. pnpm-lock.yaml (dual-licensed + AGPL-3.0-only)
  writeFile(
    path.join(repoDir, 'pnpm-lock.yaml'),
    [
      'lockfileVersion: "9.0"',
      'packages:',
      "  'pnpm-dual-sdk@5.2.0':",
      '    resolution: {integrity: sha512-fake}',
      "    license: 'MIT OR Apache-2.0'",
      "  '@vendor/pnpm-agpl-mod@1.0.4':",
      '    resolution: {integrity: sha512-fake2}',
      '    license: AGPL-3.0-only',
      '',
    ].join('\n')
  );

  // 4. Cargo.toml + Cargo.lock (dual-licensed Rust crates + strong copyleft GPL-3.0-only + AGPL-3.0-only)
  writeFile(
    path.join(repoDir, 'Cargo.toml'),
    ['[package]', 'name = "polyglot-rust"', 'version = "0.1.0"', 'license = "MIT OR Apache-2.0"', ''].join('\n')
  );
  writeFile(
    path.join(repoDir, 'Cargo.lock'),
    [
      '[[package]]',
      'name = "serde"',
      'version = "1.0.210"',
      'license = "MIT OR Apache-2.0"',
      '',
      '[[package]]',
      'name = "rust-gpl-codec"',
      'version = "0.4.0"',
      'license = "GPL-3.0-only"',
      '',
      '[[package]]',
      'name = "rust-agpl-store"',
      'version = "2.0.0"',
      'license = "AGPL-3.0-only"',
      '',
    ].join('\n')
  );

  // 5. pyproject.toml + poetry.lock (dual-licensed Python package + GPL-3.0-only)
  writeFile(
    path.join(repoDir, 'pyproject.toml'),
    ['[tool.poetry]', 'name = "polyglot-py"', 'version = "0.1.0"', 'license = "MIT"', ''].join('\n')
  );
  writeFile(
    path.join(repoDir, 'poetry.lock'),
    [
      '[[package]]',
      'name = "py-dual-client"',
      'version = "3.2.1"',
      'license = "MIT OR Apache-2.0"',
      '',
      '[[package]]',
      'name = "py-gpl-solver"',
      'version = "1.1.0"',
      'license = "GPL-3.0-only"',
      '',
    ].join('\n')
  );
}

// ============================================================================
// 1. Multi-Lockfile SPDX Compatibility (MIT, proprietary, GPL-2.0-only, GPL-3.0-only)
// ============================================================================

test('Tier 1 spdx-compat: parses npm + yarn + pnpm + Cargo + Poetry lockfiles simultaneously with MIT OR Apache-2.0 and AGPL/GPL-3.0-only', (t) => {
  const tmp = makeTempDir('rl-t1-multilock-spdx-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { env, fakeHome } = makeIsolatedEnv(tmp);
  const repoDir = path.join(tmp, 'polyglot-repo');
  seedMultiLockfilePolyglotRepo(repoDir);

  // A. Proprietary & MIT targets: all 5 dual-licensed MIT OR Apache-2.0 deps ALLOW (electing MIT),
  //    all 5 strong-copyleft AGPL-3.0-only / GPL-3.0-only deps BLOCK.
  for (const targetLicense of ['MIT', 'proprietary']) {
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
    assert.equal(report.gate, 'FAIL');

    for (const expectedManifest of [
      'package.json',
      'package-lock.json',
      'yarn.lock',
      'pnpm-lock.yaml',
      'Cargo.toml',
      'Cargo.lock',
      'pyproject.toml',
      'poetry.lock',
    ]) {
      assert.ok(
        report.summary.manifestsScanned.includes(expectedManifest),
        `${targetLicense}: expected ${expectedManifest} in manifestsScanned`
      );
    }

    const byName = new Map(report.dependencies.map((d) => [d.name, d]));

    // Dual-licensed deps across all 5 lockfiles resolve to ALLOW and elect MIT
    const dualExpected = [
      ['npm-dual-lib', '2.1.0', 'package-lock.json'],
      ['yarn-dual-util', '1.4.2', 'yarn.lock'],
      ['pnpm-dual-sdk', '5.2.0', 'pnpm-lock.yaml'],
      ['serde', '1.0.210', 'Cargo.lock'],
      ['py-dual-client', '3.2.1', 'poetry.lock'],
    ];
    for (const [name, ver, src] of dualExpected) {
      const dep = byName.get(name);
      assert.ok(dep, `${targetLicense}: missing dual-licensed dep ${name}`);
      assert.equal(dep.version, ver, `${name}: expected parsed version ${ver}`);
      assert.equal(dep.expression, 'MIT OR Apache-2.0');
      assert.equal(dep.verdict, 'ALLOW');
      assert.equal(dep.status, 'allowed');
      assert.equal(dep.elected, 'MIT');
      assert.ok(dep.sources.includes(src), `${name}: expected source ${src}`);
    }

    // Strong-copyleft deps across all 5 lockfiles trigger BLOCK
    const copyleftExpected = [
      ['npm-agpl-dep', '0.9.0', 'AGPL-3.0-only', 'package-lock.json'],
      ['@corp/yarn-gpl-tool', '3.0.1', 'GPL-3.0-only', 'yarn.lock'],
      ['@vendor/pnpm-agpl-mod', '1.0.4', 'AGPL-3.0-only', 'pnpm-lock.yaml'],
      ['rust-gpl-codec', '0.4.0', 'GPL-3.0-only', 'Cargo.lock'],
      ['rust-agpl-store', '2.0.0', 'AGPL-3.0-only', 'Cargo.lock'],
      ['py-gpl-solver', '1.1.0', 'GPL-3.0-only', 'poetry.lock'],
    ];
    for (const [name, ver, expr, src] of copyleftExpected) {
      const dep = byName.get(name);
      assert.ok(dep, `${targetLicense}: missing copyleft dep ${name}`);
      assert.equal(dep.version, ver, `${name}: expected parsed version ${ver}`);
      assert.equal(dep.expression, expr);
      assert.equal(dep.verdict, 'BLOCK');
      assert.equal(dep.status, 'blocked');
      assert.ok(dep.sources.includes(src), `${name}: expected source ${src}`);
    }
  }

  // B. GPL-2.0-only target: MIT OR Apache-2.0 elects MIT -> ALLOW (even though Apache-2.0 alone is incompatible with GPL-2.0-only),
  //    while GPL-3.0-only and AGPL-3.0-only remain BLOCK.
  const gpl2Report = spdxCompat.evaluateSpdxCompatibility({
    root: repoDir,
    targetLicense: 'GPL-2.0-only',
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
  });
  const gpl2ByName = new Map(gpl2Report.dependencies.map((d) => [d.name, d]));
  assert.equal(gpl2ByName.get('serde').verdict, 'ALLOW');
  assert.equal(gpl2ByName.get('serde').elected, 'MIT');
  assert.equal(gpl2ByName.get('rust-gpl-codec').verdict, 'BLOCK');
  assert.equal(gpl2ByName.get('rust-agpl-store').verdict, 'BLOCK');

  // C. GPL-3.0-only target:
  //    - Under default licensePolicy (which explicitly blocks GPL-3.0-only), fail-closed policy precedence still blocks GPL-3.0-only.
  //    - Under a GPL-3.0-only project licensePolicy, GPL-3.0-only deps become ALLOW while AGPL-3.0-only STILL remains BLOCK!
  const gpl3DefaultReport = spdxCompat.evaluateSpdxCompatibility({
    root: repoDir,
    targetLicense: 'GPL-3.0-only',
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
  });
  const gpl3DefByName = new Map(gpl3DefaultReport.dependencies.map((d) => [d.name, d]));
  assert.equal(gpl3DefByName.get('rust-gpl-codec').verdict, 'BLOCK', 'Explicit default policy block takes fail-closed precedence');

  const gpl3Report = spdxCompat.evaluateSpdxCompatibility({
    root: repoDir,
    targetLicense: 'GPL-3.0-only',
    licensePolicy: {
      allowedSpdx: ['MIT', 'Apache-2.0', 'BSD-3-Clause', 'ISC', 'GPL-3.0-only'],
      reviewRequiredSpdx: ['LGPL-3.0-only', 'MPL-2.0'],
      blockedSpdx: ['AGPL-3.0-only', 'SSPL-1.0', 'BUSL-1.1', 'NonCommercial', 'UNLICENSED'],
    },
    env,
    homeDir: fakeHome,
    enclave: true,
    disableExternalTools: true,
  });
  const gpl3ByName = new Map(gpl3Report.dependencies.map((d) => [d.name, d]));
  assert.equal(gpl3ByName.get('serde').verdict, 'ALLOW');
  assert.equal(gpl3ByName.get('rust-gpl-codec').verdict, 'ALLOW');
  assert.equal(gpl3ByName.get('py-gpl-solver').verdict, 'ALLOW');
  assert.equal(gpl3ByName.get('rust-agpl-store').verdict, 'BLOCK');
  assert.equal(gpl3ByName.get('npm-agpl-dep').verdict, 'BLOCK');
  assert.equal(gpl3ByName.get('@vendor/pnpm-agpl-mod').verdict, 'BLOCK');
});

// ============================================================================
// 2. Multi-Lockfile Attribution Audit & Draft Generation Round-Trip
// ============================================================================

test('Tier 1 attribution-audit: audits multi-lockfile MIT OR Apache-2.0 & AGPL/GPL deps, flags drift/stale entries, and generates clean draft', (t) => {
  const tmp = makeTempDir('rl-t1-multilock-attr-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { env } = makeIsolatedEnv(tmp);
  const repoDir = path.join(tmp, 'polyglot-repo');
  seedMultiLockfilePolyglotRepo(repoDir);

  // Seed partial THIRD_PARTY_LICENSES.txt covering only `serde` plus 1 stale removed package
  writeFile(
    path.join(repoDir, 'THIRD_PARTY_LICENSES.txt'),
    [
      'THIRD-PARTY SOFTWARE LICENSES',
      '',
      'Package: serde',
      'Version: 1.0.210',
      'License: MIT OR Apache-2.0',
      '',
      'Package: legacy-removed-pkg',
      'Version: 0.1.0',
      'License: MIT',
      '',
    ].join('\n')
  );

  const audit = attributionAudit.auditAttributions({ root: repoDir, env });
  assert.equal(audit.ok, true);
  assert.equal(audit.framing, REQUIRED_FRAMING);
  assert.equal(audit.drift.driftDetected, true);

  // All 5 dual-licensed deps require attribution (via elected MIT); `serde` is covered, 4 others are missing
  const missingNames = audit.drift.missingFromAttribution.map((d) => d.name).sort();
  assert.deepEqual(missingNames, [
    'npm-dual-lib',
    'pnpm-dual-sdk',
    'py-dual-client',
    'yarn-dual-util',
  ]);
  assert.equal(audit.summary.attributionCovered, 1);
  assert.equal(audit.summary.attributionRequired, 5);

  // Stale entry detected cleanly
  const staleNames = audit.drift.staleAttributionEntries.map((d) => d.name);
  assert.deepEqual(staleNames, ['legacy-removed-pkg']);

  // Strong-copyleft deps are NOT mixed into permissive missingFromAttribution (handled as BLOCK by spdx-compat)
  for (const viral of ['npm-agpl-dep', '@corp/yarn-gpl-tool', '@vendor/pnpm-agpl-mod', 'rust-gpl-codec', 'rust-agpl-store', 'py-gpl-solver']) {
    assert.equal(missingNames.includes(viral), false, `Blocked copyleft dep ${viral} should not be in permissive missingFromAttribution`);
  }

  // Generate deterministic attribution draft and verify Elected + Notice Requirement labels
  const draftPath = path.join(repoDir, '.local', 'redline-audit', 'THIRD_PARTY_LICENSES.draft.txt');
  const draft = attributionAudit.generateAttributionsDraft({ root: repoDir, outPath: draftPath });
  assert.equal(draft.ok, true);
  assert.equal(draft.framing, REQUIRED_FRAMING);
  assert.equal(draft.packageCount, 11); // 5 dual + 6 copyleft across all 5 lockfiles

  // Dual-licensed MIT OR Apache-2.0 deps must be labeled `Notice Requirement: required` + `Elected: MIT` (NOT fake `review-required`)
  const serdeBlockIdx = draft.text.indexOf('Package: serde');
  assert.ok(serdeBlockIdx >= 0);
  const serdeBlock = draft.text.slice(serdeBlockIdx, serdeBlockIdx + 240);
  assert.match(serdeBlock, /License: MIT OR Apache-2\.0/);
  assert.match(serdeBlock, /Elected: MIT/);
  assert.match(serdeBlock, /Notice Requirement: required/);

  // Strong-copyleft AGPL-3.0-only & GPL-3.0-only deps must be labeled `Notice Requirement: blocked-do-not-ship`
  for (const viral of ['npm-agpl-dep', '@corp/yarn-gpl-tool', 'rust-agpl-store', 'py-gpl-solver']) {
    const idx = draft.text.indexOf(`Package: ${viral}`);
    assert.ok(idx >= 0, `Expected ${viral} in generated attribution draft`);
    const block = draft.text.slice(idx, idx + 240);
    assert.match(block, /Notice Requirement: blocked-do-not-ship/, `${viral} must be labeled blocked-do-not-ship`);
  }

  // Replacing THIRD_PARTY_LICENSES.txt with the generated draft resolves all attribution drift to 0 missing / 0 stale
  fs.writeFileSync(path.join(repoDir, 'THIRD_PARTY_LICENSES.txt'), draft.text, 'utf8');
  const afterAudit = attributionAudit.auditAttributions({ root: repoDir, env });
  assert.equal(afterAudit.drift.driftDetected, false);
  assert.equal(afterAudit.drift.missingFromAttribution.length, 0);
  assert.equal(afterAudit.drift.staleAttributionEntries.length, 0);
  assert.equal(afterAudit.summary.attributionCovered, 5);
});
