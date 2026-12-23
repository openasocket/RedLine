'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const toon = require('../engine/toon-format');
const legalAudit = require('../engine/legal-audit');
const spdxCompat = require('../engine/spdx-compat');
const attributionAudit = require('../engine/attribution-audit');
const privacyControls = require('../engine/privacy-controls');
const { REQUIRED_FRAMING } = require('../hooks/ledger');

const REPO_ROOT = path.resolve(__dirname, '..');
const CLIS = {
  legalAudit: path.join(REPO_ROOT, 'engine', 'legal-audit.js'),
  spdxCompat: path.join(REPO_ROOT, 'engine', 'spdx-compat.js'),
  attributionAudit: path.join(REPO_ROOT, 'engine', 'attribution-audit.js'),
  privacyControls: path.join(REPO_ROOT, 'engine', 'privacy-controls.js'),
};

function makeTempDir(prefix = 'redline-toon-test-') {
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
    ...process.env,
    HOME: fakeHome,
    USERPROFILE: fakeHome,
    CREW_CONFIG_DIR: crewConfigDir,
    CREW_ENCLAVE: '1',
  };
}

function runCli(cliPath, args, env) {
  return spawnSync(process.execPath, [cliPath, ...args], {
    cwd: REPO_ROOT,
    env,
    encoding: 'utf8',
    shell: false,
    timeout: 20000,
  });
}

function createRealisticRepoFixture(tmpRoot, { depCount = 24, privacyIssues = 12 } = {}) {
  const repoDir = path.join(tmpRoot, 'fixture-repo');
  fs.mkdirSync(repoDir, { recursive: true });

  const packages = {
    '': { name: 'fixture-saas', version: '1.0.0', license: 'MIT' },
  };
  const licenses = ['MIT', 'Apache-2.0', 'BSD-3-Clause', 'ISC', 'MPL-2.0'];
  for (let i = 1; i <= depCount; i += 1) {
    const pad = String(i).padStart(3, '0');
    const name = `dep-pkg-${pad}`;
    const lic = i === 1 ? 'GPL-3.0-only' : licenses[i % licenses.length];
    packages[`node_modules/${name}`] = {
      version: `1.${i % 10}.${i % 7}`,
      license: lic,
    };
  }

  writeFile(
    path.join(repoDir, 'package.json'),
    JSON.stringify({ name: 'fixture-saas', version: '1.0.0', license: 'MIT' }, null, 2) + '\n'
  );
  writeFile(
    path.join(repoDir, 'package-lock.json'),
    JSON.stringify({ name: 'fixture-saas', version: '1.0.0', lockfileVersion: 3, packages }, null, 2) + '\n'
  );
  writeFile(
    path.join(repoDir, 'PRIVACY_POLICY.md'),
    [
      '# Privacy Policy',
      'We retain user account and event logs for 30 days and delete them automatically.',
      'California residents may opt out under CCPA / CPRA.',
    ].join('\n') + '\n'
  );

  // Create source files with realistic unguarded trackers, insecure cookies, and retention contradictions
  const srcLines = [];
  for (let i = 1; i <= privacyIssues; i += 1) {
    const pad = String(i).padStart(2, '0');
    writeFile(
      path.join(repoDir, 'src', `module-${pad}.js`),
      [
        `export const logRetentionDays_${pad} = ${90 + i};`,
        `export function bootTracker_${pad}(res) {`,
        `  posthog.init('phc_demo_${pad}');`,
        `  res.cookie('session_token_${pad}', 'abc', { httpOnly: false });`,
        `}`,
      ].join('\n') + '\n'
    );
    srcLines.push(`import { bootTracker_${pad} } from './module-${pad}.js';`);
  }
  writeFile(path.join(repoDir, 'src', 'index.js'), srcLines.join('\n') + '\n');

  return repoDir;
}

// ---------------------------------------------------------------------------
// 1. Core TOON Serializer Contract Parity (`engine/toon-format.js`)
// ---------------------------------------------------------------------------

test('toon-format: constants and value normalization parity', () => {
  assert.equal(toon.MAX_TOON_OUTPUT_BYTES, 8192);
  assert.equal(toon.DEFAULT_FEED_TOON_MAX_BYTES, 4096);
  assert.equal(toon.MAX_TOON_DEPTH, 16);
  assert.deepEqual(toon.VALID_OUTPUT_FORMATS, ['json', 'toon']);
  assert.deepEqual(toon.VALID_TOON_DELIMITERS, [',', '\t', '|']);

  assert.equal(toon.encodeToon(null), 'null');
  assert.equal(toon.encodeToon(undefined), 'null');
  assert.equal(toon.encodeToon(true), 'true');
  assert.equal(toon.encodeToon(false), 'false');
  assert.equal(toon.encodeToon(-0), '0');
  assert.equal(toon.encodeToon(NaN), 'null');
  assert.equal(toon.encodeToon(Infinity), 'null');
  assert.equal(toon.encodeToon(-Infinity), 'null');
  assert.equal(toon.encodeToon(42n), '42');
  assert.equal(toon.encodeToon(9007199254740993n), '"9007199254740993"');
  assert.equal(toon.encodeToon(new Date('2026-12-23T00:00:00.000Z')), '"2026-12-23T00:00:00.000Z"');
  assert.equal(toon.encodeToon({}), '');

  const protoObj = Object.create(null);
  protoObj.ok = true;
  protoObj.__proto__ = { polluted: 1 };
  protoObj.constructor = 'bad';
  protoObj.prototype = 'bad';
  protoObj.skipUndef = undefined;
  protoObj.skipFn = () => {};
  protoObj.skipSym = Symbol('x');
  assert.equal(toon.encodeToon(protoObj), 'ok: true');
});

test('toon-format: O(N) quoting, escaping & isNumericLikeStringLinear parity', () => {
  const mustQuoteNumeric = [
    '0', '42', '01', '0x1f', '0x10', '0o755', '0b1010',
    '3.14', '-3.14', '+1', '.5', '1e-6', '100_000', '2026-12-23',
  ];
  for (const s of mustQuoteNumeric) {
    assert.equal(toon.isNumericLikeStringLinear(s), true, `expected numeric-like: ${s}`);
    assert.equal(toon.encodeToon(s), `"${s}"`, `expected quoted: ${s}`);
  }

  const mustStayUnquoted = ['F-01', 'src/auth.js', 'v1.2.0', 'MIT', 'Apache-2.0', 'pre-flight-risk-readiness-not-legal-counsel'];
  for (const s of mustStayUnquoted) {
    assert.equal(toon.isNumericLikeStringLinear(s), false, `expected non-numeric: ${s}`);
    assert.equal(toon.encodeToon(s), s, `expected unquoted: ${s}`);
  }

  // Reserved literals, empty, whitespace, leading -/#, special chars & escapes
  assert.equal(toon.encodeToon(''), '""');
  assert.equal(toon.encodeToon(' lead'), '" lead"');
  assert.equal(toon.encodeToon('trail '), '"trail "');
  assert.equal(toon.encodeToon('true'), '"true"');
  assert.equal(toon.encodeToon('null'), '"null"');
  assert.equal(toon.encodeToon('-dash'), '"-dash"');
  assert.equal(toon.encodeToon('#hash'), '"#hash"');
  assert.equal(toon.encodeToon('a,b'), '"a,b"');
  assert.equal(toon.encodeToon('k:v'), '"k:v"');
  assert.equal(toon.encodeToon('a\nb\rc\td\\e"f'), '"a\\nb\\rc\\td\\\\e\\"f"');

  // Key quoting
  assert.equal(toon.encodeToon({ 'valid_key.v1': 1, 'bad-key': 2, '1num': 3 }), 'valid_key.v1: 1\n"bad-key": 2\n"1num": 3');
});

test('toon-format: control-byte stripping, lone surrogates & two-pass HTML comment neutralization', () => {
  const open = '<!' + '--';
  const close = '--' + '>';
  const payload = {
    [`k${open}x${close}`]: `v\x00\x01\x07\x7f${open}a${close} ${open}-> ${open}--> -${close} ${close}${open}`,
    loneHigh: 'hi\ud800end',
    loneLow: 'lo\udc00end',
  };
  const out = toon.encodeToon(payload);
  assert.equal(out.includes(open), false, 'raw HTML comment open must be neutralized');
  assert.equal(out.includes(close), false, 'raw HTML comment close must be neutralized');
  assert.equal(out.includes('\x00'), false);
  assert.equal(out.includes('\x07'), false);
  assert.equal(out.includes('\x7f'), false);
  assert.ok(out.includes('<!- -'));
  assert.ok(out.includes('- ->'));
  assert.ok(out.includes('hi\ufffdend'));
  assert.ok(out.includes('lo\ufffdend'));
});

test('toon-format: uniform tabular collapsing, column ordering, delimiter headers & YAML list fallback', () => {
  const uniform = {
    items: [
      { id: 'F-01', file: 'src/a.js', line: 10, sev: 'high' },
      { sev: 'med', line: 42, file: 'src/b.js', id: 'F-02' }, // different key insertion order
    ],
  };
  assert.deepEqual(toon.isUniformPrimitiveObjectArray(uniform.items), {
    uniform: true,
    columns: ['id', 'file', 'line', 'sev'],
  });
  assert.equal(
    toon.encodeToon(uniform),
    'items[2]{id,file,line,sev}:\n  F-01,src/a.js,10,high\n  F-02,src/b.js,42,med'
  );

  // Non-comma delimiters declare delimiter in bracket tag
  assert.equal(
    toon.encodeToon(uniform, { delimiter: '|' }),
    'items[2|]{id|file|line|sev}:\n  F-01|src/a.js|10|high\n  F-02|src/b.js|42|med'
  );
  assert.equal(
    toon.encodeToon(uniform, { delimiter: '\t' }),
    'items[2\t]{id\tfile\tline\tsev}:\n  F-01\tsrc/a.js\t10\thigh\n  F-02\tsrc/b.js\t42\tmed'
  );

  // Non-uniform / nested arrays fall back losslessly to YAML-style list
  const nonUniform = {
    events: [
      { id: 'E-01', paths: ['a.js', 'b.js'] },
      { id: 'E-02', detail: { round: 2 } },
    ],
  };
  const listOut = toon.encodeToon(nonUniform);
  assert.ok(listOut.includes('events[2]:'));
  assert.ok(listOut.includes('  - id: E-01'));
  assert.ok(listOut.includes('    paths[2]: a.js,b.js'));
  assert.ok(listOut.includes('  - id: E-02'));
  assert.ok(listOut.includes('    detail:\n      round: 2'));
});

test('toon-format: cycle rejection, shared DAG support, MAX_TOON_DEPTH=16 & delimiter validation', () => {
  // Active-ancestor cycle throws fail-closed
  const cyc = { name: 'loop' };
  cyc.self = cyc;
  assert.throws(() => toon.encodeToon(cyc), (err) => err.code === 'CIRCULAR_REFERENCE');

  // Shared non-cyclic DAG serializes cleanly
  const shared = { mode: 'enclave', ok: true };
  const dag = { first: shared, second: shared };
  const dagOut = toon.encodeToon(dag);
  assert.ok(dagOut.includes('first:\n  mode: enclave'));
  assert.ok(dagOut.includes('second:\n  mode: enclave'));

  // Depth limit fail-closed at > 16
  let deep = { leaf: 1 };
  for (let i = 0; i < 16; i += 1) deep = { child: deep };
  assert.throws(() => toon.encodeToon(deep), (err) => err.code === 'MAX_DEPTH_EXCEEDED');
  assert.throws(() => toon.encodeToon({ ok: true }, { maxDepth: 17 }), (err) => err.code === 'MAX_DEPTH_EXCEEDED');

  // Delimiter allowlist fail-closed
  assert.throws(() => toon.encodeToon({ a: 1 }, { delimiter: ';' }), (err) => err.code === 'INVALID_DELIMITER');
});

test('toon-format: capToonPayload 3-stage capping & parseOutputFormatFlag fail-closed', () => {
  assert.throws(() => toon.capToonPayload({ a: 1 }, 32), (err) => err.code === 'INVALID_MAX_BYTES');

  // Stage A trims whole rows and keeps [N] synchronized with emitted rows without mutating input
  const rows = [];
  for (let i = 1; i <= 200; i += 1) {
    rows.push({
      id: `DEP-${String(i).padStart(3, '0')}`,
      license: 'Apache-2.0',
      verdict: 'ALLOW',
      reason: 'Permissive license compatible with outbound MIT project',
    });
  }
  const orig = { ok: true, framing: REQUIRED_FRAMING, items: rows };
  const capped = toon.capToonPayload(orig, 1024);
  assert.ok(Buffer.byteLength(capped, 'utf8') <= 1024);
  assert.equal(orig.items.length, 200, 'caller input must never be mutated');
  assert.ok(capped.includes('truncated: true'));
  assert.ok(capped.includes('omittedRows:'));
  const hdrMatch = /^items\[(\d+)\]\{id,license,verdict,reason\}:$/m.exec(capped);
  assert.ok(hdrMatch, 'must retain valid tabular header');
  const declaredN = Number(hdrMatch[1]);
  const dataLines = capped.split('\n').filter((l) => l.startsWith('  DEP-'));
  assert.equal(dataLines.length, declaredN, 'emitted row count must match [N] header exactly');

  // Stage B/C preserves framing & ok even on giant single scalar
  const giantScalar = { ok: true, framing: REQUIRED_FRAMING, verdict: 'HOLD', blob: 'x'.repeat(20000) };
  const cappedB = toon.capToonPayload(giantScalar, 256);
  assert.ok(Buffer.byteLength(cappedB, 'utf8') <= 256);
  assert.ok(cappedB.includes(`framing: ${REQUIRED_FRAMING}`));
  assert.ok(cappedB.includes('truncated: true'));

  // parseOutputFormatFlag fail-closed
  assert.equal(toon.parseOutputFormatFlag(undefined), 'json');
  assert.equal(toon.parseOutputFormatFlag(null, 'toon'), 'toon');
  assert.equal(toon.parseOutputFormatFlag('JSON'), 'json');
  assert.equal(toon.parseOutputFormatFlag(' toon '), 'toon');
  for (const bad of ['', 'yaml', 'csv', 'bogus', 123]) {
    assert.throws(() => toon.parseOutputFormatFlag(bad), (err) => err.code === 'INVALID_OUTPUT_FORMAT');
  }
});

// ---------------------------------------------------------------------------
// 2. RedLine Target CLIs: TOON Mode, Backward Compatibility & Fail-Closed Flags
// ---------------------------------------------------------------------------

test('CLI integration: all 4 RedLine CLIs support --format toon / --toon <= 8192 B and reject conflicts fail-closed', () => {
  const tmpRoot = makeTempDir('redline-toon-cli-');
  try {
    const env = makeIsolatedEnv(tmpRoot);
    const repoDir = createRealisticRepoFixture(tmpRoot, { depCount: 25, privacyIssues: 6 });

    const cases = [
      {
        name: 'legal-audit',
        mod: legalAudit,
        cli: CLIS.legalAudit,
        extraArgs: ['--root', repoDir, '--enclave', '--no-external'],
        tableNeedle: 'deltas[',
      },
      {
        name: 'spdx-compat',
        mod: spdxCompat,
        cli: CLIS.spdxCompat,
        extraArgs: ['--root', repoDir, '--enclave', '--no-external'],
        tableNeedle: 'dependencies[',
      },
      {
        name: 'attribution-audit',
        mod: attributionAudit,
        cli: CLIS.attributionAudit,
        extraArgs: ['--root', repoDir],
        tableNeedle: 'findings[',
      },
      {
        name: 'privacy-controls',
        mod: privacyControls,
        cli: CLIS.privacyControls,
        extraArgs: ['--root', repoDir],
        tableNeedle: 'findings[',
      },
    ];

    for (const c of cases) {
      const outPath = path.join(tmpRoot, `${c.name}-artifact.json`);

      // 1. --format toon (+ --out verifies on-disk artifact remains pure JSON)
      const resToon = runCli(c.cli, [...c.extraArgs, '--format', 'toon', '--out', outPath], env);
      assert.equal(resToon.status, 0, `${c.name} --format toon failed: ${resToon.stderr}`);
      const stdoutBytes = Buffer.byteLength(resToon.stdout, 'utf8');
      assert.ok(stdoutBytes > 0 && stdoutBytes <= 8192, `${c.name} stdout (${stdoutBytes} B) must be <= 8192 B`);
      assert.ok(resToon.stdout.includes(`framing: ${REQUIRED_FRAMING}`), `${c.name} TOON must preserve framing`);
      assert.ok(resToon.stdout.includes(c.tableNeedle), `${c.name} TOON must contain tabular block ${c.tableNeedle}`);
      assert.throws(() => JSON.parse(resToon.stdout), `${c.name} --format toon should emit TOON, not JSON`);

      // Verify on-disk --out artifact is strictly valid JSON (never TOON)
      const diskJson = JSON.parse(fs.readFileSync(outPath, 'utf8'));
      assert.equal(typeof diskJson, 'object');

      // 2. --toon shorthand matches --format toon structure and stays <= 8192 B
      const resShort = runCli(c.cli, [...c.extraArgs, '--toon'], env);
      assert.equal(resShort.status, 0, `${c.name} --toon failed: ${resShort.stderr}`);
      assert.ok(Buffer.byteLength(resShort.stdout, 'utf8') <= 8192);
      assert.ok(resShort.stdout.includes(`framing: ${REQUIRED_FRAMING}`));

      // 3. --json remains 100% valid compact JSON <= 8192 B
      const resJson = runCli(c.cli, [...c.extraArgs, '--json'], env);
      assert.equal(resJson.status, 0, `${c.name} --json failed: ${resJson.stderr}`);
      assert.ok(Buffer.byteLength(resJson.stdout, 'utf8') <= 8192);
      const parsedJson = JSON.parse(resJson.stdout);
      assert.equal(parsedJson.framing, REQUIRED_FRAMING);

      // 4. Fail-closed on bogus --format and contradictory flags (in-process + CLI exit code)
      const badFlagSets = [
        ['--format', 'bogus'],
        ['--format=yaml'],
        ['--json', '--toon'],
        ['--json', '--format', 'toon'],
        ['--toon', '--format', 'json'],
      ];
      for (const badFlags of badFlagSets) {
        assert.throws(
          () => c.mod.parseCliArgs(badFlags),
          `${c.name}.parseCliArgs must reject ${badFlags.join(' ')} fail-closed`
        );
      }
      for (const badCliFlags of [['--format', 'bogus'], ['--json', '--toon']]) {
        const resBad = runCli(c.cli, [...c.extraArgs, ...badCliFlags], env);
        assert.notEqual(resBad.status, 0, `${c.name} CLI must reject ${badCliFlags.join(' ')} fail-closed`);
      }
    }
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 3. Empirical $0.00 Savings Proof (>= 30%) & Anti-Double-Truncation Row Density
// ---------------------------------------------------------------------------

test('empirical $0 savings (>= 30%) and strictly higher row density under 8192 B than compact JSON', () => {
  const tmpRoot = makeTempDir('redline-toon-savings-');
  try {
    const env = makeIsolatedEnv(tmpRoot);
    const repoDir = createRealisticRepoFixture(tmpRoot, { depCount: 120, privacyIssues: 35 });

    // 1. SPDX Compatibility real fixture payload
    const spdxReport = spdxCompat.evaluateSpdxCompatibility({
      root: repoDir,
      enclave: true,
      disableExternalTools: true,
      env,
    });
    const spdxToonPayload = spdxCompat.buildToonSpdxPayload(spdxReport);
    const spdxSavings = toon.estimateToonSavings(spdxToonPayload);
    assert.ok(
      spdxSavings.savedPct >= 30,
      `Expected >= 30% savings on spdx-compat tabular payload, got ${spdxSavings.savedPct}% (${spdxSavings.jsonBytes} B -> ${spdxSavings.toonBytes} B)`
    );

    // Anti-double-truncation: cap AFTER TOON encoding fits strictly more dependency rows <= 8191 B than compact JSON
    const spdxCompactJson = spdxCompat.formatCompactSpdxReport(spdxReport, 8191);
    const spdxCappedToon = spdxCompat.formatToonSpdxReport(spdxReport, 8191);
    assert.ok(spdxCompactJson.bytes <= 8191);
    assert.ok(spdxCappedToon.bytes <= 8191);
    const jsonDepRows = spdxCompactJson.payload.dependencies.length;
    const toonDepHdr = /^dependencies\[(\d+)\]\{/m.exec(spdxCappedToon.toon);
    assert.ok(toonDepHdr, 'capped TOON spdx report must contain dependencies tabular header');
    const toonDepRows = Number(toonDepHdr[1]);
    assert.ok(
      toonDepRows > jsonDepRows,
      `Expected TOON to fit strictly more dep rows under 8191 B than compact JSON (TOON=${toonDepRows}, JSON=${jsonDepRows})`
    );

    // 2. Attribution Audit real fixture payload
    const attrReport = attributionAudit.auditAttributions({ root: repoDir });
    const attrToonPayload = attributionAudit.buildToonAttributionPayload(attrReport);
    const attrSavings = toon.estimateToonSavings(attrToonPayload);
    assert.ok(
      attrSavings.savedPct >= 30,
      `Expected >= 30% savings on attribution-audit tabular payload, got ${attrSavings.savedPct}% (${attrSavings.jsonBytes} B -> ${attrSavings.toonBytes} B)`
    );

    // 3. Privacy Controls real fixture payload
    const privReport = privacyControls.auditPrivacyControls({ root: repoDir });
    const privToonPayload = privacyControls.buildToonPrivacyPayload(privReport);
    const privSavings = toon.estimateToonSavings(privToonPayload);
    assert.ok(
      privSavings.savedPct >= 30,
      `Expected >= 30% savings on privacy-controls tabular payload, got ${privSavings.savedPct}% (${privSavings.jsonBytes} B -> ${privSavings.toonBytes} B)`
    );

    // 4. Legal Audit real fixture payload
    const legalReport = legalAudit.runLegalAudit({
      root: repoDir,
      enclave: true,
      disableExternalTools: true,
      env,
    });
    const legalToonPayload = legalAudit.buildToonLegalAuditPayload(legalReport);
    const legalSavings = toon.estimateToonSavings(legalToonPayload);
    assert.ok(
      legalSavings.savedPct >= 30,
      `Expected >= 30% savings on legal-audit tabular payload, got ${legalSavings.savedPct}% (${legalSavings.jsonBytes} B -> ${legalSavings.toonBytes} B)`
    );

    // Anti-double-truncation on legal-audit: TOON fits strictly more delta rows under 8191 B than compact JSON
    const legalCompactJson = legalAudit.formatCompactLegalAuditReport(legalReport, 8191);
    const legalCappedToon = legalAudit.formatToonLegalAuditReport(legalReport, 8191);
    assert.ok(legalCompactJson.bytes <= 8191);
    assert.ok(legalCappedToon.bytes <= 8191);
    const jsonDeltaRows = legalCompactJson.payload.deltas.length;
    const toonDeltaHdr = /^deltas\[(\d+)\]\{/m.exec(legalCappedToon.toon);
    assert.ok(toonDeltaHdr, 'capped TOON legal-audit report must contain deltas tabular header');
    const toonDeltaRows = Number(toonDeltaHdr[1]);
    assert.ok(
      toonDeltaRows > jsonDeltaRows,
      `Expected TOON to fit strictly more delta rows under 8191 B than compact JSON (TOON=${toonDeltaRows}, JSON=${jsonDeltaRows})`
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});
