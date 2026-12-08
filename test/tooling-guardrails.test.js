'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const installerAll = require('../scripts/install-all');
const installTools = require('../scripts/install-tools');
const webScanner = require('../engine/web-scanner');

const REPO_ROOT = path.resolve(__dirname, '..');
const MAX_SKILL_DESCRIPTION_BYTES = 140;
const MAX_SKILL_FILE_BYTES = 24 * 1024;
const MAX_DEFAULT_CLI_STDOUT_BYTES = 8192;

// ============================================================================
// 1. crew-persona.json Tooling Paths & Drop-In Registry Stripping Guardrails
// ============================================================================

test('crew-persona.json declares repo-contained tooling paths (lawsSync, webScanner, webRulesBlob) and strips them for drop-in registry', () => {
  const manifestPath = path.join(REPO_ROOT, 'crew-persona.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

  assert.ok(manifest.skills.includes('redline-web'), 'crew-persona.json skills must include redline-web');
  assert.ok(manifest.tooling && typeof manifest.tooling === 'object' && !Array.isArray(manifest.tooling));

  const expectedTooling = {
    lawsSync: 'engine/laws-sync.js',
    webScanner: 'engine/web-scanner.js',
    webRulesBlob: 'engine/web-rules-blob.js',
  };
  assert.deepEqual(manifest.tooling, expectedTooling);

  for (const [key, relPath] of Object.entries(expectedTooling)) {
    assert.equal(path.isAbsolute(relPath), false, `tooling.${key} must be a relative path`);
    const absPath = path.resolve(REPO_ROOT, relPath);
    const rel = path.relative(REPO_ROOT, absPath);
    assert.equal(rel.startsWith('..') || path.isAbsolute(rel), false, `tooling.${key} must remain inside REPO_ROOT`);
    const lstat = fs.lstatSync(absPath);
    assert.equal(lstat.isSymbolicLink(), false, `tooling.${key} must not be a symlink`);
    assert.equal(lstat.isFile(), true, `tooling.${key} must exist as a regular file`);
  }

  // Rust #[serde(deny_unknown_fields)] drop-in loader must strip repo-only installerTargets & tooling
  const dropIn = installerAll.loadPersonaManifest(REPO_ROOT);
  assert.equal(Object.prototype.hasOwnProperty.call(dropIn, 'tooling'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(dropIn, 'installerTargets'), false);
  assert.ok(dropIn.skills.includes('redline-web'));
});

// ============================================================================
// 2. Skills Context-Cost & Implicit-Invocation Guardrails (incl. redline-web)
// ============================================================================

test('every skills/*/SKILL.md (including skills/redline-web/) obeys description <= 140B, disable-model-invocation: true, <= 24KiB, and openai.yaml policy', () => {
  const skillsRoot = path.join(REPO_ROOT, 'skills');
  const entries = fs.readdirSync(skillsRoot, { withFileTypes: true }).filter((e) => e.isDirectory());
  const names = entries.map((e) => e.name).sort();
  assert.ok(names.includes('redline-web'), 'skills/redline-web directory must exist');

  for (const name of names) {
    const skillPath = path.join(skillsRoot, name, 'SKILL.md');
    const openaiPath = path.join(skillsRoot, name, 'agents', 'openai.yaml');

    assert.equal(fs.existsSync(skillPath), true, `Missing ${skillPath}`);
    assert.equal(fs.existsSync(openaiPath), true, `Missing ${openaiPath}`);

    const raw = fs.readFileSync(skillPath, 'utf8');
    const fileBytes = Buffer.byteLength(raw, 'utf8');
    assert.ok(
      fileBytes <= MAX_SKILL_FILE_BYTES,
      `skills/${name}/SKILL.md is ${fileBytes} B (must be <= ${MAX_SKILL_FILE_BYTES} B)`
    );

    const fmMatch = raw.match(/^---\r?\n([\s\S]*?)\r?\n---/);
    assert.ok(fmMatch, `skills/${name}/SKILL.md missing YAML frontmatter`);
    const fm = fmMatch[1];

    // Single-line description <= 140 UTF-8 bytes
    const descMatch = fm.match(/^description:\s*"?(.*?)"?\s*$/m);
    assert.ok(descMatch && descMatch[1].length > 0, `skills/${name}/SKILL.md missing single-line description`);
    assert.equal(descMatch[1].includes('\n'), false, `skills/${name}/SKILL.md description must be single-line`);
    assert.equal(/^[>|]-?$/.test(descMatch[1].trim()), false, `skills/${name}/SKILL.md description must not be a YAML block scalar`);
    const descBytes = Buffer.byteLength(descMatch[1], 'utf8');
    assert.ok(
      descBytes <= MAX_SKILL_DESCRIPTION_BYTES,
      `skills/${name}/SKILL.md description is ${descBytes} UTF-8 bytes (must be <= ${MAX_SKILL_DESCRIPTION_BYTES})`
    );

    // Explicit opt-in only
    assert.match(fm, /^disable-model-invocation:\s*true\s*$/m, `skills/${name}/SKILL.md must set disable-model-invocation: true`);

    // Sibling agents/openai.yaml
    const openaiRaw = fs.readFileSync(openaiPath, 'utf8');
    assert.match(
      openaiRaw,
      /allow_implicit_invocation:\s*false/,
      `skills/${name}/agents/openai.yaml must set policy.allow_implicit_invocation: false`
    );
  }

  // skills/redline-web/SKILL.md stays lean (<= 6 KiB, zero inline JSON datasets)
  const webSkillBytes = Buffer.byteLength(
    fs.readFileSync(path.join(skillsRoot, 'redline-web', 'SKILL.md'), 'utf8'),
    'utf8'
  );
  assert.ok(webSkillBytes <= 6144, `skills/redline-web/SKILL.md is ${webSkillBytes} B (aim <= 6 KiB)`);
});

// ============================================================================
// 3. Chromium Keychain/Password-Store & Subprocess Guardrails
// ============================================================================

test('engine/web-scanner.js strictly enforces --use-mock-keychain, --password-store=basic, headless/incognito, and shell: false guardrails', () => {
  assert.ok(Array.isArray(webScanner.CHROMIUM_REQUIRED_ARGS));
  assert.ok(
    webScanner.CHROMIUM_REQUIRED_ARGS.includes('--use-mock-keychain'),
    'CHROMIUM_REQUIRED_ARGS must include --use-mock-keychain'
  );
  assert.ok(
    webScanner.CHROMIUM_REQUIRED_ARGS.includes('--password-store=basic'),
    'CHROMIUM_REQUIRED_ARGS must include --password-store=basic'
  );

  // Even when a caller tries to override or inject hostile flags/env, launch config preserves both flags & scrubs env
  const cfg = webScanner.buildChromiumLaunchConfig({
    extraArgs: ['--password-store=gnome', '--no-sandbox', '--window-size=1280,720'],
    env: {
      PATH: '/usr/bin',
      NODE_OPTIONS: '--require /tmp/evil.js',
      LD_PRELOAD: '/tmp/evil.so',
      DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib',
      HTTPS_PROXY: 'http://127.0.0.1:9999',
      AWS_SECRET_ACCESS_KEY: 'super-secret-value',
    },
  });

  assert.equal(cfg.headless, true);
  assert.equal(cfg.incognito, true);
  assert.ok(cfg.args.includes('--use-mock-keychain'), 'launch config args must include --use-mock-keychain');
  assert.ok(cfg.args.includes('--password-store=basic'), 'launch config args must include --password-store=basic');
  assert.equal(cfg.args.includes('--password-store=gnome'), false, 'hostile password-store override must be rejected');
  assert.equal(cfg.args.includes('--no-sandbox'), false, 'disallowed extraArg --no-sandbox must be rejected');
  assert.equal(Object.prototype.hasOwnProperty.call(cfg.env, 'NODE_OPTIONS'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(cfg.env, 'LD_PRELOAD'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(cfg.env, 'DYLD_INSERT_LIBRARIES'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(cfg.env, 'HTTPS_PROXY'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(cfg.env, 'AWS_SECRET_ACCESS_KEY'), false);

  // Static check across new Phase 1-3 engines and scripts/install-tools.js: zero shell: true or execSync
  for (const rel of [
    'engine/laws-sync.js',
    'engine/web-rules-blob.js',
    'engine/web-scanner.js',
    'scripts/install-tools.js',
  ]) {
    const src = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
    assert.equal(/shell\s*:\s*true/i.test(src), false, `${rel} must never set shell: true`);
    assert.equal(/\bexecSync\s*\(/.test(src), false, `${rel} must never invoke execSync`);
  }

  // scripts/install-tools.js registers playwright (web) and crew-graph (graph) strictly as optional (never in core)
  assert.equal(installTools.TOOL_CATALOG.playwright.category, 'web');
  assert.equal(installTools.TOOL_CATALOG.playwright.optional, true);
  assert.equal(installTools.TOOL_CATALOG['crew-graph'].category, 'graph');
  assert.equal(installTools.TOOL_CATALOG['crew-graph'].optional, true);
  assert.equal(installTools.TOOL_CATALOG['crew-graph'].homepage, 'https://github.com/openasocket/crew-graph');
  const coreSelection = installTools.selectTargetTools({ categories: ['core'] });
  assert.equal(coreSelection.includes('playwright'), false, 'playwright must never be auto-selected in core category');
  assert.equal(coreSelection.includes('crew-graph'), false, 'crew-graph must never be auto-selected in core category');
});

// ============================================================================
// 4. Default CLI Stdout <= 8192 UTF-8 Bytes Guardrail
// ============================================================================

test('all Phase 1-3 offline CLIs stay strictly <= 8192 UTF-8 bytes on default stdout', () => {
  const cliCases = [
    ['engine/laws-sync.js', 'status', '--enclave', '--json'],
    ['engine/web-rules-blob.js', '--enclave', '--format', 'summary'],
    ['scripts/install-tools.js', '--check', '--json'],
  ];

  for (const args of cliCases) {
    const proc = spawnSync(process.execPath, [path.join(REPO_ROOT, args[0]), ...args.slice(1)], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      shell: false,
      timeout: 15000,
    });
    assert.equal(proc.status, 0, `${args.join(' ')} exited ${proc.status}: ${proc.stderr}`);
    const outBytes = Buffer.byteLength(proc.stdout, 'utf8');
    assert.ok(
      outBytes > 0 && outBytes <= MAX_DEFAULT_CLI_STDOUT_BYTES,
      `${args.join(' ')} stdout was ${outBytes} bytes (must be 1..${MAX_DEFAULT_CLI_STDOUT_BYTES})`
    );
  }
});
