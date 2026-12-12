'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { execFileSync, spawnSync } = require('node:child_process');

const installer = require('../scripts/install-all');

const REPO_ROOT = path.resolve(__dirname, '..');

const SHARED_PITCH =
  'Pre-flight legal, privacy, OSS license, and platform-policy risk readiness that keeps Policies matched to Code, dependencies License-Clean, and launches Regulatory-Ready without ever masquerading as formal legal counsel.';

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function readJson(relPath) {
  return JSON.parse(fs.readFileSync(path.join(REPO_ROOT, relPath), 'utf8'));
}

function makeTempDir(prefix = 'redline-portable-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

// ============================================================================
// 1. 9-Harness Manifest Parity, Relative Paths & Dynamic ESM Adapter Imports
// ============================================================================

test('9-harness manifests satisfy hook-key invariants, relative-path resolution, shared pitch parity, and clean ESM dynamic imports', async () => {
  // hooks/hooks.json MUST NOT exist; hooks/claude-hooks.json MUST exist
  assert.equal(fs.existsSync(path.join(REPO_ROOT, 'hooks', 'hooks.json')), false, 'hooks/hooks.json must NOT exist');
  assert.equal(fs.existsSync(path.join(REPO_ROOT, 'hooks', 'claude-hooks.json')), true, 'hooks/claude-hooks.json must exist');

  // Stray skills/plugin.json MUST NOT exist (root plugin.json is canonical)
  assert.equal(fs.existsSync(path.join(REPO_ROOT, 'skills', 'plugin.json')), false, 'stray skills/plugin.json must NOT exist');

  // Manifests that MUST NOT contain a `hooks` key (Codex plugin_hooks is removed)
  for (const rel of ['plugin.json', '.codex-plugin/plugin.json', '.github/plugin/plugin.json']) {
    const manifest = readJson(rel);
    assert.equal(
      Object.prototype.hasOwnProperty.call(manifest, 'hooks'),
      false,
      `${rel} must NOT define a "hooks" key`
    );
  }

  // Claude Code manifest MUST reference hooks/claude-hooks.json
  const claudePlugin = readJson('.claude-plugin/plugin.json');
  assert.ok(
    Array.isArray(claudePlugin.hooks) && claudePlugin.hooks.some((h) => h.includes('hooks/claude-hooks.json')),
    '.claude-plugin/plugin.json must reference hooks/claude-hooks.json'
  );
  const codexPlugin = readJson('.codex-plugin/plugin.json');
  assert.equal(codexPlugin.skills, './skills/');

  // Grok CLI marketplace source MUST be "./"
  const grokMarket = readJson('.grok-plugin/marketplace.json');
  assert.equal(grokMarket.plugins[0].source, './');

  // Gemini CLI manifest contextFileName MUST be "AGENTS.md"
  const geminiExt = readJson('gemini-extension.json');
  assert.equal(geminiExt.contextFileName, 'AGENTS.md');

  // Pi extension package.json MUST declare "type": "module"
  const piPkg = readJson('pi-extension/package.json');
  assert.equal(piPkg.type, 'module');

  // Shared pitch verbatim across package.json, all harness manifests, and README.md
  const pkg = readJson('package.json');
  const claudeMarket = readJson('.claude-plugin/marketplace.json');
  const cursorPlugin = readJson('.cursor-plugin/plugin.json');
  const cursorMarket = readJson('.cursor-plugin/marketplace.json');
  const ghPlugin = readJson('.github/plugin/plugin.json');
  const rootPlugin = readJson('plugin.json');

  assert.equal(claudePlugin.version, pkg.version);
  assert.equal(codexPlugin.version, pkg.version);
  assert.equal(cursorPlugin.version, pkg.version);
  assert.equal(cursorMarket.metadata.version, pkg.version);
  assert.equal(ghPlugin.version, pkg.version);
  assert.equal(geminiExt.version, pkg.version);
  assert.equal(rootPlugin.version, pkg.version);
  assert.equal(rootPlugin.skills, './skills');
  assert.equal(rootPlugin.agents, './agents');

  assert.equal(pkg.description, SHARED_PITCH);
  assert.equal(claudePlugin.description, SHARED_PITCH);
  assert.equal(claudeMarket.description, SHARED_PITCH);
  assert.equal(claudeMarket.plugins[0].description, SHARED_PITCH);
  assert.equal(codexPlugin.description, SHARED_PITCH);
  assert.equal(cursorPlugin.description, SHARED_PITCH);
  assert.equal(cursorMarket.metadata.description, SHARED_PITCH);
  assert.equal(cursorMarket.plugins[0].description, SHARED_PITCH);
  assert.equal(ghPlugin.description, SHARED_PITCH);
  assert.equal(grokMarket.plugins[0].description, SHARED_PITCH);
  assert.equal(rootPlugin.description, SHARED_PITCH);
  assert.equal(geminiExt.description, SHARED_PITCH);

  // Every relative path declared in harness manifests must resolve to an existing path inside REPO_ROOT
  const manifestPathSpecs = [
    { file: 'plugin.json', keys: ['skills', 'agents'] },
    { file: '.cursor-plugin/plugin.json', keys: ['rules', 'skills', 'agents', 'hooks'] },
    { file: '.claude-plugin/plugin.json', keys: ['hooks'] },
    { file: '.codex-plugin/plugin.json', keys: ['skills'] },
    { file: '.github/plugin/plugin.json', keys: ['skills'] },
    { file: 'gemini-extension.json', keys: ['contextFileName'] },
  ];
  for (const spec of manifestPathSpecs) {
    const manifest = readJson(spec.file);
    for (const key of spec.keys) {
      const rawVal = manifest[key];
      assert.ok(rawVal !== undefined && rawVal !== null, `${spec.file} missing expected path field "${key}"`);
      const targets = Array.isArray(rawVal) ? rawVal : [rawVal];
      assert.ok(targets.length > 0, `${spec.file} field "${key}" must not be empty`);
      for (const relTarget of targets) {
        assert.equal(typeof relTarget, 'string', `${spec.file}.${key} entry must be a string`);
        assert.equal(path.isAbsolute(relTarget), false, `${spec.file}.${key} must be relative: ${relTarget}`);
        const resolved = path.resolve(REPO_ROOT, relTarget);
        const relFromRoot = path.relative(REPO_ROOT, resolved);
        assert.equal(
          relFromRoot.startsWith('..') || path.isAbsolute(relFromRoot),
          false,
          `${spec.file}.${key} escapes repository root: ${relTarget}`
        );
        assert.equal(fs.existsSync(resolved), true, `${spec.file}.${key} target does not exist on disk: ${relTarget}`);
      }
    }
  }

  const readme = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');
  assert.ok(readme.includes(SHARED_PITCH), 'README.md must contain verbatim shared pitch');
  assert.ok(readme.includes('assets/logo-dark.svg') && readme.includes('assets/logo.svg'), 'README.md must embed adaptive light/dark logo');
  assert.ok(
    readme.includes(`version-v${pkg.version}-`) && readme.includes(`alt="Version v${pkg.version}"`),
    `README.md version badge must match package.json version v${pkg.version}`
  );
  assert.ok(
    readme.includes(`/ \`${pkg.version}\``),
    `README.md Crew Interface table version must match package.json version ${pkg.version}`
  );

  // Dynamic ESM import() of both pi-extension/index.js and .opencode/plugins/redline.mjs
  const piMod = await import(pathToFileURL(path.join(REPO_ROOT, 'pi-extension', 'index.js')).href);
  assert.equal(typeof piMod.default, 'function');
  assert.equal(typeof piMod.parseRedlineCommand, 'function');
  assert.deepEqual(piMod.parseRedlineCommand('persona julia'), { type: 'persona', value: 'julia' });
  assert.deepEqual(piMod.parseRedlineCommand('web http://localhost:3000'), { type: 'web', value: 'http://localhost:3000' });
  assert.deepEqual(piMod.parseRedlineCommand('laws status'), { type: 'laws', value: 'status' });

  const ocMod = await import(pathToFileURL(path.join(REPO_ROOT, '.opencode', 'plugins', 'redline.mjs')).href);
  assert.equal(ocMod.default.id, 'redline');
  assert.equal(typeof ocMod.default.setup, 'function');
  assert.equal(typeof ocMod.default.server, 'function');
  assert.ok(Array.isArray(ocMod.loadBundledSkills()));
  assert.ok(ocMod.loadBundledSkills().length >= 7);
});

// ============================================================================
// 2. Complete Target Repository Layout & Vendored Visual Assets (SPEC.md)
// ============================================================================

test('Repository layout matches SPEC.md and all vendored Dual Adaptive brand assets & favicon.ico are valid and non-empty', () => {
  const requiredCoreFiles = [
    'AGENTS.md',
    'CREW_PROTOCOL.md',
    'INSTALL.md',
    'LICENSE',
    'README.md',
    'SPEC.md',
    'package.json',
    'crew-persona.json',
    'plugin.json',
    'gemini-extension.json',
    '.redline.json',
    '.gitignore',
    '.claude-plugin/plugin.json',
    '.claude-plugin/marketplace.json',
    '.codex-plugin/plugin.json',
    '.cursor-plugin/plugin.json',
    '.cursor-plugin/marketplace.json',
    '.crew/universe-links.json',
    '.github/copilot-instructions.md',
    '.github/plugin/plugin.json',
    '.github/workflows/ci.yml',
    '.grok-plugin/marketplace.json',
    '.opencode/plugins/redline.mjs',
    'pi-extension/package.json',
    'pi-extension/index.js',
    'lib/fs-safe.js',
    'lib/auto-update.js',
    'agents/redline.md',
    'agents/redline-auditor.md',
    'skills/redline/SKILL.md',
    'skills/redline/agents/openai.yaml',
    'skills/redline-policy/SKILL.md',
    'skills/redline-policy/agents/openai.yaml',
    'skills/redline-license/SKILL.md',
    'skills/redline-license/agents/openai.yaml',
    'skills/redline-regulatory/SKILL.md',
    'skills/redline-regulatory/agents/openai.yaml',
    'skills/redline-review/SKILL.md',
    'skills/redline-review/agents/openai.yaml',
    'skills/redline-memory/SKILL.md',
    'skills/redline-memory/agents/openai.yaml',
    'skills/redline-web/SKILL.md',
    'skills/redline-web/agents/openai.yaml',
    'hooks/claude-hooks.json',
    'hooks/lib.js',
    'hooks/ensemble.js',
    'hooks/ledger.js',
    'hooks/scanner.js',
    'hooks/memory.js',
    'hooks/guard.js',
    'hooks/prompt.js',
    'hooks/session-start.js',
    'hooks/subagent-start.js',
    'templates/sparks.yaml',
    '.crew/sparks.example.yaml',
    'scripts/antigravity-mode.js',
    'scripts/build-assets.mjs',
    'scripts/codex-config.js',
    'scripts/cursor-sync.js',
    'scripts/install-all.js',
    'test/hooks.test.js',
    'test/memory.test.js',
    'test/portable.test.js',
  ];

  for (const rel of requiredCoreFiles) {
    const abs = path.join(REPO_ROOT, rel);
    assert.equal(fs.existsSync(abs), true, `Missing SPEC.md artifact: ${rel}`);
    assert.ok(fs.statSync(abs).size > 0, `Empty artifact: ${rel}`);
  }

  const requiredAssets = [
    'favicon.ico',
    'assets/logo.svg',
    'assets/logo.png',
    'assets/logo-dark.svg',
    'assets/logo-dark.png',
    'assets/julian.svg',
    'assets/julian.png',
    'assets/julian-dark.svg',
    'assets/julian-dark.png',
    'assets/julia.svg',
    'assets/julia.png',
    'assets/julia-dark.svg',
    'assets/julia-dark.png',
    'assets/badge.svg',
    'assets/badge.png',
    'assets/badge-dark.svg',
    'assets/badge-dark.png',
    'assets/badge-julia.svg',
    'assets/badge-julia.png',
    'assets/badge-julia-dark.svg',
    'assets/badge-julia-dark.png',
    'assets/seal.svg',
    'assets/seal.png',
    'assets/seal-light.svg',
    'assets/seal-light.png',
    'assets/seal-dark.svg',
    'assets/seal-dark.png',
    'assets/seal-julian.svg',
    'assets/seal-julian.png',
    'assets/seal-julian-light.svg',
    'assets/seal-julian-light.png',
    'assets/seal-julian-dark.svg',
    'assets/seal-julian-dark.png',
    'assets/seal-julia.svg',
    'assets/seal-julia.png',
    'assets/seal-julia-light.svg',
    'assets/seal-julia-light.png',
    'assets/seal-julia-dark.svg',
    'assets/seal-julia-dark.png',
    'assets/icons/favicon-16x16.png',
    'assets/icons/favicon-32x32.png',
    'assets/icons/favicon-48x48.png',
    'assets/icons/apple-touch-icon.png',
    'assets/icons/icon-192.png',
    'assets/icons/icon-512.png',
    'assets/icons/icon-1024.png',
    'assets/icons/redline.icns',
  ];

  for (const rel of requiredAssets) {
    const abs = path.join(REPO_ROOT, rel);
    assert.equal(fs.existsSync(abs), true, `Missing brand asset: ${rel}`);
    const buf = fs.readFileSync(abs);
    assert.ok(buf.length > 0, `Empty brand asset: ${rel}`);
    if (rel.endsWith('.png')) {
      assert.equal(buf.subarray(0, 8).equals(PNG_MAGIC), true, `Invalid PNG magic header in ${rel}`);
    } else if (rel.endsWith('.svg')) {
      assert.ok(buf.toString('utf8').includes('<svg'), `Invalid SVG markup in ${rel}`);
    } else if (rel.endsWith('.ico')) {
      assert.equal(buf[0], 0);
      assert.equal(buf[1], 0);
      assert.equal(buf[2], 1);
      assert.equal(buf[3], 0);
      assert.ok(buf[4] >= 3, 'favicon.ico must embed 16/32/48 resolutions');
    } else if (rel.endsWith('.icns')) {
      assert.equal(buf.subarray(0, 4).toString('ascii'), 'icns');
    }
  }
});

// ============================================================================
// 3. Ruleset Parity, Line Cap, Forbidden Harness Strings & Crew Spark Naming
// ============================================================================

test('AGENTS.md and skills/redline/SKILL.md match byte-for-byte (<=110 lines), contain zero forbidden harness strings, and templates/sparks.yaml uses Crew Spark', () => {
  const agentsRaw = fs.readFileSync(path.join(REPO_ROOT, 'AGENTS.md'), 'utf8');
  const skillRaw = fs.readFileSync(path.join(REPO_ROOT, 'skills', 'redline', 'SKILL.md'), 'utf8');
  const fmMatch = skillRaw.match(/^---\r?\n[\s\S]*?\r?\n---\r?\n+/);
  assert.ok(fmMatch, 'skills/redline/SKILL.md must begin with YAML frontmatter');
  const skillBody = skillRaw.slice(fmMatch[0].length);

  assert.equal(skillBody, agentsRaw, 'skills/redline/SKILL.md body after frontmatter must match AGENTS.md byte-for-byte');
  const lineCount = agentsRaw.trimEnd().split('\n').length;
  assert.ok(lineCount <= 110, `AGENTS.md is ${lineCount} lines (must be <= 110)`);

  assert.match(agentsRaw, /Juris Jules/);
  assert.match(agentsRaw, /never formal legal counsel/i);
  assert.match(agentsRaw, /Grounded Candor/i);
  assert.match(agentsRaw, /Anti-Sycophancy/i);

  // Fleet-wide Git Commits & Releases policy parity across every commit/release instruction surface
  for (const rel of [
    'AGENTS.md',
    'skills/redline/SKILL.md',
    'agents/redline.md',
    '.github/copilot-instructions.md',
    'rules/redline.mdc',
    'CREW_PROTOCOL.md',
  ]) {
    const doc = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
    assert.match(doc, /Crew:\s*RedLine/, `${rel} must specify the Crew: RedLine git commit trailer`);
    assert.match(doc, /CREW_GIT_TRAILERS=0/, `${rel} must document CREW_GIT_TRAILERS=0 opt-out`);
    assert.match(doc, /"gitTrailers":\s*false/, `${rel} must document "gitTrailers": false opt-out`);
    assert.match(doc, /bulleted body/i, `${rel} must require a bulleted commit body`);
    assert.match(doc, /--generate-notes/, `${rel} must forbid relying on bare --generate-notes`);
    assert.match(doc, /What's Changed/, `${rel} must require explicit "## What's Changed" release notes`);
  }

  // Every skills/*/SKILL.md frontmatter description must stay <= 140 UTF-8 bytes
  for (const ent of fs.readdirSync(path.join(REPO_ROOT, 'skills'), { withFileTypes: true })) {
    if (!ent.isDirectory()) continue;
    const raw = fs.readFileSync(path.join(REPO_ROOT, 'skills', ent.name, 'SKILL.md'), 'utf8');
    const descMatch = raw.match(/^description:\s*"?(.*?)"?\s*$/m);
    assert.ok(descMatch, `skills/${ent.name}/SKILL.md missing frontmatter description`);
    const descBytes = Buffer.byteLength(descMatch[1], 'utf8');
    assert.ok(descBytes <= 140, `skills/${ent.name}/SKILL.md description is ${descBytes} bytes (must be <= 140)`);
  }

  const forbidden = ['CLAUDE_' + 'PLUGIN_ROOT', 'hookSpecific' + 'Output'];
  const checkFiles = [
    'AGENTS.md',
    'agents/redline.md',
    'agents/redline-auditor.md',
    'skills/redline/SKILL.md',
    'skills/redline-policy/SKILL.md',
    'skills/redline-license/SKILL.md',
    'skills/redline-regulatory/SKILL.md',
    'skills/redline-review/SKILL.md',
    'skills/redline-memory/SKILL.md',
    'skills/redline-web/SKILL.md',
  ];
  for (const rel of checkFiles) {
    const content = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
    for (const token of forbidden) {
      assert.equal(content.includes(token), false, `${rel} must not contain forbidden harness token "${token}"`);
    }
  }

  // Crew Spark canonical naming (never branded "Crew Cue") & mirror parity
  const sparksYaml = fs.readFileSync(path.join(REPO_ROOT, 'templates', 'sparks.yaml'), 'utf8');
  const crewSparksExample = fs.readFileSync(path.join(REPO_ROOT, '.crew', 'sparks.example.yaml'), 'utf8');
  assert.equal(crewSparksExample, sparksYaml, '.crew/sparks.example.yaml must mirror templates/sparks.yaml');
  assert.ok(sparksYaml.includes('Crew Spark') && sparksYaml.includes('✦'));
  assert.ok(sparksYaml.includes('{{SPARK_REPO_ROOT}}'));
  assert.equal(/crew\s+cue/i.test(sparksYaml), false, 'templates/sparks.yaml must never brand Crew Spark as "Crew Cue"');
});

// ============================================================================
// 4. Zero Local Home Paths or Local Workspace Names in Any Tracked File
// ============================================================================

test('Zero local home directory paths or local workspace paths exist in any tracked repository file', () => {
  const tracked = execFileSync('git', ['ls-files', '-z'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    shell: false,
  })
    .split('\0')
    .filter(Boolean);

  assert.ok(tracked.length > 0, 'Expected tracked files from git ls-files');

  const unixHomeRe = new RegExp('/(?:' + 'Users|home' + ')/[A-Za-z0-9._-]+', 'g');
  const winHomeRe = new RegExp('[A-Za-z]:\\\\' + 'Users\\\\[A-Za-z0-9._-]+', 'gi');
  const hostHome = os.homedir();
  const parentWorkspace = path.dirname(REPO_ROOT);

  for (const rel of tracked) {
    if (/\.(?:png|ico|icns)$/i.test(rel)) continue;
    const abs = path.join(REPO_ROOT, rel);
    if (!fs.existsSync(abs)) continue;
    const content = fs.readFileSync(abs, 'utf8');

    assert.equal(unixHomeRe.test(content), false, `Found local unix home path in tracked file ${rel}`);
    unixHomeRe.lastIndex = 0;

    assert.equal(winHomeRe.test(content), false, `Found local Windows home path in tracked file ${rel}`);
    winHomeRe.lastIndex = 0;

    if (hostHome && hostHome.length > 4) {
      assert.equal(content.includes(hostHome), false, `Found host home path in tracked file ${rel}`);
    }
    if (parentWorkspace && parentWorkspace.length > 4) {
      assert.equal(content.includes(parentWorkspace), false, `Found parent workspace path in tracked file ${rel}`);
    }
  }
});

// ============================================================================
// 5. Hermetic scripts/install-all.js Tests (RT-GATE-10, Grok TOML, Pruning)
// ============================================================================

test('scripts/install-all.js enforces RT-GATE-10 .cmd shim containment, Grok TOML merge, cache pruning, and --dry-run --json --no-pull', () => {
  const tmp = makeTempDir('rl-inst-test-');
  try {
    // 5a. scrubChildEnv strips dangerous env vars
    const scrubbed = installer.scrubChildEnv({
      PATH: '/usr/bin',
      NODE_OPTIONS: '--require /evil.js',
      LD_PRELOAD: '/evil.so',
      DYLD_INSERT_LIBRARIES: '/evil.dylib',
      GIT_SSH_COMMAND: 'evil',
      BASH_FUNC_foo: '() { :; }',
      SAFE_VAR: 'ok',
    });
    assert.equal(scrubbed.SAFE_VAR, 'ok');
    assert.equal(scrubbed.NODE_OPTIONS, undefined);
    assert.equal(scrubbed.LD_PRELOAD, undefined);
    assert.equal(scrubbed.DYLD_INSERT_LIBRARIES, undefined);
    assert.equal(scrubbed.GIT_SSH_COMMAND, undefined);
    assert.equal(scrubbed.BASH_FUNC_foo, undefined);

    // 5b. resolveCmdShim & buildSafeSpawnSpec (RT-GATE-10)
    const binDir = path.join(tmp, 'bin');
    const pkgBin = path.join(binDir, 'node_modules', 'demo-cli', 'bin');
    fs.mkdirSync(pkgBin, { recursive: true });
    const entryJs = path.join(pkgBin, 'cli.js');
    fs.writeFileSync(entryJs, 'console.log("ok");\n');
    const outsideJs = path.join(tmp, 'outside.js');
    fs.writeFileSync(outsideJs, 'console.log("escape");\n');

    const validCmd1 = path.join(binDir, 'demo1.cmd');
    fs.writeFileSync(validCmd1, '@IF EXIST "%~dp0\\node.exe" (\r\n  "%~dp0\\node.exe"  "%dp0%\\node_modules\\demo-cli\\bin\\cli.js" %*\r\n)\r\n');
    const spec1 = installer.buildSafeSpawnSpec(validCmd1, ['--check']);
    assert.equal(spec1.command, process.execPath);
    assert.equal(spec1.options.shell, false);
    assert.equal(spec1.args[0], fs.realpathSync(entryJs));
    assert.equal(spec1.args[1], '--check');

    const validCmd2 = path.join(binDir, 'demo2.cmd');
    fs.writeFileSync(validCmd2, 'node "%~dp0\\node_modules\\demo-cli\\bin\\cli.js" %*\r\n');
    assert.equal(installer.resolveCmdShim(validCmd2).scriptPath, fs.realpathSync(entryJs));

    // Reject escaping .. shim, unresolvable shim, metacharacters, trailing dot/space, control chars
    const escapeCmd = path.join(binDir, 'escape.cmd');
    fs.writeFileSync(escapeCmd, 'node "%dp0%\\..\\outside.js" %*\r\n');
    assert.throws(() => installer.resolveCmdShim(escapeCmd), /traversal|escape/i);

    const brokenCmd = path.join(binDir, 'broken.cmd');
    fs.writeFileSync(brokenCmd, '@echo hello\r\n');
    assert.throws(() => installer.buildSafeSpawnSpec(brokenCmd, []), /unresolvable/i);

    for (const badBin of [
      'tool&whoami.exe',
      'tool|cat.exe',
      'tool;id.exe',
      'tool^bad.exe',
      'tool%PATH%.exe',
      'tool.exe.',
      'tool.exe ',
      'tool\0bad',
      'tool\nbad',
      'tool\rbad',
      '../evil/tool',
    ]) {
      assert.throws(() => installer.buildSafeSpawnSpec(badBin, []), `Expected rejection for "${badBin}"`);
    }
    assert.throws(() => installer.buildSafeSpawnSpec('/usr/bin/git', ['status\n--bad']), /control/i);

    // 5c. mergeGrokEnabledPluginsToml (regex validation, single/multi-line, comments, duplicate collapse)
    const complexToml = [
      'model = "grok-code"',
      '',
      '[plugins]',
      '# enabled = ["commented-out"]',
      'enabled = [',
      '  "neckbeard", # core engineering',
      '  "hipster",',
      ']',
      'enabled = ["edgelord", "neckbeard"] # duplicate line',
      'auto_update = true',
      '',
      '[other]',
      'enabled = ["keep-separate"]',
      '',
    ].join('\n');

    const mergedGrok = installer.mergeGrokEnabledPluginsToml(complexToml, 'redline');
    const pluginsBlock = mergedGrok.split('[plugins]')[1].split('[other]')[0];
    const enabledLines = pluginsBlock.match(/^\s*enabled\s*=.*$/gm);
    assert.equal(enabledLines.length, 1, 'Duplicate enabled arrays must collapse into one');
    assert.match(enabledLines[0], /^enabled = \["neckbeard", "hipster", "edgelord", "redline"\]$/);
    assert.equal(enabledLines[0].includes('commented-out'), false);
    assert.match(mergedGrok, /\[other\]\nenabled = \["keep-separate"\]/);

    for (const badId of ['BadCaps', 'bad_underscore', '-leading', 'trailing-', 'a b', 'redline;rm', '']) {
      assert.throws(() => installer.mergeGrokEnabledPluginsToml('', badId), /Invalid Grok pluginId/i);
    }

    // 5d. Superseded cache-version pruning across isolated temp HOME (Claude, Codex + plugin-install-*, Grok)
    const fakeHome = path.join(tmp, 'fake-home');
    const fakeXdg = path.join(fakeHome, '.config');
    fs.mkdirSync(path.join(fakeHome, '.claude', 'plugins', 'cache', 'redline', 'redline', '0.0.1'), { recursive: true });
    fs.writeFileSync(
      path.join(fakeHome, '.claude', 'settings.json'),
      JSON.stringify({ enabledPlugins: { 'neckbeard@neckbeard': true } }, null, 2)
    );

    fs.mkdirSync(path.join(fakeHome, '.codex', 'plugins', 'cache', 'redline', 'redline', '0.0.2'), { recursive: true });
    fs.mkdirSync(path.join(fakeHome, '.codex', 'plugins', 'cache', 'plugin-install-stale-123'), { recursive: true });
    fs.mkdirSync(path.join(fakeHome, '.codex', 'plugins', 'cache', 'redline', 'plugin-install-old-456'), { recursive: true });
    fs.writeFileSync(
      path.join(fakeHome, '.codex', 'config.toml'),
      '[plugins."neckbeard@neckbeard"]\nenabled = true\n'
    );

    fs.mkdirSync(path.join(fakeHome, '.grok', 'installed-plugins', 'redline'), { recursive: true });
    fs.mkdirSync(path.join(fakeHome, '.grok', 'installed-plugins', 'redline-0.0.9'), { recursive: true });
    fs.mkdirSync(path.join(fakeHome, '.grok', 'installed-plugins', 'neckbeard'), { recursive: true });
    fs.writeFileSync(
      path.join(fakeHome, '.grok', 'installed-plugins', 'registry.json'),
      JSON.stringify({
        version: 1,
        redline: { strayTopLevel: true },
        repos: {
          redline: { path: '/stale/redline', plugins: { redline: {} } },
          'redline-0.0.9': { path: '/stale/redline-0.0.9', plugins: { redline: {} } },
          neckbeard: { path: '/keep/neckbeard', plugins: { neckbeard: {} } },
        },
      })
    );
    fs.writeFileSync(
      path.join(fakeHome, '.grok', 'config.toml'),
      '[plugins]\nenabled = ["neckbeard"]\n'
    );
    fs.writeFileSync(
      path.join(fakeHome, '.grok', 'plugins.json'),
      JSON.stringify({ plugins: { neckbeard: { version: '1.0.0' }, 'redline-0.0.9': { version: '0.0.9' } } })
    );

    const fakeEnv = {
      ...process.env,
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: fakeXdg,
      CREW_CONFIG_DIR: path.join(fakeHome, '.config', 'crew'),
      CLAUDE_CONFIG_DIR: path.join(fakeHome, '.claude'),
      CODEX_HOME: path.join(fakeHome, '.codex'),
      PATH: '',
    };

    // Dry-run must NOT mutate isolated HOME
    const dryReport = installer.syncAllHarnesses({
      homeDir: fakeHome,
      env: fakeEnv,
      dryRun: true,
      noPull: true,
    });
    assert.equal(dryReport.dryRun, true);
    assert.equal(fs.existsSync(path.join(fakeHome, '.claude', 'plugins', 'cache', 'redline', 'redline', '0.0.1')), true);
    assert.equal(fs.existsSync(path.join(fakeHome, '.codex', 'plugins', 'cache', 'plugin-install-stale-123')), true);
    assert.equal(fs.existsSync(path.join(fakeHome, '.grok', 'installed-plugins', 'redline-0.0.9')), true);

    // Real sync into isolated temp HOME syncs current version, preserves siblings, and prunes superseded artifacts
    const syncReport = installer.syncAllHarnesses({
      homeDir: fakeHome,
      env: fakeEnv,
      dryRun: false,
      noPull: true,
    });
    assert.equal(syncReport.dryRun, false);
    assert.ok(installer.formatSyncReport(syncReport).includes('RedLine 9-Harness Installer'));

    // Claude verified & old cache pruned while sibling preserved (including synced engine/ tooling)
    assert.equal(fs.existsSync(path.join(fakeHome, '.claude', 'plugins', 'cache', 'redline', 'redline', syncReport.version)), true);
    assert.equal(fs.existsSync(path.join(fakeHome, '.claude', 'plugins', 'cache', 'redline', 'redline', syncReport.version, 'engine', 'laws-sync.js')), true);
    assert.equal(fs.existsSync(path.join(fakeHome, '.claude', 'plugins', 'cache', 'redline', 'redline', syncReport.version, 'engine', 'web-scanner.js')), true);
    assert.equal(fs.existsSync(path.join(fakeHome, '.claude', 'plugins', 'cache', 'redline', 'redline', syncReport.version, 'engine', 'web-rules-blob.js')), true);
    assert.equal(fs.existsSync(path.join(fakeHome, '.codex', 'plugins', 'cache', 'redline', 'redline', syncReport.version, 'engine', 'laws-sync.js')), true);
    assert.equal(fs.existsSync(path.join(fakeHome, '.grok', 'installed-plugins', 'redline-local', 'engine', 'laws-sync.js')), true);
    assert.equal(fs.existsSync(path.join(fakeHome, '.claude', 'plugins', 'cache', 'redline', 'redline', '0.0.1')), false);
    const claudeSettings = JSON.parse(fs.readFileSync(path.join(fakeHome, '.claude', 'settings.json'), 'utf8'));
    assert.equal(claudeSettings.enabledPlugins['neckbeard@neckbeard'], true);
    assert.equal(claudeSettings.enabledPlugins['redline@redline'], true);

    // Codex verified & old version + plugin-install-* temp dirs pruned while sibling preserved
    assert.equal(fs.existsSync(path.join(fakeHome, '.codex', 'plugins', 'cache', 'redline', 'redline', syncReport.version)), true);
    assert.equal(fs.existsSync(path.join(fakeHome, '.codex', 'plugins', 'cache', 'redline', 'redline', '0.0.2')), false);
    assert.equal(fs.existsSync(path.join(fakeHome, '.codex', 'plugins', 'cache', 'plugin-install-stale-123')), false);
    assert.equal(fs.existsSync(path.join(fakeHome, '.codex', 'plugins', 'cache', 'redline', 'plugin-install-old-456')), false);
    const codexToml = fs.readFileSync(path.join(fakeHome, '.codex', 'config.toml'), 'utf8');
    assert.ok(codexToml.includes('[plugins."neckbeard@neckbeard"]'));
    assert.ok(codexToml.includes('[marketplaces.redline]'));
    assert.ok(codexToml.includes('source_type = "git"'));
    assert.ok(codexToml.includes('source = "https://github.com/openasocket/RedLine.git"'));
    assert.equal(/^\s*path\s*=/m.test(codexToml), false, 'Codex config must not emit obsolete path key');
    assert.ok(codexToml.includes('[plugins."redline@redline"]'));

    // Grok verified: canonical installed-plugins/redline-local + registry.json repos["redline-local"] only (no stray top-level keys)
    const expectedGrokDest = path.join(fakeHome, '.grok', 'installed-plugins', 'redline-local');
    assert.equal(fs.existsSync(expectedGrokDest), true);
    assert.equal(fs.existsSync(path.join(fakeHome, '.grok', 'installed-plugins', 'redline')), false);
    assert.equal(fs.existsSync(path.join(fakeHome, '.grok', 'installed-plugins', 'redline-0.0.9')), false);
    assert.equal(fs.existsSync(path.join(fakeHome, '.grok', 'installed-plugins', 'neckbeard')), true);
    const grokCfg = fs.readFileSync(path.join(fakeHome, '.grok', 'config.toml'), 'utf8');
    assert.match(grokCfg, /enabled = \["neckbeard", "redline"\]/);
    const grokInstalledReg = JSON.parse(
      fs.readFileSync(path.join(fakeHome, '.grok', 'installed-plugins', 'registry.json'), 'utf8')
    );
    assert.deepEqual(Object.keys(grokInstalledReg).sort(), ['repos', 'version'], 'registry.json must not retain stray top-level keys');
    assert.equal(grokInstalledReg.repos['redline-local'].path, expectedGrokDest);
    assert.deepEqual(grokInstalledReg.repos['redline-local'].plugins, { redline: {} });
    assert.equal(Object.prototype.hasOwnProperty.call(grokInstalledReg.repos, 'redline'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(grokInstalledReg.repos, 'redline-0.0.9'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(grokInstalledReg.repos, 'neckbeard'), true);
    const grokReg = JSON.parse(fs.readFileSync(path.join(fakeHome, '.grok', 'plugins.json'), 'utf8'));
    assert.equal(Object.prototype.hasOwnProperty.call(grokReg.plugins, 'redline-0.0.9'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(grokReg.plugins, 'neckbeard'), true);

    // CLI `--dry-run --json --no-pull` subprocess check
    const cliProc = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'scripts', 'install-all.js'), '--dry-run', '--json', '--no-pull'],
      { encoding: 'utf8', env: fakeEnv, shell: false, timeout: 10000 }
    );
    assert.equal(cliProc.status, 0);
    const cliJson = JSON.parse(cliProc.stdout);
    assert.equal(cliJson.plugin, 'redline');
    assert.equal(cliJson.dryRun, true);
    assert.equal(cliJson.harnesses.length, 9);
    assert.equal(cliJson.registry.action, 'would-register');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// 6. §4.5 Self-Describing crew-persona.json & Atomic Drop-In Presence Registry
// ============================================================================

test('crew-persona.json matches locked §4.5 schema and scripts/install-all.js registers presence atomically (zero writes on --dry-run)', () => {
  const pkg = readJson('package.json');
  const manifest = readJson('crew-persona.json');

  // (a) Verify exact locked §4.5 values
  assert.equal(manifest.schemaVersion, 1);
  assert.equal(manifest.id, 'redline');
  assert.equal(manifest.handle, 'RedLine');
  assert.equal(manifest.version, pkg.version);
  assert.equal(manifest.kind, 'universal');
  assert.equal(manifest.squad, 'ops');
  assert.equal(manifest.pipelinePriority, 110);
  assert.equal(manifest.storeFile, '.redline.json');
  assert.equal(manifest.wireEnvelope, '[REDLINE-REVIEW]');
  assert.deepEqual(manifest.alterEgos, [
    { id: 'julian', name: 'Juris Julian' },
    { id: 'julia', name: 'Juris Julia' },
  ]);
  assert.equal(manifest.themePosture, 'dual-adaptive');
  assert.deepEqual(manifest.gates, ['Policy-Matches-Code', 'License-Clean', 'Regulatory-Ready']);
  assert.equal(
    manifest.pushbackDomain,
    'Privacy/ToS drift from code behavior, copyleft/unapproved OSS licenses, GDPR/CCPA/App Store/Stripe policy violations'
  );
  assert.equal(manifest.memoryNamespace, 'memory/agents/redline');
  assert.equal(manifest.enclaveAware, true);
  assert.equal(manifest.installerScript, 'scripts/install-all.js');
  assert.deepEqual(manifest.tooling, {
    lawsSync: 'engine/laws-sync.js',
    webScanner: 'engine/web-scanner.js',
    webRulesBlob: 'engine/web-rules-blob.js',
  });
  for (const [toolKey, relToolPath] of Object.entries(manifest.tooling)) {
    assert.equal(typeof relToolPath, 'string', `tooling.${toolKey} must be a string`);
    assert.equal(path.isAbsolute(relToolPath), false, `tooling.${toolKey} must be relative: ${relToolPath}`);
    const resolvedTool = path.resolve(REPO_ROOT, relToolPath);
    const relFromRoot = path.relative(REPO_ROOT, resolvedTool);
    assert.equal(
      relFromRoot.startsWith('..') || path.isAbsolute(relFromRoot),
      false,
      `tooling.${toolKey} escapes repository root: ${relToolPath}`
    );
    assert.equal(fs.existsSync(resolvedTool), true, `tooling.${toolKey} target missing on disk: ${relToolPath}`);
  }
  assert.deepEqual(manifest.installerTargets, {
    schemaVersion: 1,
    flag: '--harness',
    format: 'csv',
    harnesses: ['claude', 'codex', 'copilot', 'grok', 'antigravity', 'gemini', 'pi', 'opencode', 'cursor'],
  });
  assert.deepEqual(manifest.installerTargets.harnesses, [...installer.VALID_HARNESS_IDS]);

  // Verify skills match actual directories under skills/
  const actualSkillDirs = fs
    .readdirSync(path.join(REPO_ROOT, 'skills'), { withFileTypes: true })
    .filter((ent) => ent.isDirectory())
    .map((ent) => ent.name)
    .sort();
  assert.deepEqual([...manifest.skills].sort(), actualSkillDirs);

  // Verify installer strict loader accepts repo-root crew-persona.json and strips installerTargets & tooling
  // for Rust #[serde(deny_unknown_fields)] drop-in registry compatibility
  const expectedDropIn = { ...manifest };
  delete expectedDropIn.installerTargets;
  delete expectedDropIn.tooling;
  const loaded = installer.loadPersonaManifest(REPO_ROOT);
  assert.equal(Object.prototype.hasOwnProperty.call(loaded, 'installerTargets'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(loaded, 'tooling'), false);
  assert.deepEqual(loaded, expectedDropIn);

  // (b) Hermetic drop-in presence registration & --dry-run zero-write guarantee
  const tmp = makeTempDir('rl-registry-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const customCrewDir = path.join(tmp, 'crew-config');
    fs.mkdirSync(fakeHome, { recursive: true });

    const isoEnv = {
      ...process.env,
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: path.join(fakeHome, '.config'),
      CREW_CONFIG_DIR: customCrewDir,
      CLAUDE_CONFIG_DIR: path.join(fakeHome, '.claude'),
      CODEX_HOME: path.join(fakeHome, '.codex'),
      PATH: '',
    };

    const expectedDescriptor = path.join(customCrewDir, 'registry', 'personas', 'redline.json');
    const expectedPresence = path.join(customCrewDir, 'registry', 'presence.jsonl');

    // --dry-run via CLI subprocess logs target path cleanly and creates ZERO files/dirs
    const dryCli = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'scripts', 'install-all.js'), '--dry-run', '--no-pull'],
      { encoding: 'utf8', env: isoEnv, shell: false, timeout: 10000 }
    );
    assert.equal(dryCli.status, 0, `install-all --dry-run failed: ${dryCli.stderr}`);
    assert.ok(dryCli.stdout.includes(expectedDescriptor), 'dry-run output must log descriptor target path');
    assert.ok(dryCli.stdout.includes('would-register'), 'dry-run output must show would-register');
    assert.equal(fs.existsSync(customCrewDir), false, '--dry-run must NOT create CREW_CONFIG_DIR');
    assert.equal(fs.existsSync(expectedDescriptor), false, '--dry-run must NOT write redline.json');
    assert.equal(fs.existsSync(expectedPresence), false, '--dry-run must NOT write presence.jsonl');

    // Live sync writes ONLY redline.json atomically and appends one <4096B LF-only event to presence.jsonl
    const liveReport = installer.syncAllHarnesses({
      repoRoot: REPO_ROOT,
      homeDir: fakeHome,
      env: isoEnv,
      dryRun: false,
      noPull: true,
    });
    assert.equal(liveReport.registry.action, 'registered');
    assert.equal(liveReport.registry.descriptorPath, expectedDescriptor);
    assert.equal(liveReport.registry.presencePath, expectedPresence);
    assert.equal(fs.existsSync(expectedDescriptor), true);
    assert.equal(fs.existsSync(expectedPresence), true);

    const personaEntries = fs.readdirSync(path.join(customCrewDir, 'registry', 'personas'));
    assert.deepEqual(personaEntries, ['redline.json']);

    const writtenDescriptor = JSON.parse(fs.readFileSync(expectedDescriptor, 'utf8'));
    assert.equal(
      Object.prototype.hasOwnProperty.call(writtenDescriptor, 'installerTargets'),
      false,
      'drop-in registry descriptor must strip installerTargets for Rust #[serde(deny_unknown_fields)]'
    );
    assert.equal(
      Object.prototype.hasOwnProperty.call(writtenDescriptor, 'tooling'),
      false,
      'drop-in registry descriptor must strip tooling for Rust #[serde(deny_unknown_fields)]'
    );
    assert.deepEqual(writtenDescriptor, expectedDropIn);

    const rawPresence = fs.readFileSync(expectedPresence, 'utf8');
    assert.equal(rawPresence.includes('\r'), false, 'presence.jsonl must be LF-only');
    assert.equal(rawPresence.endsWith('\n'), true);
    const lines = rawPresence.trim().split('\n');
    assert.equal(lines.length, 1);
    assert.ok(Buffer.byteLength(lines[0] + '\n', 'utf8') < 4096);

    const evt = JSON.parse(lines[0]);
    assert.equal(typeof evt.tsIso, 'string');
    assert.ok(!Number.isNaN(Date.parse(evt.tsIso)));
    assert.equal(evt.event, 'installed');
    assert.equal(evt.id, 'redline');
    assert.equal(evt.handle, 'RedLine');
    assert.equal(evt.version, pkg.version);
    assert.equal(evt.pipelinePriority, 110);
    assert.equal(evt.storeFile, '.redline.json');

    // Default fallback when CREW_CONFIG_DIR is unset resolves to ~/.config/crew
    const envNoCrewOverride = { ...isoEnv, CREW_CONFIG_DIR: '' };
    const defaultReg = installer.registerPersonaPresence({
      repoRoot: REPO_ROOT,
      homeDir: fakeHome,
      env: envNoCrewOverride,
      dryRun: true,
    });
    assert.equal(
      defaultReg.descriptorPath,
      path.join(fakeHome, '.config', 'crew', 'registry', 'personas', 'redline.json')
    );

    // Reject symlink target at redline.json
    const symCrewDir = path.join(tmp, 'sym-crew');
    const symPersonasDir = path.join(symCrewDir, 'registry', 'personas');
    fs.mkdirSync(symPersonasDir, { recursive: true });
    const decoy = path.join(tmp, 'decoy.json');
    fs.writeFileSync(decoy, '{}\n');
    fs.symlinkSync(decoy, path.join(symPersonasDir, 'redline.json'));
    assert.throws(
      () =>
        installer.registerPersonaPresence({
          repoRoot: REPO_ROOT,
          homeDir: fakeHome,
          env: { ...isoEnv, CREW_CONFIG_DIR: symCrewDir },
          dryRun: false,
        }),
      /symlink/i
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// 7. Crew Setup Wizard Selective Harness Targeting (installerTargets + --harness)
// ============================================================================

function snapshotTree(rootDir) {
  if (!fs.existsSync(rootDir)) return null;
  const entries = fs.readdirSync(rootDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  const out = {};
  for (const ent of entries) {
    const full = path.join(rootDir, ent.name);
    if (ent.isSymbolicLink()) out[ent.name] = { symlink: fs.readlinkSync(full) };
    else if (ent.isDirectory()) out[ent.name] = snapshotTree(full);
    else out[ent.name] = fs.readFileSync(full, 'utf8');
  }
  return out;
}

test('scripts/install-all.js supports selective --harness / --harnesses targeting, fails closed on invalid IDs, strips installerTargets in drop-in registry, and labels all harnesses cleanly', () => {
  // 7a. CLI argument parsing (space-separated, =, alias, repeatable, CSV, deduplicated)
  assert.equal(installer.parseCliArgs(['--dry-run']).harnesses, undefined);
  assert.deepEqual(installer.parseCliArgs(['--harness', 'claude']).harnesses, ['claude']);
  assert.deepEqual(installer.parseCliArgs(['--harness=claude,codex']).harnesses, ['claude', 'codex']);
  assert.deepEqual(installer.parseCliArgs(['--harnesses', 'copilot,grok']).harnesses, ['copilot', 'grok']);
  assert.deepEqual(installer.parseCliArgs(['--harnesses=antigravity,gemini']).harnesses, ['antigravity', 'gemini']);
  assert.deepEqual(
    installer.parseCliArgs(['--harness', 'pi', '--harnesses=opencode,cursor', '--harness', 'pi']).harnesses,
    ['pi', 'opencode', 'cursor']
  );

  // 7b. Fail-closed rejection on invalid or empty harness selectors
  for (const badArgs of [
    ['--harness'],
    ['--harnesses'],
    ['--harness', '--dry-run'],
    ['--harness='],
    ['--harnesses='],
    ['--harness', ''],
    ['--harness', '   '],
    ['--harness', 'claude,'],
    ['--harness', ',claude'],
    ['--harness', 'bogus'],
    ['--harness=bogus'],
    ['--harnesses=claude,bogus'],
    ['--harness', 'Claude'],
    ['--harness', '../codex'],
  ]) {
    assert.throws(() => installer.parseCliArgs(badArgs), /Invalid --harness/, `Expected rejection for ${JSON.stringify(badArgs)}`);
  }
  assert.throws(() => installer.syncAllHarnesses({ harnesses: ['bogus'], dryRun: true, noPull: true }), /Invalid --harness/);
  assert.throws(() => installer.syncAllHarnesses({ harnesses: [], dryRun: true, noPull: true }), /Invalid --harness/);

  // 7c. --help documents --harness <id[,id...]>
  const helpProc = spawnSync(
    process.execPath,
    [path.join(REPO_ROOT, 'scripts', 'install-all.js'), '--help'],
    { encoding: 'utf8', shell: false, timeout: 10000 }
  );
  assert.equal(helpProc.status, 0);
  assert.match(helpProc.stdout, /--harness <id\[,id\.\.\.\]>/);

  // 7d. Isolated HOME end-to-end test: --harness claude mutates ONLY claude, leaves all unselected harnesses untouched
  const tmp = makeTempDir('rl-harness-target-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const fakeXdg = path.join(fakeHome, '.config');
    const fakeCrewDir = path.join(fakeXdg, 'crew');

    const writeFixture = (rel, content) => {
      const full = path.join(fakeHome, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content);
    };

    // Populate all 9 harness roots on disk
    writeFixture('.claude/settings.json', JSON.stringify({ enabledPlugins: { 'peer@peer': true } }, null, 2));
    writeFixture('.codex/config.toml', '[features]\nmulti_agent = false\n');
    writeFixture('.copilot/untouched.marker', 'copilot-keep\n');
    writeFixture('.grok/config.toml', '[plugins]\nenabled = ["peer"]\n');
    writeFixture('.gemini/config/untouched.marker', 'antigravity-keep\n');
    writeFixture('.gemini/extensions/untouched.marker', 'gemini-keep\n');
    writeFixture('.pi/untouched.marker', 'pi-keep\n');
    writeFixture('.config/opencode/untouched.marker', 'opencode-keep\n');
    writeFixture('.cursor/hooks.json', JSON.stringify({ version: 1, hooks: {} }, null, 2));

    const isoEnv = {
      ...process.env,
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: fakeXdg,
      CREW_CONFIG_DIR: fakeCrewDir,
      CLAUDE_CONFIG_DIR: path.join(fakeHome, '.claude'),
      CODEX_HOME: path.join(fakeHome, '.codex'),
      CURSOR_CONFIG_DIR: path.join(fakeHome, '.cursor'),
      PATH: '',
    };

    // Invalid CLI flag exits 1 and mutates zero files
    const badProc = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'scripts', 'install-all.js'), '--harness', 'bogus', '--no-pull'],
      { encoding: 'utf8', env: isoEnv, shell: false, timeout: 10000 }
    );
    assert.equal(badProc.status, 1, 'Invalid --harness bogus must exit 1');
    assert.match(badProc.stderr, /Invalid --harness/);
    assert.equal(fs.existsSync(fakeCrewDir), false, 'Invalid --harness must not create CREW_CONFIG_DIR');

    // Snapshot every unselected harness directory before running --harness claude
    const unselectedDirs = [
      '.codex',
      '.copilot',
      '.grok',
      '.gemini',
      '.pi',
      path.join('.config', 'opencode'),
      '.cursor',
    ];
    const beforeSnapshots = Object.fromEntries(
      unselectedDirs.map((rel) => [rel, snapshotTree(path.join(fakeHome, rel))])
    );

    // Run CLI with --harness claude --json --no-pull
    const claudeProc = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'scripts', 'install-all.js'), '--harness', 'claude', '--json', '--no-pull'],
      { encoding: 'utf8', env: isoEnv, shell: false, timeout: 10000 }
    );
    assert.equal(claudeProc.status, 0, `install-all --harness claude failed: ${claudeProc.stderr}`);
    const claudeReport = JSON.parse(claudeProc.stdout);
    assert.deepEqual(claudeReport.selectedHarnesses, ['claude']);
    assert.deepEqual(claudeReport.harnesses.map((h) => h.id), ['claude']);
    assert.equal(claudeReport.harnesses[0].name, 'Claude Code');
    assert.equal(claudeReport.harnesses[0].action, 'synced');

    // Verify Claude WAS synced
    const claudeSettings = JSON.parse(fs.readFileSync(path.join(fakeHome, '.claude', 'settings.json'), 'utf8'));
    assert.equal(claudeSettings.enabledPlugins['peer@peer'], true);
    assert.equal(claudeSettings.enabledPlugins['redline@redline'], true);
    assert.equal(
      fs.existsSync(path.join(fakeHome, '.claude', 'plugins', 'marketplaces', 'redline', 'crew-persona.json')),
      true
    );

    // Verify ALL unselected harnesses (including legacy Codex config and Cursor) are completely untouched
    for (const rel of unselectedDirs) {
      assert.deepEqual(
        snapshotTree(path.join(fakeHome, rel)),
        beforeSnapshots[rel],
        `Unselected harness directory ${rel} must remain completely untouched`
      );
    }

    // Verify drop-in descriptor strips installerTargets & tooling while repo crew-persona.json retains them
    const dropInPath = path.join(fakeCrewDir, 'registry', 'personas', 'redline.json');
    assert.equal(fs.existsSync(dropInPath), true);
    const dropInJson = JSON.parse(fs.readFileSync(dropInPath, 'utf8'));
    assert.equal(Object.prototype.hasOwnProperty.call(dropInJson, 'installerTargets'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(dropInJson, 'tooling'), false);
    const repoManifest = readJson('crew-persona.json');
    assert.ok(repoManifest.installerTargets && Array.isArray(repoManifest.installerTargets.harnesses));
    assert.ok(repoManifest.tooling && repoManifest.tooling.webScanner === 'engine/web-scanner.js');

    // Verify all 9 harnesses have proper display labels (never "undefined (cursor)") in default dry-run report
    const allDry = installer.syncAllHarnesses({
      repoRoot: REPO_ROOT,
      homeDir: fakeHome,
      env: isoEnv,
      dryRun: true,
      noPull: true,
    });
    const formatted = installer.formatSyncReport(allDry);
    assert.equal(formatted.includes('undefined'), false, `Formatted report must never print undefined:\n${formatted}`);
    for (const id of installer.VALID_HARNESS_IDS) {
      const entry = allDry.harnesses.find((h) => h.id === id);
      assert.ok(entry, `Missing harness entry for ${id}`);
      assert.equal(entry.name, installer.HARNESS_LABELS[id], `Incorrect display label for ${id}`);
      assert.ok(
        formatted.includes(`- ${installer.HARNESS_LABELS[id]} (${id}):`),
        `Formatted report missing proper label for ${id}:\n${formatted}`
      );
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// 8. package.json "files" Allowlist & npm pack Tarball Hygiene
// ============================================================================

test('package.json defines a tight "files" allowlist and npm pack --dry-run --json ships clean runtime files without dev/build artifacts', () => {
  const pkg = readJson('package.json');
  assert.ok(Array.isArray(pkg.files) && pkg.files.length > 0, 'package.json must define a non-empty "files" allowlist');

  const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  const packProc = spawnSync(npmCmd, ['pack', '--dry-run', '--json'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    shell: false,
    timeout: 20000,
  });
  assert.equal(packProc.status, 0, `npm pack --dry-run --json failed: ${packProc.stderr}`);

  const parsed = JSON.parse(packProc.stdout);
  assert.ok(Array.isArray(parsed) && parsed.length === 1 && Array.isArray(parsed[0].files));
  const packedPaths = parsed[0].files.map((entry) => entry.path);
  const packedSet = new Set(packedPaths);

  // Forbidden paths/patterns that must NEVER leak into the npm tarball
  const forbiddenPatterns = [
    { label: 'test/', re: /^test\// },
    { label: '*.png', re: /\.png$/i },
    { label: 'assets/icons/', re: /^assets\/icons\// },
    { label: '.iconset/', re: /\.iconset\//i },
    { label: 'favicon.ico', re: /^favicon\.ico$/ },
    { label: 'SPEC.md', re: /^SPEC\.md$/ },
    { label: 'CLAUDE.md', re: /^CLAUDE\.md$/ },
    { label: '.redline.json', re: /^\.redline\.json$/ },
    { label: '.neckbeard.json', re: /^\.neckbeard\.json$/ },
    { label: '.maestro/', re: /^\.maestro\// },
    { label: '.crew/flashmob/', re: /^\.crew\/flashmob\// },
    { label: '.github/workflows/', re: /^\.github\/workflows\// },
    { label: '.crew/graph.json', re: /^\.crew\/graph\.json$/ },
    { label: '.propellerhead-graph/', re: /^\.propellerhead-graph\// },
    { label: 'rustygraphify-out/', re: /^rustygraphify-out\// },
    { label: 'scripts/build-assets.mjs', re: /^scripts\/build-assets\.mjs$/ },
  ];
  for (const { label, re } of forbiddenPatterns) {
    const leaked = packedPaths.filter((p) => re.test(p));
    assert.deepEqual(leaked, [], `Forbidden artifact (${label}) leaked into npm pack tarball: ${leaked.join(', ')}`);
  }

  // Required runtime, doc, manifest, hook, skill, agent, rule, and installer files
  const requiredPacked = [
    'AGENTS.md',
    'CREW_PROTOCOL.md',
    'INSTALL.md',
    'LICENSE',
    'README.md',
    'package.json',
    'crew-persona.json',
    'plugin.json',
    'gemini-extension.json',
    '.claude-plugin/plugin.json',
    '.claude-plugin/marketplace.json',
    '.codex-plugin/plugin.json',
    '.cursor-plugin/plugin.json',
    '.cursor-plugin/marketplace.json',
    '.grok-plugin/marketplace.json',
    '.github/copilot-instructions.md',
    '.github/plugin/plugin.json',
    '.opencode/plugins/redline.mjs',
    'pi-extension/package.json',
    'pi-extension/index.js',
    'agents/redline.md',
    'skills/redline/SKILL.md',
    'skills/redline-web/SKILL.md',
    'skills/redline-web/agents/openai.yaml',
    'rules/redline.mdc',
    'hooks/guard.js',
    'hooks/claude-hooks.json',
    'hooks/cursor-hooks.json',
    'lib/fs-safe.js',
    'lib/auto-update.js',
    'engine/laws-sync.js',
    'engine/web-rules-blob.js',
    'engine/web-scanner.js',
    'templates/sparks.yaml',
    '.crew/sparks.example.yaml',
    '.crew/universe-links.json',
    'scripts/install-all.js',
    'scripts/install-tools.js',
    'scripts/cursor-sync.js',
    'scripts/codex-config.js',
    'scripts/antigravity-mode.js',
    'assets/logo.svg',
  ];
  for (const rel of requiredPacked) {
    assert.equal(packedSet.has(rel), true, `Expected required file missing from npm pack tarball: ${rel}`);
  }
});

// ============================================================================
// CrewFlashMob v0.8.8 Fleet Turn-Cap Alignment Regression Guards
// ============================================================================

test('All agents/*.md turn caps meet CrewFlashMob v0.8.8 floors (>= 500 primary/worker, >= 350 read-only auditor/verifier/reviewer) and skills/agents contain zero soft tool-call caps', () => {
  const CREW_FLASHMOB_HARD_MAX = 500;
  const CREW_FLASHMOB_READONLY_FLOOR = 350;

  const agentsDir = path.join(REPO_ROOT, 'agents');
  const agentFiles = fs
    .readdirSync(agentsDir, { withFileTypes: true })
    .filter((ent) => ent.isFile() && ent.name.endsWith('.md'))
    .map((ent) => ent.name)
    .sort();

  assert.ok(agentFiles.length >= 2, 'Expected at least redline.md and redline-auditor.md in agents/');

  const softToolCallCapRe =
    /\b(?:at\s+most|no\s+more\s+than|up\s+to|max(?:imum)?|<=)\s+\d+\s+tool[- ]?calls?\b|\btool[- ]?calls?\s*(?:<=|cap|limit)\s*\d+\b/i;

  for (const file of agentFiles) {
    const rel = `agents/${file}`;
    const raw = fs.readFileSync(path.join(agentsDir, file), 'utf8');
    const fmMatch = raw.match(/^---\r?\n([\s\S]*?)\r?\n---/);
    assert.ok(fmMatch, `${rel} must begin with YAML frontmatter`);

    const turnMatches = [...fmMatch[1].matchAll(/^(maxTurns|max_turns):\s*(\d+)\s*$/gm)];
    assert.ok(turnMatches.length >= 1, `${rel} frontmatter must declare maxTurns / max_turns`);

    const isReadOnlyAuditorOrVerifier = /auditor|verifier|checker|reviewer/i.test(file);
    const minAllowed = isReadOnlyAuditorOrVerifier ? CREW_FLASHMOB_READONLY_FLOOR : CREW_FLASHMOB_HARD_MAX;

    for (const m of turnMatches) {
      const value = Number.parseInt(m[2], 10);
      assert.ok(
        Number.isInteger(value) && value >= minAllowed,
        `${rel} sets ${m[1]}: ${value}, below CrewFlashMob v0.8.8 floor (${minAllowed}; hardMax=${CREW_FLASHMOB_HARD_MAX})`
      );
    }

    assert.equal(
      softToolCallCapRe.test(raw),
      false,
      `${rel} must not contain soft tool-call caps that undercut CrewFlashMob turn budgets`
    );
  }

  // Verify no skills/*/SKILL.md introduces a low maxTurns/max_turns or soft tool-call cap
  const skillsDir = path.join(REPO_ROOT, 'skills');
  for (const ent of fs.readdirSync(skillsDir, { withFileTypes: true })) {
    if (!ent.isDirectory()) continue;
    const rel = `skills/${ent.name}/SKILL.md`;
    const skillPath = path.join(skillsDir, ent.name, 'SKILL.md');
    if (!fs.existsSync(skillPath)) continue;
    const raw = fs.readFileSync(skillPath, 'utf8');

    assert.equal(
      softToolCallCapRe.test(raw),
      false,
      `${rel} must not contain soft tool-call caps that undercut CrewFlashMob turn budgets`
    );

    for (const m of raw.matchAll(/\b(maxTurns|max_turns)\s*[:=]\s*(\d+)\b/g)) {
      const value = Number.parseInt(m[2], 10);
      assert.ok(
        value >= CREW_FLASHMOB_HARD_MAX,
        `${rel} sets ${m[1]}=${value}, below CrewFlashMob v0.8.8 floor (${CREW_FLASHMOB_HARD_MAX})`
      );
    }
  }

  // Verify no runtime/hook/engine/script JS module hardcodes maxTurns/max_turns below CrewFlashMob's floor
  for (const dirName of ['engine', 'hooks', 'scripts', 'lib', 'pi-extension', '.opencode/plugins']) {
    const absDir = path.join(REPO_ROOT, dirName);
    if (!fs.existsSync(absDir)) continue;
    for (const ent of fs.readdirSync(absDir, { withFileTypes: true })) {
      if (!ent.isFile() || !/\.(?:c?js|mjs)$/.test(ent.name)) continue;
      const rel = `${dirName}/${ent.name}`;
      const raw = fs.readFileSync(path.join(absDir, ent.name), 'utf8');
      for (const m of raw.matchAll(/\b(maxTurns|max_turns)\s*[:=]\s*(\d+)\b/g)) {
        const value = Number.parseInt(m[2], 10);
        assert.ok(
          value >= CREW_FLASHMOB_HARD_MAX,
          `${rel} hardcodes ${m[1]}=${value}, below CrewFlashMob v0.8.8 floor (${CREW_FLASHMOB_HARD_MAX})`
        );
      }
    }
  }
});
