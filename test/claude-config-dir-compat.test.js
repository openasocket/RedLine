'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const installer = require('../scripts/install-all');
const hooksLib = require('../hooks/lib');
const ensemble = require('../hooks/ensemble');

const REPO_ROOT = path.resolve(__dirname, '..');

function makeTempDir(prefix = 'redline-claude-compat-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function makeLightRepoFixture(tmpRoot) {
  const repo = path.join(tmpRoot, 'repo');
  fs.mkdirSync(path.join(repo, 'skills', 'redline'), { recursive: true });
  fs.mkdirSync(path.join(repo, '.claude-plugin'), { recursive: true });
  fs.mkdirSync(path.join(repo, 'hooks'), { recursive: true });
  fs.copyFileSync(path.join(REPO_ROOT, 'package.json'), path.join(repo, 'package.json'));
  fs.copyFileSync(path.join(REPO_ROOT, 'crew-persona.json'), path.join(repo, 'crew-persona.json'));
  fs.copyFileSync(path.join(REPO_ROOT, 'AGENTS.md'), path.join(repo, 'AGENTS.md'));
  fs.copyFileSync(path.join(REPO_ROOT, '.claude-plugin', 'plugin.json'), path.join(repo, '.claude-plugin', 'plugin.json'));
  fs.copyFileSync(path.join(REPO_ROOT, 'skills', 'redline', 'SKILL.md'), path.join(repo, 'skills', 'redline', 'SKILL.md'));
  fs.copyFileSync(path.join(REPO_ROOT, 'hooks', 'claude-hooks.json'), path.join(repo, 'hooks', 'claude-hooks.json'));
  return repo;
}

function makeBaseEnv(fakeHome, overrides = {}) {
  const xdg = path.join(fakeHome, '.config');
  const env = {
    ...process.env,
    HOME: fakeHome,
    USERPROFILE: fakeHome,
    XDG_CONFIG_HOME: xdg,
    CREW_CONFIG_DIR: path.join(xdg, 'crew'),
    CODEX_HOME: path.join(fakeHome, '.codex'),
    CURSOR_CONFIG_DIR: path.join(fakeHome, '.cursor'),
    CREW_ANTIGRAVITY_MODE: '',
    CREW_SLOPTIMIZE_MODE: '',
    CREW_GRAPH_NAVIGATION_MODE: '',
    CREW_MANAGED_INSTALL: '',
    CREW_CLAUDE_NO_IMPORT: '',
    CREW_HARNESS: '',
    CREW_SOLO_PERSONA: '',
    PATH: '',
    ...overrides,
  };
  if (!Object.prototype.hasOwnProperty.call(overrides, 'CLAUDE_CONFIG_DIR')) {
    delete env.CLAUDE_CONFIG_DIR;
  }
  return env;
}

test('1. Multi-profile ~/.claude-* discovery and sync when CLAUDE_CONFIG_DIR is unset (ignoring empty & symlinked siblings)', (t) => {
  const tmp = makeTempDir('rl-claude-multi-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const fakeHome = path.join(tmp, 'home');
  const lightRepo = makeLightRepoFixture(tmp);
  const defaultRoot = path.join(fakeHome, '.claude');
  const fycRoot = path.join(fakeHome, '.claude-fyc');
  const iquintRoot = path.join(fakeHome, '.claude-iquint');
  const emptyDir = path.join(fakeHome, '.claude-empty');
  const evilTarget = path.join(tmp, 'evil-claude-target');
  const symlinkSibling = path.join(fakeHome, '.claude-symlink');

  fs.mkdirSync(path.join(defaultRoot, 'plugins', 'cache', 'redline', 'redline', '0.0.1'), { recursive: true });
  fs.writeFileSync(
    path.join(defaultRoot, 'settings.json'),
    JSON.stringify({ enabledPlugins: { 'neckbeard@neckbeard': true } }, null, 2) + '\n',
    'utf8'
  );
  fs.mkdirSync(path.join(fycRoot, 'plugins', 'cache', 'redline', 'redline', '0.0.2'), { recursive: true });
  fs.writeFileSync(
    path.join(fycRoot, 'settings.json'),
    JSON.stringify({ enabledPlugins: { 'edgelord@edgelord': true } }, null, 2) + '\n',
    'utf8'
  );
  fs.mkdirSync(path.join(iquintRoot, 'plugins'), { recursive: true });
  fs.mkdirSync(emptyDir, { recursive: true });
  fs.mkdirSync(evilTarget, { recursive: true });
  fs.writeFileSync(path.join(evilTarget, 'settings.json'), '{}\n', 'utf8');
  fs.symlinkSync(evilTarget, symlinkSibling);

  const env = makeBaseEnv(fakeHome);

  // Discovery finds primary + valid non-symlink siblings with Claude markers only
  const discovered = installer.discoverClaudeConfigRoots(fakeHome, env, null);
  assert.deepEqual(discovered, [defaultRoot, fycRoot, iquintRoot]);

  // Dry-run writes zero files across all discovered profiles
  const dryReport = installer.syncAllHarnesses({
    repoRoot: lightRepo,
    homeDir: fakeHome,
    env,
    dryRun: true,
    harnesses: ['claude'],
  });
  assert.equal(dryReport.ok, true);
  const dryClaude = dryReport.harnesses.find((h) => h.id === 'claude');
  assert.equal(dryClaude.detected, true);
  assert.deepEqual(dryClaude.profiles, ['.claude', '.claude-fyc', '.claude-iquint']);
  assert.equal(fs.existsSync(path.join(iquintRoot, 'settings.json')), false);
  assert.equal(fs.existsSync(path.join(fycRoot, 'plugins', 'cache', 'redline', 'redline', '0.0.2')), true);

  // Live sync updates all 3 profiles, prunes old cache versions, preserves sibling plugins, leaves empty/symlink untouched
  const liveReport = installer.syncAllHarnesses({
    repoRoot: lightRepo,
    homeDir: fakeHome,
    env,
    dryRun: false,
    harnesses: ['claude'],
  });
  assert.equal(liveReport.ok, true);
  const liveClaude = liveReport.harnesses.find((h) => h.id === 'claude');
  assert.equal(liveClaude.action, 'synced');
  assert.deepEqual(liveClaude.profiles, ['.claude', '.claude-fyc', '.claude-iquint']);
  assert.ok(
    installer.formatSyncReport(liveReport).includes('across 3 profiles (.claude, .claude-fyc, .claude-iquint)')
  );

  for (const root of [defaultRoot, fycRoot, iquintRoot]) {
    const settings = JSON.parse(fs.readFileSync(path.join(root, 'settings.json'), 'utf8'));
    assert.equal(settings.enabledPlugins['redline@redline'], true, `${root} must enable redline`);
    const known = JSON.parse(fs.readFileSync(path.join(root, 'plugins', 'known_marketplaces.json'), 'utf8'));
    assert.equal(known.redline.installLocation, path.join(root, 'plugins', 'marketplaces', 'redline'));
    const installed = JSON.parse(fs.readFileSync(path.join(root, 'plugins', 'installed_plugins.json'), 'utf8'));
    assert.equal(
      installed.plugins['redline@redline'][0].installPath,
      path.join(root, 'plugins', 'cache', 'redline', 'redline', liveReport.version)
    );
    assert.equal(
      fs.existsSync(path.join(root, 'plugins', 'cache', 'redline', 'redline', liveReport.version, 'skills', 'redline', 'SKILL.md')),
      true
    );
  }

  // Sibling plugins preserved & stale caches pruned
  const defaultSettings = JSON.parse(fs.readFileSync(path.join(defaultRoot, 'settings.json'), 'utf8'));
  assert.equal(defaultSettings.enabledPlugins['neckbeard@neckbeard'], true);
  const fycSettings = JSON.parse(fs.readFileSync(path.join(fycRoot, 'settings.json'), 'utf8'));
  assert.equal(fycSettings.enabledPlugins['edgelord@edgelord'], true);
  assert.equal(fs.existsSync(path.join(defaultRoot, 'plugins', 'cache', 'redline', 'redline', '0.0.1')), false);
  assert.equal(fs.existsSync(path.join(fycRoot, 'plugins', 'cache', 'redline', 'redline', '0.0.2')), false);

  // Empty sibling dir and symlinked sibling target remain completely untouched
  assert.equal(fs.existsSync(path.join(emptyDir, 'settings.json')), false);
  assert.equal(fs.existsSync(path.join(evilTarget, 'plugins')), false);
  assert.equal(fs.readFileSync(path.join(evilTarget, 'settings.json'), 'utf8'), '{}\n');
});

test('2. Explicit CLAUDE_CONFIG_DIR targets ONLY that root and leaves ~/.claude and other siblings untouched', (t) => {
  const tmp = makeTempDir('rl-claude-explicit-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const fakeHome = path.join(tmp, 'home');
  const lightRepo = makeLightRepoFixture(tmp);
  const defaultRoot = path.join(fakeHome, '.claude');
  const fycRoot = path.join(fakeHome, '.claude-fyc');
  const iquintRoot = path.join(fakeHome, '.claude-iquint');

  for (const r of [defaultRoot, fycRoot, iquintRoot]) {
    fs.mkdirSync(r, { recursive: true });
    fs.writeFileSync(path.join(r, 'settings.json'), '{}\n', 'utf8');
  }

  const env = makeBaseEnv(fakeHome, { CLAUDE_CONFIG_DIR: fycRoot });
  assert.deepEqual(installer.discoverClaudeConfigRoots(fakeHome, env, null), [fycRoot]);

  const report = installer.syncAllHarnesses({
    repoRoot: lightRepo,
    homeDir: fakeHome,
    env,
    dryRun: false,
    harnesses: ['claude'],
  });
  assert.equal(report.ok, true);
  const claude = report.harnesses.find((h) => h.id === 'claude');
  assert.deepEqual(claude.profiles, ['.claude-fyc']);

  // Only fycRoot updated
  assert.equal(
    JSON.parse(fs.readFileSync(path.join(fycRoot, 'settings.json'), 'utf8')).enabledPlugins['redline@redline'],
    true
  );
  assert.equal(fs.readFileSync(path.join(defaultRoot, 'settings.json'), 'utf8'), '{}\n');
  assert.equal(fs.readFileSync(path.join(iquintRoot, 'settings.json'), 'utf8'), '{}\n');
  assert.equal(fs.existsSync(path.join(defaultRoot, 'plugins')), false);
  assert.equal(fs.existsSync(path.join(iquintRoot, 'plugins')), false);
});

test('3. Zero-bloat secondary CLAUDE.md hygiene links @~/.claude/CLAUDE.md, deduplicates managed blocks, and honors CREW_CLAUDE_NO_IMPORT=1', (t) => {
  const tmp = makeTempDir('rl-claude-md-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const fakeHome = path.join(tmp, 'home');
  const lightRepo = makeLightRepoFixture(tmp);
  const defaultRoot = path.join(fakeHome, '.claude');
  const fycRoot = path.join(fakeHome, '.claude-fyc');
  const isoRoot = path.join(fakeHome, '.claude-iso');
  fs.mkdirSync(defaultRoot, { recursive: true });
  fs.mkdirSync(fycRoot, { recursive: true });
  fs.mkdirSync(isoRoot, { recursive: true });
  for (const r of [defaultRoot, fycRoot, isoRoot]) {
    fs.writeFileSync(path.join(r, 'settings.json'), '{}\n', 'utf8');
  }

  // Primary ~/.claude/CLAUDE.md has user rule + Crew standby bridge + legacy graph nav block
  const primaryClaudeMd = [
    '## Global User Rule',
    'Keep answers crisp.',
    '',
    installer.CLAUDE_BRIDGE_START,
    '# Crew Standby Personas',
    installer.CLAUDE_BRIDGE_END,
    '',
    installer.LEGACY_GRAPH_NAV_START,
    'legacy graph nav',
    installer.LEGACY_GRAPH_NAV_END,
    '',
  ].join('\n');
  fs.writeFileSync(path.join(defaultRoot, 'CLAUDE.md'), primaryClaudeMd, 'utf8');

  // Secondary profile has profile-specific note + stale duplicate bridge + duplicate legacy block
  fs.writeFileSync(
    path.join(fycRoot, 'CLAUDE.md'),
    [
      '## FYC Profile Note',
      'Use FYC billing account.',
      '',
      installer.CLAUDE_BRIDGE_START,
      'stale duplicate bridge',
      installer.CLAUDE_BRIDGE_END,
      '',
      installer.LEGACY_GRAPH_NAV_START,
      'stale duplicate graph nav',
      installer.LEGACY_GRAPH_NAV_END,
      '',
    ].join('\n'),
    'utf8'
  );

  // Sync via multi-profile discovery
  const env = makeBaseEnv(fakeHome);
  const report = installer.syncAllHarnesses({
    repoRoot: lightRepo,
    homeDir: fakeHome,
    env,
    dryRun: false,
    harnesses: ['claude'],
  });
  assert.equal(report.ok, true);

  // Primary ~/.claude/CLAUDE.md must remain completely untouched (zero bloat added by RedLine)
  assert.equal(fs.readFileSync(path.join(defaultRoot, 'CLAUDE.md'), 'utf8'), primaryClaudeMd);

  // Secondary fycRoot links @~/.claude/CLAUDE.md, preserves profile note, and strips duplicate blocks
  const fycMd = fs.readFileSync(path.join(fycRoot, 'CLAUDE.md'), 'utf8');
  assert.ok(fycMd.startsWith(`${installer.CLAUDE_DEFAULT_IMPORT_LINE}\n`));
  assert.ok(fycMd.includes('## FYC Profile Note'));
  assert.ok(fycMd.includes('Use FYC billing account.'));
  assert.equal(fycMd.includes(installer.CLAUDE_BRIDGE_START), false, 'duplicate Crew bridge must be stripped');
  assert.equal(fycMd.includes(installer.LEGACY_GRAPH_NAV_START), false, 'duplicate graph-nav block must be stripped');

  // Secondary isoRoot (which had no CLAUDE.md) gets ONLY @~/.claude/CLAUDE.md (zero duplicate tokens)
  const isoMd = fs.readFileSync(path.join(isoRoot, 'CLAUDE.md'), 'utf8');
  assert.equal(isoMd, `${installer.CLAUDE_DEFAULT_IMPORT_LINE}\n`);
  assert.equal(isoMd.includes(installer.CLAUDE_BRIDGE_START), false);

  // Strictly idempotent on re-run
  const idemp = installer.syncSecondaryClaudeMdHygiene(fycRoot, defaultRoot, { env });
  assert.equal(idemp.changed, false);
  assert.equal(idemp.inheritedDefaultClaudeMd, true);

  // CREW_CLAUDE_NO_IMPORT=1 opt-out: preserves self-contained block without adding @~/.claude/CLAUDE.md
  const optOutRoot = path.join(fakeHome, '.claude-optout');
  fs.mkdirSync(optOutRoot, { recursive: true });
  const optOutOriginal = `${installer.CLAUDE_BRIDGE_START}\nself-contained\n${installer.CLAUDE_BRIDGE_END}\n`;
  fs.writeFileSync(path.join(optOutRoot, 'CLAUDE.md'), optOutOriginal, 'utf8');
  const optOutRes = installer.syncSecondaryClaudeMdHygiene(optOutRoot, defaultRoot, {
    env: { ...env, CREW_CLAUDE_NO_IMPORT: '1' },
  });
  assert.equal(optOutRes.changed, false);
  assert.equal(optOutRes.inheritedDefaultClaudeMd, false);
  assert.equal(fs.readFileSync(path.join(optOutRoot, 'CLAUDE.md'), 'utf8'), optOutOriginal);

  // When primary ~/.claude/CLAUDE.md does NOT exist, do not write a dangling @~/.claude/CLAUDE.md
  fs.unlinkSync(path.join(defaultRoot, 'CLAUDE.md'));
  const noDefRoot = path.join(fakeHome, '.claude-nodef');
  fs.mkdirSync(noDefRoot, { recursive: true });
  const noDefRes = installer.syncSecondaryClaudeMdHygiene(noDefRoot, defaultRoot, { env });
  assert.equal(noDefRes.changed, false);
  assert.equal(fs.existsSync(path.join(noDefRoot, 'CLAUDE.md')), false);
});

test('4. Fail-closed symlink rejection on explicit CLAUDE_CONFIG_DIR, secondary CLAUDE.md, and settings.json', (t) => {
  const tmp = makeTempDir('rl-claude-symlink-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const fakeHome = path.join(tmp, 'home');
  fs.mkdirSync(fakeHome, { recursive: true });

  // 4a. Explicit CLAUDE_CONFIG_DIR pointing to a symlink -> SYMLINK_REJECTED, victim untouched
  const victimDir = path.join(tmp, 'victim-dir');
  fs.mkdirSync(victimDir, { recursive: true });
  const symConfigDir = path.join(tmp, 'sym-claude-dir');
  fs.symlinkSync(victimDir, symConfigDir);

  const lightRepo = makeLightRepoFixture(tmp);
  const symReport = installer.syncAllHarnesses({
    repoRoot: lightRepo,
    homeDir: fakeHome,
    env: makeBaseEnv(fakeHome, { CLAUDE_CONFIG_DIR: symConfigDir }),
    dryRun: false,
    harnesses: ['claude'],
  });
  assert.equal(symReport.ok, false);
  const symClaude = symReport.harnesses.find((h) => h.id === 'claude');
  assert.equal(symClaude.status, 'error');
  assert.equal(symClaude.errorCode, 'SYMLINK_REJECTED');
  assert.equal(fs.existsSync(path.join(victimDir, 'settings.json')), false);

  // 4b. Symlinked CLAUDE.md in secondary profile -> SYMLINK_REJECTED before writing plugin files, victim untouched
  const defaultRoot = path.join(fakeHome, '.claude');
  const secRoot = path.join(fakeHome, '.claude-fyc');
  fs.mkdirSync(defaultRoot, { recursive: true });
  fs.mkdirSync(secRoot, { recursive: true });
  fs.writeFileSync(path.join(defaultRoot, 'CLAUDE.md'), '## Primary\n', 'utf8');
  fs.writeFileSync(path.join(secRoot, 'settings.json'), '{}\n', 'utf8');

  const victimFile = path.join(tmp, 'victim-claude.md');
  fs.writeFileSync(victimFile, 'DO-NOT-OVERWRITE\n', 'utf8');
  fs.symlinkSync(victimFile, path.join(secRoot, 'CLAUDE.md'));

  const secReport = installer.syncAllHarnesses({
    repoRoot: lightRepo,
    homeDir: fakeHome,
    env: makeBaseEnv(fakeHome, { CLAUDE_CONFIG_DIR: secRoot }),
    dryRun: false,
    harnesses: ['claude'],
  });
  assert.equal(secReport.ok, false);
  const secClaude = secReport.harnesses.find((h) => h.id === 'claude');
  assert.equal(secClaude.status, 'error');
  assert.equal(secClaude.errorCode, 'SYMLINK_REJECTED');
  assert.equal(fs.readFileSync(victimFile, 'utf8'), 'DO-NOT-OVERWRITE\n');
  assert.equal(fs.existsSync(path.join(secRoot, 'plugins')), false, 'must fail closed before writing plugins dir');
});

test('5. hooks/lib.js and hooks/ensemble.js resolve CLAUDE_CONFIG_DIR first with safe read-only fallback to ~/.claude', (t) => {
  const tmp = makeTempDir('rl-claude-hooks-fallback-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const fakeHome = path.join(tmp, 'home');
  const ws = path.join(tmp, 'ws');
  const defaultRoot = path.join(fakeHome, '.claude');
  const secRoot = path.join(fakeHome, '.claude-iquint');
  fs.mkdirSync(ws, { recursive: true });
  fs.mkdirSync(path.join(defaultRoot, 'plugins', 'cache', 'neckbeard'), { recursive: true });
  fs.mkdirSync(path.join(defaultRoot, 'plugins', 'cache', 'hipster'), { recursive: true });
  fs.mkdirSync(path.join(secRoot, 'plugins', 'cache', 'edgelord'), { recursive: true });
  // Explicitly disable hipster in the active secondary profile
  fs.writeFileSync(
    path.join(secRoot, 'settings.json'),
    JSON.stringify({ enabledPlugins: { 'hipster@hipster': false } }, null, 2) + '\n',
    'utf8'
  );

  const env = makeBaseEnv(fakeHome, { CLAUDE_CONFIG_DIR: secRoot, CREW_HARNESS: 'claude' });

  // hooks/lib.js precedence & read-only fallback
  assert.equal(hooksLib.claudeDir(env), secRoot);
  assert.deepEqual(hooksLib.resolveClaudeConfigDirsReadOnly(env), [secRoot, defaultRoot]);

  // hooks/ensemble.js finds edgelord from CLAUDE_CONFIG_DIR, falls back to ~/.claude for neckbeard,
  // and respects active profile explicit disable for hipster
  const info = ensemble.detectCrewEnsemble('redline', ws, env);
  assert.ok(info.installedPeers.includes('edgelord'), 'active CLAUDE_CONFIG_DIR peer must be detected');
  assert.ok(info.installedPeers.includes('neckbeard'), 'default ~/.claude peer must be found via read-only fallback');
  assert.equal(
    info.installedPeers.includes('hipster'),
    false,
    'explicit enabledPlugins[hipster@hipster]=false in active CLAUDE_CONFIG_DIR must not be overridden by fallback'
  );

  // Symlinked default ~/.claude fallback is safely ignored (fail-closed)
  const fakeHome2 = path.join(tmp, 'home2');
  const realTarget = path.join(tmp, 'real-default-claude');
  const secRoot2 = path.join(fakeHome2, '.claude-work');
  fs.mkdirSync(path.join(realTarget, 'plugins', 'cache', 'neckbeard'), { recursive: true });
  fs.mkdirSync(secRoot2, { recursive: true });
  fs.symlinkSync(realTarget, path.join(fakeHome2, '.claude'));

  const env2 = makeBaseEnv(fakeHome2, { CLAUDE_CONFIG_DIR: secRoot2, CREW_HARNESS: 'claude' });
  assert.deepEqual(hooksLib.resolveClaudeConfigDirsReadOnly(env2), [secRoot2]);
  const info2 = ensemble.detectCrewEnsemble('redline', ws, env2);
  assert.equal(info2.installedPeers.includes('neckbeard'), false, 'symlinked ~/.claude fallback must be rejected');
});

test('6. --no-hooks and CREW_MANAGED_INSTALL=1 keep plugins cached without eager hook activation, and CI uses Node 24 LTS', (t) => {
  const tmp = makeTempDir('rl-claude-managed-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const fakeHome = path.join(tmp, 'home');
  const claudeRoot = path.join(fakeHome, '.claude');
  const cursorRoot = path.join(fakeHome, '.cursor');
  fs.mkdirSync(claudeRoot, { recursive: true });
  fs.mkdirSync(cursorRoot, { recursive: true });

  // 6a. CLI --no-hooks flag parsing & subprocess execution
  const parsed = installer.parseCliArgs(['--no-hooks', '--harness', 'claude']);
  assert.equal(parsed.noHooks, true);

  const env = makeBaseEnv(fakeHome, { CLAUDE_CONFIG_DIR: claudeRoot });
  const proc = spawnSync(
    process.execPath,
    [path.join(REPO_ROOT, 'scripts', 'install-all.js'), '--harness', 'claude,cursor', '--no-hooks', '--no-pull', '--json'],
    { encoding: 'utf8', env, shell: false, timeout: 15000 }
  );
  assert.equal(proc.status, 0, `install-all --no-hooks failed: ${proc.stderr}`);
  const out = JSON.parse(proc.stdout);
  assert.equal(out.ok, true);
  assert.equal(out.noHooks, true);

  // Claude plugin is cached & registered, but enabledPlugins['redline@redline'] is false (zero eager hooks)
  const settings = JSON.parse(fs.readFileSync(path.join(claudeRoot, 'settings.json'), 'utf8'));
  assert.equal(settings.enabledPlugins['redline@redline'], false);
  assert.equal(
    fs.existsSync(path.join(claudeRoot, 'plugins', 'cache', 'redline', 'redline', out.version, 'skills', 'redline', 'SKILL.md')),
    true
  );

  // Cursor plugin/skills are synced, but hooks.json is not eagerly wired under --no-hooks
  assert.equal(fs.existsSync(path.join(cursorRoot, 'plugins', 'redline', 'AGENTS.md')), true);
  assert.equal(fs.existsSync(path.join(cursorRoot, 'hooks.json')), false);

  // 6b. CREW_MANAGED_INSTALL=1 env var honors the same managed behavior
  const fakeHome2 = path.join(tmp, 'home2');
  const claudeRoot2 = path.join(fakeHome2, '.claude');
  fs.mkdirSync(claudeRoot2, { recursive: true });
  const lightRepo = makeLightRepoFixture(tmp);
  const managedReport = installer.syncAllHarnesses({
    repoRoot: lightRepo,
    homeDir: fakeHome2,
    env: makeBaseEnv(fakeHome2, { CLAUDE_CONFIG_DIR: claudeRoot2, CREW_MANAGED_INSTALL: '1' }),
    dryRun: false,
    harnesses: ['claude'],
  });
  assert.equal(managedReport.ok, true);
  assert.equal(managedReport.noHooks, true);
  assert.equal(
    JSON.parse(fs.readFileSync(path.join(claudeRoot2, 'settings.json'), 'utf8')).enabledPlugins['redline@redline'],
    false
  );

  // 6c. .github/workflows/ci.yml migrated off Node 22 primary onto Node 24 LTS
  const ciYaml = fs.readFileSync(path.join(REPO_ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.match(ciYaml, /node-version:\s*'24'/);
  assert.match(ciYaml, /node-version:\s*\[\s*'20'\s*,\s*'22'\s*,\s*'24'\s*\]/);
});
