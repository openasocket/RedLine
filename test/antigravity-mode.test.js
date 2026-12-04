'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const installer = require('../scripts/install-all');
const agyMode = require('../scripts/antigravity-mode');
const { DEFAULT_MAX_BYTES } = require('../lib/fs-safe');

const REPO_ROOT = path.resolve(__dirname, '..');

function makeTempDir(prefix = 'redline-agy-mode-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function makeIsolatedEnv(tmpRoot, overrides = {}) {
  const fakeHome = path.join(tmpRoot, 'home');
  const xdgConfig = path.join(fakeHome, '.config');
  fs.mkdirSync(fakeHome, { recursive: true });
  return {
    fakeHome,
    env: {
      ...process.env,
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: xdgConfig,
      CREW_CONFIG_DIR: path.join(xdgConfig, 'crew'),
      CLAUDE_CONFIG_DIR: path.join(fakeHome, '.claude'),
      CODEX_HOME: path.join(fakeHome, '.codex'),
      CREW_ANTIGRAVITY_MODE: '',
      CREW_SLOPTIMIZE_MODE: '',
      CREW_GRAPH_NAVIGATION_MODE: '',
      PATH: '',
      ...overrides,
    },
  };
}

test('scripts/antigravity-mode.js exports match scripts/install-all.js re-exports and normalize aliases/reject invalid values', () => {
  assert.equal(installer.normalizeAntigravityMode, agyMode.normalizeAntigravityMode);
  assert.equal(installer.resolveAntigravityMode, agyMode.resolveAntigravityMode);
  assert.equal(installer.applyAntigravityPluginMode, agyMode.applyAntigravityPluginMode);
  assert.equal(installer.syncAntigravityGlobalRule, agyMode.syncAntigravityGlobalRule);

  assert.equal(agyMode.normalizeAntigravityMode(undefined), 'skills');
  assert.equal(agyMode.normalizeAntigravityMode(null), 'skills');
  assert.equal(agyMode.normalizeAntigravityMode(''), 'skills');

  for (const alias of ['skills', 'skill', '1x', 'off', 'disabled', 'false', '0', '  SKILLS ', '1X']) {
    assert.equal(agyMode.normalizeAntigravityMode(alias), 'skills', `expected skills for "${alias}"`);
  }
  for (const alias of ['agents', 'agent', 'custom', '4x', 'on', 'enabled', 'true', '1', '  AGENTS ', '4X']) {
    assert.equal(agyMode.normalizeAntigravityMode(alias), 'agents', `expected agents for "${alias}"`);
  }

  for (const empty of [undefined, null, '', '   ']) {
    assert.throws(
      () => agyMode.normalizeAntigravityMode(empty, '--antigravity-mode', { requireValue: true }),
      /Invalid --antigravity-mode: expected skills or agents/
    );
  }

  for (const bad of ['auto', '2x', 'none', 'bogus']) {
    assert.throws(
      () => agyMode.normalizeAntigravityMode(bad, '--antigravity-mode'),
      /Invalid --antigravity-mode: expected skills or agents/
    );
  }
});

test('resolveAntigravityMode defaults to skills, respects CREW_ANTIGRAVITY_MODE, and lets CLI override env', () => {
  assert.equal(agyMode.resolveAntigravityMode({}, { CREW_ANTIGRAVITY_MODE: '' }), 'skills');
  assert.equal(agyMode.resolveAntigravityMode({}, { CREW_ANTIGRAVITY_MODE: 'agents' }), 'agents');
  assert.equal(agyMode.resolveAntigravityMode({}, { CREW_ANTIGRAVITY_MODE: '4x' }), 'agents');
  assert.equal(
    agyMode.resolveAntigravityMode({ antigravityMode: 'skills' }, { CREW_ANTIGRAVITY_MODE: 'agents' }),
    'skills'
  );
  assert.equal(
    agyMode.resolveAntigravityMode({ antigravityMode: 'agents' }, { CREW_ANTIGRAVITY_MODE: 'skills' }),
    'agents'
  );
  assert.throws(
    () => agyMode.resolveAntigravityMode({}, { CREW_ANTIGRAVITY_MODE: 'invalid' }),
    /Invalid CREW_ANTIGRAVITY_MODE: expected skills or agents/
  );
});

test('scripts/install-all.js parses Antigravity mode CLI flags, documents them in --help, and fails closed on invalid values', () => {
  assert.equal(installer.parseCliArgs(['--dry-run']).antigravityMode, undefined);
  assert.equal(installer.parseCliArgs(['--antigravity-skills']).antigravityMode, 'skills');
  assert.equal(installer.parseCliArgs(['--antigravity-agents']).antigravityMode, 'agents');
  assert.equal(installer.parseCliArgs(['--antigravity-mode=skills']).antigravityMode, 'skills');
  assert.equal(installer.parseCliArgs(['--antigravity-mode=agents']).antigravityMode, 'agents');
  assert.equal(installer.parseCliArgs(['--antigravity-mode=4x']).antigravityMode, 'agents');
  assert.equal(installer.parseCliArgs(['--antigravity-mode=1x']).antigravityMode, 'skills');

  for (const badArgs of [
    ['--antigravity-mode'],
    ['--antigravity-mode='],
    ['--antigravity-mode=   '],
    ['--antigravity-mode=invalid'],
  ]) {
    assert.throws(
      () => installer.parseCliArgs(badArgs),
      /Invalid --antigravity-mode: expected skills or agents/
    );
  }

  const tmp = makeTempDir('rl-agy-cli-');
  try {
    const { fakeHome, env } = makeIsolatedEnv(tmp);
    fs.mkdirSync(path.join(fakeHome, '.gemini', 'config'), { recursive: true });

    const helpProc = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'scripts', 'install-all.js'), '--help'],
      { encoding: 'utf8', env, shell: false, timeout: 10000 }
    );
    assert.equal(helpProc.status, 0);
    assert.match(helpProc.stdout, /--antigravity-mode=<skills\|agents>/);
    assert.match(helpProc.stdout, /--antigravity-skills/);
    assert.match(helpProc.stdout, /--antigravity-agents/);

    const badProc = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'scripts', 'install-all.js'), '--antigravity-mode=bogus', '--no-pull'],
      { encoding: 'utf8', env, shell: false, timeout: 10000 }
    );
    assert.notEqual(badProc.status, 0);
    assert.match(badProc.stderr, /Invalid --antigravity-mode: expected skills or agents/);
    assert.equal(fs.existsSync(path.join(fakeHome, '.gemini', 'GEMINI.md')), false);
    assert.equal(fs.existsSync(path.join(fakeHome, '.gemini', 'config', 'plugins', 'redline')), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('standalone installer round-trips Antigravity skills -> agents mode in temp HOME with dry-run isolation and env override', () => {
  const tmp = makeTempDir('rl-agy-roundtrip-');
  try {
    const { fakeHome, env } = makeIsolatedEnv(tmp);
    const geminiDir = path.join(fakeHome, '.gemini');
    const agyConfigDir = path.join(geminiDir, 'config');
    const pluginDest = path.join(agyConfigDir, 'plugins', 'redline');
    const geminiMdPath = path.join(geminiDir, 'GEMINI.md');
    const existingRule = '# User Global Rule\n\nKeep all local secrets private.\n';

    fs.mkdirSync(agyConfigDir, { recursive: true });
    fs.writeFileSync(geminiMdPath, existingRule, 'utf8');

    // 1. Dry-run must remain side-effect-free and report mode=skills
    const dryReport = installer.syncAllHarnesses({
      repoRoot: REPO_ROOT,
      homeDir: fakeHome,
      env,
      dryRun: true,
      noPull: true,
    });
    assert.equal(dryReport.antigravityMode, 'skills');
    const dryAgy = dryReport.harnesses.find((h) => h.id === 'antigravity');
    assert.equal(dryAgy.detected, true);
    assert.equal(dryAgy.action, 'would-sync');
    assert.equal(dryAgy.antigravityMode, 'skills');
    assert.match(installer.formatSyncReport(dryReport), /mode=skills/);
    assert.equal(fs.existsSync(pluginDest), false);
    assert.equal(fs.readFileSync(geminiMdPath, 'utf8'), existingRule);

    // 2. Real sync defaults to 1x 'skills' mode: disables plugin agents/ and injects fenced rule
    const skillsReport = installer.syncAllHarnesses({
      repoRoot: REPO_ROOT,
      homeDir: fakeHome,
      env,
      dryRun: false,
      noPull: true,
    });
    assert.equal(skillsReport.antigravityMode, 'skills');
    const skillsAgy = skillsReport.harnesses.find((h) => h.id === 'antigravity');
    assert.equal(skillsAgy.action, 'synced');
    assert.equal(skillsAgy.antigravityMode, 'skills');
    assert.equal(fs.existsSync(path.join(pluginDest, 'agents')), false);
    assert.equal(fs.existsSync(path.join(pluginDest, 'agents.disabled', 'redline.md')), true);
    assert.equal(fs.existsSync(path.join(pluginDest, 'agents.disabled', 'redline-auditor.md')), true);
    assert.equal(fs.existsSync(path.join(pluginDest, 'skills', 'redline', 'SKILL.md')), true);

    // Dangling "agents" pointers must be stripped from plugin.json and .cursor-plugin/plugin.json in skills mode
    const rootManifestSkills = JSON.parse(fs.readFileSync(path.join(pluginDest, 'plugin.json'), 'utf8'));
    const cursorManifestSkills = JSON.parse(
      fs.readFileSync(path.join(pluginDest, '.cursor-plugin', 'plugin.json'), 'utf8')
    );
    assert.equal(Object.prototype.hasOwnProperty.call(rootManifestSkills, 'agents'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(cursorManifestSkills, 'agents'), false);

    // Repo's own agents/*.md must NEVER be deleted
    assert.equal(fs.existsSync(path.join(REPO_ROOT, 'agents', 'redline.md')), true);
    assert.equal(fs.existsSync(path.join(REPO_ROOT, 'agents', 'redline-auditor.md')), true);

    const geminiAfterSkills = fs.readFileSync(geminiMdPath, 'utf8');
    assert.ok(geminiAfterSkills.includes('# User Global Rule'));
    assert.ok(geminiAfterSkills.includes('Keep all local secrets private.'));
    assert.ok(geminiAfterSkills.includes(agyMode.AGY_RULE_START));
    assert.ok(geminiAfterSkills.includes(agyMode.AGY_RULE_END));
    assert.ok(geminiAfterSkills.includes('define_subagent'));
    assert.ok(geminiAfterSkills.includes('--antigravity-mode=agents'));

    // 3. Round-trip back to 'agents' mode via CREW_ANTIGRAVITY_MODE=agents: restores agents/ and strips ONLY fenced block
    const agentsReport = installer.syncAllHarnesses({
      repoRoot: REPO_ROOT,
      homeDir: fakeHome,
      env: { ...env, CREW_ANTIGRAVITY_MODE: 'agents' },
      dryRun: false,
      noPull: true,
    });
    assert.equal(agentsReport.antigravityMode, 'agents');
    const agentsAgy = agentsReport.harnesses.find((h) => h.id === 'antigravity');
    assert.equal(agentsAgy.action, 'synced');
    assert.equal(agentsAgy.antigravityMode, 'agents');
    assert.match(installer.formatSyncReport(agentsReport), /mode=agents/);
    assert.equal(fs.existsSync(path.join(pluginDest, 'agents.disabled')), false);
    assert.equal(fs.existsSync(path.join(pluginDest, 'agents', 'redline.md')), true);
    assert.equal(fs.existsSync(path.join(pluginDest, 'agents', 'redline-auditor.md')), true);
    assert.equal(
      fs.existsSync(path.join(pluginDest, 'agents', '.agents-manifest-state.json')),
      false
    );
    const rootManifestAgents = JSON.parse(fs.readFileSync(path.join(pluginDest, 'plugin.json'), 'utf8'));
    const cursorManifestAgents = JSON.parse(
      fs.readFileSync(path.join(pluginDest, '.cursor-plugin', 'plugin.json'), 'utf8')
    );
    assert.equal(rootManifestAgents.agents, './agents');
    assert.equal(cursorManifestAgents.agents, './agents');

    const geminiAfterAgents = fs.readFileSync(geminiMdPath, 'utf8');
    assert.equal(geminiAfterAgents.includes(agyMode.AGY_RULE_START), false);
    assert.equal(geminiAfterAgents.includes(agyMode.AGY_RULE_END), false);
    assert.equal(geminiAfterAgents, existingRule);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('applyAntigravityPluginMode and syncAntigravityGlobalRule fail closed on symlinks', () => {
  const tmp = makeTempDir('rl-agy-symlink-');
  try {
    const decoyDir = path.join(tmp, 'decoy-dir');
    const decoyFile = path.join(tmp, 'decoy.md');
    fs.mkdirSync(decoyDir, { recursive: true });
    fs.writeFileSync(decoyFile, 'decoy\n', 'utf8');

    // 1. Symlink at pluginDir
    const symPluginDir = path.join(tmp, 'sym-plugin');
    fs.symlinkSync(decoyDir, symPluginDir);
    assert.throws(() => agyMode.applyAntigravityPluginMode(symPluginDir, 'skills'), /symlink/i);

    // 2. Symlink at agents/
    const pluginWithSymAgents = path.join(tmp, 'plugin-sym-agents');
    fs.mkdirSync(pluginWithSymAgents, { recursive: true });
    fs.symlinkSync(decoyDir, path.join(pluginWithSymAgents, 'agents'));
    assert.throws(
      () => agyMode.applyAntigravityPluginMode(pluginWithSymAgents, 'skills'),
      /symlink/i
    );

    // 3. Symlink at agents.disabled/
    const pluginWithSymDisabled = path.join(tmp, 'plugin-sym-disabled');
    fs.mkdirSync(pluginWithSymDisabled, { recursive: true });
    fs.symlinkSync(decoyDir, path.join(pluginWithSymDisabled, 'agents.disabled'));
    assert.throws(
      () => agyMode.applyAntigravityPluginMode(pluginWithSymDisabled, 'agents'),
      /symlink/i
    );

    // 4. Symlink at .gemini directory
    const homeSymGeminiDir = path.join(tmp, 'home-sym-gemini-dir');
    fs.mkdirSync(homeSymGeminiDir, { recursive: true });
    fs.symlinkSync(decoyDir, path.join(homeSymGeminiDir, '.gemini'));
    assert.throws(() => agyMode.syncAntigravityGlobalRule(homeSymGeminiDir, 'skills'), /symlink/i);

    // 5. Symlink at GEMINI.md (both skills and agents modes)
    const homeSymGeminiMd = path.join(tmp, 'home-sym-gemini-md');
    fs.mkdirSync(path.join(homeSymGeminiMd, '.gemini'), { recursive: true });
    fs.symlinkSync(decoyFile, path.join(homeSymGeminiMd, '.gemini', 'GEMINI.md'));
    assert.throws(
      () => agyMode.syncAntigravityGlobalRule(homeSymGeminiMd, 'skills'),
      (err) => err && err.code === 'SYMLINK_REJECTED' && /symlink/i.test(err.message)
    );
    assert.throws(
      () => agyMode.syncAntigravityGlobalRule(homeSymGeminiMd, 'agents'),
      (err) => err && err.code === 'SYMLINK_REJECTED' && /symlink/i.test(err.message)
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('applyAntigravityPluginMode rejects nested destination symlink escapes without writing outside pluginDir', () => {
  const tmp = makeTempDir('rl-agy-nested-sym-');
  try {
    // 1. skills mode: agents.disabled/sub -> outsideDir
    const outsideSkills = path.join(tmp, 'outside-skills');
    fs.mkdirSync(outsideSkills, { recursive: true });
    const pluginSkills = path.join(tmp, 'plugin-skills');
    fs.mkdirSync(path.join(pluginSkills, 'agents', 'sub'), { recursive: true });
    fs.writeFileSync(path.join(pluginSkills, 'agents', 'sub', 'payload.md'), 'escape attempt\n', 'utf8');
    fs.mkdirSync(path.join(pluginSkills, 'agents.disabled'), { recursive: true });
    fs.symlinkSync(outsideSkills, path.join(pluginSkills, 'agents.disabled', 'sub'));

    assert.throws(
      () => agyMode.applyAntigravityPluginMode(pluginSkills, 'skills'),
      (err) => err && err.code === 'SYMLINK_REJECTED'
    );
    assert.deepEqual(fs.readdirSync(outsideSkills), []);
    assert.equal(fs.existsSync(path.join(pluginSkills, 'agents', 'sub', 'payload.md')), true);

    // 2. agents mode: agents/sub -> outsideDir
    const outsideAgents = path.join(tmp, 'outside-agents');
    fs.mkdirSync(outsideAgents, { recursive: true });
    const pluginAgents = path.join(tmp, 'plugin-agents');
    fs.mkdirSync(path.join(pluginAgents, 'agents.disabled', 'sub'), { recursive: true });
    fs.writeFileSync(
      path.join(pluginAgents, 'agents.disabled', 'sub', 'payload.md'),
      'escape attempt\n',
      'utf8'
    );
    fs.mkdirSync(path.join(pluginAgents, 'agents'), { recursive: true });
    fs.symlinkSync(outsideAgents, path.join(pluginAgents, 'agents', 'sub'));

    assert.throws(
      () => agyMode.applyAntigravityPluginMode(pluginAgents, 'agents'),
      (err) => err && err.code === 'SYMLINK_REJECTED'
    );
    assert.deepEqual(fs.readdirSync(outsideAgents), []);
    assert.equal(fs.existsSync(path.join(pluginAgents, 'agents.disabled', 'sub', 'payload.md')), true);

    // 3. Nested symlink inside source agents/ in skills mode
    const outsideSrc = path.join(tmp, 'outside-src');
    fs.mkdirSync(outsideSrc, { recursive: true });
    const pluginSrcSym = path.join(tmp, 'plugin-src-sym');
    fs.mkdirSync(path.join(pluginSrcSym, 'agents'), { recursive: true });
    fs.symlinkSync(outsideSrc, path.join(pluginSrcSym, 'agents', 'sub'));
    assert.throws(
      () => agyMode.applyAntigravityPluginMode(pluginSrcSym, 'skills'),
      (err) => err && err.code === 'SYMLINK_REJECTED'
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('applyAntigravityPluginMode rejects non-directory destination and source paths', () => {
  const tmp = makeTempDir('rl-agy-notdir-');
  try {
    // 1. skills mode: agents.disabled is a regular file
    const pluginFileDest = path.join(tmp, 'plugin-file-disabled');
    fs.mkdirSync(path.join(pluginFileDest, 'agents'), { recursive: true });
    fs.writeFileSync(path.join(pluginFileDest, 'agents', 'redline.md'), '# agent\n', 'utf8');
    fs.writeFileSync(path.join(pluginFileDest, 'agents.disabled'), 'not a directory\n', 'utf8');

    assert.throws(
      () => agyMode.applyAntigravityPluginMode(pluginFileDest, 'skills'),
      (err) => err && err.code === 'NOT_A_DIRECTORY'
    );

    // 2. agents mode: agents is a regular file
    const pluginFileAgents = path.join(tmp, 'plugin-file-agents');
    fs.mkdirSync(path.join(pluginFileAgents, 'agents.disabled'), { recursive: true });
    fs.writeFileSync(path.join(pluginFileAgents, 'agents.disabled', 'redline.md'), '# agent\n', 'utf8');
    fs.writeFileSync(path.join(pluginFileAgents, 'agents'), 'not a directory\n', 'utf8');

    assert.throws(
      () => agyMode.applyAntigravityPluginMode(pluginFileAgents, 'agents'),
      (err) => err && err.code === 'NOT_A_DIRECTORY'
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('syncAntigravityGlobalRule enforces bounded O_NOFOLLOW reads on GEMINI.md', () => {
  const tmp = makeTempDir('rl-agy-bounded-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const geminiDir = path.join(fakeHome, '.gemini');
    const geminiMd = path.join(geminiDir, 'GEMINI.md');
    fs.mkdirSync(geminiDir, { recursive: true });

    // Write a GEMINI.md larger than DEFAULT_MAX_BYTES (1 MiB)
    const oversized = Buffer.alloc(DEFAULT_MAX_BYTES + 64, 'A');
    fs.writeFileSync(geminiMd, oversized);

    assert.throws(
      () => agyMode.syncAntigravityGlobalRule(fakeHome, 'skills'),
      (err) => err && err.code === 'FILE_TOO_LARGE'
    );
    assert.throws(
      () => agyMode.syncAntigravityGlobalRule(fakeHome, 'agents'),
      (err) => err && err.code === 'FILE_TOO_LARGE'
    );

    // Verify original oversized file was never mutated or partially overwritten
    assert.equal(fs.statSync(geminiMd).size, DEFAULT_MAX_BYTES + 64);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('applyAntigravityPluginMode removes dangling "agents" from plugin.json and .cursor-plugin/plugin.json in skills mode, restores on round-trip, never leaks state sidecar, and leaves peer manifests untouched', () => {
  const tmp = makeTempDir('rl-agy-manifest-sync-');
  try {
    const pluginDir = path.join(tmp, 'redline-plugin');
    fs.mkdirSync(path.join(pluginDir, 'agents'), { recursive: true });
    fs.mkdirSync(path.join(pluginDir, '.cursor-plugin'), { recursive: true });
    fs.mkdirSync(path.join(pluginDir, '.claude-plugin'), { recursive: true });
    fs.mkdirSync(path.join(pluginDir, '.codex-plugin'), { recursive: true });
    fs.mkdirSync(path.join(pluginDir, '.github', 'plugin'), { recursive: true });

    fs.writeFileSync(path.join(pluginDir, 'agents', 'redline.md'), '# RedLine agent\n', 'utf8');

    const rootManifestOrig = { name: 'redline', version: '0.1.5', skills: './skills', agents: './agents' };
    const cursorManifestOrig = {
      name: 'redline',
      version: '0.1.5',
      skills: './skills',
      agents: './agents',
      hooks: './hooks/cursor-hooks.json',
    };
    const claudeManifestRaw = JSON.stringify({ name: 'redline', agents: './agents' }, null, 2) + '\n';
    const codexManifestRaw = JSON.stringify({ name: 'redline', agents: './agents' }, null, 2) + '\n';
    const githubManifestRaw = JSON.stringify({ name: 'redline', agents: './agents' }, null, 2) + '\n';
    const geminiExtRaw = JSON.stringify({ name: 'redline', contextFileName: 'AGENTS.md' }, null, 2) + '\n';

    fs.writeFileSync(path.join(pluginDir, 'plugin.json'), JSON.stringify(rootManifestOrig, null, 2) + '\n', 'utf8');
    fs.writeFileSync(
      path.join(pluginDir, '.cursor-plugin', 'plugin.json'),
      JSON.stringify(cursorManifestOrig, null, 2) + '\n',
      'utf8'
    );
    fs.writeFileSync(path.join(pluginDir, '.claude-plugin', 'plugin.json'), claudeManifestRaw, 'utf8');
    fs.writeFileSync(path.join(pluginDir, '.codex-plugin', 'plugin.json'), codexManifestRaw, 'utf8');
    fs.writeFileSync(path.join(pluginDir, '.github', 'plugin', 'plugin.json'), githubManifestRaw, 'utf8');
    fs.writeFileSync(path.join(pluginDir, 'gemini-extension.json'), geminiExtRaw, 'utf8');

    // 1. Switch to skills mode
    const toSkills = agyMode.applyAntigravityPluginMode(pluginDir, 'skills');
    assert.equal(toSkills.mode, 'skills');
    assert.equal(toSkills.changed, true);
    assert.equal(toSkills.activeDir, path.join(pluginDir, 'agents.disabled'));
    assert.deepEqual(toSkills.manifestsUpdated, ['plugin.json', '.cursor-plugin/plugin.json']);
    assert.equal(fs.existsSync(path.join(pluginDir, 'agents')), false);
    assert.equal(fs.existsSync(path.join(pluginDir, 'agents.disabled', 'redline.md')), true);

    const rootAfterSkills = JSON.parse(fs.readFileSync(path.join(pluginDir, 'plugin.json'), 'utf8'));
    const cursorAfterSkills = JSON.parse(
      fs.readFileSync(path.join(pluginDir, '.cursor-plugin', 'plugin.json'), 'utf8')
    );
    assert.equal('agents' in rootAfterSkills, false);
    assert.equal('agents' in cursorAfterSkills, false);
    assert.equal(rootAfterSkills.skills, './skills');
    assert.equal(cursorAfterSkills.hooks, './hooks/cursor-hooks.json');

    const sidecar = JSON.parse(
      fs.readFileSync(path.join(pluginDir, 'agents.disabled', '.agents-manifest-state.json'), 'utf8')
    );
    assert.deepEqual(sidecar, {
      'plugin.json': './agents',
      '.cursor-plugin/plugin.json': './agents',
    });

    // Peer manifests must be byte-for-byte untouched
    assert.equal(fs.readFileSync(path.join(pluginDir, '.claude-plugin', 'plugin.json'), 'utf8'), claudeManifestRaw);
    assert.equal(fs.readFileSync(path.join(pluginDir, '.codex-plugin', 'plugin.json'), 'utf8'), codexManifestRaw);
    assert.equal(
      fs.readFileSync(path.join(pluginDir, '.github', 'plugin', 'plugin.json'), 'utf8'),
      githubManifestRaw
    );
    assert.equal(fs.readFileSync(path.join(pluginDir, 'gemini-extension.json'), 'utf8'), geminiExtRaw);

    // 2. Idempotent re-run in skills mode should report changed: false
    const repeatSkills = agyMode.applyAntigravityPluginMode(pluginDir, 'skills');
    assert.equal(repeatSkills.changed, false);
    assert.deepEqual(repeatSkills.manifestsUpdated, []);

    // 3. Re-running skills mode heals stale installs where agents/ was already moved but manifest still had "agents"
    fs.writeFileSync(path.join(pluginDir, 'plugin.json'), JSON.stringify(rootManifestOrig, null, 2) + '\n', 'utf8');
    const healSkills = agyMode.applyAntigravityPluginMode(pluginDir, 'skills');
    assert.equal(healSkills.changed, true);
    assert.deepEqual(healSkills.manifestsUpdated, ['plugin.json']);
    assert.equal('agents' in JSON.parse(fs.readFileSync(path.join(pluginDir, 'plugin.json'), 'utf8')), false);

    // 4. Round-trip back to agents mode: restores both manifests cleanly and never leaks state sidecar into agents/
    const toAgents = agyMode.applyAntigravityPluginMode(pluginDir, 'agents');
    assert.equal(toAgents.mode, 'agents');
    assert.equal(toAgents.changed, true);
    assert.equal(toAgents.activeDir, path.join(pluginDir, 'agents'));
    assert.deepEqual(toAgents.manifestsUpdated, ['plugin.json', '.cursor-plugin/plugin.json']);
    assert.equal(fs.existsSync(path.join(pluginDir, 'agents.disabled')), false);
    assert.equal(fs.existsSync(path.join(pluginDir, 'agents', 'redline.md')), true);
    assert.equal(fs.existsSync(path.join(pluginDir, 'agents', '.agents-manifest-state.json')), false);

    assert.equal(JSON.parse(fs.readFileSync(path.join(pluginDir, 'plugin.json'), 'utf8')).agents, './agents');
    assert.equal(
      JSON.parse(fs.readFileSync(path.join(pluginDir, '.cursor-plugin', 'plugin.json'), 'utf8')).agents,
      './agents'
    );

    // Peer manifests STILL byte-for-byte untouched
    assert.equal(fs.readFileSync(path.join(pluginDir, '.claude-plugin', 'plugin.json'), 'utf8'), claudeManifestRaw);
    assert.equal(fs.readFileSync(path.join(pluginDir, '.codex-plugin', 'plugin.json'), 'utf8'), codexManifestRaw);
    assert.equal(
      fs.readFileSync(path.join(pluginDir, '.github', 'plugin', 'plugin.json'), 'utf8'),
      githubManifestRaw
    );
    assert.equal(fs.readFileSync(path.join(pluginDir, 'gemini-extension.json'), 'utf8'), geminiExtRaw);

    // 5. Legacy skills-mode upgrade (no sidecar file): restores "./agents" on plugin.json & .cursor-plugin/plugin.json only
    const legacyDir = path.join(tmp, 'legacy-plugin');
    fs.mkdirSync(path.join(legacyDir, 'agents.disabled'), { recursive: true });
    fs.mkdirSync(path.join(legacyDir, '.cursor-plugin'), { recursive: true });
    fs.mkdirSync(path.join(legacyDir, '.claude-plugin'), { recursive: true });
    fs.writeFileSync(path.join(legacyDir, 'agents.disabled', 'redline.md'), '# legacy\n', 'utf8');
    fs.writeFileSync(path.join(legacyDir, 'plugin.json'), JSON.stringify({ name: 'redline' }, null, 2) + '\n', 'utf8');
    fs.writeFileSync(
      path.join(legacyDir, '.cursor-plugin', 'plugin.json'),
      JSON.stringify({ name: 'redline' }, null, 2) + '\n',
      'utf8'
    );
    const legacyClaudeRaw = JSON.stringify({ name: 'redline' }, null, 2) + '\n';
    fs.writeFileSync(path.join(legacyDir, '.claude-plugin', 'plugin.json'), legacyClaudeRaw, 'utf8');

    const legacyRestore = agyMode.applyAntigravityPluginMode(legacyDir, 'agents');
    assert.equal(legacyRestore.changed, true);
    assert.deepEqual(legacyRestore.manifestsUpdated, ['plugin.json', '.cursor-plugin/plugin.json']);
    assert.equal(JSON.parse(fs.readFileSync(path.join(legacyDir, 'plugin.json'), 'utf8')).agents, './agents');
    assert.equal(
      JSON.parse(fs.readFileSync(path.join(legacyDir, '.cursor-plugin', 'plugin.json'), 'utf8')).agents,
      './agents'
    );
    assert.equal(fs.readFileSync(path.join(legacyDir, '.claude-plugin', 'plugin.json'), 'utf8'), legacyClaudeRaw);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
