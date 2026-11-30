'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const installer = require('../scripts/install-all');
const agyMode = require('../scripts/antigravity-mode');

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
    assert.throws(() => agyMode.syncAntigravityGlobalRule(homeSymGeminiMd, 'skills'), /symlink/i);
    assert.throws(() => agyMode.syncAntigravityGlobalRule(homeSymGeminiMd, 'agents'), /symlink/i);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
