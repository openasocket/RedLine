'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const installer = require('../scripts/install-all');
const tooling = require('../hooks/tooling');

const REPO_ROOT = path.resolve(__dirname, '..');

function readRepoFile(relPath) {
  return fs.readFileSync(path.join(REPO_ROOT, relPath), 'utf8');
}

function stripFrontmatter(markdown) {
  const match = markdown.match(/^---\r?\n[\s\S]*?\r?\n---\r?\n+/);
  return match ? markdown.slice(match[0].length) : markdown;
}

function makeTempDir(prefix = 'redline-tooling-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function createFakeExecutable(binDir, name) {
  fs.mkdirSync(binDir, { recursive: true });
  const isWin = process.platform === 'win32';
  const filePath = path.join(binDir, isWin ? `${name}.cmd` : name);
  fs.writeFileSync(filePath, isWin ? '@echo off\r\necho ok\r\n' : '#!/bin/sh\necho ok\n', {
    encoding: 'utf8',
    mode: 0o755,
  });
  if (!isWin) {
    fs.chmodSync(filePath, 0o755);
  }
  return filePath;
}

function makeBaseIsoEnv(tmpRoot, overrides = {}) {
  const fakeHome = path.join(tmpRoot, 'home');
  const xdgConfig = path.join(fakeHome, '.config');
  const crewDir = path.join(xdgConfig, 'crew');
  const stateDir = path.join(tmpRoot, 'state');
  fs.mkdirSync(fakeHome, { recursive: true });
  return {
    fakeHome,
    xdgConfig,
    crewDir,
    stateDir,
    env: {
      ...process.env,
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: xdgConfig,
      CREW_CONFIG_DIR: crewDir,
      CLAUDE_CONFIG_DIR: path.join(fakeHome, '.claude'),
      CODEX_HOME: path.join(fakeHome, '.codex'),
      REDLINE_STATE_DIR: stateDir,
      CREW_SLOPTIMIZE_MODE: '',
      CREW_GRAPH_NAVIGATION_MODE: '',
      CREW_SLOPTIMIZE_PROMPT: '',
      CREW_GRAPH_NAVIGATION_PROMPT: '',
      CREW_SLOPTIMIZE_ENABLED: '',
      CREW_GRAPH_NAVIGATION_ENABLED: '',
      ST_DISABLED: '',
      SLOP_SERVER_URL: '',
      PATH: '',
      ...overrides,
    },
  };
}

// ============================================================================
// 1. Standalone Instruction Contracts (SlopTimize + Graph Nav Lazy-Load)
// ============================================================================

test('standalone RedLine instructions enforce validate-environment-first lazy-load contract for both SlopTimize and Graph Nav', () => {
  const agents = readRepoFile('AGENTS.md');
  const skill = readRepoFile('skills/redline/SKILL.md');
  const skillBody = stripFrontmatter(skill);

  assert.equal(skillBody, agents, 'skills/redline/SKILL.md body must match AGENTS.md byte-for-byte');

  for (const [label, content] of [
    ['AGENTS.md', agents],
    ['skills/redline/SKILL.md', skillBody],
  ]) {
    const graphLines = content
      .split('\n')
      .filter((line) => /graph-navigation\.md|CREW_GRAPH_NAVIGATION_PROMPT|Graph Nav/i.test(line));

    assert.ok(graphLines.length >= 1, `${label} must include a standalone graph-navigation lazy-load pointer`);
    assert.ok(
      graphLines.length <= 4,
      `${label} standalone graph-navigation pointer must be compact (<= 4 lines), found ${graphLines.length}`
    );

    const graphPointer = graphLines.join('\n');
    assert.ok(
      Buffer.byteLength(graphPointer, 'utf8') <= 400,
      `${label} graph-navigation pointer must stay lean (<= 400 bytes), found ${Buffer.byteLength(graphPointer, 'utf8')}`
    );

    assert.match(graphPointer, /command -v crew-graph/, `${label} must validate crew-graph binary first`);
    assert.equal(
      /command -v crew-graph[^\n]*test -f \.crew\/graph\.json/.test(graphPointer),
      false,
      `${label} must NOT gate crew-graph behind test -f .crew/graph.json skip-before-build`
    );
    assert.match(graphPointer, /CREW_GRAPH_NAVIGATION_MODE=disabled/, `${label} must honor CREW_GRAPH_NAVIGATION_MODE=disabled`);
    assert.match(graphPointer, /\.crew\/graph\.json/, `${label} must reference .crew/graph.json bootstrap target`);
    assert.match(graphPointer, /crew-flashmob graph build/, `${label} must bootstrap via crew-flashmob graph build when crew-flashmob owns graph-owner.json`);
    assert.match(graphPointer, /graph-owner\.json/, `${label} must check graph-owner.json ownership`);
    assert.match(graphPointer, /crew-graph build --json --owner redline --respect-owner/, `${label} must bootstrap solo via crew-graph build --json --owner redline --respect-owner`);
    assert.match(graphPointer, /graph-navigation\.md/, `${label} must reference graph-navigation.md`);
    assert.match(graphPointer, /\$CREW_GRAPH_NAVIGATION_PROMPT/, `${label} must support $CREW_GRAPH_NAVIGATION_PROMPT`);
    assert.match(graphPointer, /non-code/i, `${label} must skip graph tools for non-code audits`);
    assert.match(graphPointer, /GRAPH-ABSENT:\s*reason=/, `${label} must emit GRAPH-ABSENT: reason=<...> on code-repo skip/fail instead of silent fallback`);

    const slopLines = content
      .split('\n')
      .filter((line) => /sloptimize\.md|CREW_SLOPTIMIZE_PROMPT|SlopTimize/i.test(line));

    assert.ok(slopLines.length >= 1, `${label} must include a compact SlopTimize lazy-load pointer`);
    assert.ok(slopLines.length <= 4, `${label} SlopTimize pointer must be compact (<= 4 lines)`);
    const slopPointer = slopLines.join('\n');
    assert.ok(
      Buffer.byteLength(slopPointer, 'utf8') <= 350,
      `${label} SlopTimize pointer must stay lean (<= 350 bytes), found ${Buffer.byteLength(slopPointer, 'utf8')}`
    );
    assert.match(slopPointer, /auto.*enabled.*disabled/i, `${label} must document tri-state policy`);
    assert.match(slopPointer, /ST_DISABLED/, `${label} must honor ST_DISABLED opt-out`);
    assert.match(slopPointer, /CREW_SLOPTIMIZE_MODE/, `${label} must honor CREW_SLOPTIMIZE_MODE`);
    assert.match(slopPointer, /command -v st/, `${label} must validate st availability before use`);
    assert.match(slopPointer, /\$CREW_SLOPTIMIZE_PROMPT/, `${label} must support $CREW_SLOPTIMIZE_PROMPT lazy-load`);
    assert.match(slopPointer, /sloptimize\.md/, `${label} must reference sloptimize.md`);
    assert.match(slopPointer, /ordinary commands/i, `${label} must specify ordinary commands when disabled/absent`);
  }
});

// ============================================================================
// 2. CLI Flag Parsing & Invalid-Value Rejection
// ============================================================================

test('scripts/install-all.js parses --sloptimize / --no-sloptimize / --graph-nav / --no-graph-nav flags and rejects invalid values fail-closed', () => {
  const defaults = installer.parseCliArgs(['--dry-run', '--no-pull']);
  assert.equal(defaults.sloptimizeMode, undefined);
  assert.equal(defaults.graphNavigationMode, undefined);

  const enabled = installer.parseCliArgs(['--sloptimize', '--graph-nav']);
  assert.equal(enabled.sloptimizeMode, 'enabled');
  assert.equal(enabled.graphNavigationMode, 'enabled');

  const disabled = installer.parseCliArgs(['--no-sloptimize', '--no-graph-nav']);
  assert.equal(disabled.sloptimizeMode, 'disabled');
  assert.equal(disabled.graphNavigationMode, 'disabled');

  const explicit = installer.parseCliArgs(['--sloptimize=auto', '--graph-nav=disabled']);
  assert.equal(explicit.sloptimizeMode, 'auto');
  assert.equal(explicit.graphNavigationMode, 'disabled');

  const explicitEnabled = installer.parseCliArgs(['--sloptimize=enabled', '--graph-nav=enabled']);
  assert.equal(explicitEnabled.sloptimizeMode, 'enabled');
  assert.equal(explicitEnabled.graphNavigationMode, 'enabled');

  // Invalid values must fail closed
  for (const badArgs of [
    ['--sloptimize=invalid'],
    ['--sloptimize='],
    ['--graph-nav=bogus'],
    ['--graph-nav='],
    ['--unknown-tooling-flag'],
  ]) {
    assert.throws(() => installer.parseCliArgs(badArgs), /Invalid --(?:sloptimize|graph-nav)|Unknown installer option/);
  }

  // CLI subprocess exits non-zero on invalid flag values and writes zero files
  const tmp = makeTempDir('rl-cli-invalid-');
  try {
    const { env, xdgConfig } = makeBaseIsoEnv(tmp);
    const proc = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'scripts', 'install-all.js'), '--sloptimize=notamode', '--no-pull'],
      { encoding: 'utf8', env, shell: false, timeout: 10000 }
    );
    assert.notEqual(proc.status, 0, 'Invalid --sloptimize value must exit non-zero');
    assert.match(proc.stderr, /Invalid --sloptimize/);
    assert.equal(fs.existsSync(path.join(xdgConfig, 'redline', 'config.json')), false);

    const procGraph = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'scripts', 'install-all.js'), '--graph-nav=nope', '--no-pull'],
      { encoding: 'utf8', env, shell: false, timeout: 10000 }
    );
    assert.notEqual(procGraph.status, 0, 'Invalid --graph-nav value must exit non-zero');
    assert.match(procGraph.stderr, /Invalid --graph-nav/);

    const helpProc = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'scripts', 'install-all.js'), '--help'],
      { encoding: 'utf8', env, shell: false, timeout: 10000 }
    );
    assert.equal(helpProc.status, 0);
    assert.match(helpProc.stdout, /--sloptimize\[=auto\|enabled\|disabled\]/);
    assert.match(helpProc.stdout, /--no-sloptimize/);
    assert.match(helpProc.stdout, /--graph-nav\[=auto\|enabled\|disabled\]/);
    assert.match(helpProc.stdout, /--no-graph-nav/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// 3. Crew Env Inheritance, Registry Fallback, CLI Override & Persistence
// ============================================================================

test('scripts/install-all.js inherits CREW_SLOPTIMIZE_MODE / CREW_GRAPH_NAVIGATION_MODE from Crew, respects CLI overrides, and persists cleanly (zero writes on --dry-run)', () => {
  const tmp = makeTempDir('rl-env-inherit-');
  try {
    const promptsDir = path.join(tmp, 'crew-prompts');
    fs.mkdirSync(promptsDir, { recursive: true });
    const slopPrompt = path.join(promptsDir, 'sloptimize.md');
    const graphPrompt = path.join(promptsDir, 'graph-navigation.md');
    fs.writeFileSync(slopPrompt, '# SlopTimize Guide\nUse st when active.\n', 'utf8');
    fs.writeFileSync(graphPrompt, '# Graph Navigation Guide\nValidate repo graph first.\n', 'utf8');

    const { fakeHome, xdgConfig, crewDir, env: baseEnv } = makeBaseIsoEnv(tmp);
    const configPath = path.join(xdgConfig, 'redline', 'config.json');

    // Pre-seed existing RedLine user config to confirm non-tooling keys are preserved
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify({ persona: 'julia', defaultLevel: 'paranoid' }, null, 2) + '\n', 'utf8');

    // (a) Crew env inheritance via subprocess --dry-run must NOT mutate config.json
    const crewEnv = {
      ...baseEnv,
      CREW_SLOPTIMIZE_MODE: 'disabled',
      CREW_GRAPH_NAVIGATION_MODE: 'enabled',
      CREW_SLOPTIMIZE_PROMPT: slopPrompt,
      CREW_GRAPH_NAVIGATION_PROMPT: graphPrompt,
      ST_DISABLED: '1',
    };
    const dryProc = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'scripts', 'install-all.js'), '--dry-run', '--json', '--no-pull'],
      { encoding: 'utf8', env: crewEnv, shell: false, timeout: 10000 }
    );
    assert.equal(dryProc.status, 0, `dry-run failed: ${dryProc.stderr}`);
    const dryReport = JSON.parse(dryProc.stdout);
    assert.equal(dryReport.toolingIntegration.sloptimize, 'disabled');
    assert.equal(dryReport.toolingIntegration.graphNavigation, 'enabled');
    assert.equal(dryReport.toolingIntegration.sloptimizeSource, 'env');
    assert.equal(dryReport.toolingIntegration.graphNavigationSource, 'env');
    assert.equal(dryReport.toolingIntegration.sloptimizePromptPath, slopPrompt);
    assert.equal(dryReport.toolingIntegration.graphNavigationPromptPath, graphPrompt);
    assert.equal(dryReport.toolingIntegration.stDisabled, true);
    assert.equal(dryReport.toolingIntegration.action, 'would-persist');

    const unchangedCfg = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    assert.equal(unchangedCfg.toolingIntegration, undefined, '--dry-run must not persist toolingIntegration');

    // (b) Live install inherits Crew env and persists toolingIntegration while preserving persona/level
    const liveProc = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'scripts', 'install-all.js'), '--json', '--no-pull'],
      { encoding: 'utf8', env: crewEnv, shell: false, timeout: 10000 }
    );
    assert.equal(liveProc.status, 0, `live install failed: ${liveProc.stderr}`);
    const liveReport = JSON.parse(liveProc.stdout);
    assert.equal(liveReport.toolingIntegration.action, 'persisted');
    assert.equal(liveReport.toolingIntegration.sloptimize, 'disabled');
    assert.equal(liveReport.toolingIntegration.graphNavigation, 'enabled');

    const persistedCfg = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    assert.equal(persistedCfg.persona, 'julia');
    assert.equal(persistedCfg.defaultLevel, 'paranoid');
    assert.equal(persistedCfg.toolingIntegration.sloptimize, 'disabled');
    assert.equal(persistedCfg.toolingIntegration.graphNavigation, 'enabled');
    assert.equal(persistedCfg.toolingIntegration.sloptimizePromptPath, slopPrompt);
    assert.equal(persistedCfg.toolingIntegration.graphNavigationPromptPath, graphPrompt);

    // (c) Explicit CLI flags override Crew env vars
    const overrideProc = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'scripts', 'install-all.js'), '--sloptimize=enabled', '--no-graph-nav', '--json', '--no-pull'],
      { encoding: 'utf8', env: crewEnv, shell: false, timeout: 10000 }
    );
    assert.equal(overrideProc.status, 0, `override install failed: ${overrideProc.stderr}`);
    const overrideReport = JSON.parse(overrideProc.stdout);
    assert.equal(overrideReport.toolingIntegration.sloptimize, 'enabled');
    assert.equal(overrideReport.toolingIntegration.sloptimizeSource, 'cli');
    assert.equal(overrideReport.toolingIntegration.graphNavigation, 'disabled');
    assert.equal(overrideReport.toolingIntegration.graphNavigationSource, 'cli');

    // (d) Fallback to $CREW_CONFIG_DIR/registry.json when CLI flags and env vars are unset
    fs.mkdirSync(crewDir, { recursive: true });
    fs.writeFileSync(
      path.join(crewDir, 'registry.json'),
      JSON.stringify({
        executiveModel: {
          sloptimizePromptPath: slopPrompt,
          graphNavigationPromptPath: graphPrompt,
          toolingIntegration: {
            sloptimize: 'disabled',
            graphNavigation: 'auto',
            sloptimizePromptPath: slopPrompt,
            graphNavigationPromptPath: graphPrompt,
          },
        },
      }, null, 2),
      'utf8'
    );
    const regReport = installer.syncAllHarnesses({
      homeDir: fakeHome,
      env: baseEnv,
      dryRun: true,
      noPull: true,
    });
    assert.equal(regReport.toolingIntegration.sloptimize, 'disabled');
    assert.equal(regReport.toolingIntegration.sloptimizeSource, 'crew-registry');
    assert.equal(regReport.toolingIntegration.graphNavigation, 'auto');
    assert.equal(regReport.toolingIntegration.graphNavigationSource, 'crew-registry');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// 4. Environment-Validated Lazy-Load & Clean Opt-Out (SlopTimize + Graph Nav)
// ============================================================================

test('environment-validated lazy-load activates SlopTimize and Graph Nav only when verified and enforces clean opt-out on disabled / ST_DISABLED=1 / missing binaries', () => {
  const tmp = makeTempDir('rl-runtime-tooling-');
  try {
    const ws = path.join(tmp, 'workspace');
    const fakeBin = path.join(tmp, 'fake-bin');
    const promptsDir = path.join(tmp, 'prompts');
    fs.mkdirSync(ws, { recursive: true });
    fs.mkdirSync(promptsDir, { recursive: true });

    const slopPrompt = path.join(promptsDir, 'sloptimize.md');
    const graphPrompt = path.join(promptsDir, 'graph-navigation.md');
    fs.writeFileSync(slopPrompt, '# SlopTimize On-Demand Guide\nPrefix shell commands with st.\n', 'utf8');
    fs.writeFileSync(graphPrompt, '# Graph Nav On-Demand Guide\nUse st graph query SYMBOL.\n', 'utf8');

    const { env: baseEnv } = makeBaseIsoEnv(tmp, {
      CREW_SLOPTIMIZE_PROMPT: slopPrompt,
      CREW_GRAPH_NAVIGATION_PROMPT: graphPrompt,
      CREW_ACTIVE_PERSONA: 'redline',
    });

    // (a) Default auto with NO st / rustygraphify on PATH and NO repo graph -> both inactive, zero st prefixing, lazy-load refused
    const absentEval = tooling.evaluateToolingRuntime({ cwd: ws, env: baseEnv });
    assert.equal(absentEval.sloptimize.active, false);
    assert.equal(absentEval.sloptimize.binaryAvailable, false);
    assert.equal(absentEval.sloptimize.promptPath, null);
    assert.equal(tooling.formatShellCommand('npm test', absentEval), 'npm test');
    assert.equal(tooling.loadLazyToolingGuide('sloptimize', absentEval).loaded, false);
    assert.equal(absentEval.graphNavigation.active, false);
    assert.equal(absentEval.graphNavigation.promptPath, null);
    assert.equal(tooling.loadLazyToolingGuide('graph-navigation', absentEval).loaded, false);
    assert.equal(tooling.buildToolingContextLine(absentEval), '');

    // Even when sloptimize=enabled, missing `st` binary stays fail-safe with zero `st` prefixing
    const enabledNoBin = tooling.evaluateToolingRuntime({
      cwd: ws,
      env: { ...baseEnv, CREW_SLOPTIMIZE_MODE: 'enabled' },
    });
    assert.equal(enabledNoBin.sloptimize.active, false);
    assert.equal(tooling.formatShellCommand('git status', enabledNoBin), 'git status');

    // (b) Install fake `st` on PATH (still no repo graph) -> SlopTimize active & lazy-loads; Graph Nav stays inactive
    createFakeExecutable(fakeBin, 'st');
    const withStEnv = { ...baseEnv, PATH: fakeBin };
    const stOnlyEval = tooling.evaluateToolingRuntime({ cwd: ws, env: withStEnv });
    assert.equal(stOnlyEval.sloptimize.active, true);
    assert.equal(stOnlyEval.sloptimize.usePrefix, true);
    assert.equal(stOnlyEval.sloptimize.promptPath, slopPrompt);
    assert.equal(tooling.formatShellCommand('npm test', stOnlyEval), 'st npm test');
    assert.equal(tooling.formatShellCommand('st git status', stOnlyEval), 'st git status');

    const slopLoaded = tooling.loadLazyToolingGuide('sloptimize', stOnlyEval);
    assert.equal(slopLoaded.loaded, true);
    assert.match(slopLoaded.content, /SlopTimize On-Demand Guide/);

    assert.equal(stOnlyEval.graphNavigation.active, false, 'Graph Nav must stay inactive when repo has no graph artifact');
    assert.equal(tooling.loadLazyToolingGuide('graph-navigation', stOnlyEval).loaded, false);

    // (c) Add canonical repo graph artifact (`.crew/graph.json`) + `crew-graph` -> Graph Nav active & lazy-loads in solo mode
    createFakeExecutable(fakeBin, 'crew-graph');
    fs.mkdirSync(path.join(ws, '.crew'), { recursive: true });
    fs.writeFileSync(
      path.join(ws, '.crew', 'graph.json'),
      JSON.stringify({
        schema: 'crew.code-graph.v1',
        owner: 'redline',
        nodes: [{ id: 'hooks/tooling.js', file: 'hooks/tooling.js', language: 'javascript' }],
        edges: [{ from: 'hooks/session-start.js', to: 'hooks/tooling.js', kind: 'import' }],
        summary: { nodeCount: 1, edgeCount: 1 },
      }) + '\n',
      'utf8'
    );

    const bothActiveEval = tooling.evaluateToolingRuntime({ cwd: ws, env: withStEnv });
    assert.equal(bothActiveEval.sloptimize.active, true);
    assert.equal(bothActiveEval.graphNavigation.active, true);
    assert.equal(bothActiveEval.graphNavigation.crewGraphAvailable, true);
    assert.equal(bothActiveEval.graphNavigation.hasLocalGraph, true);
    assert.equal(bothActiveEval.graphNavigation.localGraphPath, '.crew/graph.json');
    assert.equal(bothActiveEval.graphNavigation.localGraphSource, 'crew-graph');
    assert.equal(bothActiveEval.graphNavigation.ownership.owner, 'redline');
    assert.equal(bothActiveEval.graphNavigation.ownership.ownedByFlashmob, false);
    assert.equal(bothActiveEval.graphNavigation.ownership.canWrite, true);
    assert.deepEqual(tooling.getCrewGraphBuildArgs({ cwd: ws, env: withStEnv }), [
      'build',
      '--json',
      '--owner',
      'redline',
      '--respect-owner',
    ]);

    const graphLoaded = tooling.loadLazyToolingGuide('graph-navigation', bothActiveEval);
    assert.equal(graphLoaded.loaded, true);
    assert.match(graphLoaded.content, /Graph Nav On-Demand Guide/);

    // Symlinked prompt path must be rejected fail-closed
    const symPrompt = path.join(promptsDir, 'symlink-slop.md');
    fs.symlinkSync(slopPrompt, symPrompt);
    const symEval = tooling.evaluateToolingRuntime({
      cwd: ws,
      env: { ...withStEnv, CREW_SLOPTIMIZE_PROMPT: symPrompt },
    });
    assert.equal(symEval.sloptimize.promptPath, null);
    assert.equal(tooling.loadLazyToolingGuide('sloptimize', symEval).loaded, false);

    // (d) Clean opt-out via `CREW_SLOPTIMIZE_MODE=disabled` and `CREW_GRAPH_NAVIGATION_MODE=disabled`
    const disabledEval = tooling.evaluateToolingRuntime({
      cwd: ws,
      env: { ...withStEnv, CREW_SLOPTIMIZE_MODE: 'disabled', CREW_GRAPH_NAVIGATION_MODE: 'disabled' },
    });
    assert.equal(disabledEval.sloptimize.active, false);
    assert.equal(disabledEval.sloptimize.stDisabled, true);
    assert.equal(disabledEval.sloptimize.promptPath, null);
    assert.equal(tooling.formatShellCommand('npm test', disabledEval), 'npm test');
    assert.equal(tooling.loadLazyToolingGuide('sloptimize', disabledEval).loaded, false);
    assert.equal(disabledEval.graphNavigation.active, false);
    assert.equal(disabledEval.graphNavigation.promptPath, null);
    assert.equal(tooling.loadLazyToolingGuide('graph-navigation', disabledEval).loaded, false);

    // Clean opt-out via `ST_DISABLED=1` even when mode=enabled & st is on PATH
    const stDisabledEval = tooling.evaluateToolingRuntime({
      cwd: ws,
      env: { ...withStEnv, CREW_SLOPTIMIZE_MODE: 'enabled', ST_DISABLED: '1' },
    });
    assert.equal(stDisabledEval.sloptimize.active, false);
    assert.equal(stDisabledEval.sloptimize.stDisabled, true);
    assert.equal(tooling.formatShellCommand('git diff', stDisabledEval), 'git diff');
    assert.equal(tooling.loadLazyToolingGuide('sloptimize', stDisabledEval).loaded, false);

    // (e) End-to-end standalone hooks/session-start.js honors persisted config + ST_DISABLED=1 with zero raw host paths (INV-13)
    const activeProc = spawnSync(process.execPath, [path.join(REPO_ROOT, 'hooks', 'session-start.js')], {
      input: JSON.stringify({ session_id: 'tooling-active-1', cwd: ws }),
      env: withStEnv,
      encoding: 'utf8',
      shell: false,
      timeout: 10000,
    });
    assert.equal(activeProc.status, 0, `session-start active failed: ${activeProc.stderr}`);
    const activeCtx = JSON.parse(activeProc.stdout).hookSpecificOutput.additionalContext;
    assert.match(activeCtx, /SlopTimize=active/);
    assert.match(activeCtx, /GraphNav=active/);
    assert.match(activeCtx, /\$CREW_SLOPTIMIZE_PROMPT/);
    assert.match(activeCtx, /\$CREW_GRAPH_NAVIGATION_PROMPT/);
    assert.equal(activeCtx.includes(slopPrompt), false, 'SessionStart context must not leak raw host prompt paths (INV-13)');
    assert.equal(activeCtx.includes(graphPrompt), false, 'SessionStart context must not leak raw host prompt paths (INV-13)');

    const optOutProc = spawnSync(process.execPath, [path.join(REPO_ROOT, 'hooks', 'session-start.js')], {
      input: JSON.stringify({ session_id: 'tooling-optout-1', cwd: ws }),
      env: { ...withStEnv, ST_DISABLED: '1', CREW_GRAPH_NAVIGATION_MODE: 'disabled' },
      encoding: 'utf8',
      shell: false,
      timeout: 10000,
    });
    assert.equal(optOutProc.status, 0, `session-start opt-out failed: ${optOutProc.stderr}`);
    const optOutCtx = JSON.parse(optOutProc.stdout).hookSpecificOutput.additionalContext;
    assert.match(optOutCtx, /SlopTimize=disabled: run ordinary shell commands with zero st prefixing/);
    assert.match(optOutCtx, /GraphNav=disabled: skip graph tools/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// 4b. Option A Graph Discovery Precedence, Schema Parsing & FlashMob Handoff
// ============================================================================

test('Option A graph discovery prioritizes .crew/graph.json -> .propellerhead-graph/graph.json -> rustygraphify-out/graph.json and enforces FlashMob ownership deferral & symlink refusal', () => {
  const tmp = makeTempDir('rl-graph-option-a-');
  try {
    const ws = path.join(tmp, 'workspace');
    const fakeBin = path.join(tmp, 'fake-bin');
    const promptsDir = path.join(tmp, 'prompts');
    fs.mkdirSync(ws, { recursive: true });
    fs.mkdirSync(promptsDir, { recursive: true });
    createFakeExecutable(fakeBin, 'crew-graph');

    const graphPrompt = path.join(promptsDir, 'graph-navigation.md');
    fs.writeFileSync(graphPrompt, '# Graph Nav Guide\n', 'utf8');
    const { crewDir, env: baseEnv } = makeBaseIsoEnv(tmp, {
      PATH: fakeBin,
      CREW_GRAPH_NAVIGATION_PROMPT: graphPrompt,
    });

    // 1. Read-only legacy fallback: rustygraphify-out/graph.json
    fs.mkdirSync(path.join(ws, 'rustygraphify-out'), { recursive: true });
    fs.writeFileSync(
      path.join(ws, 'rustygraphify-out', 'graph.json'),
      JSON.stringify({
        nodes: [{ id: 'a.js', source_file: 'a.js' }],
        links: [{ source: 'a.js', target: 'b.js' }],
      }),
      'utf8'
    );
    const rustyRead = tooling.readCodeGraph(ws);
    assert.equal(rustyRead.present, true);
    assert.equal(rustyRead.path, 'rustygraphify-out/graph.json');
    assert.equal(rustyRead.source, 'rustygraphify');
    assert.equal(rustyRead.readOnlyLegacy, true);
    assert.equal(rustyRead.graph.edges[0].from, 'a.js');
    assert.equal(rustyRead.graph.edges[0].to, 'b.js');

    // 2. Legacy propellerhead.code-graph.v1 overrides rustygraphify-out/graph.json
    fs.mkdirSync(path.join(ws, '.propellerhead-graph'), { recursive: true });
    fs.writeFileSync(
      path.join(ws, '.propellerhead-graph', 'graph.json'),
      JSON.stringify({
        schema: 'propellerhead.code-graph.v1',
        nodes: [{ id: 'src/app.ts', file: 'src/app.ts', language: 'typescript' }],
        edges: [{ from: 'src/index.ts', to: 'src/app.ts', kind: 'import' }],
        summary: { nodeCount: 1, edgeCount: 1 },
      }),
      'utf8'
    );
    const propRead = tooling.readCodeGraph(ws);
    assert.equal(propRead.path, '.propellerhead-graph/graph.json');
    assert.equal(propRead.source, 'propeller-graph');
    assert.equal(propRead.readOnlyLegacy, true);
    assert.equal(propRead.schema, 'propellerhead.code-graph.v1');
    assert.equal(propRead.graph.nodes[0].file, 'src/app.ts');
    assert.equal(propRead.graph.edges[0].from, 'src/index.ts');
    assert.equal(propRead.graph.edges[0].to, 'src/app.ts');

    // 3. Canonical .crew/graph.json (crew.code-graph.v1) overrides both legacy locations
    fs.mkdirSync(path.join(ws, '.crew'), { recursive: true });
    fs.writeFileSync(
      path.join(ws, '.crew', 'graph.json'),
      JSON.stringify({
        schema: 'crew.code-graph.v1',
        owner: 'redline',
        nodes: [
          { id: 'hooks/tooling.js', file: 'hooks/tooling.js', language: 'javascript' },
          { id: 'scripts/install-tools.js', file: 'scripts/install-tools.js', language: 'javascript' },
        ],
        edges: [{ from: 'scripts/install-tools.js', to: 'hooks/tooling.js', kind: 'import' }],
        summary: { nodeCount: 2, edgeCount: 1 },
      }),
      'utf8'
    );
    const crewRead = tooling.readCodeGraph(ws);
    assert.equal(crewRead.path, '.crew/graph.json');
    assert.equal(crewRead.source, 'crew-graph');
    assert.equal(crewRead.readOnlyLegacy, false);
    assert.equal(crewRead.schema, 'crew.code-graph.v1');
    assert.equal(crewRead.nodeCount, 2);
    assert.equal(crewRead.edgeCount, 1);

    // 4. Repo-level .crew/graph.json owned by crew-flashmob causes RedLine to yield writes
    fs.writeFileSync(
      path.join(ws, '.crew', 'graph.json'),
      JSON.stringify({
        schema: 'crew.code-graph.v1',
        owner: 'crew-flashmob',
        nodes: [{ id: 'hooks/tooling.js', file: 'hooks/tooling.js' }],
        edges: [],
      }),
      'utf8'
    );
    const repoOwnedEval = tooling.evaluateToolingRuntime({ cwd: ws, env: baseEnv });
    assert.equal(repoOwnedEval.graphNavigation.active, true);
    assert.equal(repoOwnedEval.graphNavigation.ownership.owner, 'crew-flashmob');
    assert.equal(repoOwnedEval.graphNavigation.ownership.ownedByFlashmob, true);
    assert.equal(repoOwnedEval.graphNavigation.ownership.canWrite, false);
    assert.equal(repoOwnedEval.graphNavigation.ownership.ownerSource, 'repo-graph');
    assert.equal(tooling.getCrewGraphBuildArgs({ cwd: ws, env: baseEnv }), null);

    // 5. Global $CREW_CONFIG_DIR/graph-owner.json owned by crew-flashmob takes precedence even over solo repo graph
    fs.writeFileSync(
      path.join(ws, '.crew', 'graph.json'),
      JSON.stringify({ schema: 'crew.code-graph.v1', owner: 'redline', nodes: [], edges: [] }),
      'utf8'
    );
    fs.mkdirSync(crewDir, { recursive: true });
    fs.writeFileSync(
      path.join(crewDir, 'graph-owner.json'),
      JSON.stringify({ schemaVersion: 1, owner: 'crew-flashmob', binary: 'crew-graph' }) + '\n',
      'utf8'
    );
    const globalOwnedEval = tooling.evaluateToolingRuntime({ cwd: ws, env: baseEnv });
    assert.equal(globalOwnedEval.graphNavigation.ownership.owner, 'crew-flashmob');
    assert.equal(globalOwnedEval.graphNavigation.ownership.ownedByFlashmob, true);
    assert.equal(globalOwnedEval.graphNavigation.ownership.canWrite, false);
    assert.equal(globalOwnedEval.graphNavigation.ownership.ownerSource, 'crew-config');
    assert.equal(globalOwnedEval.graphNavigation.ownership.refreshCommand, 'crew-flashmob graph refresh');
    const ctxLine = tooling.buildToolingContextLine(globalOwnedEval);
    assert.match(ctxLine, /owner=crew-flashmob,read-only/);
    assert.match(ctxLine, /crew-flashmob graph refresh/);
    assert.equal(ctxLine.includes(crewDir), false, 'Context line must not leak raw host CREW_CONFIG_DIR');

    // 6. Symlinked $CREW_CONFIG_DIR/graph-owner.json fails closed
    const realTarget = path.join(tmp, 'evil-owner.json');
    fs.writeFileSync(realTarget, JSON.stringify({ schemaVersion: 1, owner: 'redline' }), 'utf8');
    fs.unlinkSync(path.join(crewDir, 'graph-owner.json'));
    fs.symlinkSync(realTarget, path.join(crewDir, 'graph-owner.json'));
    assert.throws(
      () => tooling.readGraphOwner({ env: baseEnv }),
      (err) => err && err.code === 'SYMLINK_REJECTED'
    );
    const symOwnership = tooling.resolveGraphOwnership({ cwd: ws, env: baseEnv });
    assert.equal(symOwnership.symlinkRejected, true);
    assert.equal(symOwnership.canWrite, false);

    // 7. Symlinked .crew/graph.json fails closed in readCodeGraph
    const evilGraph = path.join(tmp, 'evil-graph.json');
    fs.writeFileSync(evilGraph, '{"nodes":[],"edges":[]}', 'utf8');
    fs.unlinkSync(path.join(ws, '.crew', 'graph.json'));
    fs.symlinkSync(evilGraph, path.join(ws, '.crew', 'graph.json'));
    assert.throws(
      () => tooling.readCodeGraph(ws),
      (err) => err && err.code === 'SYMLINK_REJECTED'
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ============================================================================
// 5. Zero Eager Full-Guide Bloat & Zero Hardcoded Local Home Paths
// ============================================================================

test('zero eager full-guide prompt bloat and zero hardcoded local home paths exist in committed or newly added files', () => {
  const instructionFiles = [
    'AGENTS.md',
    'skills/redline/SKILL.md',
    'skills/redline-policy/SKILL.md',
    'skills/redline-license/SKILL.md',
    'skills/redline-regulatory/SKILL.md',
    'skills/redline-review/SKILL.md',
    'skills/redline-memory/SKILL.md',
    'agents/redline.md',
    'agents/redline-auditor.md',
    'rules/redline.mdc',
    '.github/copilot-instructions.md',
  ];

  // Markers that only belong in Crew's lazy-loaded prompts/graph-navigation.md or prompts/sloptimize.md
  const eagerFullGuideMarkers = [
    '## 1. Validate Environment First',
    '## 2. Tool Routing',
    '## 3. Scope, Verification & Refresh',
    '## 1. Validate Environment & Opt-Out First',
    '## 2. Everyday Usage (Token-Condensed Shell Output)',
    '## 3. Recovery & Inspection',
    'st rustygraphify query --graph',
    'st rustygraphify explain --graph',
    'st rustygraphify scan --update --no-llm',
    'st search --no-graph',
    'st tee --key',
    'st gain --history',
  ];

  for (const rel of instructionFiles) {
    const content = readRepoFile(rel);
    for (const marker of eagerFullGuideMarkers) {
      assert.equal(
        content.includes(marker),
        false,
        `${rel} must not eagerly inline full tooling guide marker "${marker}"`
      );
    }
  }

  // Zero hardcoded local home paths across all committed tracked files plus new/untracked source files
  const tracked = execFileSync('git', ['ls-files', '-z'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    shell: false,
  })
    .split('\0')
    .filter(Boolean);

  const filesToScan = new Set([
    ...tracked,
    'hooks/tooling.js',
    'scripts/codex-config.js',
    'test/graph-navigation.test.js',
  ]);
  const unixHomeRe = new RegExp('/(?:' + 'Users|home' + ')/[A-Za-z0-9._-]+', 'g');
  const winHomeRe = new RegExp('[A-Za-z]:\\\\' + 'Users\\\\[A-Za-z0-9._-]+', 'gi');
  const hostHome = os.homedir();

  for (const rel of filesToScan) {
    if (/\.(?:png|ico|icns)$/i.test(rel)) continue;
    const abs = path.join(REPO_ROOT, rel);
    if (!fs.existsSync(abs)) continue;
    const content = fs.readFileSync(abs, 'utf8');

    assert.equal(unixHomeRe.test(content), false, `Hardcoded unix home path found in ${rel}`);
    unixHomeRe.lastIndex = 0;

    assert.equal(winHomeRe.test(content), false, `Hardcoded Windows home path found in ${rel}`);
    winHomeRe.lastIndex = 0;

    if (rel !== 'test/graph-navigation.test.js') {
      assert.equal(
        /github\.com\/openasocket\/rustygraphify/i.test(content),
        false,
        `Private rustygraphify install URL leaked in ${rel}`
      );
    }

    if (hostHome && hostHome.length > 4) {
      assert.equal(content.includes(hostHome), false, `Hardcoded host home path found in ${rel}`);
    }
  }
});

// ============================================================================
// 6. .gitignore Protection for Local Graph & SlopTimize Caches
// ============================================================================

test('.gitignore explicitly protects /.crew/graph.json, /.propellerhead-graph/, /rustygraphify-out/, and .sloptimize/', () => {
  const gitignore = readRepoFile('.gitignore');
  const lines = gitignore
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'));

  assert.ok(lines.includes('/.crew/graph.json'), '.gitignore must include /.crew/graph.json');
  assert.ok(lines.includes('/.propellerhead-graph/'), '.gitignore must include /.propellerhead-graph/');
  assert.ok(lines.includes('/rustygraphify-out/'), '.gitignore must include /rustygraphify-out/');
  assert.ok(
    lines.includes('/.sloptimize/') || lines.includes('.sloptimize/'),
    '.gitignore must include /.sloptimize/ or .sloptimize/'
  );

  for (const probe of [
    '.crew/graph.json',
    '.propellerhead-graph/graph.json',
    'rustygraphify-out/graph.json',
    '.sloptimize/config.json',
  ]) {
    const proc = spawnSync('git', ['check-ignore', '--no-index', probe], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      shell: false,
    });
    assert.equal(proc.status, 0, `Expected git check-ignore to match ${probe} (stderr: ${proc.stderr})`);
    assert.equal(proc.stdout.trim(), probe);
  }
});
