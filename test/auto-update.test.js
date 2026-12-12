'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const {
  DEFAULT_INTERVAL_HOURS,
  LOCK_STALE_MS,
  MAX_AUTO_UPDATE_CLI_BYTES,
  HARDENED_GIT_FLAGS,
  GITHUB_LATEST_RELEASE_URL,
  REPO_GIT_URL,
  resolveAutoUpdatePaths,
  normalizeSemver,
  compareSemver,
  parseIntervalHours,
  isRunningInCliHarness,
  checkCrewFlashMobDeferral,
  readAutoUpdateState,
  writeAutoUpdateState,
  updateAutoUpdateConfig,
  isUpdateCheckDue,
  fetchJsonHttps,
  fetchLatestReleaseVersion,
  applyRedLineUpdate,
  checkAndMaybeAutoUpdate,
  maybeSpawnBackgroundUpdateCheck,
  runCli,
} = require('../lib/auto-update');
const { triggerSoloAutoUpdate } = require('../hooks/session-start');

const REPO_ROOT = path.resolve(__dirname, '..');

function makeTempDir(prefix = 'redline-auto-upd-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function createCleanEnv(cfgDir, extra = {}) {
  const base = { ...process.env };
  for (const key of [
    'CREW_HARNESS',
    'CREW_APP',
    'CREW_ACTIVE_PERSONA',
    'CREW_ENCLAVE',
    'CREW_NO_NETWORK',
    'REDLINE_ENCLAVE',
    'CREW_AUTO_UPDATE',
    'REDLINE_AUTO_UPDATE',
    'CREW_AUTO_UPDATE_PERSONAS',
    'CREW_AUTO_UPDATE_ALLOW_IN_TEST',
    'CLAUDE_PLUGIN_ROOT',
    'CLAUDECODE',
    'CLAUDE_CODE_ENTRYPOINT',
    'CODEX_THREAD_ID',
    'CODEX_SANDBOX',
    'CODEX_CI',
    'ANTIGRAVITY_CLI',
    'AGY_SESSION_ID',
    'ANTIGRAVITY_SESSION_ID',
    'ANTIGRAVITY_CONVERSATION_ID',
    'ANTIGRAVITY_AGENT',
    'AGY_CONFIG_DIR',
    'GROK_SESSION_ID',
    'GROK_HOOK_EVENT',
    'GROK_WORKSPACE_ROOT',
    'GROK_LEADER_SOCKET',
    'CURSOR_PLUGIN_ROOT',
    'CURSOR_AGENT',
    'CURSOR_TRACE_ID',
    'GEMINI_CLI',
    'GEMINI_EXTENSION_DIR',
    'COPILOT_CLI',
    'GITHUB_COPILOT_CLI',
    'OPENCODE',
    'OPENCODE_SESSION_ID',
    'PI_CODING_AGENT',
    'OMP_SESSION_ID',
  ]) {
    delete base[key];
  }
  return { ...base, CREW_CONFIG_DIR: cfgDir, ...extra };
}

test('1. semver comparison, 24-hour default daily cadence, interval bounds (1..168h), and due-time math', () => {
  assert.equal(DEFAULT_INTERVAL_HOURS, 24);
  assert.equal(GITHUB_LATEST_RELEASE_URL, 'https://api.github.com/repos/openasocket/RedLine/releases/latest');
  assert.equal(REPO_GIT_URL, 'https://github.com/openasocket/RedLine.git');

  assert.equal(normalizeSemver('v0.2.3'), '0.2.3');
  assert.equal(normalizeSemver('0.2.2'), '0.2.2');
  assert.equal(normalizeSemver('not-a-version'), null);
  assert.equal(normalizeSemver('0.2.3; rm -rf /'), null);
  assert.equal(normalizeSemver('../0.2.3'), null);

  assert.equal(compareSemver('0.2.3', '0.2.2'), 1);
  assert.equal(compareSemver('0.2.2', '0.2.2'), 0);
  assert.equal(compareSemver('0.2.1', '0.2.2'), -1);
  assert.equal(compareSemver('1.0.0', '0.99.99'), 1);
  assert.equal(compareSemver('0.2.3', '0.2.3-rc.1'), 1);

  assert.equal(parseIntervalHours(undefined), 24);
  assert.equal(parseIntervalHours(1), 1);
  assert.equal(parseIntervalHours(24), 24);
  assert.equal(parseIntervalHours(168), 168);
  assert.throws(() => parseIntervalHours(0), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours(169), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours(12.5), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours('abc'), /Invalid auto-update interval/i);

  const baseMs = Date.parse('2026-12-12T00:00:00.000Z');
  const dayMs = 24 * 60 * 60 * 1000;

  assert.equal(isUpdateCheckDue({ enabled: true, intervalHours: 24, lastCheckedAt: null }, baseMs).due, true);

  // Checked 23h 59m ago -> NOT due
  const notDue = isUpdateCheckDue(
    { enabled: true, intervalHours: 24, lastCheckedAt: new Date(baseMs).toISOString() },
    baseMs + dayMs - 60_000
  );
  assert.equal(notDue.due, false);
  assert.equal(notDue.reason, 'not_due');

  // Checked 24h 00m ago -> DUE
  const dueNow = isUpdateCheckDue(
    { enabled: true, intervalHours: 24, lastCheckedAt: new Date(baseMs).toISOString() },
    baseMs + dayMs
  );
  assert.equal(dueNow.due, true);
  assert.equal(dueNow.reason, 'interval_elapsed');

  // Disabled -> NEVER due
  assert.equal(
    isUpdateCheckDue({ enabled: false, intervalHours: 24, lastCheckedAt: null }, baseMs).due,
    false
  );
});

test('2. defers cleanly to CrewFlashMob (deferred_to_flashmob) when installed & enabled, and resumes solo when FlashMob disables persona updates', async () => {
  const tmp = makeTempDir('rl-auto-upd-defer-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const fakeRoot = path.join(tmp, 'fake-redline');
  fs.mkdirSync(fakeRoot, { recursive: true });
  fs.writeFileSync(path.join(fakeRoot, 'package.json'), JSON.stringify({ name: 'redline', version: '0.2.2' }), 'utf8');

  try {
    const t0 = Date.parse('2026-12-12T08:00:00.000Z');
    const claudeEnv = createCleanEnv(cfgDir, { CLAUDECODE: '1' });

    // (a) No flashmob.json -> NOT deferred
    assert.equal(checkCrewFlashMobDeferral(claudeEnv).deferred, false);

    // (b) Install $CREW_CONFIG_DIR/registry/personas/flashmob.json (no auto-update.json -> FlashMob default enabled=true, updatePersonas=true)
    const regDir = path.join(cfgDir, 'registry', 'personas');
    fs.mkdirSync(regDir, { recursive: true });
    fs.writeFileSync(
      path.join(regDir, 'flashmob.json'),
      JSON.stringify({ id: 'flashmob', version: '0.8.9' }),
      'utf8'
    );

    const defDefault = checkCrewFlashMobDeferral(claudeEnv);
    assert.equal(defDefault.deferred, true);
    assert.equal(defDefault.reason, 'deferred_to_flashmob');

    const checkDeferred = await checkAndMaybeAutoUpdate({
      env: claudeEnv,
      rootDir: fakeRoot,
      nowMs: t0,
      fetchLatest: async () => {
        throw new Error('fetchLatest MUST NOT be called when deferred to CrewFlashMob');
      },
    });
    assert.equal(checkDeferred.ok, true);
    assert.equal(checkDeferred.checked, false);
    assert.equal(checkDeferred.updated, false);
    assert.equal(checkDeferred.status, 'deferred_to_flashmob');
    assert.equal(checkDeferred.deferredTo, 'crew-flashmob');

    const spawnDeferred = maybeSpawnBackgroundUpdateCheck({
      env: claudeEnv,
      nowMs: t0,
      allowInTest: true,
      spawn: () => {
        throw new Error('spawn MUST NOT be called when deferred to CrewFlashMob');
      },
    });
    assert.equal(spawnDeferred.spawned, false);
    assert.equal(spawnDeferred.reason, 'deferred_to_flashmob');

    // (c) FlashMob config disables updatePersonas -> RedLine solo updater takes over!
    fs.writeFileSync(
      path.join(cfgDir, 'auto-update.json'),
      JSON.stringify({ enabled: true, updatePersonas: false }),
      'utf8'
    );
    assert.equal(checkCrewFlashMobDeferral(claudeEnv).deferred, false);
    assert.equal(checkCrewFlashMobDeferral(claudeEnv).reason, 'flashmob_personas_disabled');

    let fetchCount = 0;
    const soloFallback = await checkAndMaybeAutoUpdate({
      env: claudeEnv,
      rootDir: fakeRoot,
      nowMs: t0,
      fetchLatest: async () => {
        fetchCount += 1;
        return { ok: true, version: '0.2.2', source: 'mock' };
      },
    });
    assert.equal(soloFallback.ok, true);
    assert.equal(soloFallback.checked, true);
    assert.equal(soloFallback.status, 'up_to_date');
    assert.equal(fetchCount, 1);

    // (d) FlashMob config disables enabled -> RedLine solo updater also takes over!
    fs.writeFileSync(
      path.join(cfgDir, 'auto-update.json'),
      JSON.stringify({ enabled: false, updatePersonas: true }),
      'utf8'
    );
    assert.equal(checkCrewFlashMobDeferral(claudeEnv).deferred, false);
    assert.equal(checkCrewFlashMobDeferral(claudeEnv).reason, 'flashmob_disabled');

    // (e) FlashMob config enabled=true, updatePersonas=true + CREW_AUTO_UPDATE_PERSONAS=0 -> NOT deferred
    fs.writeFileSync(
      path.join(cfgDir, 'auto-update.json'),
      JSON.stringify({ enabled: true, updatePersonas: true }),
      'utf8'
    );
    assert.equal(checkCrewFlashMobDeferral(claudeEnv).deferred, true);
    const envDisablePersonas = createCleanEnv(cfgDir, { CLAUDECODE: '1', CREW_AUTO_UPDATE_PERSONAS: '0' });
    assert.equal(checkCrewFlashMobDeferral(envDisablePersonas).deferred, false);

    // (f) Symlinked flashmob.json fails closed (not trusted as installed FlashMob)
    const decoy = path.join(tmp, 'decoy-fm.json');
    fs.writeFileSync(decoy, JSON.stringify({ id: 'flashmob' }), 'utf8');
    fs.unlinkSync(path.join(regDir, 'flashmob.json'));
    fs.symlinkSync(decoy, path.join(regDir, 'flashmob.json'));
    const symFm = checkCrewFlashMobDeferral(claudeEnv);
    assert.equal(symFm.deferred, false);
    assert.equal(symFm.reason, 'flashmob_registry_unsafe');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('3. daily 24h cadence, Crew Desktop (CREW_APP=1), Enclave/No-Network, and CREW_AUTO_UPDATE=0 guards', async () => {
  const tmp = makeTempDir('rl-auto-upd-cadence-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const fakeRoot = path.join(tmp, 'fake-redline');
  fs.mkdirSync(fakeRoot, { recursive: true });
  fs.writeFileSync(path.join(fakeRoot, 'package.json'), JSON.stringify({ name: 'redline', version: '0.2.2' }), 'utf8');

  try {
    const t0 = Date.parse('2026-12-12T10:00:00.000Z');
    let applyCalls = 0;

    // (a) Crew Desktop (`CREW_APP=1`) -> checks version, NEVER applies update
    const desktopEnv = createCleanEnv(cfgDir, { CREW_APP: '1', CLAUDECODE: '1' });
    assert.equal(isRunningInCliHarness(desktopEnv).isCliHarness, false);
    assert.equal(isRunningInCliHarness(desktopEnv).harness, 'crew');
    const desktopRes = await checkAndMaybeAutoUpdate({
      env: desktopEnv,
      rootDir: fakeRoot,
      nowMs: t0,
      fetchLatest: async () => ({ ok: true, version: '0.2.3', source: 'mock' }),
      applyUpdate: async () => {
        applyCalls += 1;
        return { ok: true, installedVersion: '0.2.3' };
      },
    });
    assert.equal(desktopRes.ok, true);
    assert.equal(desktopRes.checked, true);
    assert.equal(desktopRes.updated, false);
    assert.equal(desktopRes.updateAvailable, true);
    assert.equal(desktopRes.status, 'skipped_non_cli');
    assert.equal(applyCalls, 0);

    // Verify atomic state persisted to $CREW_CONFIG_DIR/auto-update/redline.json with mode 0o600
    const { statePath } = resolveAutoUpdatePaths(desktopEnv);
    assert.equal(statePath, path.join(cfgDir, 'auto-update', 'redline.json'));
    assert.equal(fs.existsSync(statePath), true);
    if (process.platform !== 'win32') {
      assert.equal(fs.lstatSync(statePath).mode & 0o777, 0o600);
    }

    // (b) 12 hours later in Claude Code CLI -> throttled (< 24h)
    let fetchCalls = 0;
    const claudeEnv = createCleanEnv(cfgDir, { CLAUDECODE: '1' });
    assert.equal(isRunningInCliHarness(claudeEnv).isCliHarness, true);
    const throttled = await checkAndMaybeAutoUpdate({
      env: claudeEnv,
      rootDir: fakeRoot,
      nowMs: t0 + 12 * 60 * 60 * 1000,
      fetchLatest: async () => {
        fetchCalls += 1;
        return { ok: true, version: '0.2.3', source: 'mock' };
      },
    });
    assert.equal(throttled.checked, false);
    assert.equal(throttled.reason, 'not_due');
    assert.equal(fetchCalls, 0);

    // (c) 24 hours later in Claude Code CLI -> due -> applies update automatically!
    const updated = await checkAndMaybeAutoUpdate({
      env: claudeEnv,
      rootDir: fakeRoot,
      nowMs: t0 + 24 * 60 * 60 * 1000,
      fetchLatest: async () => {
        fetchCalls += 1;
        return { ok: true, version: '0.2.3', source: 'mock' };
      },
      applyUpdate: async ({ latestVersion, harness }) => {
        applyCalls += 1;
        assert.equal(latestVersion, '0.2.3');
        assert.equal(harness, 'claude');
        return { ok: true, method: 'release-clone-install', installedVersion: '0.2.3' };
      },
    });
    assert.equal(updated.ok, true);
    assert.equal(updated.checked, true);
    assert.equal(updated.updated, true);
    assert.equal(updated.status, 'updated');
    assert.equal(updated.previousVersion, '0.2.2');
    assert.equal(updated.installedVersion, '0.2.3');
    assert.equal(fetchCalls, 1);
    assert.equal(applyCalls, 1);

    const persisted = readAutoUpdateState({ env: claudeEnv, rootDir: fakeRoot });
    assert.equal(persisted.lastCheckStatus, 'updated');
    assert.equal(persisted.latestVersion, '0.2.3');
    assert.equal(persisted.lastUpdatedFrom, '0.2.2');

    // (d) Enclave / No-Network hard-blocks even with force: true
    for (const flagEnv of [
      { CREW_ENCLAVE: '1' },
      { CREW_NO_NETWORK: '1' },
      { REDLINE_ENCLAVE: '1' },
    ]) {
      const envBlocked = createCleanEnv(cfgDir, { CLAUDECODE: '1', ...flagEnv });
      const res = await checkAndMaybeAutoUpdate({
        env: envBlocked,
        rootDir: fakeRoot,
        nowMs: t0 + 72 * 60 * 60 * 1000,
        force: true,
        fetchLatest: async () => {
          throw new Error('fetchLatest MUST NOT be called under enclave/no-network');
        },
      });
      assert.equal(res.checked, false);
      assert.equal(res.status, 'skipped_enclave');
    }

    // (e) CREW_AUTO_UPDATE=0 kill switch disables even if persisted enabled=true
    const envDisabled = createCleanEnv(cfgDir, { CLAUDECODE: '1', CREW_AUTO_UPDATE: '0' });
    const killRes = await checkAndMaybeAutoUpdate({
      env: envDisabled,
      rootDir: fakeRoot,
      nowMs: t0 + 72 * 60 * 60 * 1000,
      fetchLatest: async () => {
        throw new Error('fetchLatest MUST NOT be called when CREW_AUTO_UPDATE=0');
      },
    });
    assert.equal(killRes.checked, false);
    assert.equal(killRes.status, 'skipped_disabled');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('4. symlink fail-closed state/lockfile protection, exclusive wx lockfile, and 5-minute stale recovery', async () => {
  const tmp = makeTempDir('rl-auto-upd-lock-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const fakeRoot = path.join(tmp, 'fake-redline');
  fs.mkdirSync(fakeRoot, { recursive: true });
  fs.writeFileSync(path.join(fakeRoot, 'package.json'), JSON.stringify({ name: 'redline', version: '0.2.2' }), 'utf8');
  const env = createCleanEnv(cfgDir, { CODEX_THREAD_ID: 'thr-1' });

  try {
    const { autoUpdateDir, statePath, lockPath } = resolveAutoUpdatePaths(env);
    fs.mkdirSync(autoUpdateDir, { recursive: true });

    // (a) Symlinked state file -> writeAutoUpdateState throws SYMLINK_REJECTED, victim untouched
    const victim = path.join(tmp, 'victim.txt');
    fs.writeFileSync(victim, 'UNTOUCHED', 'utf8');
    fs.symlinkSync(victim, statePath);
    assert.throws(
      () => writeAutoUpdateState({ enabled: false }, { env, rootDir: fakeRoot }),
      /SYMLINK_REJECTED|symlink/i
    );
    assert.equal(fs.readFileSync(victim, 'utf8'), 'UNTOUCHED');
    fs.unlinkSync(statePath);

    // (b) Symlinked lockfile -> fails closed (locked / lock_error) and never overwrites victim
    fs.symlinkSync(victim, lockPath);
    const symLockCheck = await checkAndMaybeAutoUpdate({
      env,
      rootDir: fakeRoot,
      force: true,
      fetchLatest: async () => {
        throw new Error('MUST NOT fetch when lockfile is a symlink');
      },
    });
    assert.equal(symLockCheck.status, 'locked');
    assert.equal(fs.readFileSync(victim, 'utf8'), 'UNTOUCHED');

    const symLockSpawn = maybeSpawnBackgroundUpdateCheck({
      env,
      allowInTest: true,
      spawn: () => {
        throw new Error('MUST NOT spawn when lockfile is a symlink');
      },
    });
    assert.equal(symLockSpawn.spawned, false);
    assert.equal(symLockSpawn.reason, 'lock_error');
    fs.unlinkSync(lockPath);

    // (c) Active fresh lockfile -> blocks concurrent check & spawn
    fs.writeFileSync(lockPath, JSON.stringify({ pid: 999999 }), { mode: 0o600 });
    const activeLockRes = await checkAndMaybeAutoUpdate({
      env,
      rootDir: fakeRoot,
      force: true,
      fetchLatest: async () => {
        throw new Error('MUST NOT fetch while fresh lock held');
      },
    });
    assert.equal(activeLockRes.checked, false);
    assert.equal(activeLockRes.status, 'locked');

    const activeLockSpawn = maybeSpawnBackgroundUpdateCheck({
      env,
      allowInTest: true,
      spawn: () => {
        throw new Error('MUST NOT spawn while fresh lock held');
      },
    });
    assert.equal(activeLockSpawn.spawned, false);
    assert.equal(activeLockSpawn.reason, 'locked');

    // (d) Stale lockfile (> 5 minutes old) -> safely recovered and released after run
    const staleDate = new Date(Date.now() - LOCK_STALE_MS - 10_000);
    fs.utimesSync(lockPath, staleDate, staleDate);
    const recoveredRes = await checkAndMaybeAutoUpdate({
      env,
      rootDir: fakeRoot,
      force: true,
      fetchLatest: async () => ({ ok: true, version: '0.2.2', source: 'mock' }),
    });
    assert.equal(recoveredRes.ok, true);
    assert.equal(recoveredRes.checked, true);
    assert.equal(recoveredRes.status, 'up_to_date');
    assert.equal(fs.existsSync(lockPath), false, 'lockfile must be cleaned up after check finishes');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('5. HTTPS-only enforcement, dirty git worktree protection, and hardened standalone shallow-clone + manifest verification', async () => {
  const tmp = makeTempDir('rl-auto-upd-git-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const env = createCleanEnv(cfgDir, { CODEX_THREAD_ID: 'thr-2' });

  try {
    // (a) Non-HTTPS URL rejected immediately
    await assert.rejects(
      () => fetchJsonHttps('http://api.github.com/repos/openasocket/RedLine/releases/latest'),
      /Refusing non-HTTPS/i
    );

    // (b) Strict semver & draft/prerelease validation in fetchLatestReleaseVersion
    const validRel = await fetchLatestReleaseVersion({
      fetchJson: async (url) => {
        assert.equal(url, GITHUB_LATEST_RELEASE_URL);
        return { tag_name: 'v0.2.9', draft: false, prerelease: false };
      },
      disableGitFallback: true,
    });
    assert.equal(validRel.ok, true);
    assert.equal(validRel.version, '0.2.9');

    const badTagRel = await fetchLatestReleaseVersion({
      fetchJson: async () => ({ tag_name: 'nightly;whoami', draft: false, prerelease: false }),
      disableGitFallback: true,
    });
    assert.equal(badTagRel.ok, false);

    const draftRel = await fetchLatestReleaseVersion({
      fetchJson: async () => ({ tag_name: 'v0.3.0', draft: true, prerelease: false }),
      disableGitFallback: true,
    });
    assert.equal(draftRel.ok, false);

    // (c) Real local dirty git worktree -> NEVER overwritten, reports update_available
    const repo = path.join(tmp, 'dirty-repo');
    fs.mkdirSync(repo, { recursive: true });
    execFileSync('git', ['init', '-b', 'main'], { cwd: repo, stdio: 'ignore', shell: false });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: repo, stdio: 'ignore', shell: false });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: repo, stdio: 'ignore', shell: false });
    execFileSync('git', ['remote', 'add', 'origin', REPO_GIT_URL], { cwd: repo, stdio: 'ignore', shell: false });
    fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify({ name: 'redline', version: '0.2.2' }), 'utf8');
    execFileSync('git', ['add', 'package.json'], { cwd: repo, stdio: 'ignore', shell: false });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: repo, stdio: 'ignore', shell: false });
    fs.writeFileSync(path.join(repo, 'uncommitted.txt'), 'wip\n', 'utf8');

    const dirtyApply = applyRedLineUpdate({ latestVersion: '0.2.3', rootDir: repo, env });
    assert.equal(dirtyApply.ok, false);
    assert.equal(dirtyApply.skippedDirtyWorktree, true);
    assert.match(dirtyApply.error, /uncommitted changes/i);

    const dirtyCheck = await checkAndMaybeAutoUpdate({
      env,
      rootDir: repo,
      force: true,
      fetchLatest: async () => ({ ok: true, version: '0.2.3', source: 'mock' }),
    });
    assert.equal(dirtyCheck.ok, true);
    assert.equal(dirtyCheck.updated, false);
    assert.equal(dirtyCheck.updateAvailable, true);
    assert.equal(dirtyCheck.status, 'update_available');

    // (d) Standalone install (no .git): shallow-clone v<latest>, reject version mismatch, sync when verified
    const standaloneRoot = path.join(tmp, 'standalone-install');
    fs.mkdirSync(standaloneRoot, { recursive: true });
    fs.writeFileSync(path.join(standaloneRoot, 'package.json'), JSON.stringify({ name: 'redline', version: '0.2.2' }), 'utf8');

    let installCalled = 0;
    const mismatchRes = applyRedLineUpdate({
      latestVersion: '0.2.9',
      rootDir: standaloneRoot,
      env,
      runGit: (args) => {
        assert.deepEqual(args.slice(0, 5), ['clone', '--depth', '1', '--branch', 'v0.2.9']);
        assert.equal(args[5], REPO_GIT_URL);
        const cloneDir = args[6];
        fs.mkdirSync(path.join(cloneDir, 'scripts'), { recursive: true });
        fs.writeFileSync(path.join(cloneDir, 'package.json'), JSON.stringify({ name: 'redline', version: '0.2.8' }), 'utf8');
        fs.writeFileSync(path.join(cloneDir, 'scripts', 'install-all.js'), '// mock\n', 'utf8');
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
      runInstall: () => {
        installCalled += 1;
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(mismatchRes.ok, false);
    assert.match(mismatchRes.error, /version mismatch/i);
    assert.equal(installCalled, 0, 'install-all.js MUST NOT run on manifest version mismatch');

    let clonedTempParent = null;
    const verifiedRes = applyRedLineUpdate({
      latestVersion: '0.2.9',
      rootDir: standaloneRoot,
      env,
      runGit: (args) => {
        const cloneDir = args[6];
        clonedTempParent = path.dirname(cloneDir);
        fs.mkdirSync(path.join(cloneDir, 'scripts'), { recursive: true });
        fs.writeFileSync(path.join(cloneDir, 'package.json'), JSON.stringify({ name: 'redline', version: '0.2.9' }), 'utf8');
        fs.writeFileSync(path.join(cloneDir, 'crew-persona.json'), JSON.stringify({ id: 'redline', version: '0.2.9' }), 'utf8');
        fs.writeFileSync(path.join(cloneDir, 'scripts', 'install-all.js'), '// mock\n', 'utf8');
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
      runInstall: (scriptPath, opts) => {
        installCalled += 1;
        assert.ok(scriptPath.endsWith(path.join('scripts', 'install-all.js')));
        assert.equal(fs.existsSync(opts.cwd), true);
        return { ok: true, status: 0, stdout: 'synced', stderr: '' };
      },
    });
    assert.equal(verifiedRes.ok, true);
    assert.equal(verifiedRes.method, 'release-clone-install');
    assert.equal(verifiedRes.installedVersion, '0.2.9');
    assert.equal(installCalled, 1);
    assert.equal(fs.existsSync(clonedTempParent), false, 'private temp clone dir must be cleaned up in finally');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('6. zero-token SessionStart hook wiring, CLI commands (status/config/check/--background), and static security invariants', async () => {
  const tmp = makeTempDir('rl-auto-upd-hook-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const t0 = Date.parse('2026-12-12T00:00:00.000Z');

  try {
    const agyEnv = createCleanEnv(cfgDir, { ANTIGRAVITY_CLI: '1' });

    // (a) Test context blocks background spawning by default
    const blockedInTest = triggerSoloAutoUpdate(
      { ...agyEnv, NODE_TEST_CONTEXT: 'child' },
      { nowMs: t0 }
    );
    assert.equal(blockedInTest.spawned, false);
    assert.equal(blockedInTest.reason, 'test_context');

    // (b) SessionStart hook trigger spawns detached unref'd background updater ONLY when due + CLI harness + solo
    const spawns = [];
    let unrefCalled = false;
    const mockSpawn = (cmd, args, opts) => {
      spawns.push({ cmd, args, opts });
      return {
        unref() {
          unrefCalled = true;
        },
      };
    };

    const first = triggerSoloAutoUpdate(agyEnv, {
      nowMs: t0,
      allowInTest: true,
      spawn: mockSpawn,
    });
    assert.equal(first.spawned, true);
    assert.equal(first.harness, 'antigravity');
    assert.equal(unrefCalled, true);
    assert.equal(spawns.length, 1);
    assert.deepEqual(spawns[0].args.slice(-4), ['check', '--background', '--harness', 'antigravity']);
    assert.equal(spawns[0].opts.detached, true);
    assert.equal(spawns[0].opts.stdio, 'ignore');
    assert.equal(spawns[0].opts.shell, false);

    // Record recent check -> 12h later MUST NOT spawn
    writeAutoUpdateState(
      { enabled: true, intervalHours: 24, lastCheckedAt: new Date(t0).toISOString(), lastCheckStatus: 'up_to_date' },
      { env: agyEnv }
    );
    const tooSoon = triggerSoloAutoUpdate(agyEnv, {
      nowMs: t0 + 12 * 60 * 60 * 1000,
      allowInTest: true,
      spawn: mockSpawn,
    });
    assert.equal(tooSoon.spawned, false);
    assert.equal(tooSoon.reason, 'not_due');
    assert.equal(spawns.length, 1);

    // Steady-state fast-path check completes in < 1 ms per call on average
    const startNs = process.hrtime.bigint();
    for (let i = 0; i < 50; i += 1) {
      const r = triggerSoloAutoUpdate(agyEnv, {
        nowMs: t0 + 12 * 60 * 60 * 1000,
        allowInTest: true,
        spawn: mockSpawn,
      });
      assert.equal(r.spawned, false);
    }
    const avgMs = Number(process.hrtime.bigint() - startNs) / 1e6 / 50;
    assert.ok(avgMs < 5, `Fast-path trigger averaged ${avgMs.toFixed(3)}ms (expected < 1ms nominal, < 5ms under CI load)`);

    // (c) Live hooks/session-start.js subprocess in standalone standby emits exact 0 stdout bytes
    const hookProc = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'hooks', 'session-start.js')],
      {
        input: JSON.stringify({ session_id: 'auto-upd-zero-bytes', cwd: tmp, source: 'startup' }),
        encoding: 'utf8',
        env: agyEnv,
        timeout: 10000,
        shell: false,
      }
    );
    assert.equal(hookProc.status, 0, `session-start.js failed: ${hookProc.stderr}`);
    assert.equal(hookProc.stdout, '');

    // (d) CLI status, config, background check (0 bytes), and flag validation
    const st0 = await runCli(['status', '--json'], { env: agyEnv, nowMs: t0 });
    assert.equal(st0.ok, true);
    assert.ok(Buffer.byteLength(st0.stdout, 'utf8') <= MAX_AUTO_UPDATE_CLI_BYTES);
    const st0Json = JSON.parse(st0.stdout);
    assert.equal(st0Json.enabled, true);
    assert.equal(st0Json.intervalHours, 24);
    assert.equal(st0Json.isCliHarness, true);
    assert.equal(st0Json.deferredToFlashMob, false);

    const cfgOff = await runCli(['config', '--disable', '--json'], { env: agyEnv });
    assert.equal(cfgOff.ok, true);
    assert.equal(JSON.parse(cfgOff.stdout).enabled, false);

    const cfg48 = await runCli(['config', '--enable', '--interval-hours', '48', '--json'], { env: agyEnv });
    assert.equal(cfg48.ok, true);
    assert.equal(JSON.parse(cfg48.stdout).intervalHours, 48);

    const bgCheck = await runCli(['check', '--background'], {
      env: agyEnv,
      nowMs: t0 + 72 * 60 * 60 * 1000,
      fetchLatest: async () => ({ ok: true, version: '0.2.2', source: 'mock' }),
    });
    assert.equal(bgCheck.exitCode, 0);
    assert.equal(bgCheck.stdout, '');
    assert.equal(bgCheck.stderr, '');

    await assert.rejects(
      () => runCli(['config', '--enable', '--disable'], { env: agyEnv }),
      /at most one/i
    );

    // (e) Static security checks on lib/auto-update.js
    const src = fs.readFileSync(path.join(REPO_ROOT, 'lib', 'auto-update.js'), 'utf8');
    assert.equal(/shell\s*:\s*true/i.test(src), false, 'lib/auto-update.js must NEVER set shell: true');
    assert.equal(/\bexecSync\b/.test(src), false, 'lib/auto-update.js must NEVER call execSync');
    assert.equal(src.includes('Math.random'), false, 'lib/auto-update.js must NEVER use Math.random()');
    assert.ok(HARDENED_GIT_FLAGS.includes('core.hooksPath=/dev/null'));
    assert.ok(HARDENED_GIT_FLAGS.includes('core.symlinks=false'));
    assert.ok(HARDENED_GIT_FLAGS.includes('protocol.file.allow=never'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
