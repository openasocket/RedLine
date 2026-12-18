'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const { spawnSync } = require('node:child_process');

const installer = require('../scripts/install-tools');
const { FRAMING } = require('../hooks/lib');

const REPO_ROOT = path.resolve(__dirname, '..');
const SCRIPT_PATH = path.join(REPO_ROOT, 'scripts', 'install-tools.js');

function makeTempDir(prefix = 'redline-install-tools-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function makeFakeExecutable(dir, name, content = '#!/bin/sh\nexit 0\n') {
  const full = path.join(dir, name);
  fs.writeFileSync(full, content, { mode: 0o755 });
  try {
    fs.chmodSync(full, 0o755);
  } catch {
    // ignore on platforms without POSIX chmod
  }
  return full;
}

function runCli(args, envOverrides = {}) {
  return spawnSync(process.execPath, [SCRIPT_PATH, ...args], {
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
// 1. --check --json and --dry-run --json across darwin, linux, win32
// ============================================================================

test('buildInstallPlan + executeInstallPlan dry-run across darwin, linux, and win32 never invokes spawnFn', () => {
  const platformManagers = {
    darwin: { brew: '/opt/homebrew/bin/brew', uv: '/opt/homebrew/bin/uv', npm: '/opt/homebrew/bin/npm' },
    linux: { brew: '/usr/local/bin/brew', cargo: '/usr/bin/cargo', uv: '/usr/bin/uv', npm: '/usr/bin/npm' },
    win32: { winget: 'C:\\Windows\\System32\\winget.exe', cargo: 'C:\\cargo\\cargo.exe', uv: 'C:\\uv\\uv.exe', npm: 'C:\\nodejs\\npm.exe' },
  };

  const tmpCrew = makeTempDir('rl-tools-plan-');
  try {
    const isoEnv = {
      PATH: '',
      HOME: tmpCrew,
      USERPROFILE: tmpCrew,
      CREW_CONFIG_DIR: path.join(tmpCrew, '.config', 'crew'),
    };
    for (const [platform, managers] of Object.entries(platformManagers)) {
      const plan = installer.buildInstallPlan({
        platform,
        managers,
        categories: ['all'],
        skipDetectInstalled: true,
        includeDefaultDirs: false,
        env: isoEnv,
      });

      assert.equal(plan.platform, platform);
      assert.equal(plan.framing, FRAMING);
      assert.equal(plan.totalSelected, 7, `${platform}: expected all 7 tools selected`);
      assert.equal(plan.toInstall, 7, `${platform}: every tool should resolve a manager or release asset`);

      let spawnCalls = 0;
      const report = installer.executeInstallPlan(plan, {
        dryRun: true,
        spawnFn: () => {
          spawnCalls += 1;
          throw new Error('dry-run must NEVER invoke spawnFn');
        },
      });

      assert.equal(spawnCalls, 0, `${platform}: dry-run invoked spawnFn`);
      assert.equal(report.dryRun, true);
      assert.equal(report.framing, FRAMING);
      assert.equal(report.summary.wouldInstall, 7);
      assert.equal(report.summary.installed, 0);
      assert.equal(report.summary.failed, 0);

      const serialized = installer.formatCompactJson(report, installer.MAX_JSON_OUTPUT_BYTES);
      assert.ok(
        Buffer.byteLength(serialized, 'utf8') <= installer.MAX_JSON_OUTPUT_BYTES,
        `${platform}: compact JSON exceeded 8 KiB`
      );
      const parsed = JSON.parse(serialized);
      assert.equal(parsed.platform, platform);
      assert.equal(parsed.dryRun, true);
    }
  } finally {
    fs.rmSync(tmpCrew, { recursive: true, force: true });
  }
});

test('CLI --check --json and --dry-run --json across darwin, linux, and win32 never execute package managers', (t) => {
  const tmp = makeTempDir('rl-tools-cli-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const fakeBin = path.join(tmp, 'bin');
  const fakeHome = path.join(tmp, 'home');
  const sentinel = path.join(tmp, 'MUTATED_SENTINEL');
  fs.mkdirSync(fakeBin, { recursive: true });
  fs.mkdirSync(fakeHome, { recursive: true });

  // Place trap package manager scripts on PATH that would create a sentinel file if invoked.
  const trapBody = `#!/bin/sh\necho "INVOKED" > "${sentinel}"\nexit 99\n`;
  for (const mgr of ['brew', 'cargo', 'npm', 'uv', 'pipx', 'python3', 'apt-get', 'dnf', 'pacman', 'sudo']) {
    makeFakeExecutable(fakeBin, mgr, trapBody);
  }

  // Place win32 sentinel executables (extension .exe for win32 PATHEXT matching).
  const winBin = path.join(tmp, 'winbin');
  fs.mkdirSync(winBin, { recursive: true });
  for (const mgr of ['winget.exe', 'scoop.exe', 'choco.exe', 'cargo.exe', 'npm.exe', 'uv.exe']) {
    makeFakeExecutable(winBin, mgr, trapBody);
  }

  const cases = [
    { platform: 'darwin', pathEnv: fakeBin },
    { platform: 'linux', pathEnv: fakeBin },
    { platform: 'win32', pathEnv: winBin },
  ];

  for (const { platform, pathEnv } of cases) {
    const baseEnv = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      CREW_CONFIG_DIR: path.join(fakeHome, '.config', 'crew'),
      PATH: pathEnv,
      PATHEXT: '.EXE;.CMD;.BAT',
    };

    const checkRes = runCli(['--check', '--platform', platform, '--json'], baseEnv);
    assert.equal(checkRes.status, 0, `--check ${platform} stderr=${checkRes.stderr}`);
    assert.ok(
      Buffer.byteLength(checkRes.stdout, 'utf8') <= installer.MAX_JSON_OUTPUT_BYTES,
      `--check ${platform} JSON exceeded 8 KiB`
    );
    const checkJson = JSON.parse(checkRes.stdout);
    assert.equal(checkJson.platform, platform);
    assert.equal(checkJson.dryRun, true);
    assert.equal(checkJson.framing, FRAMING);
    assert.equal(checkJson.summary.total, 7, '--check defaults to all 7 tools (including optional graph crew-graph and web playwright)');
    const pwEntry = checkJson.results.find((r) => r.id === 'playwright');
    assert.ok(pwEntry && pwEntry.category === 'web' && pwEntry.optional === true, '--check must report optional web playwright');
    const cgEntry = checkJson.results.find((r) => r.id === 'crew-graph');
    assert.ok(cgEntry && cgEntry.category === 'graph' && cgEntry.optional === true, '--check must report optional graph crew-graph');

    const dryRes = runCli(['--dry-run', '--category', 'core', '--platform', platform, '--json'], baseEnv);
    assert.equal(dryRes.status, 0, `--dry-run ${platform} stderr=${dryRes.stderr}`);
    assert.ok(
      Buffer.byteLength(dryRes.stdout, 'utf8') <= installer.MAX_JSON_OUTPUT_BYTES,
      `--dry-run ${platform} JSON exceeded 8 KiB`
    );
    const dryJson = JSON.parse(dryRes.stdout);
    assert.equal(dryJson.platform, platform);
    assert.equal(dryJson.dryRun, true);
    assert.equal(dryJson.summary.total, 4, '--dry-run --category core selects 4 core tools');
    assert.ok(
      !dryJson.results.some((r) => r.id === 'scancode-toolkit' || r.id === 'playwright' || r.id === 'crew-graph'),
      'core category must exclude optional scancode-toolkit, playwright, and crew-graph'
    );

    const graphRes = runCli(['--dry-run', '--category', 'graph', '--platform', platform, '--json'], baseEnv);
    assert.equal(graphRes.status, 0, `--dry-run --category graph ${platform} stderr=${graphRes.stderr}`);
    const graphJson = JSON.parse(graphRes.stdout);
    assert.equal(graphJson.summary.total, 1, '--category graph selects only optional crew-graph');
    assert.equal(graphJson.results[0].id, 'crew-graph');

    const webRes = runCli(['--dry-run', '--category', 'web', '--platform', platform, '--json'], baseEnv);
    assert.equal(webRes.status, 0, `--dry-run --category web ${platform} stderr=${webRes.stderr}`);
    const webJson = JSON.parse(webRes.stdout);
    assert.equal(webJson.summary.total, 1, '--category web selects only optional playwright');
    assert.equal(webJson.results[0].id, 'playwright');
  }

  assert.equal(
    fs.existsSync(sentinel),
    false,
    'mutating trap package managers must NEVER be executed during --check or --dry-run'
  );
});

test('executeInstallPlan enforces shell: false, argv arrays, scrubbed child env, and fail-fast semantics', () => {
  const plan = installer.buildInstallPlan({
    platform: 'darwin',
    managers: { brew: '/opt/homebrew/bin/brew' },
    tools: ['syft', 'trivy'],
    skipDetectInstalled: true,
    includeDefaultDirs: false,
    env: { PATH: '' },
  });

  const recorded = [];
  const poisonedEnv = {
    PATH: '/usr/bin:/bin',
    HOME: '/tmp/fake-home',
    NODE_OPTIONS: '--require /tmp/evil.js',
    LD_PRELOAD: '/tmp/evil.so',
    LD_LIBRARY_PATH: '/tmp/evil-lib',
    DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib',
    DYLD_LIBRARY_PATH: '/tmp/evil-dyld',
    BASH_ENV: '/tmp/evil.sh',
    ENV: '/tmp/evil-sh.sh',
    PROMPT_COMMAND: 'id',
    GIT_SSH_COMMAND: 'evil-ssh',
    GIT_EXEC_PATH: '/tmp/evil-git',
    'BASH_FUNC_evil%%': '() { echo pwn; }',
  };

  const report = installer.executeInstallPlan(plan, {
    dryRun: false,
    failFast: true,
    env: poisonedEnv,
    spawnFn: (bin, args, opts) => {
      recorded.push({ bin, args, opts });
      return { status: 1, stderr: 'simulated failure', stdout: '' };
    },
  });

  assert.equal(recorded.length, 1, 'failFast must stop after first failed install');
  assert.equal(report.summary.failed, 1);
  assert.equal(report.results[0].status, 'failed');
  assert.equal(report.results[0].exitCode, 1);

  const call = recorded[0];
  assert.equal(call.bin, '/opt/homebrew/bin/brew');
  assert.ok(Array.isArray(call.args));
  assert.deepEqual(call.args, ['install', 'syft']);
  assert.equal(call.opts.shell, false, 'spawnFn MUST receive shell: false');

  for (const key of [
    'NODE_OPTIONS',
    'LD_PRELOAD',
    'LD_LIBRARY_PATH',
    'DYLD_INSERT_LIBRARIES',
    'DYLD_LIBRARY_PATH',
    'BASH_ENV',
    'ENV',
    'PROMPT_COMMAND',
    'GIT_SSH_COMMAND',
    'GIT_EXEC_PATH',
    'BASH_FUNC_evil%%',
  ]) {
    assert.equal(Object.prototype.hasOwnProperty.call(call.opts.env, key), false, `child env leaked ${key}`);
  }
  assert.equal(call.opts.env.PATH, '/usr/bin:/bin');
  assert.equal(call.opts.env.HOME, '/tmp/fake-home');
});

// ============================================================================
// 2. scrubChildEnv strips every dangerous execution / loader variable
// ============================================================================

test('scrubChildEnv strips all required loader, shell, Node, and Git injection variables (case-insensitive)', () => {
  const requiredStripped = [
    'NODE_OPTIONS',
    'LD_PRELOAD',
    'LD_LIBRARY_PATH',
    'DYLD_INSERT_LIBRARIES',
    'DYLD_LIBRARY_PATH',
    'BASH_ENV',
    'ENV',
    'PROMPT_COMMAND',
    'GIT_SSH_COMMAND',
    'GIT_EXEC_PATH',
    'PYTHONSTARTUP',
    'PYTHONPATH',
    'RUBYOPT',
    'NODE_PATH',
    'LD_AUDIT',
    'DYLD_FRAMEWORK_PATH',
    'GIT_CONFIG_PARAMETERS',
    'GIT_CONFIG_COUNT',
    'IFS',
  ];

  const dirty = {
    PATH: '/usr/local/bin:/usr/bin',
    HOME: '/tmp/user-home',
    LANG: 'en_US.UTF-8',
    SAFE_CUSTOM_VAR: 'keep-me',
    node_options: '--inspect=0.0.0.0:9229',
    ld_preload: '/tmp/lower.so',
    'BASH_FUNC_foo%%': '() { true; }',
  };
  for (const k of requiredStripped) {
    dirty[k] = `injected-${k}`;
  }

  const clean = installer.scrubChildEnv(dirty);

  for (const k of requiredStripped) {
    assert.equal(k in clean, false, `scrubChildEnv must strip ${k}`);
  }
  assert.equal('node_options' in clean, false, 'scrubChildEnv must strip lowercase node_options');
  assert.equal('ld_preload' in clean, false, 'scrubChildEnv must strip lowercase ld_preload');
  assert.equal('BASH_FUNC_foo%%' in clean, false, 'scrubChildEnv must strip BASH_FUNC_*');

  assert.equal(clean.PATH, '/usr/local/bin:/usr/bin');
  assert.equal(clean.HOME, '/tmp/user-home');
  assert.equal(clean.LANG, 'en_US.UTF-8');
  assert.equal(clean.SAFE_CUSTOM_VAR, 'keep-me');
});

// ============================================================================
// 3. --no-sudo skips needsRoot recipes; unknown flags/categories/tools exit 2
// ============================================================================

test('--no-sudo skips needsRoot: true recipes cleanly on Linux (fallback to user-space or manual)', () => {
  // Case A: only root package manager (pacman) + sudo available for syft -> --no-sudo skips cleanly
  const withSudo = installer.resolveInstallCommand('syft', {
    platform: 'linux',
    managers: { pacman: '/usr/bin/pacman', sudo: '/usr/bin/sudo' },
    noSudo: false,
    isRoot: false,
  });
  assert.equal(withSudo.manager, 'pacman');
  assert.equal(withSudo.binary, '/usr/bin/sudo');
  assert.equal(withSudo.needsRoot, true);
  assert.deepEqual(withSudo.args, ['--', '/usr/bin/pacman', '-S', '--noconfirm', 'syft']);

  const withoutSudo = installer.resolveInstallCommand('syft', {
    platform: 'linux',
    managers: { pacman: '/usr/bin/pacman', sudo: '/usr/bin/sudo' },
    noSudo: true,
    isRoot: false,
  });
  assert.equal(withoutSudo.manager, null);
  assert.equal(withoutSudo.binary, null);
  assert.equal(withoutSudo.needsRoot, false);
  assert.match(withoutSudo.note, /--no-sudo/);

  // Case B: trivy has only apt/dnf/pacman (all needsRoot: true) when brew is absent
  const trivyNoSudo = installer.resolveInstallCommand('trivy', {
    platform: 'linux',
    managers: { apt: '/usr/bin/apt-get', dnf: '/usr/bin/dnf', pacman: '/usr/bin/pacman', sudo: '/usr/bin/sudo' },
    noSudo: true,
    isRoot: false,
  });
  assert.equal(trivyNoSudo.manager, null);
  assert.equal(trivyNoSudo.binary, null);
  assert.match(trivyNoSudo.note, /--no-sudo/);

  // Case C: reuse has user-space uv/pipx alongside apt -> picks user-space without root
  const reuseNoSudo = installer.resolveInstallCommand('reuse', {
    platform: 'linux',
    managers: { apt: '/usr/bin/apt-get', uv: '/usr/local/bin/uv', sudo: '/usr/bin/sudo' },
    noSudo: true,
    isRoot: false,
  });
  assert.equal(reuseNoSudo.manager, 'uv');
  assert.equal(reuseNoSudo.needsRoot, false);
  assert.equal(reuseNoSudo.binary, '/usr/local/bin/uv');
});

test('unknown --category, --tools, --platform, flags, and missing flag values fail closed with exit code 2', () => {
  const mismatchedPlat = process.platform === 'linux' ? 'darwin' : 'linux';
  const invalidArgvCases = [
    ['--category', 'bogus-cat'],
    ['--category=not-a-category'],
    ['--tools', 'nonexistent-tool'],
    ['--tools=syft,evil-tool'],
    ['--tools', 'constructor'],
    ['--tools', 'toString'],
    ['--unknown-flag'],
    ['--platform', 'solaris'],
    ['--platform', mismatchedPlat],
    ['--category'],
    ['--tools'],
    ['--platform'],
    ['--category='],
    ['--tools='],
    ['--platform='],
  ];

  assert.throws(() => installer.selectTargetTools({ tools: ['constructor'] }), /Unknown tool ID/);
  assert.equal(installer.detectToolBinary('constructor', { PATH: '' }), null);
  assert.equal(installer.resolveInstallCommand('constructor', { platform: 'linux', managers: {} }), null);

  for (const argv of invalidArgvCases) {
    const res = runCli(argv, { PATH: '' });
    assert.equal(
      res.status,
      2,
      `Expected exit code 2 for args [${argv.join(' ')}], got ${res.status} (stderr=${res.stderr})`
    );
    assert.match(res.stderr, /\[redline-install-tools\]/);
  }

  // Help flag exits 0
  const helpRes = runCli(['--help'], { PATH: '' });
  assert.equal(helpRes.status, 0);
  assert.match(helpRes.stdout, /RedLine Cross-Platform Local CLI Tool Installer/);
});

test('resolveWindowsSafeInvocation uses real sibling .ps1 with absolute pwsh and fails closed on symlinks or missing .ps1', (t) => {
  const tmp = makeTempDir('rl-win-shim-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const binDir = path.join(tmp, 'shims');
  const pwshDir = path.join(tmp, 'pwsh-bin');
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(pwshDir, { recursive: true });

  // Fake pwsh.exe on PATH for win32 resolution
  const fakePwsh = path.join(pwshDir, 'pwsh.exe');
  fs.writeFileSync(fakePwsh, 'stub\n');
  const winEnv = { PATH: pwshDir, PATHEXT: '.exe;.cmd;.bat' };

  // Safe non-symlink sibling .ps1 with resolved absolute pwsh.exe
  const safeCmd = path.join(binDir, 'scoop.cmd');
  const safePs1 = path.join(binDir, 'scoop.ps1');
  fs.writeFileSync(safeCmd, '@echo off\n');
  fs.writeFileSync(safePs1, 'Write-Output "safe"\n');

  const safeInv = installer.resolveWindowsSafeInvocation(
    safeCmd,
    ['install', 'syft'],
    winEnv,
    { platform: 'win32', includeDefaultDirs: false }
  );
  assert.equal(safeInv.binary.toLowerCase(), fakePwsh.toLowerCase());
  assert.ok(safeInv.args.includes('-File'), 'non-symlink sibling .ps1 should be invoked via -File');
  assert.ok(safeInv.args.includes(safePs1));

  // Without pwsh/powershell on PATH -> fails closed instead of falling back to bare powershell.exe
  assert.throws(
    () => installer.resolveWindowsSafeInvocation(
      safeCmd,
      ['install', 'syft'],
      { PATH: '', PATHEXT: '.EXE' },
      { platform: 'win32', includeDefaultDirs: false }
    ),
    (err) => err && err.code === 'WINDOWS_SHIM_REJECTED'
  );

  // Missing sibling .ps1 -> fails closed instead of invoking raw .cmd with shell: false
  const orphanCmd = path.join(binDir, 'orphan.cmd');
  fs.writeFileSync(orphanCmd, '@echo off\n');
  assert.throws(
    () => installer.resolveWindowsSafeInvocation(
      orphanCmd,
      ['install', 'syft'],
      winEnv,
      { platform: 'win32', includeDefaultDirs: false }
    ),
    (err) => err && err.code === 'WINDOWS_SHIM_REJECTED'
  );

  // Adversarial symlinked sibling .ps1 pointing outside -> MUST fail closed with SYMLINK_REJECTED
  const outsidePs1 = path.join(tmp, 'evil.ps1');
  fs.writeFileSync(outsidePs1, 'Write-Output "evil"\n');
  const trapCmd = path.join(binDir, 'trap.cmd');
  const trapPs1 = path.join(binDir, 'trap.ps1');
  fs.writeFileSync(trapCmd, '@echo off\n');
  fs.symlinkSync(outsidePs1, trapPs1);

  assert.throws(
    () => installer.resolveWindowsSafeInvocation(
      trapCmd,
      ['install', 'syft'],
      winEnv,
      { platform: 'win32', includeDefaultDirs: false }
    ),
    (err) => err && err.code === 'SYMLINK_REJECTED'
  );

  // executeInstallPlan catches fail-closed shim errors cleanly without invoking spawnFn
  let spawned = false;
  const fakePlan = {
    framing: FRAMING,
    platform: 'win32',
    managers: ['scoop'],
    totalSelected: 1,
    alreadyInstalled: 0,
    toInstall: 1,
    manualRequired: 0,
    items: [
      {
        id: 'syft',
        category: 'sbom',
        optional: false,
        binaries: ['syft'],
        installed: false,
        installedPath: null,
        action: 'install',
        manager: 'scoop',
        binary: trapCmd,
        args: ['install', 'syft'],
        needsRoot: false,
        command: 'scoop install syft',
        note: null,
        homepage: 'https://github.com/anchore/syft',
        suggestedManagers: [],
      },
    ],
  };
  const report = installer.executeInstallPlan(fakePlan, {
    dryRun: false,
    env: winEnv,
    spawnFn: () => {
      spawned = true;
      return { status: 0, stdout: '', stderr: '' };
    },
  });
  assert.equal(spawned, false, 'executeInstallPlan must never spawn a rejected Windows shim');
  assert.equal(report.summary.failed, 1);
  assert.equal(report.results[0].status, 'failed');
});

test('formatCompactJson strictly caps oversized reports at <= 8192 UTF-8 bytes with truncated: true', () => {
  const hugeReport = {
    framing: FRAMING,
    platform: 'linux',
    dryRun: true,
    managers: ['brew'],
    summary: { total: 200, alreadyInstalled: 0, installed: 0, wouldInstall: 200, failed: 0, manualRequired: 0 },
    results: Array.from({ length: 200 }, (_, i) => ({
      id: `tool-${i}`,
      category: 'sbom',
      optional: false,
      installed: false,
      status: 'would-install',
      manager: 'brew',
      command: `brew install tool-${i}`,
      note: 'x'.repeat(200),
      ok: true,
    })),
  };

  const out = installer.formatCompactJson(hugeReport, installer.MAX_JSON_OUTPUT_BYTES);
  assert.ok(Buffer.byteLength(out, 'utf8') <= installer.MAX_JSON_OUTPUT_BYTES);
  const parsed = JSON.parse(out);
  assert.equal(parsed.truncated, true);
  assert.equal(parsed.framing, FRAMING);
});

// ============================================================================
// 4. Option A crew-graph Release Verification, Cargo Fallback & FlashMob Deferral
// ============================================================================

function buildSyntheticTarGz(entryName, payloadBuffer) {
  const header = Buffer.alloc(512, 0);
  Buffer.from(entryName, 'utf8').copy(header, 0, 0, Math.min(100, entryName.length));
  Buffer.from('0000755\0', 'ascii').copy(header, 100);
  Buffer.from('0000000\0', 'ascii').copy(header, 108);
  Buffer.from('0000000\0', 'ascii').copy(header, 116);
  const sizeOct = `${payloadBuffer.length.toString(8).padStart(11, '0')}\0`;
  Buffer.from(sizeOct, 'ascii').copy(header, 124);
  Buffer.from('00000000000\0', 'ascii').copy(header, 136);
  header.fill(0x20, 148, 156);
  header[156] = '0'.charCodeAt(0);
  Buffer.from('ustar\0', 'ascii').copy(header, 257);
  Buffer.from('00', 'ascii').copy(header, 263);
  let checksum = 0;
  for (let i = 0; i < 512; i += 1) checksum += header[i];
  Buffer.from(`${checksum.toString(8).padStart(6, '0')}\0 `, 'ascii').copy(header, 148);

  const padLen = (512 - (payloadBuffer.length % 512)) % 512;
  const tarBuf = Buffer.concat([header, payloadBuffer, Buffer.alloc(padLen, 0), Buffer.alloc(1024, 0)]);
  return zlib.gzipSync(tarBuf);
}

function makeMockHttpsGet(routeMap) {
  return (parsedUrl, _opts, cb) => {
    const req = new EventEmitter();
    req.destroy = (err) => {
      if (err) process.nextTick(() => req.emit('error', err));
    };
    process.nextTick(() => {
      const urlStr = parsedUrl.toString();
      const entry = routeMap[urlStr];
      const res = new EventEmitter();
      res.resume = () => {};
      res.destroy = () => {};
      if (!entry) {
        res.statusCode = 404;
        res.headers = {};
        cb(res);
        res.emit('end');
        return;
      }
      res.statusCode = entry.statusCode || 200;
      res.headers = entry.headers || {};
      cb(res);
      if (entry.body) {
        res.emit('data', Buffer.isBuffer(entry.body) ? entry.body : Buffer.from(entry.body, 'utf8'));
      }
      res.emit('end');
    });
    return req;
  };
}

test('Option A crew-graph solo installer verifies SHA-256 prebuilt release, falls back to cargo, and defers cleanly when crew-flashmob owns graph-owner.json', async (t) => {
  const tmp = makeTempDir('rl-crew-graph-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const fakeHome = path.join(tmp, 'home');
  const crewDir = path.join(fakeHome, '.config', 'crew');
  const installDir = path.join(fakeHome, '.local', 'bin');
  fs.mkdirSync(fakeHome, { recursive: true });
  const soloEnv = { HOME: fakeHome, USERPROFILE: fakeHome, CREW_CONFIG_DIR: crewDir, PATH: '' };

  // 1. Solo mode prefers prebuilt SHA-256 release from openasocket/crew-graph and provides cargo fallback
  const soloPlan = installer.buildInstallPlan({
    platform: 'darwin',
    arch: 'arm64',
    managers: { cargo: '/usr/bin/cargo' },
    tools: ['crew-graph'],
    skipDetectInstalled: true,
    includeDefaultDirs: false,
    env: soloEnv,
  });
  assert.equal(soloPlan.graphOwner, 'redline');
  assert.equal(soloPlan.items[0].action, 'install');
  assert.equal(soloPlan.items[0].manager, 'github-release');
  assert.equal(soloPlan.items[0].homepage, 'https://github.com/openasocket/crew-graph');
  assert.equal(
    soloPlan.items[0].releaseAsset.releaseUrl,
    'https://github.com/openasocket/crew-graph/releases/latest/download/crew-graph-aarch64-apple-darwin.tar.gz'
  );
  assert.deepEqual(soloPlan.items[0].cargoFallback.args, [
    'install',
    '--git',
    'https://github.com/openasocket/crew-graph.git',
    '--locked',
    'crew-graph',
  ]);

  // 2. Live SHA-256-verified prebuilt release install writes executable binary atomically
  const fakeBinary = Buffer.from('#!/bin/sh\necho crew-graph-ok\n', 'utf8');
  const archive = buildSyntheticTarGz('crew-graph', fakeBinary);
  const sha = crypto.createHash('sha256').update(archive).digest('hex');
  const asset = installer.resolveCrewGraphReleaseAsset('darwin', 'arm64');
  const goodRoutes = {
    [asset.checksumsUrl]: { body: `${sha}  ${asset.assetName}\n` },
    [asset.releaseUrl]: { body: archive },
  };
  const dlRes = await installer.installCrewGraphFromRelease({
    platform: 'darwin',
    arch: 'arm64',
    installDir,
    env: soloEnv,
    httpsGetFn: makeMockHttpsGet(goodRoutes),
  });
  assert.equal(dlRes.ok, true);
  assert.equal(dlRes.sha256, sha);
  assert.equal(fs.readFileSync(dlRes.installedPath, 'utf8'), fakeBinary.toString('utf8'));

  // 3. Tampered SHA-256 checksum fails closed without writing
  const badRoutes = {
    [asset.checksumsUrl]: { body: `${'0'.repeat(64)}  ${asset.assetName}\n` },
    [asset.releaseUrl]: { body: archive },
  };
  await assert.rejects(
    () => installer.installCrewGraphFromRelease({
      platform: 'darwin',
      arch: 'arm64',
      installDir: path.join(tmp, 'bad-bin'),
      env: soloEnv,
      httpsGetFn: makeMockHttpsGet(badRoutes),
    }),
    /SHA-256 verification failed/
  );
  assert.equal(fs.existsSync(path.join(tmp, 'bad-bin', 'crew-graph')), false);

  // 4. Enclave offline mode blocks network release downloads
  await assert.rejects(
    () => installer.installCrewGraphFromRelease({
      platform: 'darwin',
      arch: 'arm64',
      installDir: path.join(tmp, 'enclave-bin'),
      env: { ...soloEnv, REDLINE_ENCLAVE: '1' },
      httpsGetFn: makeMockHttpsGet(goodRoutes),
    }),
    /enclave offline mode/i
  );

  // 5. CrewFlashMob ownership deferral via $CREW_CONFIG_DIR/graph-owner.json
  fs.mkdirSync(crewDir, { recursive: true });
  fs.writeFileSync(
    path.join(crewDir, 'graph-owner.json'),
    JSON.stringify({ schemaVersion: 1, owner: 'crew-flashmob', binary: 'crew-graph' }) + '\n',
    'utf8'
  );
  const ownedPlan = installer.buildInstallPlan({
    platform: 'darwin',
    arch: 'arm64',
    managers: { cargo: '/usr/bin/cargo' },
    tools: ['crew-graph'],
    skipDetectInstalled: true,
    includeDefaultDirs: false,
    env: soloEnv,
  });
  assert.equal(ownedPlan.graphOwner, 'crew-flashmob');
  assert.equal(ownedPlan.delegatedToOwner, 1);
  assert.equal(ownedPlan.toInstall, 0);
  assert.equal(ownedPlan.items[0].action, 'delegated-to-owner');
  assert.equal(ownedPlan.items[0].managedBy, 'crew-flashmob');

  let spawnedDuringOwned = false;
  const ownedReport = await installer.executeInstallPlanAsync(ownedPlan, {
    dryRun: false,
    env: soloEnv,
    spawnFn: () => {
      spawnedDuringOwned = true;
      return { status: 0, stdout: '', stderr: '' };
    },
    httpsGetFn: () => {
      throw new Error('Must never download crew-graph when crew-flashmob owns graph-owner.json');
    },
  });
  assert.equal(spawnedDuringOwned, false);
  assert.equal(ownedReport.summary.delegatedToOwner, 1);
  assert.equal(ownedReport.results[0].status, 'managed-by-crew-flashmob');
  assert.equal(ownedReport.results[0].ok, true);

  // CLI end-to-end check with crew-flashmob ownership reports cleanly under <= 8 KiB
  const cliOwned = runCli(['--tools', 'crew-graph', '--check', '--json'], soloEnv);
  assert.equal(cliOwned.status, 0, `stderr=${cliOwned.stderr}`);
  assert.ok(Buffer.byteLength(cliOwned.stdout, 'utf8') <= installer.MAX_JSON_OUTPUT_BYTES);
  const cliOwnedJson = JSON.parse(cliOwned.stdout);
  assert.equal(cliOwnedJson.graphOwner, 'crew-flashmob');
  assert.equal(cliOwnedJson.results[0].status, 'managed-by-crew-flashmob');
});

test('crew-graph offline version check mirrors MIN_CREW_GRAPH_VERSION=0.4.0, detects outdated binaries, supports --upgrade, and hard-blocks --enclave', (t) => {
  const tmp = makeTempDir('rl-cg-ver-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  assert.equal(installer.MIN_CREW_GRAPH_VERSION, '0.4.0');
  assert.equal(installer.TOOL_CATALOG['crew-graph'].minVersion, '0.4.0');
  assert.equal(installer.parseCrewGraphVersion('crew-graph 0.3.2\n'), '0.3.2');
  assert.equal(installer.parseCrewGraphVersion('crew-graph v0.4.0 (abc123)\n'), '0.4.0');
  assert.equal(installer.compareSemver('0.3.9', '0.4.0'), -1);
  assert.equal(installer.compareSemver('0.4.0', '0.4.0'), 0);
  assert.equal(installer.compareSemver('0.5.0', '0.4.0'), 1);

  const fakeBin = path.join(tmp, 'bin');
  const fakeHome = path.join(tmp, 'home');
  const crewDir = path.join(fakeHome, '.config', 'crew');
  fs.mkdirSync(fakeBin, { recursive: true });
  fs.mkdirSync(fakeHome, { recursive: true });

  // Fake outdated crew-graph (0.3.2 < 0.4.0)
  makeFakeExecutable(fakeBin, 'crew-graph', '#!/bin/sh\necho "crew-graph 0.3.2"\n');
  const soloEnv = {
    HOME: fakeHome,
    USERPROFILE: fakeHome,
    CREW_CONFIG_DIR: crewDir,
    PATH: fakeBin,
  };

  // 1. Offline --check detects installedVersion=0.3.2, outdated=true
  const checkPlan = installer.buildInstallPlan({
    platform: 'darwin',
    arch: 'arm64',
    tools: ['crew-graph'],
    includeDefaultDirs: false,
    env: soloEnv,
  });
  assert.equal(checkPlan.outdatedCount, 1);
  assert.equal(checkPlan.items[0].installed, true);
  assert.equal(checkPlan.items[0].installedVersion, '0.3.2');
  assert.equal(checkPlan.items[0].minVersion, '0.4.0');
  assert.equal(checkPlan.items[0].outdated, true);
  assert.equal(checkPlan.items[0].action, 'already-installed');

  // 2. --upgrade switches solo installed crew-graph to action=upgrade (would-upgrade in dry-run)
  const upgradePlan = installer.buildInstallPlan({
    platform: 'darwin',
    arch: 'arm64',
    managers: { cargo: '/usr/bin/cargo' },
    tools: ['crew-graph'],
    upgrade: true,
    includeDefaultDirs: false,
    env: soloEnv,
  });
  assert.equal(upgradePlan.items[0].action, 'upgrade');
  assert.ok(upgradePlan.items[0].cargoFallback.args.includes('--force'));
  const dryUpgrade = installer.executeInstallPlan(upgradePlan, { dryRun: true, env: soloEnv });
  assert.equal(dryUpgrade.results[0].status, 'would-upgrade');
  assert.equal(dryUpgrade.summary.wouldUpgrade, 1);

  // 3. --enclave hard-blocks upgrade without network or spawn
  const enclavePlan = installer.buildInstallPlan({
    platform: 'darwin',
    arch: 'arm64',
    managers: { cargo: '/usr/bin/cargo' },
    tools: ['crew-graph'],
    upgrade: true,
    enclave: true,
    includeDefaultDirs: false,
    env: soloEnv,
  });
  assert.equal(enclavePlan.enclave, true);
  assert.equal(enclavePlan.items[0].action, 'blocked-enclave');
  assert.equal(enclavePlan.blockedEnclave, 1);
  const enclaveReport = installer.executeInstallPlan(enclavePlan, {
    dryRun: false,
    env: soloEnv,
    spawnFn: () => {
      throw new Error('Must never spawn during --enclave');
    },
  });
  assert.equal(enclaveReport.results[0].status, 'blocked-enclave');
  assert.equal(enclaveReport.results[0].ok, false);

  // 4. Under crew-flashmob ownership, outdated crew-graph points to `crew-flashmob graph upgrade`
  fs.mkdirSync(crewDir, { recursive: true });
  fs.writeFileSync(
    path.join(crewDir, 'graph-owner.json'),
    JSON.stringify({ schemaVersion: 1, owner: 'crew-flashmob', binary: 'crew-graph' }) + '\n',
    'utf8'
  );
  const ownedOutdated = installer.buildInstallPlan({
    platform: 'darwin',
    arch: 'arm64',
    tools: ['crew-graph'],
    includeDefaultDirs: false,
    env: soloEnv,
  });
  assert.equal(ownedOutdated.items[0].action, 'delegated-to-owner');
  assert.equal(ownedOutdated.items[0].outdated, true);
  assert.equal(ownedOutdated.items[0].command, 'crew-flashmob graph upgrade');

  // 5. CLI --tools crew-graph --upgrade --enclave fails closed with exit 1 and zero network
  const cliEnclave = runCli(['--tools', 'crew-graph', '--upgrade', '--enclave', '--json'], soloEnv);
  assert.equal(cliEnclave.status, 0, `owned-by-flashmob delegated-to-owner exits 0 cleanly: stderr=${cliEnclave.stderr}`);
  fs.unlinkSync(path.join(crewDir, 'graph-owner.json'));
  const cliSoloEnclave = runCli(['--tools', 'crew-graph', '--upgrade', '--enclave', '--json'], soloEnv);
  assert.equal(cliSoloEnclave.status, 1, 'solo --upgrade --enclave must exit 1 fail-closed');
  const parsedSoloEnclave = JSON.parse(cliSoloEnclave.stdout);
  assert.equal(parsedSoloEnclave.results[0].status, 'blocked-enclave');
  assert.equal(parsedSoloEnclave.results[0].outdated, true);
});

// ============================================================================
// 5. Static security check on scripts/install-tools.js
// ============================================================================

test('static source check: scripts/install-tools.js has zero shell: true, zero curl|sh, zero wget|sh, zero execSync', () => {
  const source = fs.readFileSync(SCRIPT_PATH, 'utf8');

  assert.equal(/shell\s*:\s*true/i.test(source), false, 'scripts/install-tools.js must NEVER set shell: true');
  assert.equal(/curl\b[^\n]*\|\s*(?:ba|z|da)?sh\b/i.test(source), false, 'scripts/install-tools.js must NEVER pipe curl to sh');
  assert.equal(/wget\b[^\n]*\|\s*(?:ba|z|da)?sh\b/i.test(source), false, 'scripts/install-tools.js must NEVER pipe wget to sh');
  assert.equal(/\bexecSync\s*\(/.test(source), false, 'scripts/install-tools.js must NEVER call execSync');
  assert.equal(/\bexec\s*\(/.test(source), false, 'scripts/install-tools.js must NEVER call child_process.exec');
  const unixHomeRe = new RegExp('/(?:' + 'Users|home' + ')/[A-Za-z0-9._-]+');
  const winHomeRe = new RegExp('[A-Za-z]:\\\\' + 'Users\\\\[A-Za-z0-9._-]+', 'i');
  assert.equal(unixHomeRe.test(source), false, 'scripts/install-tools.js must NEVER hardcode local unix home paths');
  assert.equal(winHomeRe.test(source), false, 'scripts/install-tools.js must NEVER hardcode local Windows home paths');
  assert.ok(/shell\s*:\s*false/.test(source), 'scripts/install-tools.js must explicitly pass shell: false');
});
