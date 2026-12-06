#!/usr/bin/env node
'use strict';
// RedLine Cross-Platform Local CLI Tool Installer (macOS / Linux / Windows).
// Strictly user-invoked installer for SBOM and license-audit CLIs used by RedLine.
// Never auto-executed by hooks or engine runs.
// Security invariants:
//   - shell: false everywhere (strict argv arrays, zero piped network scripts)
//   - scrubbed child environment (strips NODE_OPTIONS, LD_*, DYLD_*, BASH_ENV, ENV, PROMPT_COMMAND, GIT_*)
//   - symlink checks via lib/fs-safe.js on local shim resolution
//   - compact --json output strictly capped at <= 8 KiB
//   - exit code 2 on unknown flags, categories, tools, or platforms

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const {
  assertNoSymlinkAncestors,
  assertRealOrMissingNoSymlink,
} = require('../lib/fs-safe');
const { resolveWindowsPathExts } = require('../hooks/tooling');
const { FRAMING, homeDir } = require('../hooks/lib');

const MAX_JSON_OUTPUT_BYTES = 8192;

const VALID_CATEGORIES = Object.freeze(new Set(['sbom', 'license', 'web', 'core', 'optional', 'all']));
const CORE_CATEGORIES = Object.freeze(new Set(['sbom', 'license']));

const SCRUBBED_ENV_KEYS = Object.freeze(new Set([
  'NODE_OPTIONS',
  'NODE_PATH',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'DYLD_FRAMEWORK_PATH',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
  'IFS',
  'PYTHONSTARTUP',
  'PYTHONPATH',
  'RUBYOPT',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
  'GIT_CONFIG_PARAMETERS',
  'GIT_CONFIG_COUNT',
]));

const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);

const TOOL_CATALOG = Object.freeze({
  syft: Object.freeze({
    id: 'syft',
    category: 'sbom',
    optional: false,
    binaries: Object.freeze(['syft']),
    description: 'SBOM generator (SPDX / CycloneDX)',
  }),
  trivy: Object.freeze({
    id: 'trivy',
    category: 'sbom',
    optional: false,
    binaries: Object.freeze(['trivy']),
    description: 'SBOM, license & dependency scanner',
  }),
  'cargo-deny': Object.freeze({
    id: 'cargo-deny',
    category: 'license',
    optional: false,
    binaries: Object.freeze(['cargo-deny']),
    description: 'Rust Cargo license & policy checker',
  }),
  reuse: Object.freeze({
    id: 'reuse',
    category: 'license',
    optional: false,
    binaries: Object.freeze(['reuse']),
    description: 'FSFE REUSE SPDX header & license linter',
  }),
  'scancode-toolkit': Object.freeze({
    id: 'scancode-toolkit',
    category: 'optional',
    optional: true,
    binaries: Object.freeze(['scancode']),
    description: 'Deep source license & copyright scanner (optional)',
  }),
  playwright: Object.freeze({
    id: 'playwright',
    category: 'web',
    optional: true,
    binaries: Object.freeze(['playwright']),
    description: 'Headless Chromium browser automation for live web privacy scanning (optional)',
  }),
});

// Each strategy specifies:
//   manager: key in PACKAGE_MANAGER_BINARIES
//   args: strict argv array passed with shell: false
//   needsRoot?: true when Linux system package manager requires root/sudo
//   note?: optional platform guidance
const TOOL_INSTALL_RECIPES = Object.freeze({
  syft: Object.freeze({
    homepage: 'https://github.com/anchore/syft',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'syft']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'syft']) }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'syft']), needsRoot: true }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze(['install', '--id', 'Anchore.Syft', '-e', '--accept-package-agreements', '--accept-source-agreements']),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'syft']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'syft', '-y']) }),
    ]),
  }),
  trivy: Object.freeze({
    homepage: 'https://trivy.dev/latest/getting-started/installation/',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'trivy']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'trivy']) }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'trivy']), needsRoot: true }),
      Object.freeze({ manager: 'dnf', args: Object.freeze(['install', '-y', 'trivy']), needsRoot: true }),
      Object.freeze({ manager: 'apt', args: Object.freeze(['install', '-y', 'trivy']), needsRoot: true }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze(['install', '--id', 'AquaSecurity.Trivy', '-e', '--accept-package-agreements', '--accept-source-agreements']),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'trivy']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'trivy', '-y']) }),
    ]),
  }),
  'cargo-deny': Object.freeze({
    homepage: 'https://embarkstudios.github.io/cargo-deny/',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'cargo-deny']) }),
      Object.freeze({ manager: 'cargo', args: Object.freeze(['install', '--locked', 'cargo-deny']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'cargo', args: Object.freeze(['install', '--locked', 'cargo-deny']) }),
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'cargo-deny']) }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'cargo-deny']), needsRoot: true }),
      Object.freeze({ manager: 'dnf', args: Object.freeze(['install', '-y', 'cargo-deny']), needsRoot: true }),
    ]),
    win32: Object.freeze([
      Object.freeze({ manager: 'cargo', args: Object.freeze(['install', '--locked', 'cargo-deny']) }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'cargo-deny']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'cargo-deny', '-y']) }),
    ]),
  }),
  reuse: Object.freeze({
    homepage: 'https://reuse.software/',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'reuse']) }),
      Object.freeze({ manager: 'uv', args: Object.freeze(['tool', 'install', 'reuse']) }),
      Object.freeze({ manager: 'pipx', args: Object.freeze(['install', 'reuse']) }),
      Object.freeze({ manager: 'pip', args: Object.freeze(['-m', 'pip', 'install', '--user', 'reuse']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'uv', args: Object.freeze(['tool', 'install', 'reuse']) }),
      Object.freeze({ manager: 'pipx', args: Object.freeze(['install', 'reuse']) }),
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'reuse']) }),
      Object.freeze({ manager: 'pip', args: Object.freeze(['-m', 'pip', 'install', '--user', 'reuse']) }),
      Object.freeze({ manager: 'apt', args: Object.freeze(['install', '-y', 'reuse']), needsRoot: true }),
      Object.freeze({ manager: 'dnf', args: Object.freeze(['install', '-y', 'reuse']), needsRoot: true }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'reuse']), needsRoot: true }),
    ]),
    win32: Object.freeze([
      Object.freeze({ manager: 'uv', args: Object.freeze(['tool', 'install', 'reuse']) }),
      Object.freeze({ manager: 'pipx', args: Object.freeze(['install', 'reuse']) }),
      Object.freeze({ manager: 'pip', args: Object.freeze(['-m', 'pip', 'install', '--user', 'reuse']) }),
    ]),
  }),
  'scancode-toolkit': Object.freeze({
    homepage: 'https://scancode-toolkit.readthedocs.io/',
    darwin: Object.freeze([
      Object.freeze({ manager: 'uv', args: Object.freeze(['tool', 'install', 'scancode-toolkit']) }),
      Object.freeze({ manager: 'pipx', args: Object.freeze(['install', 'scancode-toolkit']) }),
      Object.freeze({ manager: 'pip', args: Object.freeze(['-m', 'pip', 'install', '--user', 'scancode-toolkit']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'uv', args: Object.freeze(['tool', 'install', 'scancode-toolkit']) }),
      Object.freeze({ manager: 'pipx', args: Object.freeze(['install', 'scancode-toolkit']) }),
      Object.freeze({ manager: 'pip', args: Object.freeze(['-m', 'pip', 'install', '--user', 'scancode-toolkit']) }),
    ]),
    win32: Object.freeze([
      Object.freeze({ manager: 'uv', args: Object.freeze(['tool', 'install', 'scancode-toolkit']) }),
      Object.freeze({ manager: 'pipx', args: Object.freeze(['install', 'scancode-toolkit']) }),
      Object.freeze({ manager: 'pip', args: Object.freeze(['-m', 'pip', 'install', '--user', 'scancode-toolkit']) }),
    ]),
  }),
  playwright: Object.freeze({
    homepage: 'https://playwright.dev/',
    darwin: Object.freeze([
      Object.freeze({
        manager: 'npm',
        args: Object.freeze(['install', '-g', 'playwright']),
        note: 'Run `playwright install chromium` afterward to provision the headless Chromium binary.',
      }),
    ]),
    linux: Object.freeze([
      Object.freeze({
        manager: 'npm',
        args: Object.freeze(['install', '-g', 'playwright']),
        note: 'Run `playwright install chromium` afterward to provision the headless Chromium binary.',
      }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'npm',
        args: Object.freeze(['install', '-g', 'playwright']),
        note: 'Run `playwright install chromium` afterward to provision the headless Chromium binary.',
      }),
    ]),
  }),
});

const PACKAGE_MANAGER_BINARIES = Object.freeze({
  brew: Object.freeze(['brew']),
  cargo: Object.freeze(['cargo']),
  npm: Object.freeze(['npm']),
  uv: Object.freeze(['uv']),
  pipx: Object.freeze(['pipx']),
  pip: Object.freeze(['python3', 'python', 'py']),
  apt: Object.freeze(['apt-get']),
  dnf: Object.freeze(['dnf']),
  pacman: Object.freeze(['pacman']),
  winget: Object.freeze(['winget']),
  scoop: Object.freeze(['scoop']),
  choco: Object.freeze(['choco']),
  sudo: Object.freeze(['sudo']),
});

const LINUXBREW_BIN_DIR = path.join('/', 'home', 'linuxbrew', '.linuxbrew', 'bin');

function scrubChildEnv(env = process.env) {
  const clean = {};
  for (const [k, v] of Object.entries(env || {})) {
    const upper = k.toUpperCase();
    if (
      SCRUBBED_ENV_KEYS.has(upper) ||
      upper.startsWith('BASH_FUNC_') ||
      upper.startsWith('LD_') ||
      upper.startsWith('DYLD_')
    ) {
      continue;
    }
    clean[k] = v;
  }
  return clean;
}

function findExecutable(binName, env = process.env, options = {}) {
  if (typeof binName !== 'string' || !/^[A-Za-z0-9._-]+$/.test(binName)) {
    return null;
  }
  const platform = options.platform || process.platform;
  const isWin = platform === 'win32';
  const home = homeDir(env);
  const pathSep = isWin ? ';' : ':';
  const rawPath = (env && (env.PATH || env.Path)) || '';
  const rawDirs = String(rawPath).split(pathSep).filter(Boolean);
  const extraDirs = options.includeDefaultDirs === false
    ? []
    : (isWin
      ? [
        path.join(home, 'scoop', 'shims'),
        path.join(home, '.cargo', 'bin'),
        path.join(home, '.local', 'bin'),
      ]
      : [
        '/opt/homebrew/bin',
        '/usr/local/bin',
        LINUXBREW_BIN_DIR,
        path.join(home, '.cargo', 'bin'),
        path.join(home, '.local', 'bin'),
      ]);
  const dirs = [...new Set([...rawDirs, ...extraDirs])];
  const exts = isWin ? resolveWindowsPathExts(env) : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binName}${ext}` : binName);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      } catch {
        // continue scanning candidate directories
      }
    }
  }
  return null;
}

function detectPackageManagers(env = process.env, options = {}) {
  const platform = options.platform || process.platform;
  const detected = {};
  for (const [mgr, bins] of Object.entries(PACKAGE_MANAGER_BINARIES)) {
    for (const bin of bins) {
      const found = findExecutable(bin, env, {
        platform,
        includeDefaultDirs: options.includeDefaultDirs,
      });
      if (found) {
        detected[mgr] = found;
        break;
      }
    }
  }
  return detected;
}

function detectToolBinary(toolId, env = process.env, options = {}) {
  if (!hasOwn(TOOL_CATALOG, toolId)) return null;
  const spec = TOOL_CATALOG[toolId];
  if (!spec) return null;
  for (const bin of spec.binaries) {
    const found = findExecutable(bin, env, options);
    if (found) return found;
  }
  return null;
}

function normalizePlatform(rawPlatform) {
  const p = String(rawPlatform || process.platform).trim().toLowerCase();
  if (p === 'macos' || p === 'mac' || p === 'osx' || p === 'darwin') return 'darwin';
  if (p === 'linux') return 'linux';
  if (p === 'windows' || p === 'win' || p === 'win32') return 'win32';
  throw new Error(`Unsupported platform "${rawPlatform}". Expected darwin, linux, or win32.`);
}

function selectTargetTools({ tools = [], categories = [], defaultScope = 'core' } = {}) {
  const allIds = Object.keys(TOOL_CATALOG);

  for (const cat of categories) {
    if (!VALID_CATEGORIES.has(cat)) {
      throw new Error(`Unknown category "${cat}". Valid categories: sbom, license, web, core, optional, all`);
    }
  }

  if (tools.length > 0) {
    const unknown = tools.filter((id) => !hasOwn(TOOL_CATALOG, id));
    if (unknown.length > 0) {
      throw new Error(`Unknown tool ID(s): ${unknown.join(', ')}. Valid IDs: ${allIds.join(', ')}`);
    }
    return [...new Set(tools)];
  }

  if (categories.length === 0) {
    if (defaultScope === 'all') return allIds;
    return allIds.filter((id) => CORE_CATEGORIES.has(TOOL_CATALOG[id].category));
  }

  if (categories.includes('all')) {
    return allIds;
  }

  const wantedCats = new Set();
  for (const cat of categories) {
    if (cat === 'core') {
      for (const c of CORE_CATEGORIES) wantedCats.add(c);
    } else {
      wantedCats.add(cat);
    }
  }
  return allIds.filter((id) => wantedCats.has(TOOL_CATALOG[id].category));
}

function resolveInstallCommand(toolId, {
  platform = process.platform,
  managers = {},
  noSudo = false,
  isRoot = (typeof process.getuid === 'function' ? process.getuid() === 0 : false),
} = {}) {
  const plat = normalizePlatform(platform);
  if (!hasOwn(TOOL_INSTALL_RECIPES, toolId)) return null;
  const recipe = TOOL_INSTALL_RECIPES[toolId];
  if (!recipe) return null;
  const strategies = recipe[plat] || [];
  let skippedRootCount = 0;

  for (const strat of strategies) {
    const mgrBin = managers[strat.manager];
    if (!mgrBin) continue;

    if (strat.needsRoot && plat === 'linux' && !isRoot) {
      if (noSudo || !managers.sudo) {
        skippedRootCount += 1;
        continue;
      }
      return {
        manager: strat.manager,
        binary: managers.sudo,
        args: ['--', mgrBin, ...strat.args],
        needsRoot: true,
        display: `sudo ${path.basename(mgrBin)} ${strat.args.join(' ')}`,
        note: strat.note || null,
        homepage: recipe.homepage,
      };
    }

    return {
      manager: strat.manager,
      binary: mgrBin,
      args: [...strat.args],
      needsRoot: Boolean(strat.needsRoot),
      display: `${path.basename(mgrBin)} ${strat.args.join(' ')}`,
      note: strat.note || null,
      homepage: recipe.homepage,
    };
  }

  const note = skippedRootCount > 0 && noSudo
    ? `Skipped root-only manager(s) due to --no-sudo for ${toolId} on ${plat}. Install via user-space manager or manually: ${recipe.homepage}`
    : `No supported package manager found on PATH for ${toolId} on ${plat}. Install manually: ${recipe.homepage}`;

  return {
    manager: null,
    binary: null,
    args: [],
    needsRoot: false,
    display: null,
    note,
    homepage: recipe.homepage,
    suggestedManagers: [...new Set(strategies.map((s) => s.manager))],
  };
}

function buildInstallPlan(options = {}) {
  const env = options.env || process.env;
  const platform = normalizePlatform(options.platform || process.platform);
  const managers = options.managers || detectPackageManagers(env, {
    platform,
    includeDefaultDirs: options.includeDefaultDirs,
  });
  const selectedIds = selectTargetTools({
    tools: options.tools || [],
    categories: options.categories || [],
    defaultScope: options.defaultScope || (options.checkOnly ? 'all' : 'core'),
  });
  const noSudo = Boolean(options.noSudo);
  const isRoot = typeof options.isRoot === 'boolean'
    ? options.isRoot
    : (typeof process.getuid === 'function' ? process.getuid() === 0 : false);

  const items = selectedIds.map((id) => {
    const spec = TOOL_CATALOG[id];
    const installedPath = options.skipDetectInstalled
      ? null
      : detectToolBinary(id, env, { platform, includeDefaultDirs: options.includeDefaultDirs });
    const plan = resolveInstallCommand(id, { platform, managers, noSudo, isRoot });
    return {
      id,
      category: spec.category,
      optional: spec.optional,
      binaries: [...spec.binaries],
      installed: Boolean(installedPath),
      installedPath: installedPath || null,
      action: installedPath
        ? 'already-installed'
        : (plan && plan.binary ? 'install' : 'manual-required'),
      manager: plan ? plan.manager : null,
      binary: plan ? plan.binary : null,
      args: plan ? plan.args : [],
      needsRoot: Boolean(plan && plan.needsRoot),
      command: plan ? plan.display : null,
      note: plan ? plan.note : null,
      homepage: plan ? plan.homepage : null,
      suggestedManagers: (plan && plan.suggestedManagers) || [],
    };
  });

  return {
    framing: FRAMING,
    platform,
    managers: Object.keys(managers).sort(),
    totalSelected: items.length,
    alreadyInstalled: items.filter((i) => i.installed).length,
    toInstall: items.filter((i) => i.action === 'install').length,
    manualRequired: items.filter((i) => i.action === 'manual-required').length,
    items,
  };
}

function resolveWindowsSafeInvocation(binary, args, env = process.env, options = {}) {
  const platform = options.platform || process.platform;
  if (platform !== 'win32' || typeof binary !== 'string') {
    return { binary, args };
  }
  const lower = binary.toLowerCase();
  if (!lower.endsWith('.cmd') && !lower.endsWith('.bat')) {
    return { binary, args };
  }
  // Fail closed on symlinked shim directories or symlinked sibling .ps1 shims (never invoke raw .cmd/.bat with shell: false)
  const siblingPs1 = binary.slice(0, -4) + '.ps1';
  assertNoSymlinkAncestors(path.dirname(siblingPs1), 'windows ps1 shim parent');
  const st = assertRealOrMissingNoSymlink(siblingPs1, 'windows ps1 shim');
  if (!st || !st.isFile()) {
    const err = new Error(
      `Refusing to invoke Windows batch shim "${path.basename(binary)}" without a verified non-symlink sibling .ps1`
    );
    err.code = 'WINDOWS_SHIM_REJECTED';
    throw err;
  }
  const pwsh = findExecutable('pwsh', env, { platform, includeDefaultDirs: options.includeDefaultDirs })
    || findExecutable('powershell', env, { platform, includeDefaultDirs: options.includeDefaultDirs });
  if (!pwsh) {
    const err = new Error(
      `Refusing to invoke Windows shim "${path.basename(binary)}": no absolute pwsh or powershell executable found on PATH`
    );
    err.code = 'WINDOWS_SHIM_REJECTED';
    throw err;
  }
  return {
    binary: pwsh,
    args: ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', siblingPs1, ...args],
  };
}

function executeInstallPlan(plan, options = {}) {
  const dryRun = Boolean(options.dryRun);
  const env = scrubChildEnv(options.env || process.env);
  const spawnFn = options.spawnFn || spawnSync;
  const failFast = Boolean(options.failFast);
  const timeoutMs = Math.max(10000, Number(options.timeoutMs) || 300000);
  const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;

  const results = [];
  for (const item of plan.items) {
    if (item.action === 'already-installed') {
      const rec = { ...item, status: 'skipped-installed', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (item.action === 'manual-required' || !item.binary) {
      const rec = { ...item, status: 'manual-required', ok: false };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (dryRun) {
      const rec = { ...item, status: 'would-install', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }

    let inv;
    try {
      inv = resolveWindowsSafeInvocation(item.binary, item.args, env, { platform: plan.platform });
    } catch (err) {
      const rec = {
        ...item,
        status: 'failed',
        ok: false,
        exitCode: -1,
        error: String((err && err.message) || err).slice(0, 240),
      };
      results.push(rec);
      if (onProgress) onProgress(rec);
      if (failFast) break;
      continue;
    }
    const res = spawnFn(inv.binary, inv.args, {
      env,
      encoding: 'utf8',
      timeout: timeoutMs,
      maxBuffer: 16 * 1024 * 1024,
      shell: false,
      stdio: options.inheritStdio ? 'inherit' : ['ignore', 'pipe', 'pipe'],
    });
    const ok = !res.error && res.status === 0;
    const rec = {
      ...item,
      status: ok ? 'installed' : 'failed',
      ok,
      exitCode: typeof res.status === 'number' ? res.status : -1,
      error: res.error
        ? String(res.error.message).slice(0, 240)
        : (!ok ? String(res.stderr || res.stdout || '').trim().slice(0, 240) : null),
    };
    results.push(rec);
    if (onProgress) onProgress(rec);
    if (!ok && failFast) break;
  }

  const installedCount = results.filter((r) => r.status === 'installed').length;
  const failedCount = results.filter((r) => r.status === 'failed').length;
  const manualCount = results.filter((r) => r.status === 'manual-required').length;
  return {
    framing: FRAMING,
    platform: plan.platform,
    dryRun,
    managers: plan.managers,
    summary: {
      total: plan.totalSelected,
      alreadyInstalled: plan.alreadyInstalled,
      installed: installedCount,
      wouldInstall: results.filter((r) => r.status === 'would-install').length,
      failed: failedCount,
      manualRequired: manualCount,
    },
    results,
  };
}

function formatCompactJson(report, maxBytes = MAX_JSON_OUTPUT_BYTES) {
  const pretty = JSON.stringify(report, null, 2);
  if (Buffer.byteLength(pretty, 'utf8') <= maxBytes) {
    return pretty;
  }
  const compact = JSON.stringify(report);
  if (Buffer.byteLength(compact, 'utf8') <= maxBytes) {
    return compact;
  }
  const trimmed = {
    framing: report.framing || FRAMING,
    platform: report.platform,
    dryRun: report.dryRun,
    managers: report.managers,
    summary: report.summary,
    truncated: true,
    results: (report.results || []).map((r) => ({
      id: r.id,
      category: r.category,
      optional: r.optional,
      installed: r.installed,
      status: r.status,
      manager: r.manager,
      command: r.command,
      ok: r.ok,
    })),
  };
  const trimmedJson = JSON.stringify(trimmed);
  if (Buffer.byteLength(trimmedJson, 'utf8') <= maxBytes) {
    return trimmedJson;
  }
  return JSON.stringify({
    framing: report.framing || FRAMING,
    platform: report.platform,
    dryRun: report.dryRun,
    summary: report.summary,
    truncated: true,
  });
}

function requireFlagValue(argv, index, flagName) {
  const next = argv[index + 1];
  if (next === undefined || next === '' || next.startsWith('-')) {
    throw new Error(`Missing value for ${flagName}`);
  }
  return next;
}

function parseCliArgs(argv = []) {
  const opts = {
    dryRun: false,
    checkOnly: false,
    json: false,
    noSudo: false,
    failFast: false,
    help: false,
    platform: null,
    categories: [],
    tools: [],
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--dry-run') {
      opts.dryRun = true;
    } else if (a === '--check' || a === '--list') {
      opts.checkOnly = true;
      opts.dryRun = true;
    } else if (a === '--json') {
      opts.json = true;
    } else if (a === '--no-sudo') {
      opts.noSudo = true;
    } else if (a === '--fail-fast') {
      opts.failFast = true;
    } else if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a === '--platform') {
      opts.platform = requireFlagValue(argv, i, '--platform');
      i += 1;
    } else if (a.startsWith('--platform=')) {
      const val = a.slice('--platform='.length).trim();
      if (!val) throw new Error('Missing value for --platform');
      opts.platform = val;
    } else if (a === '--category' || a === '--categories') {
      const val = requireFlagValue(argv, i, a);
      i += 1;
      const parts = val.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (parts.length === 0) throw new Error(`Missing value for ${a}`);
      opts.categories.push(...parts);
    } else if (a.startsWith('--category=') || a.startsWith('--categories=')) {
      const val = a.slice(a.indexOf('=') + 1);
      const parts = val.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (parts.length === 0) throw new Error('Missing value for --category');
      opts.categories.push(...parts);
    } else if (a === '--tool' || a === '--tools') {
      const val = requireFlagValue(argv, i, a);
      i += 1;
      const parts = val.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (parts.length === 0) throw new Error(`Missing value for ${a}`);
      opts.tools.push(...parts);
    } else if (a.startsWith('--tool=') || a.startsWith('--tools=')) {
      const val = a.slice(a.indexOf('=') + 1);
      const parts = val.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (parts.length === 0) throw new Error('Missing value for --tools');
      opts.tools.push(...parts);
    } else {
      throw new Error(`Unknown option: ${a}`);
    }
  }
  return opts;
}

function printUsage() {
  console.log([
    'RedLine Cross-Platform Local CLI Tool Installer (macOS / Linux / Windows)',
    '',
    'Usage: node scripts/install-tools.js [options]  (or: npm run install:tools -- [options])',
    '',
    'Options:',
    '  --check, --list                 Show installed vs. missing status for all RedLine CLIs',
    '  --dry-run                       Preview exact install plan without installing anything',
    '  --category <list>               Filter: sbom, license, web, core (default for install), optional, all',
    '  --tools <id[,id...]>            Select specific tool IDs only (comma-separated)',
    '  --platform <darwin|linux|win32> Override OS target for --dry-run / --check inspection',
    '  --no-sudo                       Skip Linux root package managers (use user-space managers only)',
    '  --fail-fast                     Stop on first install failure (default: continue remaining tools)',
    '  --json                          Output compact machine-readable JSON (<= 8 KiB)',
    '  -h, --help                      Show this help text',
    '',
    'Supported tools:',
    '  sbom:     syft, trivy',
    '  license:  cargo-deny, reuse',
    '  web:      playwright (optional; headless Chromium for engine/web-scanner.js)',
    '  optional: scancode-toolkit (binary: scancode)',
    '',
    'Note: RedLine NEVER silently installs tools during hooks or audits; this CLI is strictly opt-in.',
  ].join('\n'));
}

function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    console.error(`[redline-install-tools] ${err.message}`);
    process.exit(2);
  }
  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  let plan;
  try {
    if (opts.platform && !opts.dryRun) {
      const requestedPlat = normalizePlatform(opts.platform);
      const hostPlat = normalizePlatform(process.platform);
      if (requestedPlat !== hostPlat) {
        throw new Error(`--platform "${opts.platform}" override is only supported with --dry-run or --check`);
      }
    }
    plan = buildInstallPlan({
      platform: opts.platform || process.platform,
      categories: opts.categories,
      tools: opts.tools,
      noSudo: opts.noSudo,
      checkOnly: opts.checkOnly,
    });
  } catch (err) {
    console.error(`[redline-install-tools] ${err.message}`);
    process.exit(2);
  }

  if (!opts.json) {
    console.log(`RedLine Tool Installer (${plan.platform}) — detected package managers: ${plan.managers.join(', ') || 'none'}`);
  }

  const report = executeInstallPlan(plan, {
    dryRun: opts.dryRun,
    failFast: opts.failFast,
    inheritStdio: !opts.json && !opts.dryRun,
    onProgress: (rec) => {
      if (opts.json) return;
      if (rec.status === 'skipped-installed') {
        console.log(`  [ok]      ${rec.id.padEnd(17)} (${rec.category.padEnd(8)}) already installed at ${rec.installedPath}`);
      } else if (rec.status === 'would-install') {
        console.log(`  [plan]    ${rec.id.padEnd(17)} (${rec.category.padEnd(8)}) -> ${rec.command}`);
      } else if (rec.status === 'installed') {
        console.log(`  [added]   ${rec.id.padEnd(17)} (${rec.category.padEnd(8)}) installed via ${rec.manager}`);
      } else if (rec.status === 'manual-required') {
        console.log(`  [manual]  ${rec.id.padEnd(17)} (${rec.category.padEnd(8)}) ${rec.note}`);
      } else {
        console.log(`  [failed]  ${rec.id.padEnd(17)} (${rec.category.padEnd(8)}) ${rec.command} -> ${rec.error || `exit ${rec.exitCode}`}`);
      }
    },
  });

  if (opts.json) {
    // Reserve 1 byte for console.log's trailing newline so total stdout stays <= MAX_JSON_OUTPUT_BYTES.
    console.log(formatCompactJson(report, MAX_JSON_OUTPUT_BYTES - 1));
  } else {
    const s = report.summary;
    console.log('');
    console.log(
      `Summary: total=${s.total} installed=${s.alreadyInstalled + s.installed} `
      + (opts.dryRun ? `wouldInstall=${s.wouldInstall} ` : `newlyInstalled=${s.installed} failed=${s.failed} `)
      + `manualRequired=${s.manualRequired}`
    );
    if (!opts.dryRun && s.installed > 0) {
      const hint = plan.platform === 'win32'
        ? 'Ensure %USERPROFILE%\\.cargo\\bin, %USERPROFILE%\\.local\\bin, and %USERPROFILE%\\scoop\\shims are on PATH.'
        : 'Ensure ~/.cargo/bin and ~/.local/bin are on PATH, then run `npm run check:tools` to verify.';
      console.log(`Tip: ${hint}`);
    }
  }

  if (!opts.dryRun && report.summary.failed > 0) {
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  MAX_JSON_OUTPUT_BYTES,
  VALID_CATEGORIES,
  CORE_CATEGORIES,
  SCRUBBED_ENV_KEYS,
  TOOL_CATALOG,
  TOOL_INSTALL_RECIPES,
  PACKAGE_MANAGER_BINARIES,
  scrubChildEnv,
  findExecutable,
  detectPackageManagers,
  detectToolBinary,
  normalizePlatform,
  selectTargetTools,
  resolveInstallCommand,
  resolveWindowsSafeInvocation,
  buildInstallPlan,
  executeInstallPlan,
  formatCompactJson,
  parseCliArgs,
};
