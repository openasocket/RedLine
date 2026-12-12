#!/usr/bin/env node
'use strict';
/**
 * Zero-dependency, zero-token daily (24-hour) solo auto-update checker &
 * CLI-harness updater for RedLine (Juris Jules — Julian <-> Julia).
 *
 * Design & safety invariants:
 * - Defers cleanly to CrewFlashMob (`status: "deferred_to_flashmob"`) whenever
 *   `$CREW_CONFIG_DIR/registry/personas/flashmob.json` exists AND CrewFlashMob
 *   auto-update is enabled with persona updates on (`$CREW_CONFIG_DIR/auto-update.json`
 *   does not disable `enabled` or `updatePersonas`), avoiding duplicate checks
 *   or update races with CrewFlashMob's 8-hour updater.
 * - Persists state atomically (`0o600`, fail-closed `lstatSync` symlink checks)
 *   in `$CREW_CONFIG_DIR/auto-update/redline.json` with an exclusive `wx`
 *   lockfile (`redline.lock`, 5-minute stale guard).
 * - Default schedule: daily (`DEFAULT_INTERVAL_HOURS = 24`, configurable `1..168h`;
 *   disableable via `CREW_AUTO_UPDATE=0`, `REDLINE_AUTO_UPDATE=0`, or config).
 * - Applies updates automatically ONLY inside supported CLI harnesses (`claude`,
 *   `codex`, `antigravity`, `grok`, `gemini`, `copilot`, `pi`, `opencode`) —
 *   never inside Crew Desktop (`CREW_APP=1`) or unknown/non-CLI environments.
 * - Hard-blocks all outbound network traffic under `CREW_ENCLAVE=1`,
 *   `CREW_NO_NETWORK=1`, or `REDLINE_ENCLAVE=1`.
 * - Never overwrites uncommitted local git worktree modifications (reports
 *   `update_available` safely instead).
 * - Standalone installs shallow-clone `v<latest>` into a private temp dir with
 *   hardened git flags (`core.hooksPath=/dev/null`, `core.fsmonitor=false`,
 *   `core.symlinks=false`, `protocol.file.allow=never`, `shell: false`), verify
 *   manifest versions match the tag, and sync the installed harness copy.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const crypto = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');

const {
  isPlainObject,
  assertNoSymlinkAncestors,
  assertRealOrMissingNoSymlink,
  readRegularFileSafe,
  atomicWriteFileSafe,
} = require('./fs-safe');

const ROOT = path.resolve(__dirname, '..');
const SELF_CLI_PATH = path.resolve(__filename);

const PERSONA_ID = 'redline';
const AUTO_UPDATE_SCHEMA_VERSION = 1;
const DEFAULT_INTERVAL_HOURS = 24;
const MIN_INTERVAL_HOURS = 1;
const MAX_INTERVAL_HOURS = 168;
const MAX_STATE_FILE_BYTES = 16 * 1024;
const MAX_MANIFEST_BYTES = 64 * 1024;
const MAX_GITHUB_RESPONSE_BYTES = 256 * 1024;
const DEFAULT_HTTP_TIMEOUT_MS = 5000;
const DEFAULT_GIT_TIMEOUT_MS = 20000;
const DEFAULT_INSTALL_TIMEOUT_MS = 45000;
const LOCK_STALE_MS = 5 * 60 * 1000;
const MAX_AUTO_UPDATE_CLI_BYTES = 8192;

const REPO_SLUG = 'openasocket/RedLine';
const REPO_GIT_URL = `https://github.com/${REPO_SLUG}.git`;
const GITHUB_LATEST_RELEASE_URL = `https://api.github.com/repos/${REPO_SLUG}/releases/latest`;

const CLI_HARNESS_IDS = Object.freeze(
  new Set([
    'claude',
    'codex',
    'antigravity',
    'grok',
    'gemini',
    'copilot',
    'pi',
    'opencode',
  ])
);

const VALID_HARNESS_HOSTS = Object.freeze(
  new Set([
    ...CLI_HARNESS_IDS,
    'cursor',
    'crew',
  ])
);

const ENV_HARNESS_PROBES = Object.freeze([
  { host: 'crew', vars: ['CREW_APP', 'CREW_ACTIVE_PERSONA'] },
  {
    host: 'antigravity',
    vars: [
      'ANTIGRAVITY_CLI',
      'AGY_SESSION_ID',
      'ANTIGRAVITY_SESSION_ID',
      'ANTIGRAVITY_CONVERSATION_ID',
      'ANTIGRAVITY_AGENT',
      'AGY_CONFIG_DIR',
    ],
  },
  { host: 'claude', vars: ['CLAUDE_PLUGIN_ROOT', 'CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT'] },
  { host: 'codex', vars: ['CODEX_THREAD_ID', 'CODEX_SANDBOX', 'CODEX_CI'] },
  { host: 'grok', vars: ['GROK_SESSION_ID', 'GROK_HOOK_EVENT', 'GROK_WORKSPACE_ROOT', 'GROK_LEADER_SOCKET'] },
  { host: 'cursor', vars: ['CURSOR_PLUGIN_ROOT', 'CURSOR_AGENT', 'CURSOR_TRACE_ID'] },
  { host: 'gemini', vars: ['GEMINI_CLI', 'GEMINI_EXTENSION_DIR'] },
  { host: 'copilot', vars: ['COPILOT_CLI', 'GITHUB_COPILOT_CLI'] },
  { host: 'opencode', vars: ['OPENCODE', 'OPENCODE_SESSION_ID'] },
  { host: 'pi', vars: ['PI_CODING_AGENT', 'OMP_SESSION_ID'] },
]);

const HARDENED_GIT_FLAGS = Object.freeze([
  '-c', 'core.hooksPath=/dev/null',
  '-c', 'core.fsmonitor=false',
  '-c', 'core.symlinks=false',
  '-c', 'protocol.file.allow=never',
]);

const DANGEROUS_ENV_KEYS = Object.freeze(
  new Set([
    'NODE_OPTIONS',
    'NODE_REPL_EXTERNAL_MODULE',
    'NODE_EXTRA_CA_CERTS',
    'LD_PRELOAD',
    'LD_LIBRARY_PATH',
    'LD_AUDIT',
    'DYLD_INSERT_LIBRARIES',
    'DYLD_LIBRARY_PATH',
    'DYLD_FRAMEWORK_PATH',
    'GIT_SSH_COMMAND',
    'GIT_SSH',
    'GIT_EXEC_PATH',
    'GIT_TEMPLATE_DIR',
    'GIT_CONFIG_PARAMETERS',
    'GIT_CONFIG_COUNT',
    'BASH_ENV',
    'ENV',
    'PROMPT_COMMAND',
    'IFS',
    'PYTHONSTARTUP',
    'PYTHONPATH',
    'RUBYOPT',
    'PERL5OPT',
    'PERL5LIB',
    'CLASSPATH',
  ])
);

const VALID_SEMVER_RE = /^v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})(?:-([0-9A-Za-z.-]{1,32}))?$/;

function scrubChildEnv(env = process.env) {
  const clean = {};
  if (!env || typeof env !== 'object') return clean;
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined || value === null) continue;
    const upper = String(key).toUpperCase();
    if (
      DANGEROUS_ENV_KEYS.has(upper) ||
      upper.startsWith('BASH_FUNC_') ||
      upper.startsWith('DYLD_') ||
      upper.startsWith('LD_')
    ) {
      continue;
    }
    clean[key] = String(value);
  }
  return clean;
}

function getHomeDir(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  for (const candidate of [safeEnv.HOME, safeEnv.USERPROFILE]) {
    if (typeof candidate === 'string' && candidate.trim() !== '') {
      return candidate.trim();
    }
  }
  return os.homedir();
}

function resolveCrewConfigDir(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  if (typeof safeEnv.CREW_CONFIG_DIR === 'string' && safeEnv.CREW_CONFIG_DIR.trim() !== '') {
    return path.resolve(safeEnv.CREW_CONFIG_DIR.trim());
  }
  return path.join(getHomeDir(safeEnv), '.config', 'crew');
}

function resolveAutoUpdatePaths(env = process.env) {
  const cfgDir = resolveCrewConfigDir(env);
  const autoUpdateDir = path.join(cfgDir, 'auto-update');
  return {
    cfgDir,
    autoUpdateDir,
    statePath: path.join(autoUpdateDir, `${PERSONA_ID}.json`),
    lockPath: path.join(autoUpdateDir, `${PERSONA_ID}.lock`),
    flashMobRegistryPath: path.join(cfgDir, 'registry', 'personas', 'flashmob.json'),
    flashMobAutoUpdatePath: path.join(cfgDir, 'auto-update.json'),
  };
}

function normalizeSemver(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  const match = VALID_SEMVER_RE.exec(trimmed);
  if (!match) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }
  const pre = match[4] ? `-${match[4]}` : '';
  return `${major}.${minor}.${patch}${pre}`;
}

function parseSemverParts(raw) {
  const norm = normalizeSemver(raw);
  if (!norm) return null;
  const match = VALID_SEMVER_RE.exec(norm);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] || '',
  };
}

/**
 * Compare two semver strings (`a` vs `b`).
 * Returns 1 if a > b, -1 if a < b, 0 if equal, or null if either is invalid.
 */
function compareSemver(a, b) {
  const pa = parseSemverParts(a);
  const pb = parseSemverParts(b);
  if (!pa || !pb) return null;
  if (pa.major !== pb.major) return pa.major > pb.major ? 1 : -1;
  if (pa.minor !== pb.minor) return pa.minor > pb.minor ? 1 : -1;
  if (pa.patch !== pb.patch) return pa.patch > pb.patch ? 1 : -1;
  if (!pa.prerelease && pb.prerelease) return 1;
  if (pa.prerelease && !pb.prerelease) return -1;
  if (pa.prerelease === pb.prerelease) return 0;
  return pa.prerelease > pb.prerelease ? 1 : -1;
}

function parseIntervalHours(raw, fallback = DEFAULT_INTERVAL_HOURS) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < MIN_INTERVAL_HOURS || n > MAX_INTERVAL_HOURS) {
    throw new Error(
      `Invalid auto-update interval "${raw}": expected integer hours between ${MIN_INTERVAL_HOURS} and ${MAX_INTERVAL_HOURS}`
    );
  }
  return n;
}

function parseEnvBool(raw) {
  if (raw === undefined || raw === null) return null;
  const s = String(raw).trim().toLowerCase();
  if (s === '1' || s === 'true' || s === 'yes' || s === 'on') return true;
  if (s === '0' || s === 'false' || s === 'no' || s === 'off') return false;
  return null;
}

function sanitizeShortText(raw, maxLen = 160) {
  if (raw === undefined || raw === null) return null;
  const cleaned = String(raw).replace(/[\x00-\x1f\x7f]/g, ' ').trim();
  if (!cleaned) return null;
  return cleaned.length <= maxLen ? cleaned : `${cleaned.slice(0, maxLen - 1)}…`;
}

function readManifestVersionSafe(filePath, label = 'manifest') {
  try {
    const raw = readRegularFileSafe(filePath, {
      maxBytes: MAX_MANIFEST_BYTES,
      encoding: 'utf8',
      label,
      allowMissing: true,
    });
    if (raw === null) return null;
    const parsed = JSON.parse(raw);
    if (!isPlainObject(parsed)) return null;
    return normalizeSemver(parsed.version);
  } catch {
    return null;
  }
}

function readInstalledVersion(rootDir = ROOT) {
  const resolvedRoot = path.resolve(rootDir);
  return (
    readManifestVersionSafe(path.join(resolvedRoot, 'package.json'), 'package.json') ||
    readManifestVersionSafe(path.join(resolvedRoot, 'crew-persona.json'), 'crew-persona.json') ||
    '0.0.0'
  );
}

function isEnclaveOrNoNetwork(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  return (
    parseEnvBool(safeEnv.CREW_ENCLAVE) === true ||
    parseEnvBool(safeEnv.CREW_NO_NETWORK) === true ||
    parseEnvBool(safeEnv.REDLINE_ENCLAVE) === true
  );
}

function hasNonEmptyEnv(env, name) {
  return Boolean(env && env[name] !== undefined && String(env[name]).trim() !== '');
}

function detectRuntimeHarness(env = process.env, explicitHarness = null) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;

  if (explicitHarness !== null && explicitHarness !== undefined && String(explicitHarness).trim() !== '') {
    const host = String(explicitHarness).trim().toLowerCase();
    if (host !== 'auto') {
      if (!VALID_HARNESS_HOSTS.has(host)) {
        return { host: 'unknown', source: 'invalid' };
      }
      return { host, source: 'explicit' };
    }
  }

  // Crew Desktop sets CREW_APP — never run CLI auto-updates there unless CREW_APP is explicitly falsy
  if (hasNonEmptyEnv(safeEnv, 'CREW_APP') && parseEnvBool(safeEnv.CREW_APP) !== false) {
    return { host: 'crew', source: 'env:CREW_APP' };
  }

  if (hasNonEmptyEnv(safeEnv, 'CREW_HARNESS')) {
    const host = String(safeEnv.CREW_HARNESS).trim().toLowerCase();
    if (host && host !== 'auto') {
      if (!VALID_HARNESS_HOSTS.has(host)) {
        return { host: 'unknown', source: 'invalid' };
      }
      return { host, source: 'env:CREW_HARNESS' };
    }
  }

  for (const probe of ENV_HARNESS_PROBES) {
    for (const varName of probe.vars) {
      if (hasNonEmptyEnv(safeEnv, varName)) {
        if (varName === 'CREW_APP' && parseEnvBool(safeEnv[varName]) === false) continue;
        return { host: probe.host, source: `env:${varName}` };
      }
    }
  }

  return { host: 'unknown', source: 'none' };
}

function isRunningInCliHarness(env = process.env, explicitHarness = null) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  if (hasNonEmptyEnv(safeEnv, 'CREW_APP') && parseEnvBool(safeEnv.CREW_APP) !== false && !explicitHarness) {
    return { isCliHarness: false, harness: 'crew', source: 'env:CREW_APP' };
  }
  const detected = detectRuntimeHarness(safeEnv, explicitHarness);
  const host = detected && detected.host ? String(detected.host).toLowerCase() : 'unknown';
  return {
    isCliHarness: CLI_HARNESS_IDS.has(host),
    harness: host,
    source: (detected && detected.source) || 'none',
  };
}

/**
 * Check whether RedLine must defer auto-updates to CrewFlashMob's 8-hour updater.
 *
 * Defers when BOTH:
 *   1. `$CREW_CONFIG_DIR/registry/personas/flashmob.json` exists as a regular non-symlink file.
 *   2. CrewFlashMob auto-update is enabled AND persona updates are enabled
 *      (`$CREW_CONFIG_DIR/auto-update.json` does not set `enabled: false` or
 *      `updatePersonas: false`, and env does not disable `CREW_AUTO_UPDATE` or
 *      `CREW_AUTO_UPDATE_PERSONAS`).
 */
function checkCrewFlashMobDeferral(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  const { flashMobRegistryPath, flashMobAutoUpdatePath } = resolveAutoUpdatePaths(safeEnv);

  let regStat = null;
  try {
    regStat = assertRealOrMissingNoSymlink(flashMobRegistryPath, 'flashmob registry');
  } catch {
    return {
      deferred: false,
      flashMobInstalled: false,
      flashMobEnabled: false,
      flashMobUpdatePersonas: false,
      reason: 'flashmob_registry_unsafe',
    };
  }

  if (!regStat || !regStat.isFile()) {
    return {
      deferred: false,
      flashMobInstalled: false,
      flashMobEnabled: false,
      flashMobUpdatePersonas: false,
      reason: 'flashmob_not_installed',
    };
  }

  // CrewFlashMob defaults: enabled=true, updatePersonas=true
  let fmEnabled = true;
  let fmUpdatePersonas = true;

  try {
    const raw = readRegularFileSafe(flashMobAutoUpdatePath, {
      maxBytes: MAX_STATE_FILE_BYTES,
      encoding: 'utf8',
      label: 'flashmob auto-update config',
      allowMissing: true,
    });
    if (raw !== null && raw.trim() !== '') {
      const parsed = JSON.parse(raw);
      if (isPlainObject(parsed)) {
        if (typeof parsed.enabled === 'boolean') fmEnabled = parsed.enabled;
        if (typeof parsed.updatePersonas === 'boolean') fmUpdatePersonas = parsed.updatePersonas;
      }
    }
  } catch {
    // Match CrewFlashMob fail-open defaults if config is corrupt/unreadable
  }

  if (parseEnvBool(safeEnv.CREW_AUTO_UPDATE) === false) {
    fmEnabled = false;
  }
  const envPersonas = parseEnvBool(safeEnv.CREW_AUTO_UPDATE_PERSONAS);
  if (envPersonas === false) {
    fmUpdatePersonas = false;
  } else if (envPersonas === true) {
    fmUpdatePersonas = true;
  }

  if (fmEnabled && fmUpdatePersonas) {
    return {
      deferred: true,
      flashMobInstalled: true,
      flashMobEnabled: true,
      flashMobUpdatePersonas: true,
      reason: 'deferred_to_flashmob',
    };
  }

  return {
    deferred: false,
    flashMobInstalled: true,
    flashMobEnabled: fmEnabled,
    flashMobUpdatePersonas: fmUpdatePersonas,
    reason: !fmEnabled ? 'flashmob_disabled' : 'flashmob_personas_disabled',
  };
}

function defaultAutoUpdateState(rootDir = ROOT) {
  return {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    persona: PERSONA_ID,
    enabled: true,
    intervalHours: DEFAULT_INTERVAL_HOURS,
    installedVersion: readInstalledVersion(rootDir),
    latestVersion: null,
    lastCheckedAt: null,
    lastCheckStatus: 'idle',
    lastUpdatedAt: null,
    lastUpdatedFrom: null,
    lastHarness: null,
    lastError: null,
    sourceRepo: REPO_SLUG,
  };
}

function readAutoUpdateState(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const defaults = defaultAutoUpdateState(rootDir);
  const { statePath } = resolveAutoUpdatePaths(env);

  let merged = { ...defaults };
  try {
    const raw = readRegularFileSafe(statePath, {
      maxBytes: MAX_STATE_FILE_BYTES,
      encoding: 'utf8',
      label: 'redline auto-update config',
      allowMissing: true,
    });
    if (raw !== null && raw.trim() !== '') {
      const parsed = JSON.parse(raw);
      if (isPlainObject(parsed)) {
        const intervalHours =
          Number.isInteger(parsed.intervalHours) &&
          parsed.intervalHours >= MIN_INTERVAL_HOURS &&
          parsed.intervalHours <= MAX_INTERVAL_HOURS
            ? parsed.intervalHours
            : DEFAULT_INTERVAL_HOURS;
        merged = {
          ...defaults,
          enabled: typeof parsed.enabled === 'boolean' ? parsed.enabled : defaults.enabled,
          intervalHours,
          installedVersion: defaults.installedVersion,
          latestVersion: normalizeSemver(parsed.latestVersion),
          lastCheckedAt:
            typeof parsed.lastCheckedAt === 'string' && parsed.lastCheckedAt.trim()
              ? parsed.lastCheckedAt.trim()
              : null,
          lastCheckStatus:
            typeof parsed.lastCheckStatus === 'string' && parsed.lastCheckStatus.trim()
              ? sanitizeShortText(parsed.lastCheckStatus, 40)
              : 'idle',
          lastUpdatedAt:
            typeof parsed.lastUpdatedAt === 'string' && parsed.lastUpdatedAt.trim()
              ? parsed.lastUpdatedAt.trim()
              : null,
          lastUpdatedFrom: normalizeSemver(parsed.lastUpdatedFrom),
          lastHarness:
            typeof parsed.lastHarness === 'string' && parsed.lastHarness.trim()
              ? sanitizeShortText(parsed.lastHarness, 32)
              : null,
          lastError: sanitizeShortText(parsed.lastError, 160),
        };
      }
    }
  } catch {
    // Fail open to safe defaults if config is absent or unreadable
  }

  // Env kill-switches (`CREW_AUTO_UPDATE=0` or `REDLINE_AUTO_UPDATE=0`) always disable
  if (parseEnvBool(env.CREW_AUTO_UPDATE) === false || parseEnvBool(env.REDLINE_AUTO_UPDATE) === false) {
    merged.enabled = false;
  }

  return merged;
}

function writeAutoUpdateState(nextState, options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const { statePath } = resolveAutoUpdatePaths(env);

  const defaults = defaultAutoUpdateState(rootDir);
  const src = isPlainObject(nextState) ? nextState : {};
  const payload = {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    persona: PERSONA_ID,
    enabled: typeof src.enabled === 'boolean' ? src.enabled : defaults.enabled,
    intervalHours: parseIntervalHours(src.intervalHours, defaults.intervalHours),
    installedVersion: normalizeSemver(src.installedVersion) || defaults.installedVersion,
    latestVersion: normalizeSemver(src.latestVersion),
    lastCheckedAt:
      typeof src.lastCheckedAt === 'string' && src.lastCheckedAt.trim()
        ? src.lastCheckedAt.trim()
        : null,
    lastCheckStatus: sanitizeShortText(src.lastCheckStatus, 40) || 'idle',
    lastUpdatedAt:
      typeof src.lastUpdatedAt === 'string' && src.lastUpdatedAt.trim()
        ? src.lastUpdatedAt.trim()
        : null,
    lastUpdatedFrom: normalizeSemver(src.lastUpdatedFrom),
    lastHarness: sanitizeShortText(src.lastHarness, 32),
    lastError: sanitizeShortText(src.lastError, 160),
    sourceRepo: REPO_SLUG,
  };

  atomicWriteFileSafe(statePath, `${JSON.stringify(payload, null, 2)}\n`, {
    mode: 0o600,
    dirMode: 0o700,
    encoding: 'utf8',
    label: 'redline auto-update config',
  });
  return payload;
}

function updateAutoUpdateConfig(patch = {}, options = {}) {
  const current = readAutoUpdateState(options);
  const next = { ...current };
  if (patch.toggle === true) {
    next.enabled = !current.enabled;
  } else if (typeof patch.enabled === 'boolean') {
    next.enabled = patch.enabled;
  }
  if (patch.intervalHours !== undefined) {
    next.intervalHours = parseIntervalHours(patch.intervalHours, current.intervalHours);
  }
  return writeAutoUpdateState(next, options);
}

function isUpdateCheckDue(state, nowMs = Date.now()) {
  const s = state && typeof state === 'object' ? state : defaultAutoUpdateState();
  const intervalHours =
    Number.isInteger(s.intervalHours) &&
    s.intervalHours >= MIN_INTERVAL_HOURS &&
    s.intervalHours <= MAX_INTERVAL_HOURS
      ? s.intervalHours
      : DEFAULT_INTERVAL_HOURS;
  const intervalMs = intervalHours * 60 * 60 * 1000;

  if (!s.enabled) {
    return { due: false, reason: 'disabled', intervalMs, nextCheckAt: null };
  }
  if (!s.lastCheckedAt) {
    return { due: true, reason: 'never_checked', intervalMs, nextCheckAt: new Date(nowMs).toISOString() };
  }
  const lastMs = Date.parse(s.lastCheckedAt);
  if (!Number.isFinite(lastMs)) {
    return { due: true, reason: 'invalid_timestamp', intervalMs, nextCheckAt: new Date(nowMs).toISOString() };
  }
  const nextMs = lastMs + intervalMs;
  if (nowMs >= nextMs) {
    return { due: true, reason: 'interval_elapsed', intervalMs, nextCheckAt: new Date(nextMs).toISOString() };
  }
  return { due: false, reason: 'not_due', intervalMs, nextCheckAt: new Date(nextMs).toISOString() };
}

function sameFileIdentity(a, b) {
  if (!a || !b) return false;
  if (a.ino !== 0 && b.ino !== 0) {
    return a.dev === b.dev && a.ino === b.ino;
  }
  return a.mtimeMs === b.mtimeMs && a.size === b.size;
}

function tryAcquireUpdateLock(lockPath, autoUpdateDir, nowMs = Date.now()) {
  try {
    assertNoSymlinkAncestors(autoUpdateDir, 'redline auto-update dir');
    fs.mkdirSync(autoUpdateDir, { recursive: true, mode: 0o700 });
    const dirStat = assertRealOrMissingNoSymlink(autoUpdateDir, 'redline auto-update dir');
    if (!dirStat || !dirStat.isDirectory()) return null;
    assertNoSymlinkAncestors(lockPath, 'redline auto-update lock');
    const existing = assertRealOrMissingNoSymlink(lockPath, 'redline auto-update lock');
    if (existing) {
      if (!existing.isFile()) return null;
      const ageMs = nowMs - existing.mtimeMs;
      if (ageMs < LOCK_STALE_MS) {
        return null;
      }
      try {
        const recheck = assertRealOrMissingNoSymlink(lockPath, 'redline auto-update lock');
        if (recheck && recheck.isFile() && sameFileIdentity(recheck, existing)) {
          fs.unlinkSync(lockPath);
        } else if (recheck) {
          return null;
        }
      } catch {
        return null;
      }
    }

    const openFlags =
      fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      (fs.constants.O_NOFOLLOW || 0);
    const fd = fs.openSync(lockPath, openFlags, 0o600);
    let ownerStat = null;
    try {
      const payload = Buffer.from(
        `${JSON.stringify({ pid: process.pid, startedAt: new Date(nowMs).toISOString() })}\n`,
        'utf8'
      );
      fs.writeSync(fd, payload);
      ownerStat = fs.fstatSync(fd);
    } finally {
      fs.closeSync(fd);
    }

    let released = false;
    return () => {
      if (released) return;
      released = true;
      try {
        const st = fs.lstatSync(lockPath);
        if (!st.isSymbolicLink() && st.isFile() && (!ownerStat || sameFileIdentity(st, ownerStat))) {
          fs.unlinkSync(lockPath);
        }
      } catch {
        // Ignore cleanup races
      }
    };
  } catch {
    return null;
  }
}

function fetchJsonHttps(
  urlString,
  { timeoutMs = DEFAULT_HTTP_TIMEOUT_MS, userAgent = 'redline' } = {},
  redirectsLeft = 3
) {
  return new Promise((resolve, reject) => {
    let parsedUrl;
    try {
      parsedUrl = new URL(urlString);
    } catch (err) {
      reject(new Error(`Invalid URL: ${err.message}`));
      return;
    }
    if (parsedUrl.protocol !== 'https:') {
      reject(new Error('Refusing non-HTTPS update check URL'));
      return;
    }

    const req = https.get(
      parsedUrl,
      {
        headers: {
          'User-Agent': userAgent,
          Accept: 'application/vnd.github+json',
        },
        timeout: timeoutMs,
      },
      (res) => {
        const status = res.statusCode || 0;
        if (
          (status === 301 || status === 302 || status === 307 || status === 308) &&
          res.headers.location &&
          redirectsLeft > 0
        ) {
          res.resume();
          const nextUrl = new URL(res.headers.location, parsedUrl).toString();
          fetchJsonHttps(nextUrl, { timeoutMs, userAgent }, redirectsLeft - 1).then(resolve, reject);
          return;
        }
        if (status < 200 || status >= 300) {
          res.resume();
          reject(new Error(`HTTP ${status} from release check`));
          return;
        }
        const chunks = [];
        let total = 0;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total > MAX_GITHUB_RESPONSE_BYTES) {
            req.destroy(new Error('Release metadata exceeded 256 KiB cap'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          try {
            const text = Buffer.concat(chunks, total).toString('utf8');
            resolve(JSON.parse(text));
          } catch (err) {
            reject(new Error(`Invalid release JSON: ${err.message}`));
          }
        });
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error(`Release check timed out after ${timeoutMs}ms`));
    });
    req.on('error', reject);
  });
}

function runGitSync(args, { cwd, env, timeoutMs = DEFAULT_GIT_TIMEOUT_MS } = {}) {
  const res = spawnSync('git', [...HARDENED_GIT_FLAGS, ...args], {
    cwd,
    env: scrubChildEnv(env || process.env),
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 512 * 1024,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: Boolean(res && !res.error && res.status === 0),
    status: res && typeof res.status === 'number' ? res.status : 1,
    stdout: res && typeof res.stdout === 'string' ? res.stdout : '',
    stderr:
      res && typeof res.stderr === 'string'
        ? res.stderr
        : res && res.error
          ? res.error.message
          : '',
  };
}

function fetchLatestVersionViaGitTags({ env = process.env, timeoutMs = DEFAULT_GIT_TIMEOUT_MS } = {}) {
  const res = runGitSync(['ls-remote', '--tags', '--refs', REPO_GIT_URL, 'v*'], {
    env,
    timeoutMs,
  });
  if (!res.ok) return null;
  let best = null;
  for (const line of res.stdout.split(/\r?\n/)) {
    const idx = line.indexOf('refs/tags/');
    if (idx < 0) continue;
    const tag = line.slice(idx + 'refs/tags/'.length).trim();
    const ver = normalizeSemver(tag);
    if (!ver || ver.includes('-')) continue;
    if (!best || compareSemver(ver, best) > 0) {
      best = ver;
    }
  }
  return best;
}

async function fetchLatestReleaseVersion(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const installedVersion = opts.installedVersion || readInstalledVersion(opts.rootDir || ROOT);
  const timeoutMs =
    Number.isInteger(opts.timeoutMs) && opts.timeoutMs > 0
      ? opts.timeoutMs
      : DEFAULT_HTTP_TIMEOUT_MS;
  const fetchJson = typeof opts.fetchJson === 'function' ? opts.fetchJson : fetchJsonHttps;

  try {
    const body = await fetchJson(GITHUB_LATEST_RELEASE_URL, {
      timeoutMs,
      userAgent: `redline/${installedVersion}`,
    });
    if (body && (body.draft === true || body.prerelease === true)) {
      return { ok: false, version: null, error: 'Latest release is draft or prerelease' };
    }
    const ver = normalizeSemver(body && (body.tag_name || body.name));
    if (ver) {
      return { ok: true, version: ver, source: 'github-releases' };
    }
    return { ok: false, version: null, error: 'Latest release did not contain a valid semver tag' };
  } catch (httpErr) {
    if (opts.disableGitFallback) {
      return {
        ok: false,
        version: null,
        error: sanitizeShortText(httpErr && httpErr.message ? httpErr.message : String(httpErr), 140),
      };
    }
    const gitVer = fetchLatestVersionViaGitTags({
      env: opts.env || process.env,
      timeoutMs: Math.max(timeoutMs, 10000),
    });
    if (gitVer) {
      return { ok: true, version: gitVer, source: 'git-tags' };
    }
    return {
      ok: false,
      version: null,
      error: sanitizeShortText(httpErr && httpErr.message ? httpErr.message : String(httpErr), 140),
    };
  }
}

function runInstallAllScript(installScriptPath, { cwd, env, timeoutMs = DEFAULT_INSTALL_TIMEOUT_MS } = {}) {
  const res = spawnSync(process.execPath, [installScriptPath, '--no-pull'], {
    cwd,
    env: scrubChildEnv(env || process.env),
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 1024 * 1024,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: Boolean(res && !res.error && res.status === 0),
    status: res && typeof res.status === 'number' ? res.status : 1,
    stdout: res && typeof res.stdout === 'string' ? res.stdout : '',
    stderr:
      res && typeof res.stderr === 'string'
        ? res.stderr
        : res && res.error
          ? res.error.message
          : '',
  };
}

function verifyClonedManifestVersions(cloneDir, expectedVersion) {
  const pkgVersion = readManifestVersionSafe(path.join(cloneDir, 'package.json'), 'cloned package.json');
  if (!pkgVersion || pkgVersion !== expectedVersion) {
    return {
      ok: false,
      error: `Cloned tag v${expectedVersion} package.json version mismatch (${pkgVersion || 'missing'})`,
    };
  }
  const personaManifestPath = path.join(cloneDir, 'crew-persona.json');
  if (fs.existsSync(personaManifestPath)) {
    const personaVersion = readManifestVersionSafe(personaManifestPath, 'cloned crew-persona.json');
    if (!personaVersion || personaVersion !== expectedVersion) {
      return {
        ok: false,
        error: `Cloned tag v${expectedVersion} crew-persona.json version mismatch (${personaVersion || 'missing'})`,
      };
    }
  }
  return { ok: true, version: pkgVersion };
}

function applyRedLineUpdate({
  latestVersion,
  rootDir = ROOT,
  env = process.env,
  runGit = runGitSync,
  runInstall = runInstallAllScript,
} = {}) {
  const resolvedRoot = path.resolve(rootDir);
  const hasGitDir = fs.existsSync(path.join(resolvedRoot, '.git'));

  // Strategy 1: Local git checkout — NEVER overwrite dirty worktrees; ff-only pull when clean on main
  if (hasGitDir) {
    const statusRes = runGit(['status', '--porcelain'], { cwd: resolvedRoot, env, timeoutMs: 3000 });
    if (!statusRes.ok || statusRes.stdout.trim() !== '') {
      return {
        ok: false,
        skippedDirtyWorktree: true,
        error: 'Local git checkout has uncommitted changes; skipping automatic git pull',
      };
    }

    const branchRes = runGit(['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: resolvedRoot, env, timeoutMs: 3000 });
    const remotesRes = runGit(['remote'], { cwd: resolvedRoot, env, timeoutMs: 3000 });
    const remotes = remotesRes.ok
      ? remotesRes.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
      : [];

    if (branchRes.ok && branchRes.stdout.trim() === 'main' && remotes.includes('origin')) {
      const pullRes = runGit(['pull', '--ff-only', 'origin', 'main', '--tags'], {
        cwd: resolvedRoot,
        env,
        timeoutMs: DEFAULT_GIT_TIMEOUT_MS,
      });
      if (!pullRes.ok) {
        return {
          ok: false,
          error: sanitizeShortText(pullRes.stderr || 'git pull --ff-only failed', 140),
        };
      }
      const installScript = path.join(resolvedRoot, 'scripts', 'install-all.js');
      const scriptStat = assertRealOrMissingNoSymlink(installScript, 'scripts/install-all.js');
      if (!scriptStat || !scriptStat.isFile()) {
        return { ok: false, error: 'scripts/install-all.js missing after git pull' };
      }
      const syncRes = runInstall(installScript, { cwd: resolvedRoot, env });
      if (!syncRes.ok) {
        return {
          ok: false,
          error: sanitizeShortText(syncRes.stderr || 'install-all sync failed', 140),
        };
      }
      return {
        ok: true,
        method: 'git-ff-install',
        installedVersion: readInstalledVersion(resolvedRoot),
      };
    }
  }

  // Strategy 2: Standalone/cached install — shallow-clone release tag into a private temp dir and sync harnesses
  const safeVer = normalizeSemver(latestVersion);
  if (!safeVer) {
    return { ok: false, error: 'Invalid target version for standalone update' };
  }
  const tmpDir = fs.mkdtempSync(
    path.join(os.tmpdir(), `redline-auto-update-${crypto.randomBytes(4).toString('hex')}-`)
  );
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(tmpDir, 0o700);
    } catch {
      // best-effort private permissions
    }
  }
  try {
    const cloneDir = path.join(tmpDir, 'repo');
    const cloneRes = runGit(
      ['clone', '--depth', '1', '--branch', `v${safeVer}`, REPO_GIT_URL, cloneDir],
      { cwd: tmpDir, env, timeoutMs: DEFAULT_GIT_TIMEOUT_MS }
    );
    if (!cloneRes.ok) {
      return {
        ok: false,
        error: sanitizeShortText(cloneRes.stderr || `git clone v${safeVer} failed`, 140),
      };
    }

    const verified = verifyClonedManifestVersions(cloneDir, safeVer);
    if (!verified.ok) {
      return { ok: false, error: verified.error };
    }

    const installScript = path.join(cloneDir, 'scripts', 'install-all.js');
    const scriptStat = assertRealOrMissingNoSymlink(installScript, 'cloned scripts/install-all.js');
    if (!scriptStat || !scriptStat.isFile()) {
      return { ok: false, error: 'Cloned release missing scripts/install-all.js' };
    }

    const syncRes = runInstall(installScript, { cwd: cloneDir, env });
    if (!syncRes.ok) {
      return {
        ok: false,
        error: sanitizeShortText(syncRes.stderr || 'install-all sync failed', 140),
      };
    }
    return {
      ok: true,
      method: 'release-clone-install',
      installedVersion: verified.version,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Check for RedLine updates (daily default: 24h) and apply automatically if a
 * newer release exists AND RedLine is running solo inside a supported CLI harness.
 */
async function checkAndMaybeAutoUpdate(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const force = Boolean(opts.force);
  const checkOnly = Boolean(opts.checkOnly);
  const ignoreFlashMob = Boolean(opts.ignoreFlashMob);
  const fetchLatest = typeof opts.fetchLatest === 'function' ? opts.fetchLatest : fetchLatestReleaseVersion;
  const applyUpdate = typeof opts.applyUpdate === 'function' ? opts.applyUpdate : applyRedLineUpdate;

  const state = readAutoUpdateState({ env, rootDir });
  const installedVersion = readInstalledVersion(rootDir);
  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);

  if (!force && !state.enabled) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'skipped_disabled',
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  if (isEnclaveOrNoNetwork(env)) {
    const nextState = writeAutoUpdateState(
      {
        ...state,
        installedVersion,
        lastCheckStatus: 'skipped_enclave',
        lastHarness: harnessInfo.harness,
        lastError: null,
      },
      { env, rootDir }
    );
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'skipped_enclave',
      installedVersion,
      latestVersion: nextState.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state: nextState,
    };
  }

  // Defer to CrewFlashMob's 8-hour updater whenever CrewFlashMob owns persona updates
  const deferInfo = checkCrewFlashMobDeferral(env);
  if (!ignoreFlashMob && deferInfo.deferred) {
    const nextState = writeAutoUpdateState(
      {
        ...state,
        installedVersion,
        lastCheckStatus: 'deferred_to_flashmob',
        lastHarness: harnessInfo.harness,
        lastError: null,
      },
      { env, rootDir }
    );
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'deferred_to_flashmob',
      deferredTo: 'crew-flashmob',
      installedVersion,
      latestVersion: nextState.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state: nextState,
    };
  }

  const dueInfo = isUpdateCheckDue(state, nowMs);
  if (!force && !dueInfo.due) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: state.lastCheckStatus || 'not_due',
      reason: dueInfo.reason,
      nextCheckAt: dueInfo.nextCheckAt,
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  const { autoUpdateDir, lockPath } = resolveAutoUpdatePaths(env);
  const releaseLock = tryAcquireUpdateLock(lockPath, autoUpdateDir, nowMs);
  if (!releaseLock) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'locked',
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  try {
    const latestRes = await fetchLatest({
      installedVersion,
      env,
      rootDir,
      timeoutMs: opts.timeoutMs,
    });
    if (!latestRes || !latestRes.ok || !normalizeSemver(latestRes.version)) {
      const errMsg = sanitizeShortText(
        (latestRes && latestRes.error) || 'Failed to resolve latest release version',
        160
      );
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'error',
          lastHarness: harnessInfo.harness,
          lastError: errMsg,
        },
        { env, rootDir }
      );
      return {
        ok: false,
        checked: true,
        updated: false,
        status: 'error',
        error: errMsg,
        installedVersion,
        latestVersion: nextState.latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    const latestVersion = normalizeSemver(latestRes.version);
    const cmp = compareSemver(latestVersion, installedVersion);

    if (cmp === null || cmp <= 0) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'up_to_date',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        status: 'up_to_date',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    // Newer version is available
    if (checkOnly) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'update_available',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        updateAvailable: true,
        status: 'update_available',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    if (!harnessInfo.isCliHarness && !opts.allowNonCli) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'skipped_non_cli',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        updateAvailable: true,
        status: 'skipped_non_cli',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: false,
        state: nextState,
      };
    }

    const applyRes = await applyUpdate({
      installedVersion,
      latestVersion,
      rootDir,
      env,
      harness: harnessInfo.harness,
    });

    if (applyRes && applyRes.ok) {
      const updatedVersion = normalizeSemver(applyRes.installedVersion) || latestVersion;
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion: updatedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'updated',
          lastUpdatedAt: nowIso,
          lastUpdatedFrom: installedVersion,
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: true,
        status: 'updated',
        method: applyRes.method || 'auto',
        previousVersion: installedVersion,
        installedVersion: updatedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: true,
        state: nextState,
      };
    }

    const applyErr = sanitizeShortText(
      (applyRes && applyRes.error) || 'Failed to apply RedLine update',
      160
    );
    const nextStatus = applyRes && applyRes.skippedDirtyWorktree ? 'update_available' : 'error';
    const nextState = writeAutoUpdateState(
      {
        ...state,
        installedVersion,
        latestVersion,
        lastCheckedAt: nowIso,
        lastCheckStatus: nextStatus,
        lastHarness: harnessInfo.harness,
        lastError: applyErr,
      },
      { env, rootDir }
    );
    return {
      ok: nextStatus === 'update_available',
      checked: true,
      updated: false,
      updateAvailable: true,
      status: nextStatus,
      error: applyErr,
      installedVersion,
      latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: true,
      state: nextState,
    };
  } finally {
    releaseLock();
  }
}

/**
 * Fast (< 1 ms) non-blocking trigger called by RedLine's lightweight SessionStart
 * hook. Emits 0 stdout bytes and spawns a detached, unref'd background updater
 * ONLY when:
 *   1. Not running inside a test runner (`NODE_TEST_CONTEXT`)
 *   2. Not in enclave / no-network mode (`CREW_ENCLAVE=1` / `CREW_NO_NETWORK=1` / `REDLINE_ENCLAVE=1`)
 *   3. Running inside a supported CLI harness (never Crew Desktop `CREW_APP=1`)
 *   4. Not deferred to CrewFlashMob's 8-hour persona updater
 *   5. Auto-update is enabled AND >= `intervalHours` (default 24h) have elapsed
 *   6. No active fresh lockfile exists
 */
function maybeSpawnBackgroundUpdateCheck(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const spawnFn = typeof opts.spawn === 'function' ? opts.spawn : spawn;

  if (
    env.NODE_TEST_CONTEXT &&
    !opts.allowInTest &&
    parseEnvBool(env.CREW_AUTO_UPDATE_ALLOW_IN_TEST) !== true
  ) {
    return { spawned: false, reason: 'test_context' };
  }

  if (isEnclaveOrNoNetwork(env)) {
    return { spawned: false, reason: 'enclave' };
  }

  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);
  if (!harnessInfo.isCliHarness) {
    return { spawned: false, reason: 'non_cli_harness', harness: harnessInfo.harness };
  }

  if (!opts.ignoreFlashMob) {
    const deferInfo = checkCrewFlashMobDeferral(env);
    if (deferInfo.deferred) {
      return { spawned: false, reason: 'deferred_to_flashmob', deferredTo: 'crew-flashmob' };
    }
  }

  const state = readAutoUpdateState({ env, rootDir: opts.rootDir || ROOT });
  const due = isUpdateCheckDue(state, nowMs);
  if (!due.due) {
    return { spawned: false, reason: due.reason, nextCheckAt: due.nextCheckAt };
  }

  const { lockPath } = resolveAutoUpdatePaths(env);
  try {
    assertNoSymlinkAncestors(lockPath, 'redline auto-update lock');
    const lockSt = assertRealOrMissingNoSymlink(lockPath, 'redline auto-update lock');
    if (lockSt) {
      if (!lockSt.isFile()) {
        return { spawned: false, reason: 'lock_error' };
      }
      if (nowMs - lockSt.mtimeMs < LOCK_STALE_MS) {
        return { spawned: false, reason: 'locked' };
      }
    }
  } catch {
    return { spawned: false, reason: 'lock_error' };
  }

  const cliPath = opts.cliPath || SELF_CLI_PATH;
  const child = spawnFn(
    process.execPath,
    [cliPath, 'check', '--background', '--harness', harnessInfo.harness],
    {
      detached: true,
      stdio: 'ignore',
      env: scrubChildEnv(env),
      shell: false,
      windowsHide: true,
    }
  );
  if (child && typeof child.unref === 'function') {
    child.unref();
  }
  return { spawned: true, reason: due.reason, harness: harnessInfo.harness };
}

function getAutoUpdateStatusSummary(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const state = readAutoUpdateState({ env, rootDir: opts.rootDir || ROOT });
  const due = isUpdateCheckDue(state, nowMs);
  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);
  const deferInfo = checkCrewFlashMobDeferral(env);
  return {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    persona: PERSONA_ID,
    enabled: state.enabled,
    intervalHours: state.intervalHours,
    installedVersion: state.installedVersion,
    latestVersion: state.latestVersion,
    lastCheckedAt: state.lastCheckedAt,
    nextCheckAt: due.nextCheckAt,
    checkDue: due.due && !deferInfo.deferred,
    status: deferInfo.deferred ? 'deferred_to_flashmob' : state.lastCheckStatus,
    deferredToFlashMob: deferInfo.deferred,
    flashMobInstalled: deferInfo.flashMobInstalled,
    lastUpdatedAt: state.lastUpdatedAt,
    lastUpdatedFrom: state.lastUpdatedFrom,
    lastError: state.lastError,
    harness: harnessInfo.harness,
    isCliHarness: harnessInfo.isCliHarness,
    enclaveBlocked: isEnclaveOrNoNetwork(env),
  };
}

function parseCliArgs(argv = []) {
  const args = Array.isArray(argv) ? argv.map(String) : [];
  let command = 'status';
  let startIndex = 0;

  if (args.length > 0 && !args[0].startsWith('-')) {
    command = args[0].toLowerCase();
    startIndex = 1;
  }

  const opts = {
    command,
    json: false,
    background: false,
    checkOnly: false,
    force: false,
    ignoreFlashMob: false,
    enable: false,
    disable: false,
    toggle: false,
    intervalHours: undefined,
    harness: null,
    help: false,
  };

  for (let i = startIndex; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--json') opts.json = true;
    else if (arg === '--background') opts.background = true;
    else if (arg === '--check-only') opts.checkOnly = true;
    else if (arg === '--force') opts.force = true;
    else if (arg === '--ignore-flashmob') opts.ignoreFlashMob = true;
    else if (arg === '--enable') opts.enable = true;
    else if (arg === '--disable') opts.disable = true;
    else if (arg === '--toggle') opts.toggle = true;
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--interval-hours') {
      if (i + 1 >= args.length) throw new Error('Missing value for --interval-hours');
      i += 1;
      opts.intervalHours = parseIntervalHours(args[i]);
    } else if (arg.startsWith('--interval-hours=')) {
      opts.intervalHours = parseIntervalHours(arg.slice('--interval-hours='.length));
    } else if (arg === '--harness') {
      if (i + 1 >= args.length) throw new Error('Missing value for --harness');
      i += 1;
      opts.harness = args[i];
    } else if (arg.startsWith('--harness=')) {
      opts.harness = arg.slice('--harness='.length);
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  const toggleFlags = [opts.enable, opts.disable, opts.toggle].filter(Boolean).length;
  if (toggleFlags > 1) {
    throw new Error('Specify at most one of --enable, --disable, or --toggle');
  }

  if (!['status', 'check', 'config', 'help'].includes(opts.command)) {
    throw new Error(`Unknown command "${opts.command}". Expected: status, check, or config`);
  }
  if (opts.command === 'help') opts.help = true;

  return opts;
}

function formatBoundedJson(payload) {
  const json = `${JSON.stringify(payload, null, 2)}\n`;
  if (Buffer.byteLength(json, 'utf8') <= MAX_AUTO_UPDATE_CLI_BYTES) {
    return json;
  }
  return `${JSON.stringify(payload)}\n`.slice(0, MAX_AUTO_UPDATE_CLI_BYTES);
}

function formatHumanSummary(summary) {
  const mode = summary.deferredToFlashMob
    ? 'deferred to CrewFlashMob (8h)'
    : summary.enabled
      ? `enabled (every ${summary.intervalHours}h)`
      : 'disabled';
  return [
    `RedLine Solo Auto-Update v${summary.installedVersion}`,
    `  Mode: ${mode}`,
    `  Status: ${summary.status}`,
    `  Latest: ${summary.latestVersion || 'unknown'} | Last Check: ${summary.lastCheckedAt || 'never'}`,
    `  Harness: ${summary.harness} (cli=${summary.isCliHarness}) | Enclave Blocked: ${summary.enclaveBlocked}`,
    ...(summary.lastError ? [`  Last Error: ${summary.lastError}`] : []),
  ].join('\n') + '\n';
}

const CLI_HELP = [
  'Usage: redline-update <status|check|config> [options]',
  '  status [--json]                                  Show solo auto-update state & CrewFlashMob deferral status',
  '  check [--background] [--check-only] [--force]    Check GitHub Releases & update standalone CLI installs',
  '        [--ignore-flashmob] [--harness <id>] [--json]',
  '  config [--enable|--disable|--toggle]             Persist solo auto-update config ($CREW_CONFIG_DIR/auto-update/redline.json)',
  '         [--interval-hours <1..168>] [--json]',
].join('\n') + '\n';

async function runCli(argv = [], options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const cli = parseCliArgs(argv);

  if (cli.help) {
    return { ok: true, exitCode: 0, stdout: CLI_HELP, stderr: '' };
  }

  if (cli.command === 'status') {
    const summary = getAutoUpdateStatusSummary({ env, rootDir, harness: cli.harness, nowMs: opts.nowMs });
    return {
      ok: true,
      exitCode: 0,
      stdout: cli.json ? formatBoundedJson(summary) : formatHumanSummary(summary),
      stderr: '',
      data: summary,
    };
  }

  if (cli.command === 'config') {
    const patch = {};
    if (cli.enable) patch.enabled = true;
    else if (cli.disable) patch.enabled = false;
    else if (cli.toggle) patch.toggle = true;
    if (cli.intervalHours !== undefined) patch.intervalHours = cli.intervalHours;
    const updated = updateAutoUpdateConfig(patch, { env, rootDir });
    const summary = getAutoUpdateStatusSummary({ env, rootDir, harness: cli.harness, nowMs: opts.nowMs });
    return {
      ok: true,
      exitCode: 0,
      stdout: cli.json ? formatBoundedJson(updated) : formatHumanSummary(summary),
      stderr: '',
      data: updated,
    };
  }

  // command === 'check'
  const res = await checkAndMaybeAutoUpdate({
    env,
    rootDir,
    nowMs: opts.nowMs,
    force: cli.force,
    checkOnly: cli.checkOnly,
    ignoreFlashMob: cli.ignoreFlashMob,
    harness: cli.harness,
    fetchLatest: opts.fetchLatest,
    applyUpdate: opts.applyUpdate,
  });

  if (cli.background) {
    return { ok: Boolean(res.ok), exitCode: 0, stdout: '', stderr: '', data: res };
  }

  const outObj = {
    ok: res.ok,
    checked: res.checked,
    updated: res.updated,
    status: res.status,
    ...(res.deferredTo ? { deferredTo: res.deferredTo } : {}),
    ...(res.reason ? { reason: res.reason } : {}),
    ...(res.updateAvailable ? { updateAvailable: true } : {}),
    installedVersion: res.installedVersion,
    latestVersion: res.latestVersion,
    harness: res.harness,
    isCliHarness: res.isCliHarness,
    ...(res.error ? { error: res.error } : {}),
  };

  return {
    ok: Boolean(res.ok),
    exitCode: res.ok ? 0 : 1,
    stdout: cli.json ? formatBoundedJson(outObj) : formatHumanSummary(getAutoUpdateStatusSummary({ env, rootDir, harness: cli.harness })),
    stderr: '',
    data: res,
  };
}

if (require.main === module) {
  runCli(process.argv.slice(2))
    .then((res) => {
      if (res.stdout) process.stdout.write(res.stdout);
      if (res.stderr) process.stderr.write(res.stderr);
      process.exitCode = res.exitCode || 0;
    })
    .catch((err) => {
      if (!process.argv.includes('--background')) {
        process.stderr.write(`${err && err.message ? err.message : String(err)}\n`);
        process.exitCode = 1;
      } else {
        process.exitCode = 0;
      }
    });
}

module.exports = {
  PERSONA_ID,
  AUTO_UPDATE_SCHEMA_VERSION,
  DEFAULT_INTERVAL_HOURS,
  MIN_INTERVAL_HOURS,
  MAX_INTERVAL_HOURS,
  MAX_STATE_FILE_BYTES,
  MAX_GITHUB_RESPONSE_BYTES,
  DEFAULT_HTTP_TIMEOUT_MS,
  LOCK_STALE_MS,
  MAX_AUTO_UPDATE_CLI_BYTES,
  CLI_HARNESS_IDS,
  VALID_HARNESS_HOSTS,
  HARDENED_GIT_FLAGS,
  REPO_SLUG,
  REPO_GIT_URL,
  GITHUB_LATEST_RELEASE_URL,
  scrubChildEnv,
  resolveCrewConfigDir,
  resolveAutoUpdatePaths,
  readInstalledVersion,
  normalizeSemver,
  compareSemver,
  parseIntervalHours,
  parseEnvBool,
  isEnclaveOrNoNetwork,
  detectRuntimeHarness,
  isRunningInCliHarness,
  checkCrewFlashMobDeferral,
  defaultAutoUpdateState,
  readAutoUpdateState,
  writeAutoUpdateState,
  updateAutoUpdateConfig,
  isUpdateCheckDue,
  tryAcquireUpdateLock,
  fetchJsonHttps,
  fetchLatestVersionViaGitTags,
  fetchLatestReleaseVersion,
  runGitSync,
  runInstallAllScript,
  verifyClonedManifestVersions,
  applyRedLineUpdate,
  checkAndMaybeAutoUpdate,
  maybeSpawnBackgroundUpdateCheck,
  getAutoUpdateStatusSummary,
  parseCliArgs,
  runCli,
};
