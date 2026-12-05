'use strict';
// Configurable tri-state tooling policy (auto | enabled | disabled) for
// SlopTimize (`st`) token savings and RustyGraphify codebase graph navigation.
// Zero external dependencies (Node >=18 built-ins only), pure filesystem/PATH
// checks (< 1 ms), O_NOFOLLOW symlink guards, and symbolic prompt references
// (keeping raw host paths out of censored prompt DTOs per INV-13).

const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  atomicWriteFileSafe,
  assertNoSymlinkAncestors,
  isPlainObject,
  readJsonObjectSafe,
  readRegularFileSafe,
} = require('../lib/fs-safe');

const VALID_TOOLING_MODES = Object.freeze(new Set(['auto', 'enabled', 'disabled']));
const SAFE_WINDOWS_PATHEXT = Object.freeze(['.EXE', '.CMD', '.BAT', '.COM']);
const SAFE_WINDOWS_PATHEXT_SET = new Set(SAFE_WINDOWS_PATHEXT);
const MAX_CONFIG_BYTES = 256 * 1024;
const MAX_PROMPT_BYTES = 64 * 1024;
const CONTROL_CHARS_RE = /[\0\r\n]/;
const TRAVERSAL_SEG_RE = /(?:^|[\\/])\.\.(?:$|[\\/])/;

function normalizeToolingMode(raw, flagName = 'tooling mode') {
  if (raw === undefined || raw === null || raw === '') return 'auto';
  const normalized = String(raw).trim().toLowerCase();
  if (normalized === 'true' || normalized === 'on' || normalized === '1' || normalized === 'yes') {
    return 'enabled';
  }
  if (normalized === 'false' || normalized === 'off' || normalized === '0' || normalized === 'no') {
    return 'disabled';
  }
  if (!VALID_TOOLING_MODES.has(normalized)) {
    throw new Error(`Invalid ${flagName}: expected auto, enabled, or disabled`);
  }
  return normalized;
}

function tryNormalizeToolingMode(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  try {
    return normalizeToolingMode(raw);
  } catch {
    return null;
  }
}

function isTruthyFlag(value) {
  const v = String(value ?? '').trim().toLowerCase();
  return v === '1' || v === 'true' || v === 'yes' || v === 'on';
}

function resolveHomeDir(env = process.env, homeDir = null) {
  if (homeDir && typeof homeDir === 'string' && homeDir.trim()) {
    return path.resolve(homeDir.trim());
  }
  return path.resolve((env && (env.HOME || env.USERPROFILE)) || os.homedir());
}

function resolveConfigBase(env = process.env, homeDir = null) {
  if (env && typeof env.XDG_CONFIG_HOME === 'string' && env.XDG_CONFIG_HOME.trim()) {
    return path.resolve(env.XDG_CONFIG_HOME.trim());
  }
  return path.join(resolveHomeDir(env, homeDir), '.config');
}

function resolveCrewConfigDir(env = process.env, homeDir = null) {
  if (env && typeof env.CREW_CONFIG_DIR === 'string' && env.CREW_CONFIG_DIR.trim()) {
    return path.resolve(env.CREW_CONFIG_DIR.trim());
  }
  return path.join(resolveHomeDir(env, homeDir), '.config', 'crew');
}

function resolveRedlineConfigPath(env = process.env, homeDir = null) {
  return path.join(resolveConfigBase(env, homeDir), 'redline', 'config.json');
}

function readRegularFileBounded(filePath, maxBytes = MAX_CONFIG_BYTES) {
  if (typeof filePath !== 'string' || !filePath.trim()) return null;
  if (CONTROL_CHARS_RE.test(filePath) || TRAVERSAL_SEG_RE.test(filePath)) return null;
  const abs = path.resolve(filePath);
  try {
    const text = readRegularFileSafe(abs, {
      maxBytes,
      encoding: 'utf8',
      label: abs,
    });
    if (typeof text !== 'string' || text.includes('\0')) return null;
    return text;
  } catch {
    return null;
  }
}

function validatePromptFilePath(candidatePath) {
  if (typeof candidatePath !== 'string' || !candidatePath.trim()) return null;
  const trimmed = candidatePath.trim();
  if (CONTROL_CHARS_RE.test(trimmed) || TRAVERSAL_SEG_RE.test(trimmed)) return null;
  if (!trimmed.toLowerCase().endsWith('.md')) return null;
  const abs = path.resolve(trimmed);
  let lstat;
  try {
    assertNoSymlinkAncestors(path.dirname(abs), abs);
    lstat = fs.lstatSync(abs);
  } catch {
    return null;
  }
  if (lstat.isSymbolicLink() || !lstat.isFile() || lstat.size === 0 || lstat.size > MAX_PROMPT_BYTES) {
    return null;
  }
  return abs;
}

function readJsonSafeBounded(filePath) {
  const raw = readRegularFileBounded(filePath, MAX_CONFIG_BYTES);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function readLocalRedlineConfig(env = process.env, homeDir = null) {
  return readJsonSafeBounded(resolveRedlineConfigPath(env, homeDir));
}

function readCrewRegistryTooling(env = process.env, homeDir = null) {
  const regPath = path.join(resolveCrewConfigDir(env, homeDir), 'registry.json');
  const parsed = readJsonSafeBounded(regPath);
  const execModel = parsed && parsed.executiveModel && typeof parsed.executiveModel === 'object'
    ? parsed.executiveModel
    : null;
  if (!execModel) {
    return {
      sloptimize: null,
      graphNavigation: null,
      sloptimizePromptPath: null,
      graphNavigationPromptPath: null,
    };
  }
  const ti = execModel.toolingIntegration && typeof execModel.toolingIntegration === 'object'
    ? execModel.toolingIntegration
    : {};
  return {
    sloptimize: tryNormalizeToolingMode(ti.sloptimize),
    graphNavigation: tryNormalizeToolingMode(ti.graphNavigation),
    sloptimizePromptPath: validatePromptFilePath(ti.sloptimizePromptPath || execModel.sloptimizePromptPath),
    graphNavigationPromptPath: validatePromptFilePath(ti.graphNavigationPromptPath || execModel.graphNavigationPromptPath),
  };
}

function writeLocalRedlineToolingConfig(tooling, opts = {}) {
  const env = opts.env || process.env;
  const homeDir = opts.homeDir || null;
  const dryRun = Boolean(opts.dryRun);
  const configPath = resolveRedlineConfigPath(env, homeDir);

  const toolingPayload = {
    sloptimize: normalizeToolingMode(tooling && tooling.sloptimize, '--sloptimize'),
    graphNavigation: normalizeToolingMode(tooling && tooling.graphNavigation, '--graph-nav'),
    sloptimizePromptPath: validatePromptFilePath(tooling && tooling.sloptimizePromptPath),
    graphNavigationPromptPath: validatePromptFilePath(tooling && tooling.graphNavigationPromptPath),
  };

  if (dryRun) {
    return {
      action: 'would-persist',
      configPath,
      toolingIntegration: toolingPayload,
    };
  }

  const existing =
    readJsonObjectSafe(configPath, {
      allowMissing: true,
      maxBytes: MAX_CONFIG_BYTES,
      label: configPath,
    }) || {};
  const next = {
    ...existing,
    toolingIntegration: toolingPayload,
  };

  atomicWriteFileSafe(configPath, JSON.stringify(next, null, 2) + '\n', {
    encoding: 'utf8',
    mode: 0o600,
    dirMode: 0o700,
    label: configPath,
  });

  return {
    action: 'persisted',
    configPath,
    toolingIntegration: toolingPayload,
  };
}

function resolveToolingPolicy(options = {}) {
  const env = options.env || process.env;
  const homeDir = options.homeDir || null;
  const preferLocalBeforeRegistry = Boolean(options.preferLocalBeforeRegistry);
  const crewReg = readCrewRegistryTooling(env, homeDir);
  const localCfg = readLocalRedlineConfig(env, homeDir);
  const localTi = localCfg && localCfg.toolingIntegration && typeof localCfg.toolingIntegration === 'object'
    ? localCfg.toolingIntegration
    : {};

  const localSlop = tryNormalizeToolingMode(localTi.sloptimize);
  const localGraph = tryNormalizeToolingMode(localTi.graphNavigation);
  const localSlopPrompt = validatePromptFilePath(localTi.sloptimizePromptPath);
  const localGraphPrompt = validatePromptFilePath(localTi.graphNavigationPromptPath);

  let sloptimize;
  let sloptimizeSource;
  if (options.sloptimizeMode !== undefined) {
    sloptimize = normalizeToolingMode(options.sloptimizeMode, '--sloptimize');
    sloptimizeSource = 'cli';
  } else if (env && env.CREW_SLOPTIMIZE_MODE !== undefined && String(env.CREW_SLOPTIMIZE_MODE).trim() !== '') {
    sloptimize = normalizeToolingMode(env.CREW_SLOPTIMIZE_MODE, 'CREW_SLOPTIMIZE_MODE');
    sloptimizeSource = 'env';
  } else if (env && isTruthyFlag(env.ST_DISABLED)) {
    sloptimize = 'disabled';
    sloptimizeSource = 'env:ST_DISABLED';
  } else if (preferLocalBeforeRegistry && localSlop) {
    sloptimize = localSlop;
    sloptimizeSource = 'config';
  } else if (crewReg.sloptimize) {
    sloptimize = crewReg.sloptimize;
    sloptimizeSource = 'crew-registry';
  } else if (localSlop) {
    sloptimize = localSlop;
    sloptimizeSource = 'config';
  } else {
    sloptimize = 'auto';
    sloptimizeSource = 'default';
  }

  let graphNavigation;
  let graphNavigationSource;
  if (options.graphNavigationMode !== undefined) {
    graphNavigation = normalizeToolingMode(options.graphNavigationMode, '--graph-nav');
    graphNavigationSource = 'cli';
  } else if (env && env.CREW_GRAPH_NAVIGATION_MODE !== undefined && String(env.CREW_GRAPH_NAVIGATION_MODE).trim() !== '') {
    graphNavigation = normalizeToolingMode(env.CREW_GRAPH_NAVIGATION_MODE, 'CREW_GRAPH_NAVIGATION_MODE');
    graphNavigationSource = 'env';
  } else if (preferLocalBeforeRegistry && localGraph) {
    graphNavigation = localGraph;
    graphNavigationSource = 'config';
  } else if (crewReg.graphNavigation) {
    graphNavigation = crewReg.graphNavigation;
    graphNavigationSource = 'crew-registry';
  } else if (localGraph) {
    graphNavigation = localGraph;
    graphNavigationSource = 'config';
  } else {
    graphNavigation = 'auto';
    graphNavigationSource = 'default';
  }

  const sloptimizePromptPath =
    validatePromptFilePath(env && env.CREW_SLOPTIMIZE_PROMPT) ||
    (preferLocalBeforeRegistry ? (localSlopPrompt || crewReg.sloptimizePromptPath) : (crewReg.sloptimizePromptPath || localSlopPrompt)) ||
    null;

  const graphNavigationPromptPath =
    validatePromptFilePath(env && env.CREW_GRAPH_NAVIGATION_PROMPT) ||
    (preferLocalBeforeRegistry ? (localGraphPrompt || crewReg.graphNavigationPromptPath) : (crewReg.graphNavigationPromptPath || localGraphPrompt)) ||
    null;

  return {
    sloptimize,
    graphNavigation,
    sloptimizeSource,
    graphNavigationSource,
    sloptimizePromptPath,
    graphNavigationPromptPath,
    stDisabled: sloptimize === 'disabled' || Boolean(env && isTruthyFlag(env.ST_DISABLED)),
  };
}

function resolveWindowsPathExts(env = process.env) {
  const hasExplicit = Boolean(env && typeof env.PATHEXT === 'string' && env.PATHEXT.trim() !== '');
  if (!hasExplicit) return [...SAFE_WINDOWS_PATHEXT];
  const allowed = [];
  const seen = new Set();
  for (const part of env.PATHEXT.split(';')) {
    const trimmed = part.trim();
    const upper = trimmed.toUpperCase();
    if (!trimmed || !SAFE_WINDOWS_PATHEXT_SET.has(upper) || seen.has(upper)) continue;
    seen.add(upper);
    allowed.push(trimmed);
  }
  return allowed;
}

function findExecutableOnPath(cmdName, env = process.env, platform = process.platform) {
  if (typeof cmdName !== 'string' || !/^[A-Za-z0-9._-]+$/.test(cmdName)) return null;
  const pathVal = (env && (env.PATH || env.Path)) || '';
  if (!pathVal) return null;
  const isWin = platform === 'win32';
  const delimiter = isWin ? ';' : path.delimiter;
  const dirs = String(pathVal).split(delimiter).filter(Boolean);
  const exts = isWin ? resolveWindowsPathExts(env) : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, cmdName + ext);
      try {
        const stat = fs.statSync(candidate);
        if (!stat.isFile()) continue;
        if (!isWin) {
          fs.accessSync(candidate, fs.constants.X_OK);
        }
        return candidate;
      } catch {
        // continue scanning PATH
      }
    }
  }
  return null;
}

function evaluateToolingRuntime(options = {}) {
  const env = options.env || process.env;
  const cwd = path.resolve(options.cwd || process.cwd());
  const policy = resolveToolingPolicy({
    ...options,
    env,
    preferLocalBeforeRegistry: options.preferLocalBeforeRegistry !== false,
  });

  const stBinary = findExecutableOnPath('st', env);
  const rustygraphifyBinary = findExecutableOnPath('rustygraphify', env);
  const localGraphPath = path.join(cwd, 'rustygraphify-out', 'graph.json');
  const hasLocalGraph = fs.existsSync(localGraphPath);
  const hasServerConfig = Boolean(env && env.SLOP_SERVER_URL && String(env.SLOP_SERVER_URL).trim()) ||
    fs.existsSync(path.join(cwd, '.sloptimize'));

  const stDisabled =
    Boolean(env && isTruthyFlag(env.ST_DISABLED)) ||
    policy.sloptimize === 'disabled' ||
    String((env && env.CREW_SLOPTIMIZE_ENABLED) || '').trim() === '0';

  const sloptimizeActive = !stDisabled && Boolean(stBinary);

  const graphDisabled =
    policy.graphNavigation === 'disabled' ||
    String((env && env.CREW_GRAPH_NAVIGATION_ENABLED) || '').trim() === '0';

  const hasGraphBinary = Boolean(stBinary || rustygraphifyBinary);
  const hasRepoGraph = hasLocalGraph || (Boolean(stBinary) && hasServerConfig);
  const graphNavigationActive = !graphDisabled && hasGraphBinary && hasRepoGraph;

  return {
    sloptimize: {
      mode: policy.sloptimize,
      source: policy.sloptimizeSource,
      active: sloptimizeActive,
      stDisabled,
      binaryAvailable: Boolean(stBinary),
      usePrefix: sloptimizeActive,
      promptPath: sloptimizeActive ? policy.sloptimizePromptPath : null,
    },
    graphNavigation: {
      mode: policy.graphNavigation,
      source: policy.graphNavigationSource,
      active: graphNavigationActive,
      disabled: graphDisabled,
      stAvailable: Boolean(stBinary),
      rustygraphifyAvailable: Boolean(rustygraphifyBinary),
      hasLocalGraph,
      hasServerConfig,
      promptPath: graphNavigationActive ? policy.graphNavigationPromptPath : null,
    },
  };
}

function formatShellCommand(command, evaluation) {
  const cmd = String(command || '').trim();
  if (!cmd) return '';
  if (evaluation && evaluation.sloptimize && evaluation.sloptimize.active && !evaluation.sloptimize.stDisabled) {
    if (/^st(?:\s|$)/.test(cmd)) return cmd;
    return `st ${cmd}`;
  }
  return cmd;
}

function loadLazyToolingGuide(kind, evaluation) {
  const normalizedKind = String(kind || '').trim().toLowerCase();
  const slot = normalizedKind === 'sloptimize'
    ? (evaluation && evaluation.sloptimize)
    : (normalizedKind === 'graph-navigation' || normalizedKind === 'graphnavigation')
      ? (evaluation && evaluation.graphNavigation)
      : null;

  if (!slot) {
    return { loaded: false, reason: 'unknown-kind', path: null, content: null };
  }
  if (!slot.active) {
    return { loaded: false, reason: 'inactive-or-disabled', path: null, content: null };
  }
  if (!slot.promptPath) {
    return { loaded: false, reason: 'prompt-unavailable', path: null, content: null };
  }
  const safePath = validatePromptFilePath(slot.promptPath);
  if (!safePath) {
    return { loaded: false, reason: 'unsafe-prompt-path', path: null, content: null };
  }
  const content = readRegularFileBounded(safePath, MAX_PROMPT_BYTES);
  if (!content) {
    return { loaded: false, reason: 'unreadable-prompt', path: null, content: null };
  }
  return { loaded: true, reason: 'ok', path: safePath, content };
}

// Emits a compact symbolic directive (zero raw host paths per INV-13).
// Returns '' when both tools are inactive in default auto mode (zero empty-workspace token overhead).
function buildToolingContextLine(evaluation) {
  if (!evaluation) return '';
  const parts = [];
  const sl = evaluation.sloptimize;
  const gn = evaluation.graphNavigation;

  if (sl) {
    if (sl.active) {
      parts.push(`SlopTimize=active(${sl.mode}): prefix shell cmds with st; lazy-load $CREW_SLOPTIMIZE_PROMPT.`);
    } else if (sl.stDisabled || sl.mode === 'disabled') {
      parts.push('SlopTimize=disabled: run ordinary shell commands with zero st prefixing.');
    }
  }

  if (gn) {
    if (gn.active) {
      parts.push(`GraphNav=active(${gn.mode}): lazy-load $CREW_GRAPH_NAVIGATION_PROMPT for cross-file code analysis.`);
    } else if (gn.disabled || gn.mode === 'disabled') {
      parts.push('GraphNav=disabled: skip graph tools; use ordinary search/reads.');
    }
  }

  if (parts.length === 0) return '';
  return `Tooling Policy: ${parts.join(' ')}`;
}

module.exports = {
  VALID_TOOLING_MODES,
  SAFE_WINDOWS_PATHEXT,
  normalizeToolingMode,
  isTruthyFlag,
  resolveCrewConfigDir,
  resolveRedlineConfigPath,
  validatePromptFilePath,
  readLocalRedlineConfig,
  readCrewRegistryTooling,
  writeLocalRedlineToolingConfig,
  resolveToolingPolicy,
  resolveWindowsPathExts,
  findExecutableOnPath,
  evaluateToolingRuntime,
  formatShellCommand,
  loadLazyToolingGuide,
  buildToolingContextLine,
};
