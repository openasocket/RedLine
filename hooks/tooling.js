'use strict';
// Configurable tri-state tooling policy (auto | enabled | disabled) for
// SlopTimize (`st`) token savings and CrewGraph (`crew-graph`) codebase graph
// navigation with Option A CrewFlashMob ownership handoff.
// Zero external dependencies (Node >=18 built-ins only), pure filesystem/PATH
// checks (< 1 ms), O_NOFOLLOW symlink guards, and symbolic prompt references
// (keeping raw host paths out of censored prompt DTOs per INV-13).

const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  atomicWriteFileSafe,
  assertNoSymlinkAncestors,
  assertRealOrMissingNoSymlink,
  isPlainObject,
  readJsonObjectSafe,
  readRegularFileSafe,
} = require('../lib/fs-safe');

const VALID_TOOLING_MODES = Object.freeze(new Set(['auto', 'enabled', 'disabled']));
const SAFE_WINDOWS_PATHEXT = Object.freeze(['.EXE', '.CMD', '.BAT', '.COM']);
const SAFE_WINDOWS_PATHEXT_SET = new Set(SAFE_WINDOWS_PATHEXT);
const MAX_CONFIG_BYTES = 256 * 1024;
const MAX_PROMPT_BYTES = 64 * 1024;
const MAX_OWNER_FILE_BYTES = 16 * 1024;
const MAX_GRAPH_FILE_BYTES = 8 * 1024 * 1024;
const CONTROL_CHARS_RE = /[\0\r\n]/;
const TRAVERSAL_SEG_RE = /(?:^|[\\/])\.\.(?:$|[\\/])/;
const OWNER_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

const GRAPH_OWNER_SCHEMA_VERSION = 1;
const FLASHMOB_OWNER = 'crew-flashmob';
const REDLINE_GRAPH_OWNER = 'redline';
const CREW_GRAPH_BINARY = 'crew-graph';
const CREW_GRAPH_REPO = 'openasocket/crew-graph';
const CREW_GRAPH_REPO_URL = `https://github.com/${CREW_GRAPH_REPO}`;
const CREW_GRAPH_STORE_REL = '.crew/graph.json';
const LEGACY_PROPELLER_STORE_REL = '.propellerhead-graph/graph.json';
const LEGACY_RUSTY_STORE_REL = 'rustygraphify-out/graph.json';
const GRAPH_STORE_CANDIDATES = Object.freeze([
  Object.freeze({ rel: CREW_GRAPH_STORE_REL, source: 'crew-graph', readOnlyLegacy: false }),
  Object.freeze({ rel: LEGACY_PROPELLER_STORE_REL, source: 'propeller-graph', readOnlyLegacy: true }),
  Object.freeze({ rel: LEGACY_RUSTY_STORE_REL, source: 'rustygraphify', readOnlyLegacy: true }),
]);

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

function isValidOwnerId(raw) {
  return typeof raw === 'string' && OWNER_ID_RE.test(raw.trim());
}

function resolveGraphOwnerPath(env = process.env, homeDir = null, crewConfigDir = null) {
  const configDir = crewConfigDir && typeof crewConfigDir === 'string' && crewConfigDir.trim()
    ? path.resolve(crewConfigDir.trim())
    : resolveCrewConfigDir(env, homeDir);
  return {
    configDir,
    ownerPath: path.join(configDir, 'graph-owner.json'),
  };
}

function readGraphOwner(options = {}) {
  const env = options.env || process.env;
  const homeDir = options.homeDir || null;
  const { ownerPath } = resolveGraphOwnerPath(env, homeDir, options.crewConfigDir || null);

  assertNoSymlinkAncestors(path.dirname(ownerPath), 'graph-owner.json');
  const st = assertRealOrMissingNoSymlink(ownerPath, 'graph-owner.json');
  if (!st || !st.isFile()) {
    return {
      exists: false,
      owner: null,
      ownedByFlashmob: false,
      version: null,
      binary: CREW_GRAPH_BINARY,
      storePath: CREW_GRAPH_STORE_REL,
      repoUrl: CREW_GRAPH_REPO_URL,
      updatedAt: null,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
    };
  }

  let parsed = null;
  try {
    const raw = readRegularFileSafe(ownerPath, {
      maxBytes: MAX_OWNER_FILE_BYTES,
      encoding: 'utf8',
      label: 'graph-owner.json',
    });
    const decoded = JSON.parse(raw);
    if (isPlainObject(decoded)) parsed = decoded;
  } catch (err) {
    if (err && err.code === 'SYMLINK_REJECTED') throw err;
    parsed = null;
  }

  if (!parsed) {
    return {
      exists: true,
      owner: null,
      ownedByFlashmob: false,
      version: null,
      binary: CREW_GRAPH_BINARY,
      storePath: CREW_GRAPH_STORE_REL,
      repoUrl: CREW_GRAPH_REPO_URL,
      updatedAt: null,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
      invalid: true,
    };
  }

  const owner = isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
  return {
    exists: true,
    owner,
    ownedByFlashmob: owner === FLASHMOB_OWNER,
    version: typeof parsed.version === 'string' ? parsed.version : null,
    binary: typeof parsed.binary === 'string' ? parsed.binary : CREW_GRAPH_BINARY,
    storePath: typeof parsed.storePath === 'string' ? parsed.storePath : CREW_GRAPH_STORE_REL,
    repoUrl: typeof parsed.repoUrl === 'string' ? parsed.repoUrl : CREW_GRAPH_REPO_URL,
    updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : null,
    ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
  };
}

function parseCodeGraphObject(parsed) {
  if (!isPlainObject(parsed)) return null;
  const owner = isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
  const schema = typeof parsed.schema === 'string' ? parsed.schema : null;
  const summary = isPlainObject(parsed.summary)
    ? parsed.summary
    : (isPlainObject(parsed.stats) ? parsed.stats : null);

  const rawNodes = Array.isArray(parsed.nodes) ? parsed.nodes : [];
  const nodes = [];
  for (const n of rawNodes) {
    if (!isPlainObject(n)) continue;
    const file = typeof n.file === 'string'
      ? n.file
      : (typeof n.source_file === 'string'
        ? n.source_file
        : (typeof n.path === 'string' ? n.path : null));
    const id = typeof n.id === 'string' ? n.id : (file || null);
    if (!id && !file) continue;
    nodes.push({
      id,
      file,
      label: typeof n.label === 'string' ? n.label : null,
      language: typeof n.language === 'string' ? n.language : null,
    });
  }

  const rawEdges = Array.isArray(parsed.edges)
    ? parsed.edges
    : (Array.isArray(parsed.links) ? parsed.links : []);
  const edges = [];
  for (const e of rawEdges) {
    if (!isPlainObject(e)) continue;
    const from = typeof e.from === 'string'
      ? e.from
      : (typeof e.source === 'string' ? e.source : null);
    const to = typeof e.to === 'string'
      ? e.to
      : (typeof e.target === 'string' ? e.target : null);
    if (!from || !to) continue;
    edges.push({
      from,
      to,
      kind: typeof e.kind === 'string'
        ? e.kind
        : (typeof e.relation === 'string' ? e.relation : null),
    });
  }

  const nodeCount = summary && Number.isInteger(summary.nodeCount)
    ? summary.nodeCount
    : nodes.length;
  const edgeCount = summary && Number.isInteger(summary.edgeCount)
    ? summary.edgeCount
    : edges.length;

  return {
    schema,
    owner,
    summary,
    nodes,
    edges,
    nodeCount,
    edgeCount,
  };
}

function inspectRepoGraph(cwd = process.cwd(), options = {}) {
  const resolvedCwd = path.resolve(cwd || process.cwd());
  const strictSymlink = Boolean(options.strictSymlink);
  const includeGraph = Boolean(options.includeGraph);

  for (const cand of GRAPH_STORE_CANDIDATES) {
    const full = path.join(resolvedCwd, ...cand.rel.split('/'));
    let st;
    try {
      assertNoSymlinkAncestors(path.dirname(full), cand.rel, resolvedCwd);
      st = assertRealOrMissingNoSymlink(full, cand.rel);
    } catch (err) {
      if (strictSymlink) throw err;
      continue;
    }
    if (!st || !st.isFile()) continue;

    let parsedGraph = null;
    if (st.size > 0 && st.size <= MAX_GRAPH_FILE_BYTES) {
      try {
        const raw = readRegularFileSafe(full, {
          maxBytes: MAX_GRAPH_FILE_BYTES,
          encoding: 'utf8',
          label: cand.rel,
        });
        parsedGraph = parseCodeGraphObject(JSON.parse(raw));
      } catch (err) {
        if (strictSymlink && err && err.code === 'SYMLINK_REJECTED') throw err;
        parsedGraph = null;
      }
    }

    const result = {
      present: true,
      path: cand.rel,
      source: cand.source,
      readOnlyLegacy: cand.readOnlyLegacy,
      owner: parsedGraph ? parsedGraph.owner : null,
      schema: parsedGraph ? parsedGraph.schema : null,
      nodeCount: parsedGraph ? parsedGraph.nodeCount : null,
      edgeCount: parsedGraph ? parsedGraph.edgeCount : null,
      summary: parsedGraph ? parsedGraph.summary : null,
      bytes: st.size,
    };
    if (includeGraph) {
      result.graph = parsedGraph;
    }
    return result;
  }

  const missing = {
    present: false,
    path: null,
    source: 'none',
    readOnlyLegacy: false,
    owner: null,
    schema: null,
    nodeCount: null,
    edgeCount: null,
    summary: null,
    bytes: 0,
  };
  if (includeGraph) {
    missing.graph = null;
  }
  return missing;
}

function readCodeGraph(cwd = process.cwd(), options = {}) {
  return inspectRepoGraph(cwd, {
    ...options,
    includeGraph: true,
    strictSymlink: options.strictSymlink !== false,
  });
}

function resolveGraphOwnership(options = {}) {
  const env = options.env || process.env;
  const homeDir = options.homeDir || null;
  const cwd = path.resolve(options.cwd || process.cwd());
  const strictSymlink = Boolean(options.strictSymlink);

  let globalOwner = null;
  let symlinkRejected = false;
  try {
    globalOwner = readGraphOwner({
      env,
      homeDir,
      crewConfigDir: options.crewConfigDir || null,
    });
  } catch (err) {
    if (strictSymlink || !err || err.code !== 'SYMLINK_REJECTED') throw err;
    symlinkRejected = true;
    globalOwner = {
      exists: true,
      owner: null,
      ownedByFlashmob: false,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
      symlinkRejected: true,
    };
  }

  const repoGraph = options.repoGraph || inspectRepoGraph(cwd, { strictSymlink });
  const repoOwnedByFlashmob = Boolean(
    repoGraph &&
    repoGraph.present &&
    repoGraph.path === CREW_GRAPH_STORE_REL &&
    repoGraph.owner === FLASHMOB_OWNER
  );
  const ownedByFlashmob = Boolean((globalOwner && globalOwner.ownedByFlashmob) || repoOwnedByFlashmob);
  const canWrite = !ownedByFlashmob && !symlinkRejected;

  let owner = REDLINE_GRAPH_OWNER;
  let ownerSource = 'solo-default';
  if (globalOwner && globalOwner.ownedByFlashmob) {
    owner = FLASHMOB_OWNER;
    ownerSource = 'crew-config';
  } else if (repoOwnedByFlashmob) {
    owner = FLASHMOB_OWNER;
    ownerSource = 'repo-graph';
  } else if (globalOwner && globalOwner.owner) {
    owner = globalOwner.owner;
    ownerSource = 'crew-config';
  } else if (repoGraph && repoGraph.present && repoGraph.owner) {
    owner = repoGraph.owner;
    ownerSource = 'repo-graph';
  }

  return {
    schemaVersion: GRAPH_OWNER_SCHEMA_VERSION,
    owner,
    ownedByFlashmob,
    canWrite,
    symlinkRejected,
    ownerSource,
    ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
    storePath: (repoGraph && repoGraph.path) || CREW_GRAPH_STORE_REL,
    buildCommand: ownedByFlashmob
      ? 'crew-flashmob graph build'
      : `crew-graph build --json --owner ${REDLINE_GRAPH_OWNER} --respect-owner`,
    refreshCommand: ownedByFlashmob
      ? 'crew-flashmob graph refresh'
      : `crew-graph build --json --owner ${REDLINE_GRAPH_OWNER} --respect-owner`,
  };
}

function getCrewGraphBuildArgs(options = {}) {
  const ownership = options.ownership || resolveGraphOwnership(options);
  if (!ownership.canWrite) return null;
  return ['build', '--json', '--owner', REDLINE_GRAPH_OWNER, '--respect-owner'];
}

function isRegularExecutableNoSymlink(filePath, platform = process.platform) {
  try {
    const resolved = path.resolve(filePath);
    assertNoSymlinkAncestors(path.dirname(resolved), 'crew-graph binary');
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink() || !st.isFile()) return false;
    if (platform !== 'win32') {
      fs.accessSync(resolved, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

function findCrewGraphBinary(env = process.env, options = {}) {
  const platform = options.platform || process.platform;
  const fromPath = findExecutableOnPath(CREW_GRAPH_BINARY, env, platform);
  if (fromPath) return fromPath;
  if (options.includeDefaultDirs === false) return null;

  const isWin = platform === 'win32';
  const names = isWin ? [`${CREW_GRAPH_BINARY}.exe`, CREW_GRAPH_BINARY] : [CREW_GRAPH_BINARY];
  const home = resolveHomeDir(env, options.homeDir || null);
  const crewDir = resolveCrewConfigDir(env, options.homeDir || null);
  const dirs = [
    path.join(home, '.local', 'bin'),
    path.join(home, '.cargo', 'bin'),
    path.join(crewDir, 'bin'),
  ];

  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      if (isRegularExecutableNoSymlink(candidate, platform)) {
        return path.resolve(candidate);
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
  const crewGraphBinary = findCrewGraphBinary(env, { homeDir: options.homeDir || null });
  const propellerGraphBinary = findExecutableOnPath('propeller-graph', env);
  const rustygraphifyBinary = findExecutableOnPath('rustygraphify', env);
  const repoGraph = inspectRepoGraph(cwd);
  const ownership = resolveGraphOwnership({
    env,
    homeDir: options.homeDir || null,
    crewConfigDir: options.crewConfigDir || null,
    cwd,
    repoGraph,
  });
  const hasLocalGraph = repoGraph.present;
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

  const hasGraphBinary = Boolean(crewGraphBinary || stBinary || propellerGraphBinary || rustygraphifyBinary);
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
      crewGraphAvailable: Boolean(crewGraphBinary),
      propellerGraphAvailable: Boolean(propellerGraphBinary),
      rustygraphifyAvailable: Boolean(rustygraphifyBinary),
      hasLocalGraph,
      localGraphPath: repoGraph.path,
      localGraphSource: repoGraph.source,
      localGraphReadOnlyLegacy: repoGraph.readOnlyLegacy,
      ownership,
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
      if (gn.ownership && gn.ownership.ownedByFlashmob) {
        parts.push(
          `GraphNav=active(${gn.mode},owner=crew-flashmob,read-only): read ${gn.localGraphPath || CREW_GRAPH_STORE_REL}; delegate rebuilds to crew-flashmob graph refresh; lazy-load $CREW_GRAPH_NAVIGATION_PROMPT.`
        );
      } else {
        parts.push(
          `GraphNav=active(${gn.mode},owner=${REDLINE_GRAPH_OWNER}): use crew-graph (--owner ${REDLINE_GRAPH_OWNER} --respect-owner); lazy-load $CREW_GRAPH_NAVIGATION_PROMPT for cross-file code analysis.`
        );
      }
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
  GRAPH_OWNER_SCHEMA_VERSION,
  FLASHMOB_OWNER,
  REDLINE_GRAPH_OWNER,
  CREW_GRAPH_BINARY,
  CREW_GRAPH_REPO,
  CREW_GRAPH_REPO_URL,
  CREW_GRAPH_STORE_REL,
  LEGACY_PROPELLER_STORE_REL,
  LEGACY_RUSTY_STORE_REL,
  GRAPH_STORE_CANDIDATES,
  normalizeToolingMode,
  isTruthyFlag,
  isValidOwnerId,
  resolveCrewConfigDir,
  resolveRedlineConfigPath,
  resolveGraphOwnerPath,
  validatePromptFilePath,
  readLocalRedlineConfig,
  readCrewRegistryTooling,
  readGraphOwner,
  parseCodeGraphObject,
  inspectRepoGraph,
  readCodeGraph,
  resolveGraphOwnership,
  getCrewGraphBuildArgs,
  writeLocalRedlineToolingConfig,
  resolveToolingPolicy,
  resolveWindowsPathExts,
  findExecutableOnPath,
  findCrewGraphBinary,
  evaluateToolingRuntime,
  formatShellCommand,
  loadLazyToolingGuide,
  buildToolingContextLine,
};
