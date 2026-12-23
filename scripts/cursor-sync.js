'use strict';
// Cross-platform Cursor IDE / CLI sync helper (scripts/cursor-sync.js).
// Zero external dependencies, zero shell interpolation, fail-closed symlink checks,
// staged atomic directory swaps, and idempotent multi-persona merging into ~/.cursor/hooks.json.

const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  isPlainObject,
  makeSafeError,
  assertRealOrMissingNoSymlink,
  readRegularFileSafe,
  readJsonObjectSafe,
  atomicWriteFileSafe,
  stageAndSwapDirSafe,
} = require('../lib/fs-safe');

const CURSOR_EVENTS = [
  { event: 'sessionStart' },
  { event: 'subagentStart' },
  { event: 'beforeSubmitPrompt' },
  { event: 'preToolUse', matcher: 'Write|Edit|MultiEdit|StrReplace|Shell|Bash' },
];

const CURSOR_SKIP_NAMES = Object.freeze([
  '.git',
  'node_modules',
  '.DS_Store',
  'Thumbs.db',
  '.maestro',
  '.ai-audit',
  'flashmob',
  'workflows',
]);

const DEFAULT_CURSOR_SYNC_ITEMS = Object.freeze([
  'AGENTS.md',
  'README.md',
  'INSTALL.md',
  'package.json',
  'crew-persona.json',
  '.cursor-plugin',
  'rules',
  'skills',
  'agents',
  'hooks',
  'lib',
  'engine',
  'assets',
]);

const VALID_PLUGIN_ID_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const ADAPTER_UNSAFE_RE = /[\0\r\n"%$`&|;<>^!]/;

function validateCursorAdapterPath(adapterPath, label = 'Cursor adapter path') {
  if (typeof adapterPath !== 'string' || !adapterPath.trim()) {
    throw makeSafeError('UNSAFE_PATH', `Invalid ${label}: must be a non-empty string`);
  }
  if (ADAPTER_UNSAFE_RE.test(adapterPath)) {
    throw makeSafeError(
      'UNSAFE_ADAPTER_PATH',
      `Rejected ${label} containing unsafe quote, control, expansion, or shell metacharacters`
    );
  }
  if (adapterPath.endsWith('\\')) {
    throw makeSafeError(
      'UNSAFE_ADAPTER_PATH',
      `Rejected ${label} with trailing backslash`
    );
  }
  return adapterPath;
}

function resolveCursorRoot(home, env = process.env) {
  if (env && env.CURSOR_CONFIG_DIR && String(env.CURSOR_CONFIG_DIR).trim()) {
    return path.resolve(String(env.CURSOR_CONFIG_DIR).trim());
  }
  return path.join(home || os.homedir(), '.cursor');
}

function findCursorBinary(env = process.env, platform = process.platform) {
  const isWin = platform === 'win32';
  const home = (env && (env.HOME || env.USERPROFILE)) || os.homedir();
  const pathSep = isWin ? ';' : ':';
  const pathVar = (env && (env.PATH || env.Path || env.path)) || '';
  const rawDirs = String(pathVar).split(pathSep).filter(Boolean);
  const extraDirs = isWin
    ? [path.join(home, 'AppData', 'Local', 'Programs', 'cursor', 'resources', 'app', 'bin')]
    : ['/usr/local/bin', '/opt/homebrew/bin', path.join(home, '.local', 'bin')];
  const dirs = [...new Set([...rawDirs, ...extraDirs])];
  const names = isWin
    ? ['cursor.cmd', 'cursor.exe', 'cursor-agent.cmd', 'cursor-agent.exe']
    : ['cursor', 'cursor-agent'];
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      try {
        if (!fs.statSync(candidate).isFile()) continue;
        if (!isWin) {
          fs.accessSync(candidate, fs.constants.X_OK);
        }
        return candidate;
      } catch { /* next */ }
    }
  }
  return null;
}

function mergeCursorHooksJson(existing, pluginId, pluginDir) {
  if (typeof pluginId !== 'string' || !VALID_PLUGIN_ID_RE.test(pluginId)) {
    throw makeSafeError('INVALID_PLUGIN_ID', `Invalid Cursor pluginId: "${String(pluginId)}"`);
  }
  if (existing !== null && existing !== undefined && !isPlainObject(existing)) {
    throw makeSafeError('INVALID_JSON_OBJECT', 'Cursor hooks.json must be a plain JSON object');
  }
  validateCursorAdapterPath(pluginDir, 'Cursor plugin directory');

  const base = existing ? { ...existing } : {};
  if (base.hooks !== undefined && !isPlainObject(base.hooks)) {
    throw makeSafeError('INVALID_JSON_OBJECT', 'Cursor hooks.json "hooks" field must be a plain JSON object');
  }
  base.version = 1;
  const hooks = isPlainObject(base.hooks) ? { ...base.hooks } : {};

  const adapterPath = path.join(pluginDir, 'hooks', 'cursor-adapter.js');
  validateCursorAdapterPath(adapterPath, 'Cursor adapter path');
  if (process.platform !== 'win32' && !/^[A-Za-z]:\\/.test(pluginDir) && adapterPath.includes('\\')) {
    throw makeSafeError('UNSAFE_ADAPTER_PATH', 'Rejected Cursor adapter path containing backslash on POSIX');
  }

  const marker = `/${pluginId}/hooks/cursor-adapter.js`;
  const winMarker = `\\${pluginId}\\hooks\\cursor-adapter.js`;

  for (const spec of CURSOR_EVENTS) {
    if (hooks[spec.event] !== undefined && !Array.isArray(hooks[spec.event])) {
      throw makeSafeError(
        'INVALID_JSON_OBJECT',
        `Cursor hooks.json "hooks.${spec.event}" must be an array`
      );
    }
    const prev = Array.isArray(hooks[spec.event]) ? hooks[spec.event] : [];
    const filtered = prev.filter((item) => {
      if (!item || typeof item !== 'object') return true;
      const cmd = String(item.command || '');
      return !cmd.includes(marker) && !cmd.includes(winMarker) && item._crewPersona !== pluginId;
    });
    const entry = {
      command: `node "${adapterPath}" ${spec.event}`,
      timeout: 10,
    };
    if (spec.matcher) entry.matcher = spec.matcher;
    filtered.push(entry);
    hooks[spec.event] = filtered;
  }

  base.hooks = hooks;
  return base;
}

function syncCursorHarness({ rootDir, pluginId, version, env = process.env, home, dryRun = false, noHooks = false, syncItems = [] }) {
  const resolvedHome = home || (env && (env.HOME || env.USERPROFILE)) || os.homedir();
  const cursorRoot = resolveCursorRoot(resolvedHome, env);
  const binPath = findCursorBinary(env);
  const hasDir = fs.existsSync(cursorRoot);
  const skipHooks = Boolean(noHooks) || String((env && env.CREW_MANAGED_INSTALL) || '').trim() === '1';

  if (!binPath && !hasDir) {
    return {
      harness: 'Cursor',
      name: 'Cursor',
      id: 'cursor',
      detected: false,
      status: 'skipped',
      pruned: [],
      targets: [],
      copiedCount: 0,
      action: 'skipped (not installed)',
    };
  }

  const hooksFile = path.join(cursorRoot, 'hooks.json');
  const pluginsDir = path.join(cursorRoot, 'plugins');
  const pluginDest = path.join(pluginsDir, pluginId);

  if (dryRun) {
    return {
      harness: 'Cursor',
      name: 'Cursor',
      id: 'cursor',
      detected: true,
      binary: binPath || cursorRoot,
      status: 'would-sync',
      pruned: [],
      targets: [cursorRoot],
      copiedCount: 0,
      action: `would sync plugin, rules, skills, agents & hooks -> v${version}`,
    };
  }

  assertRealOrMissingNoSymlink(cursorRoot, 'cursor root');
  assertRealOrMissingNoSymlink(pluginsDir, 'cursor plugins dir');
  assertRealOrMissingNoSymlink(pluginDest, 'cursor plugin dir');

  // Validate hooks.json before mutating plugin directories so corrupt JSON fails closed cleanly.
  let mergedHooks = null;
  if (!skipHooks) {
    const existingHooks = readJsonObjectSafe(hooksFile, {
      allowMissing: true,
      label: 'cursor hooks.json',
    });
    mergedHooks = mergeCursorHooksJson(existingHooks || {}, pluginId, pluginDest);
  }

  fs.mkdirSync(cursorRoot, { recursive: true });
  fs.mkdirSync(pluginsDir, { recursive: true });

  const items = syncItems.length > 0 ? syncItems : DEFAULT_CURSOR_SYNC_ITEMS;
  const normalizedItems = items
    .map((it) => String(it).replace(/\\/g, '/').replace(/^\/+|\/+$/g, ''))
    .filter(Boolean);

  const { copiedFiles } = stageAndSwapDirSafe(rootDir, pluginDest, {
    skipNames: CURSOR_SKIP_NAMES,
    filter: (_srcEntry, entryName, relPath) => {
      if (entryName.endsWith('.tmp')) return false;
      for (const it of normalizedItems) {
        if (relPath === it || relPath.startsWith(`${it}/`) || it.startsWith(`${relPath}/`)) {
          return true;
        }
      }
      return false;
    },
    label: 'cursor plugin dir',
    rejectSourceSymlinks: false,
    skipSymlinks: true,
  });

  // Sync skills into ~/.cursor/skills/<skill-name>
  const srcSkills = path.join(rootDir, 'skills');
  if (fs.existsSync(srcSkills)) {
    const destSkills = path.join(cursorRoot, 'skills');
    assertRealOrMissingNoSymlink(destSkills, 'cursor skills dir');
    fs.mkdirSync(destSkills, { recursive: true });
    for (const ent of fs.readdirSync(srcSkills, { withFileTypes: true })) {
      if (!ent.isDirectory() || ent.isSymbolicLink()) continue;
      const srcSkillDir = path.join(srcSkills, ent.name);
      if (!fs.existsSync(path.join(srcSkillDir, 'SKILL.md'))) continue;
      const target = path.join(destSkills, ent.name);
      stageAndSwapDirSafe(srcSkillDir, target, {
        skipNames: CURSOR_SKIP_NAMES,
        filter: (_srcEntry, entryName) => !entryName.endsWith('.tmp'),
        label: `cursor skill dir (${ent.name})`,
        rejectSourceSymlinks: false,
        skipSymlinks: true,
      });
    }
  }

  // Sync agents into ~/.cursor/agents/
  const srcAgents = path.join(rootDir, 'agents');
  if (fs.existsSync(srcAgents)) {
    const destAgents = path.join(cursorRoot, 'agents');
    assertRealOrMissingNoSymlink(destAgents, 'cursor agents dir');
    fs.mkdirSync(destAgents, { recursive: true });
    for (const ent of fs.readdirSync(srcAgents, { withFileTypes: true })) {
      if (!ent.isFile() || !ent.name.endsWith('.md')) continue;
      const srcFile = path.join(srcAgents, ent.name);
      const target = path.join(destAgents, ent.name);
      const buf = readRegularFileSafe(srcFile, { encoding: null, label: `cursor agent source (${ent.name})` });
      atomicWriteFileSafe(target, buf, { mode: 0o644, label: `cursor agent file (${ent.name})` });
    }
  }

  // Sync Cursor MDC rule into ~/.cursor/rules/<pluginId>.mdc
  const srcRules = path.join(rootDir, 'rules');
  if (fs.existsSync(srcRules)) {
    const destRules = path.join(cursorRoot, 'rules');
    assertRealOrMissingNoSymlink(destRules, 'cursor rules dir');
    fs.mkdirSync(destRules, { recursive: true });
    for (const ent of fs.readdirSync(srcRules, { withFileTypes: true })) {
      if (!ent.isFile() || !ent.name.endsWith('.mdc')) continue;
      const srcFile = path.join(srcRules, ent.name);
      const target = path.join(destRules, ent.name);
      const buf = readRegularFileSafe(srcFile, { encoding: null, label: `cursor rule source (${ent.name})` });
      atomicWriteFileSafe(target, buf, { mode: 0o644, label: `cursor rule file (${ent.name})` });
    }
  }

  // Idempotently merge Cursor hooks into ~/.cursor/hooks.json (preserving sibling personas & user hooks)
  if (!skipHooks && mergedHooks) {
    atomicWriteFileSafe(hooksFile, JSON.stringify(mergedHooks, null, 2) + '\n', {
      mode: 0o600,
      label: 'cursor hooks.json',
    });
  }

  return {
    harness: 'Cursor',
    name: 'Cursor',
    id: 'cursor',
    detected: true,
    binary: binPath || cursorRoot,
    status: 'synced',
    pruned: [],
    targets: [pluginDest],
    copiedCount: copiedFiles.length,
    action: `synced plugin, rules, skills, agents & hooks -> v${version}`,
  };
}

module.exports = {
  CURSOR_EVENTS,
  CURSOR_SKIP_NAMES,
  validateCursorAdapterPath,
  resolveCursorRoot,
  findCursorBinary,
  mergeCursorHooksJson,
  syncCursorHarness,
};
