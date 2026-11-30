#!/usr/bin/env node
'use strict';

const { migrateCodexConfig } = require('./codex-config');
// Hermetic cross-platform 8-harness installer & cache pruner for RedLine (Juris Jules).
// Zero external dependencies (Node >=18 built-ins only).
// Security invariants:
//   - RT-GATE-10: All subprocesses execute with `shell: false`, scrubbed environment, and
//     validated Windows .cmd/.bat shim containment via process.execPath.
//   - Peer-safe merges: Never clobbers sibling Crew plugins in Claude settings.json,
//     Codex config.toml, or Grok config.toml.
//   - Superseded cache pruning across Claude Code, OpenAI Codex (+ plugin-install-*),
//     and duplicate Grok folders/registry keys.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { syncCursorHarness, mergeCursorHooksJson } = require('./cursor-sync');
const { randomBytes } = require('crypto');
const {
  resolveCrewConfigDir,
  readSafeDescriptorFile,
} = require('../hooks/ensemble');
const {
  normalizeToolingMode,
  resolveToolingPolicy,
  writeLocalRedlineToolingConfig,
  evaluateToolingRuntime,
} = require('../hooks/tooling');
const {
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
} = require('./antigravity-mode');

const PLUGIN_ID = 'redline';
const PERSONA_MANIFEST_FILE = 'crew-persona.json';
const PRESENCE_MAX_LINE_BYTES = 4096;
const REPO_ROOT = path.resolve(__dirname, '..');

const SYNC_ITEMS = Object.freeze([
  'AGENTS.md',
  'README.md',
  'SPEC.md',
  'CREW_PROTOCOL.md',
  'LICENSE',
  'package.json',
  'crew-persona.json',
  'plugin.json',
  'gemini-extension.json',
  '.claude-plugin',
  '.cursor-plugin',
  'rules',
  '.codex-plugin',
  '.github',
  '.grok-plugin',
  '.opencode',
  'pi-extension',
  'agents',
  'skills',
  'hooks',
  'templates',
  '.crew',
  'assets',
  'favicon.ico',
]);

const SKIP_NAMES = new Set([
  '.git',
  'node_modules',
  '.DS_Store',
  'Thumbs.db',
  '.maestro',
  '.ai-audit',
]);

const VALID_PLUGIN_ID_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const CONTROL_CHARS_RE = /[\0\r\n]/;
const SHELL_META_RE = /[&|;<>^%`!]/;
const TRAVERSAL_SEG_RE = /(?:^|[\\/])\.\.(?:$|[\\/])/;

const DANGEROUS_ENV_KEYS = Object.freeze([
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
]);

const DANGEROUS_ENV_SET = new Set(DANGEROUS_ENV_KEYS.map((k) => k.toUpperCase()));

function makeErr(message, code) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function readPluginVersion(repoRoot = REPO_ROOT) {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
    if (pkg && typeof pkg.version === 'string' && pkg.version.trim()) {
      return pkg.version.trim();
    }
  } catch { /* fallback */ }
  return '0.1.0';
}

function atomicWriteFile(filePath, content, mode = 0o600) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode });
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch { /* ignore */ }
    throw err;
  }
}

// --- RT-GATE-10: Hardened Execution Helpers (shell: false) ---

function scrubChildEnv(env = process.env) {
  const clean = {};
  if (!env || typeof env !== 'object') return clean;
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined || value === null) continue;
    const upper = String(key).toUpperCase();
    if (
      DANGEROUS_ENV_SET.has(upper) ||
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

function hasTrailingDotOrSpace(rawPath) {
  const s = String(rawPath || '');
  if (/[. ]$/.test(s)) return true;
  const segments = s.split(/[\\/]+/);
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..') continue;
    if (/[. ]$/.test(seg)) return true;
  }
  return false;
}

function assertSafePathToken(rawPath, label = 'path') {
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    throw makeErr(`Invalid ${label}: must be a non-empty string`, 'UNSAFE_PATH');
  }
  if (CONTROL_CHARS_RE.test(rawPath)) {
    throw makeErr(`Rejected ${label} containing control characters (NUL/CR/LF)`, 'UNSAFE_CONTROL_CHAR');
  }
  if (SHELL_META_RE.test(rawPath)) {
    throw makeErr(`Rejected ${label} containing shell metacharacters`, 'UNSAFE_SHELL_META');
  }
  if (hasTrailingDotOrSpace(rawPath)) {
    throw makeErr(`Rejected ${label} with trailing dot or space`, 'UNSAFE_TRAILING_CHAR');
  }
  if (TRAVERSAL_SEG_RE.test(rawPath)) {
    throw makeErr(`Rejected ${label} containing path traversal ("..")`, 'UNSAFE_TRAVERSAL');
  }
}

function isContainedInDir(baseDir, candidatePath) {
  const resolvedBase = path.resolve(baseDir);
  const resolvedCand = path.resolve(candidatePath);
  const rel = path.relative(resolvedBase, resolvedCand);
  return Boolean(rel) && !rel.startsWith('..') && !path.isAbsolute(rel);
}

// Resolves a Windows npm .cmd/.bat shim (`"%dp0%\..."` / `"%~dp0\..."`) to a contained Node script
// strictly inside the shim's base directory. Rejects traversal, metacharacters, control chars,
// trailing dots/spaces, and unresolvable shims.
function resolveCmdShim(cmdPath) {
  assertSafePathToken(cmdPath, 'cmd shim path');
  if (!/\.(?:cmd|bat)$/i.test(cmdPath)) {
    throw makeErr(`Not a .cmd/.bat shim: ${cmdPath}`, 'NOT_CMD_SHIM');
  }

  const absCmd = path.resolve(cmdPath);
  let stat;
  try {
    stat = fs.lstatSync(absCmd);
  } catch {
    throw makeErr(`Unresolvable .cmd shim (file not found): ${cmdPath}`, 'SHIM_NOT_FOUND');
  }
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw makeErr(`Invalid .cmd shim target (not a regular file): ${cmdPath}`, 'SHIM_INVALID_FILE');
  }
  if (stat.size > 65536) {
    throw makeErr(`Refusing oversized .cmd shim (>64KB): ${cmdPath}`, 'SHIM_TOO_LARGE');
  }

  const content = fs.readFileSync(absCmd, 'utf8');
  if (content.includes('\0')) {
    throw makeErr('Rejected .cmd shim containing NUL bytes', 'UNSAFE_CONTROL_CHAR');
  }

  const shimDir = path.dirname(absCmd);
  const realShimDir = fs.realpathSync(shimDir);

  // Match npm shim targets such as `"%dp0%\node_modules\pkg\bin\cli.js"` or `"%~dp0\cli.mjs"`
  const shimTargetRe = /(?:%dp0%|%~dp0)[\\/]([^\r\n"']+?\.(?:m?c?js))/gi;
  const candidates = [];
  let m;
  while ((m = shimTargetRe.exec(content)) !== null) {
    candidates.push(m[1]);
  }

  if (candidates.length === 0) {
    throw makeErr(`Unresolvable .cmd shim (no contained %dp0% Node entrypoint found): ${cmdPath}`, 'SHIM_UNRESOLVABLE');
  }

  let lastErr = null;
  for (const rawRel of candidates) {
    const trimmed = rawRel.trim();
    try {
      assertSafePathToken(trimmed, 'shim target');
    } catch (err) {
      lastErr = err;
      continue;
    }

    const posixRel = trimmed.replace(/\\/g, '/').replace(/^\/+/, '');
    const resolvedTarget = path.resolve(shimDir, posixRel);
    if (!isContainedInDir(shimDir, resolvedTarget)) {
      lastErr = makeErr(`Rejected .cmd shim target escaping shim directory: ${trimmed}`, 'SHIM_ESCAPE');
      continue;
    }

    let targetStat;
    try {
      targetStat = fs.lstatSync(resolvedTarget);
    } catch {
      lastErr = makeErr(`Resolved .cmd shim target does not exist: ${trimmed}`, 'SHIM_TARGET_MISSING');
      continue;
    }
    if (!targetStat.isFile()) {
      lastErr = makeErr(`Resolved .cmd shim target is not a file: ${trimmed}`, 'SHIM_TARGET_INVALID');
      continue;
    }

    const realTarget = fs.realpathSync(resolvedTarget);
    if (!isContainedInDir(realShimDir, realTarget)) {
      lastErr = makeErr(`Rejected .cmd shim symlink escape outside shim directory: ${trimmed}`, 'SHIM_ESCAPE');
      continue;
    }

    return {
      scriptPath: realTarget,
      baseDir: realShimDir,
      shimPath: absCmd,
    };
  }

  throw lastErr || makeErr(`Unresolvable .cmd shim: ${cmdPath}`, 'SHIM_UNRESOLVABLE');
}

function buildSafeSpawnSpec(binPath, args = [], opts = {}) {
  assertSafePathToken(binPath, 'binary path');

  if (!Array.isArray(args)) {
    throw makeErr('Spawn args must be an array', 'UNSAFE_ARGS');
  }

  const cleanArgs = args.map((arg, idx) => {
    const s = String(arg);
    if (CONTROL_CHARS_RE.test(s)) {
      throw makeErr(`Rejected spawn arg[${idx}] containing control characters (NUL/CR/LF)`, 'UNSAFE_CONTROL_CHAR');
    }
    return s;
  });

  const env = scrubChildEnv(opts.env || process.env);

  if (/\.(?:cmd|bat)$/i.test(binPath)) {
    const resolved = resolveCmdShim(binPath);
    return {
      command: opts.execPath || process.execPath,
      args: [resolved.scriptPath, ...cleanArgs],
      options: {
        shell: false,
        env,
        ...(opts.cwd ? { cwd: opts.cwd } : {}),
        ...(opts.timeout ? { timeout: opts.timeout } : {}),
      },
      resolvedShim: resolved.scriptPath,
    };
  }

  return {
    command: binPath,
    args: cleanArgs,
    options: {
      shell: false,
      env,
      ...(opts.cwd ? { cwd: opts.cwd } : {}),
      ...(opts.timeout ? { timeout: opts.timeout } : {}),
    },
    resolvedShim: null,
  };
}

function findBinaryOnPath(binName, env = process.env, platform = process.platform) {
  if (typeof binName !== 'string' || !binName.trim()) return null;
  if (CONTROL_CHARS_RE.test(binName) || SHELL_META_RE.test(binName) || /[\\/]/.test(binName)) {
    return null;
  }

  const pathVar = (env && (env.PATH || env.Path || env.path)) || '';
  if (!pathVar) return null;

  const sep = platform === 'win32' ? ';' : ':';
  const dirs = pathVar.split(sep).filter(Boolean);
  const exts =
    platform === 'win32'
      ? String((env && env.PATHEXT) || '.EXE;.CMD;.BAT;.COM')
          .split(';')
          .filter(Boolean)
      : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidateName =
        ext && !binName.toLowerCase().endsWith(ext.toLowerCase()) ? `${binName}${ext}` : binName;
      const full = path.join(dir, candidateName);
      try {
        const st = fs.statSync(full);
        if (!st.isFile()) continue;
        if (platform !== 'win32') {
          fs.accessSync(full, fs.constants.X_OK);
        }
        return full;
      } catch { /* try next */ }
    }
  }
  return null;
}

// --- Hardened Grok & Codex TOML + Claude JSON Mergers ---

function stripTomlCommentOutsideQuotes(line) {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\' && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '#' && !inDouble && !inSingle) {
      return line.slice(0, i);
    }
  }
  return line;
}

function extractQuotedStringsFromTomlArray(arrayText) {
  const values = [];
  let i = 0;
  const s = String(arrayText || '');
  while (i < s.length) {
    const ch = s[i];
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let val = '';
      i += 1;
      while (i < s.length) {
        const c = s[i];
        if (quote === '"' && c === '\\' && i + 1 < s.length) {
          val += s[i + 1];
          i += 2;
          continue;
        }
        if (c === quote) {
          i += 1;
          break;
        }
        val += c;
        i += 1;
      }
      if (val) values.push(val);
      continue;
    }
    i += 1;
  }
  return values;
}

function findMatchingArrayClose(lines, startLineIdx, startCol) {
  let depth = 0;
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let collected = '';

  for (let li = startLineIdx; li < lines.length; li++) {
    const stripped = stripTomlCommentOutsideQuotes(lines[li]);
    const from = li === startLineIdx ? startCol : 0;
    for (let ci = from; ci < stripped.length; ci++) {
      const ch = stripped[ci];
      if (escaped) {
        collected += ch;
        escaped = false;
        continue;
      }
      if (ch === '\\' && inDouble) {
        collected += ch;
        escaped = true;
        continue;
      }
      if (ch === '"' && !inSingle) {
        inDouble = !inDouble;
        collected += ch;
        continue;
      }
      if (ch === "'" && !inDouble) {
        inSingle = !inSingle;
        collected += ch;
        continue;
      }
      if (!inDouble && !inSingle) {
        if (ch === '[') {
          depth += 1;
          if (depth === 1) continue;
        } else if (ch === ']') {
          depth -= 1;
          if (depth === 0) {
            return { endLineIdx: li, innerText: collected };
          }
        }
      }
      if (depth >= 1) collected += ch;
    }
    if (depth >= 1) collected += '\n';
  }
  return { endLineIdx: lines.length - 1, innerText: collected };
}

function mergeGrokEnabledPluginsToml(tomlContent, pluginId = PLUGIN_ID) {
  if (typeof pluginId !== 'string' || !VALID_PLUGIN_ID_RE.test(pluginId)) {
    throw makeErr(
      `Invalid Grok pluginId "${String(pluginId)}": must match ${VALID_PLUGIN_ID_RE.toString()}`,
      'INVALID_PLUGIN_ID'
    );
  }

  const normalized = String(tomlContent || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  if (!normalized.trim()) {
    return `[plugins]\nenabled = ["${pluginId}"]\n`;
  }

  const lines = normalized.split('\n');
  // Trim trailing empty element from split if content ended with \n
  if (lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }

  let pluginsStart = -1;
  let pluginsEnd = lines.length;
  for (let i = 0; i < lines.length; i++) {
    const clean = stripTomlCommentOutsideQuotes(lines[i]).trim();
    if (/^\[[^\]]+\]$/.test(clean)) {
      if (clean === '[plugins]') {
        pluginsStart = i;
      } else if (pluginsStart >= 0) {
        pluginsEnd = i;
        break;
      }
    }
  }

  if (pluginsStart === -1) {
    const base = lines.join('\n').trimEnd();
    return `${base}\n\n[plugins]\nenabled = ["${pluginId}"]\n`;
  }

  const collectedIds = [];
  const addUnique = (id) => {
    const cleanId = String(id || '').trim();
    if (!cleanId || !VALID_PLUGIN_ID_RE.test(cleanId)) return;
    if (!collectedIds.includes(cleanId)) collectedIds.push(cleanId);
  };

  const keptSectionLines = [];
  let firstEnabledInsertIdx = -1;

  for (let i = pluginsStart + 1; i < pluginsEnd; i++) {
    const stripped = stripTomlCommentOutsideQuotes(lines[i]);
    const match = /^\s*enabled\s*=\s*\[/.exec(stripped);
    if (match) {
      if (firstEnabledInsertIdx === -1) {
        firstEnabledInsertIdx = keptSectionLines.length;
      }
      const bracketCol = stripped.indexOf('[', match.index);
      const { endLineIdx, innerText } = findMatchingArrayClose(lines, i, bracketCol);
      for (const existingId of extractQuotedStringsFromTomlArray(innerText)) {
        addUnique(existingId);
      }
      i = endLineIdx;
      continue;
    }
    keptSectionLines.push(lines[i]);
  }

  addUnique(pluginId);
  const mergedLine = `enabled = [${collectedIds.map((id) => `"${id}"`).join(', ')}]`;

  if (firstEnabledInsertIdx === -1) {
    keptSectionLines.unshift(mergedLine);
  } else {
    keptSectionLines.splice(firstEnabledInsertIdx, 0, mergedLine);
  }

  const outLines = [
    ...lines.slice(0, pluginsStart + 1),
    ...keptSectionLines,
    ...lines.slice(pluginsEnd),
  ];

  return outLines.join('\n').replace(/\n+$/, '') + '\n';
}

function escapeTomlString(str) {
  return String(str || '').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function upsertTomlSection(tomlContent, headerLine, bodyLines) {
  const normalized = String(tomlContent || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const lines = normalized ? normalized.split('\n') : [];
  if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();

  let secStart = -1;
  let secEnd = lines.length;
  for (let i = 0; i < lines.length; i++) {
    const clean = stripTomlCommentOutsideQuotes(lines[i]).trim();
    if (/^\[[^\]]+\]$/.test(clean)) {
      if (clean === headerLine) {
        secStart = i;
      } else if (secStart >= 0) {
        secEnd = i;
        break;
      }
    }
  }

  if (secStart >= 0) {
    const next = [
      ...lines.slice(0, secStart),
      headerLine,
      ...bodyLines,
      ...(secEnd < lines.length ? [''] : []),
      ...lines.slice(secEnd),
    ];
    return next.join('\n').replace(/\n{3,}/g, '\n\n').replace(/\n+$/, '') + '\n';
  }

  const prefix = lines.join('\n').trimEnd();
  const block = [headerLine, ...bodyLines].join('\n');
  return (prefix ? `${prefix}\n\n${block}` : block) + '\n';
}

function mergeCodexConfigToml(tomlContent, marketplacePath) {
  let out = upsertTomlSection(tomlContent, `[marketplaces.${PLUGIN_ID}]`, [
    'source = "local"',
    `path = "${escapeTomlString(marketplacePath)}"`,
  ]);
  out = upsertTomlSection(out, `[plugins."${PLUGIN_ID}@${PLUGIN_ID}"]`, ['enabled = true']);
  return out;
}

function mergeClaudeSettingsJson(rawContent) {
  let data = {};
  try {
    const parsed = JSON.parse(String(rawContent || '{}'));
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      data = parsed;
    }
  } catch { /* fresh object */ }
  if (!data.enabledPlugins || typeof data.enabledPlugins !== 'object' || Array.isArray(data.enabledPlugins)) {
    data.enabledPlugins = {};
  }
  data.enabledPlugins[`${PLUGIN_ID}@${PLUGIN_ID}`] = true;
  return JSON.stringify(data, null, 2) + '\n';
}

// --- Filtered Tree Copy (Clean Tracked Plugin Files Only) ---

function copyTreeFiltered(srcDir, dstDir, opts = {}) {
  const dryRun = Boolean(opts.dryRun);
  const items = Array.isArray(opts.items) ? opts.items : SYNC_ITEMS;
  const absSrc = path.resolve(srcDir);
  const absDst = path.resolve(dstDir);
  const copied = [];

  function copyNode(srcPath, dstPath) {
    const base = path.basename(srcPath);
    if (SKIP_NAMES.has(base) || base.endsWith('.tmp')) return;

    let st;
    try {
      st = fs.lstatSync(srcPath);
    } catch {
      return;
    }
    if (st.isSymbolicLink()) return;

    if (st.isDirectory()) {
      if (!dryRun) fs.mkdirSync(dstPath, { recursive: true });
      const entries = fs.readdirSync(srcPath, { withFileTypes: true });
      for (const ent of entries) {
        copyNode(path.join(srcPath, ent.name), path.join(dstPath, ent.name));
      }
      return;
    }

    if (st.isFile()) {
      const rel = path.relative(absSrc, srcPath).replace(/\\/g, '/');
      copied.push(rel);
      if (!dryRun) {
        fs.mkdirSync(path.dirname(dstPath), { recursive: true });
        fs.copyFileSync(srcPath, dstPath);
        try {
          if (st.mode & 0o111) {
            fs.chmodSync(dstPath, st.mode & 0o777);
          }
        } catch { /* ignore on platforms without POSIX mode bits */ }
      }
    }
  }

  if (!dryRun) fs.mkdirSync(absDst, { recursive: true });

  for (const item of items) {
    const srcItem = path.join(absSrc, item);
    if (!fs.existsSync(srcItem)) continue;
    copyNode(srcItem, path.join(absDst, item));
  }

  return copied;
}

function removeDirIfExists(targetPath, dryRun) {
  if (!fs.existsSync(targetPath)) return false;
  if (!dryRun) {
    fs.rmSync(targetPath, { recursive: true, force: true });
  }
  return true;
}

// --- Superseded Cache-Version Pruning ---

function pruneClaudeSupersededCache(claudeRoot, currentVersion, dryRun) {
  const pruned = [];
  const cachePkgDir = path.join(claudeRoot, 'plugins', 'cache', PLUGIN_ID, PLUGIN_ID);
  if (!fs.existsSync(cachePkgDir)) return pruned;

  let entries = [];
  try {
    entries = fs.readdirSync(cachePkgDir, { withFileTypes: true });
  } catch {
    return pruned;
  }
  for (const ent of entries) {
    if (ent.name === currentVersion) continue;
    const full = path.join(cachePkgDir, ent.name);
    if (removeDirIfExists(full, dryRun)) {
      pruned.push(full);
    }
  }
  return pruned;
}

function pruneCodexSupersededCache(codexRoot, currentVersion, dryRun) {
  const pruned = [];
  const cacheBase = path.join(codexRoot, 'plugins', 'cache');
  const cacheOrgDir = path.join(cacheBase, PLUGIN_ID);
  const cachePkgDir = path.join(cacheOrgDir, PLUGIN_ID);

  if (fs.existsSync(cachePkgDir)) {
    try {
      for (const ent of fs.readdirSync(cachePkgDir, { withFileTypes: true })) {
        if (ent.name === currentVersion) continue;
        const full = path.join(cachePkgDir, ent.name);
        if (removeDirIfExists(full, dryRun)) pruned.push(full);
      }
    } catch { /* ignore */ }
  }

  for (const tempParent of [cacheBase, cacheOrgDir]) {
    if (!fs.existsSync(tempParent)) continue;
    try {
      for (const ent of fs.readdirSync(tempParent, { withFileTypes: true })) {
        if (!ent.name.startsWith('plugin-install-')) continue;
        const full = path.join(tempParent, ent.name);
        if (removeDirIfExists(full, dryRun)) pruned.push(full);
      }
    } catch { /* ignore */ }
  }

  return pruned;
}

function pruneGrokDuplicates(grokRoot, dryRun) {
  const pruned = [];
  const installedDir = path.join(grokRoot, 'installed-plugins');
  if (fs.existsSync(installedDir)) {
    try {
      for (const ent of fs.readdirSync(installedDir, { withFileTypes: true })) {
        const lower = ent.name.toLowerCase();
        if (lower.startsWith(`${PLUGIN_ID}-`)) {
          const full = path.join(installedDir, ent.name);
          if (removeDirIfExists(full, dryRun)) pruned.push(full);
        }
      }
    } catch { /* ignore */ }
  }

  // Prune duplicate `redline-*` keys in Grok JSON registries if present.
  for (const regName of ['plugins.json', 'installed-plugins.json']) {
    const regPath = path.join(grokRoot, regName);
    if (!fs.existsSync(regPath)) continue;
    try {
      const raw = fs.readFileSync(regPath, 'utf8');
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue;
      let changed = false;
      const pruneMap = (obj) => {
        if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return;
        for (const key of Object.keys(obj)) {
          if (key.toLowerCase().startsWith(`${PLUGIN_ID}-`)) {
            pruned.push(`${regPath}#${key}`);
            delete obj[key];
            changed = true;
          }
        }
      };
      pruneMap(parsed);
      if (parsed.plugins && typeof parsed.plugins === 'object' && !Array.isArray(parsed.plugins)) {
        pruneMap(parsed.plugins);
      }
      if (changed && !dryRun) {
        atomicWriteFile(regPath, JSON.stringify(parsed, null, 2) + '\n', 0o600);
      }
    } catch { /* ignore unreadable json */ }
  }

  return pruned;
}

// --- 8-Harness Auto-Discovery & Sync Orchestrator ---

function resolveHomeDir(opts = {}) {
  if (opts.homeDir) return path.resolve(opts.homeDir);
  const env = opts.env || process.env;
  return path.resolve(env.HOME || env.USERPROFILE || os.homedir());
}

function resolveConfigHome(home, env = process.env) {
  return env.XDG_CONFIG_HOME ? path.resolve(env.XDG_CONFIG_HOME) : path.join(home, '.config');
}

// --- §4.5 Self-Describing Persona Manifest Validation & Atomic Drop-In Presence ---

function loadPersonaManifest(repoRoot = REPO_ROOT) {
  const manifestPath = path.join(path.resolve(repoRoot), PERSONA_MANIFEST_FILE);
  const res = readSafeDescriptorFile(manifestPath, { strictSchema: true, source: 'manifest' });
  if (!res.ok) {
    throw makeErr(`Invalid ${PERSONA_MANIFEST_FILE}: ${res.reason}`, res.code || 'INVALID_MANIFEST');
  }
  const desc = res.descriptor;
  if (desc.id !== PLUGIN_ID) {
    throw makeErr(
      `Invalid ${PERSONA_MANIFEST_FILE}: expected id "${PLUGIN_ID}", got "${desc.id}"`,
      'MANIFEST_ID_MISMATCH'
    );
  }
  if (desc.clamped) {
    throw makeErr(
      `Invalid ${PERSONA_MANIFEST_FILE}: pipelinePriority (${desc.rawPipelinePriority}) violates reserved priority band`,
      'MANIFEST_PRIORITY_INVALID'
    );
  }
  return {
    schemaVersion: desc.schemaVersion,
    id: desc.id,
    handle: desc.handle,
    version: desc.version,
    kind: desc.kind,
    squad: desc.squad,
    pipelinePriority: desc.pipelinePriority,
    storeFile: desc.storeFile,
    wireEnvelope: desc.wireEnvelope,
    alterEgos: desc.alterEgos,
    themePosture: desc.themePosture,
    gates: desc.gates,
    pushbackDomain: desc.pushbackDomain,
    skills: desc.skills,
    memoryNamespace: desc.memoryNamespace,
    enclaveAware: desc.enclaveAware,
    installerScript: desc.installerScript,
  };
}

function assertNotSymlinkIfExists(targetPath, label) {
  try {
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink()) {
      throw makeErr(`Refusing to write through symlink ${label}: ${targetPath}`, 'SYMLINK_REJECTED');
    }
  } catch (err) {
    if (err && err.code === 'ENOENT') return;
    throw err;
  }
}

function registerPersonaPresence(opts = {}) {
  const env = opts.env || process.env;
  const repoRoot = path.resolve(opts.repoRoot || REPO_ROOT);
  const home = resolveHomeDir({ homeDir: opts.homeDir, env });
  const dryRun = Boolean(opts.dryRun);

  const manifest = loadPersonaManifest(repoRoot);
  const crewDir = resolveCrewConfigDir(env, home);
  const registryDir = path.join(crewDir, 'registry');
  const personasDir = path.join(registryDir, 'personas');
  const descriptorPath = path.join(personasDir, `${manifest.id}.json`);
  const presencePath = path.join(registryDir, 'presence.jsonl');

  const presenceEvent = {
    tsIso: new Date().toISOString(),
    event: 'installed',
    id: manifest.id,
    handle: manifest.handle,
    version: manifest.version,
    pipelinePriority: manifest.pipelinePriority,
    storeFile: manifest.storeFile,
  };
  const presenceLine = JSON.stringify(presenceEvent) + '\n';
  if (presenceLine.includes('\r') || presenceLine.split('\n').length !== 2) {
    throw makeErr('Presence event must be a single LF-only JSONL line', 'INVALID_PRESENCE_LINE');
  }
  if (Buffer.byteLength(presenceLine, 'utf8') >= PRESENCE_MAX_LINE_BYTES) {
    throw makeErr(
      `Presence event exceeds ${PRESENCE_MAX_LINE_BYTES} bytes`,
      'PRESENCE_LINE_TOO_LARGE'
    );
  }

  if (dryRun) {
    return {
      action: 'would-register',
      crewConfigDir: crewDir,
      descriptorPath,
      presencePath,
      id: manifest.id,
      handle: manifest.handle,
      version: manifest.version,
      pipelinePriority: manifest.pipelinePriority,
      storeFile: manifest.storeFile,
    };
  }

  assertNotSymlinkIfExists(registryDir, 'registry directory');
  assertNotSymlinkIfExists(personasDir, 'personas directory');
  assertNotSymlinkIfExists(descriptorPath, 'persona descriptor');
  assertNotSymlinkIfExists(presencePath, 'presence log');

  atomicWriteFile(descriptorPath, JSON.stringify(manifest, null, 2) + '\n', 0o600);
  fs.mkdirSync(registryDir, { recursive: true });
  fs.appendFileSync(presencePath, presenceLine, { encoding: 'utf8', mode: 0o600 });

  return {
    action: 'registered',
    crewConfigDir: crewDir,
    descriptorPath,
    presencePath,
    id: manifest.id,
    handle: manifest.handle,
    version: manifest.version,
    pipelinePriority: manifest.pipelinePriority,
    storeFile: manifest.storeFile,
    presenceEvent,
  };
}

function syncAllHarnesses(opts = {}) {
  const env = opts.env || process.env;
  const repoRoot = path.resolve(opts.repoRoot || REPO_ROOT);
  const home = resolveHomeDir({ homeDir: opts.homeDir, env });
  const configHome = resolveConfigHome(home, env);
  const dryRun = Boolean(opts.dryRun || opts.check);
  const checkOnly = Boolean(opts.check);
  const noPull = Boolean(opts.noPull || dryRun);
  const version = readPluginVersion(repoRoot);

  // Validate & resolve tri-state tooling policy (CLI > env > Crew registry > local config > auto)
  // before mutating any harness state so invalid values fail closed.
  const toolingPolicy = resolveToolingPolicy({
    sloptimizeMode: opts.sloptimizeMode,
    graphNavigationMode: opts.graphNavigationMode,
    env,
    homeDir: home,
    preferLocalBeforeRegistry: false,
  });
  const antigravityMode = resolveAntigravityMode(opts, env);

  const claudeRoot = env.CLAUDE_CONFIG_DIR ? path.resolve(env.CLAUDE_CONFIG_DIR) : path.join(home, '.claude');
  const codexRoot = env.CODEX_HOME ? path.resolve(env.CODEX_HOME) : path.join(home, '.codex');
  const copilotRoot = path.join(home, '.copilot');
  const grokRoot = path.join(home, '.grok');
  const geminiRoot = path.join(home, '.gemini');
  const antigravityConfigRoot = path.join(geminiRoot, 'config');
  const piRoot = path.join(home, '.pi');
  const ompRoot = path.join(home, '.omp');
  const opencodeRoot = path.join(configHome, 'opencode');
  const kilocodeRoot = path.join(configHome, 'kilocode');

  // Optional fast-forward git pull (skipped on --no-pull, --dry-run, --check)
  let pullStatus = 'skipped';
  if (!noPull && fs.existsSync(path.join(repoRoot, '.git'))) {
    const gitBin = findBinaryOnPath('git', env);
    if (gitBin) {
      try {
        const spec = buildSafeSpawnSpec(gitBin, ['pull', '--ff-only'], {
          env,
          cwd: repoRoot,
          timeout: 10000,
        });
        const res = spawnSync(spec.command, spec.args, { ...spec.options, encoding: 'utf8' });
        pullStatus = res.status === 0 ? 'updated' : 'unchanged';
      } catch {
        pullStatus = 'skipped';
      }
    }
  }

  const harnesses = [];

  // 1. Claude Code
  {
    const bin = findBinaryOnPath('claude', env);
    const detected = fs.existsSync(claudeRoot) || Boolean(bin);
    const marketplaceDest = path.join(claudeRoot, 'plugins', 'marketplaces', PLUGIN_ID);
    const cacheDest = path.join(claudeRoot, 'plugins', 'cache', PLUGIN_ID, PLUGIN_ID, version);
    const settingsPath = path.join(claudeRoot, 'settings.json');
    const result = {
      id: 'claude',
      name: 'Claude Code',
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets: [marketplaceDest, cacheDest, settingsPath],
      copiedCount: 0,
      pruned: [],
    };
    if (detected) {
      const mFiles = copyTreeFiltered(repoRoot, marketplaceDest, { dryRun });
      copyTreeFiltered(repoRoot, cacheDest, { dryRun });
      result.copiedCount = mFiles.length;
      const existingSettings = fs.existsSync(settingsPath) ? fs.readFileSync(settingsPath, 'utf8') : '{}';
      const mergedSettings = mergeClaudeSettingsJson(existingSettings);
      if (!dryRun) {
        atomicWriteFile(settingsPath, mergedSettings, 0o600);
      }
      result.pruned = pruneClaudeSupersededCache(claudeRoot, version, dryRun);
    }
    harnesses.push(result);
  }

  // 2. OpenAI Codex
  {
    const bin = findBinaryOnPath('codex', env);
    migrateCodexConfig({ home, env, binary: bin, dryRun });
    const detected = fs.existsSync(codexRoot) || Boolean(bin);
    const marketplaceDest = path.join(codexRoot, 'plugins', 'marketplaces', PLUGIN_ID);
    const cacheDest = path.join(codexRoot, 'plugins', 'cache', PLUGIN_ID, PLUGIN_ID, version);
    const configPath = path.join(codexRoot, 'config.toml');
    const result = {
      id: 'codex',
      name: 'OpenAI Codex',
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets: [marketplaceDest, cacheDest, configPath],
      copiedCount: 0,
      pruned: [],
    };
    if (detected) {
      const mFiles = copyTreeFiltered(repoRoot, marketplaceDest, { dryRun });
      copyTreeFiltered(repoRoot, cacheDest, { dryRun });
      result.copiedCount = mFiles.length;
      const existingToml = fs.existsSync(configPath) ? fs.readFileSync(configPath, 'utf8') : '';
      const mergedToml = mergeCodexConfigToml(existingToml, marketplaceDest);
      if (!dryRun) {
        atomicWriteFile(configPath, mergedToml, 0o600);
      }
      result.pruned = pruneCodexSupersededCache(codexRoot, version, dryRun);
    }
    harnesses.push(result);
  }

  // 3. GitHub Copilot CLI
  {
    const bin = findBinaryOnPath('copilot', env);
    const detected = fs.existsSync(copilotRoot) || Boolean(bin);
    const dest = path.join(copilotRoot, 'installed-plugins', PLUGIN_ID);
    const result = {
      id: 'copilot',
      name: 'GitHub Copilot CLI',
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets: [dest],
      copiedCount: 0,
      pruned: [],
    };
    if (detected) {
      const files = copyTreeFiltered(repoRoot, dest, { dryRun });
      result.copiedCount = files.length;
    }
    harnesses.push(result);
  }

  // 4. Grok CLI
  {
    const bin = findBinaryOnPath('grok', env);
    const detected = fs.existsSync(grokRoot) || Boolean(bin);
    const dest = path.join(grokRoot, 'installed-plugins', PLUGIN_ID);
    const configPath = path.join(grokRoot, 'config.toml');
    const result = {
      id: 'grok',
      name: 'Grok CLI',
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets: [dest, configPath],
      copiedCount: 0,
      pruned: [],
    };
    if (detected) {
      const files = copyTreeFiltered(repoRoot, dest, { dryRun });
      result.copiedCount = files.length;
      const existingToml = fs.existsSync(configPath) ? fs.readFileSync(configPath, 'utf8') : '';
      const mergedToml = mergeGrokEnabledPluginsToml(existingToml, PLUGIN_ID);
      if (!dryRun) {
        atomicWriteFile(configPath, mergedToml, 0o600);
      }
      result.pruned = pruneGrokDuplicates(grokRoot, dryRun);
    }
    harnesses.push(result);
  }

  // 5. Antigravity CLI
  {
    const bin = findBinaryOnPath('agy', env) || findBinaryOnPath('antigravity', env);
    const detected =
      fs.existsSync(antigravityConfigRoot) ||
      fs.existsSync(path.join(geminiRoot, 'antigravity-cli')) ||
      Boolean(bin);
    const dest = path.join(antigravityConfigRoot, 'plugins', PLUGIN_ID);
    const result = {
      id: 'antigravity',
      name: 'Antigravity CLI',
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets: [dest],
      copiedCount: 0,
      pruned: [],
      ...(detected ? { antigravityMode } : {}),
    };
    if (detected) {
      const files = copyTreeFiltered(repoRoot, dest, { dryRun });
      result.copiedCount = files.length;
      if (!dryRun && fs.existsSync(dest)) {
        result.antigravityPluginMode = applyAntigravityPluginMode(dest, antigravityMode);
        result.antigravityGlobalRule = syncAntigravityGlobalRule(home, antigravityMode);
        if (result.antigravityGlobalRule && result.antigravityGlobalRule.path) {
          result.targets.push(result.antigravityGlobalRule.path);
        }
      } else if (dryRun) {
        result.targets.push(path.join(geminiRoot, 'GEMINI.md'));
      }
    }
    harnesses.push(result);
  }

  // 6. Gemini CLI
  {
    const bin = findBinaryOnPath('gemini', env);
    const detected = fs.existsSync(path.join(geminiRoot, 'extensions')) || Boolean(bin);
    const dest = path.join(geminiRoot, 'extensions', PLUGIN_ID);
    const result = {
      id: 'gemini',
      name: 'Gemini CLI',
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets: [dest],
      copiedCount: 0,
      pruned: [],
    };
    if (detected) {
      const files = copyTreeFiltered(repoRoot, dest, { dryRun });
      result.copiedCount = files.length;
    }
    harnesses.push(result);
  }

  // 7. Pi / Oh My Pi
  {
    const bin = findBinaryOnPath('pi', env) || findBinaryOnPath('omp', env);
    const hasPi = fs.existsSync(piRoot) || Boolean(findBinaryOnPath('pi', env));
    const hasOmp = fs.existsSync(ompRoot) || Boolean(findBinaryOnPath('omp', env));
    const detected = hasPi || hasOmp;
    const targets = [];
    if (hasPi || !hasOmp) targets.push(path.join(piRoot, 'agent', 'extensions', PLUGIN_ID));
    if (hasOmp) targets.push(path.join(ompRoot, 'extensions', PLUGIN_ID));
    const result = {
      id: 'pi',
      name: 'Pi / Oh My Pi',
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets,
      copiedCount: 0,
      pruned: [],
    };
    if (detected) {
      for (const dest of targets) {
        const files = copyTreeFiltered(repoRoot, dest, { dryRun });
        result.copiedCount = files.length;
      }
    }
    harnesses.push(result);
  }

  // 8. OpenCode / Kilo Code
  {
    const bin = findBinaryOnPath('opencode', env) || findBinaryOnPath('kilocode', env);
    const hasOpenCode = fs.existsSync(opencodeRoot) || Boolean(findBinaryOnPath('opencode', env));
    const hasKilo = fs.existsSync(kilocodeRoot) || Boolean(findBinaryOnPath('kilocode', env));
    const detected = hasOpenCode || hasKilo;
    const roots = [];
    if (hasOpenCode || !hasKilo) roots.push(opencodeRoot);
    if (hasKilo) roots.push(kilocodeRoot);
    const targets = roots.flatMap((r) => [
      path.join(r, PLUGIN_ID),
      path.join(r, 'plugins', `${PLUGIN_ID}.mjs`),
    ]);
    const result = {
      id: 'opencode',
      name: 'OpenCode / Kilo Code',
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets,
      copiedCount: 0,
      pruned: [],
    };
    if (detected) {
      for (const base of roots) {
        const bundleDest = path.join(base, PLUGIN_ID);
        const pluginEntry = path.join(base, 'plugins', `${PLUGIN_ID}.mjs`);
        const files = copyTreeFiltered(repoRoot, bundleDest, { dryRun });
        result.copiedCount = files.length;
        if (!dryRun) {
          const shimSource =
            `// Auto-generated RedLine OpenCode/Kilo Code entrypoint.\n` +
            `export { default, assembleContextPayload, loadBundledSkills } from '../${PLUGIN_ID}/.opencode/plugins/${PLUGIN_ID}.mjs';\n`;
          atomicWriteFile(pluginEntry, shimSource, 0o600);
        }
      }
    }
    harnesses.push(result);
  }
  harnesses.push(syncCursorHarness({ rootDir: repoRoot, pluginId: 'redline', version, env, home, dryRun, syncItems: SYNC_ITEMS }));

  const registry = registerPersonaPresence({
    repoRoot,
    homeDir: home,
    env,
    dryRun,
  });

  const persistedTooling = writeLocalRedlineToolingConfig(toolingPolicy, {
    env,
    homeDir: home,
    dryRun,
  });

  const toolingIntegration = {
    sloptimize: persistedTooling.toolingIntegration.sloptimize,
    graphNavigation: persistedTooling.toolingIntegration.graphNavigation,
    sloptimizeSource: toolingPolicy.sloptimizeSource,
    graphNavigationSource: toolingPolicy.graphNavigationSource,
    sloptimizePromptPath: persistedTooling.toolingIntegration.sloptimizePromptPath,
    graphNavigationPromptPath: persistedTooling.toolingIntegration.graphNavigationPromptPath,
    stDisabled: toolingPolicy.stDisabled,
    configPath: persistedTooling.configPath,
    action: persistedTooling.action,
  };

  const detectedCount = harnesses.filter((h) => h.detected).length;
  const syncedCount = harnesses.filter((h) => h.action === 'synced' || h.action === 'would-sync').length;
  const totalPruned = harnesses.reduce((acc, h) => acc + h.pruned.length, 0);

  return {
    plugin: PLUGIN_ID,
    version,
    dryRun,
    checkOnly,
    pullStatus,
    antigravityMode,
    syncItems: [...SYNC_ITEMS],
    registry,
    toolingIntegration,
    summary: {
      totalHarnesses: harnesses.length,
      detected: detectedCount,
      synced: syncedCount,
      pruned: totalPruned,
    },
    harnesses,
  };
}

function formatSyncReport(report) {
  const mode = report.checkOnly ? 'CHECK' : report.dryRun ? 'DRY-RUN' : 'SYNC';
  const lines = [
    `RedLine 8-Harness Installer [${mode}] v${report.version}`,
    `Detected: ${report.summary.detected}/${report.summary.totalHarnesses} | Actioned: ${report.summary.synced} | Pruned: ${report.summary.pruned} | Git Pull: ${report.pullStatus}`,
  ];
  if (report.registry) {
    lines.push(
      `Crew Registry: ${report.registry.action} -> ${report.registry.descriptorPath} (presence: ${report.registry.presencePath})`
    );
  }
  if (report.toolingIntegration) {
    const ti = report.toolingIntegration;
    lines.push(
      `Tooling Policy: sloptimize=${ti.sloptimize} (${ti.sloptimizeSource}), graph-nav=${ti.graphNavigation} (${ti.graphNavigationSource}) [${ti.action} -> ${ti.configPath}]`
    );
  }
  if (report.antigravityMode) {
    lines.push(`Antigravity Mode: ${report.antigravityMode}`);
  }
  for (const h of report.harnesses) {
    const pruneNote = h.pruned.length > 0 ? ` (pruned ${h.pruned.length})` : '';
    const fileNote = h.copiedCount > 0 ? ` [${h.copiedCount} files]` : '';
    const modeNote = h.antigravityMode ? ` (mode=${h.antigravityMode})` : '';
    lines.push(`  - ${h.name} (${h.id}): ${h.action}${fileNote}${modeNote}${pruneNote}`);
  }
  return lines.join('\n');
}

function parseCliArgs(argv = []) {
  const opts = {
    dryRun: false,
    check: false,
    json: false,
    noPull: false,
    help: false,
    sloptimizeMode: undefined,
    graphNavigationMode: undefined,
    antigravityMode: undefined,
  };
  for (const arg of argv) {
    if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--check') {
      opts.check = true;
      opts.dryRun = true;
    } else if (arg === '--json') opts.json = true;
    else if (arg === '--no-pull') opts.noPull = true;
    else if (arg === '--sloptimize') opts.sloptimizeMode = 'enabled';
    else if (arg === '--no-sloptimize') opts.sloptimizeMode = 'disabled';
    else if (arg.startsWith('--sloptimize=')) {
      const raw = arg.slice('--sloptimize='.length);
      if (!raw.trim()) {
        throw new Error('Invalid --sloptimize: expected auto, enabled, or disabled');
      }
      opts.sloptimizeMode = normalizeToolingMode(raw, '--sloptimize');
    } else if (arg === '--graph-nav') opts.graphNavigationMode = 'enabled';
    else if (arg === '--no-graph-nav') opts.graphNavigationMode = 'disabled';
    else if (arg.startsWith('--graph-nav=')) {
      const raw = arg.slice('--graph-nav='.length);
      if (!raw.trim()) {
        throw new Error('Invalid --graph-nav: expected auto, enabled, or disabled');
      }
      opts.graphNavigationMode = normalizeToolingMode(raw, '--graph-nav');
    } else if (arg === '--antigravity-skills') opts.antigravityMode = 'skills';
    else if (arg === '--antigravity-agents') opts.antigravityMode = 'agents';
    else if (arg === '--antigravity-mode') {
      normalizeAntigravityMode('', '--antigravity-mode', { requireValue: true });
    } else if (arg.startsWith('--antigravity-mode=')) {
      const raw = arg.slice('--antigravity-mode='.length);
      opts.antigravityMode = normalizeAntigravityMode(raw, '--antigravity-mode', {
        requireValue: true,
      });
    } else if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg.startsWith('-')) {
      throw new Error(`Unknown installer option: ${String(arg).slice(0, 80)}`);
    }
  }
  return opts;
}

function main() {
  let cli;
  try {
    cli = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`${err && err.message ? err.message : String(err)}\n`);
    process.exitCode = 1;
    return;
  }
  if (cli.help) {
    process.stdout.write(
      'Usage: node scripts/install-all.js [--dry-run] [--check] [--json] [--no-pull] [--sloptimize[=auto|enabled|disabled]] [--no-sloptimize] [--graph-nav[=auto|enabled|disabled]] [--no-graph-nav] [--antigravity-mode=<skills|agents>] [--antigravity-skills] [--antigravity-agents]\n'
    );
    return;
  }
  let report;
  try {
    report = syncAllHarnesses({
      dryRun: cli.dryRun,
      check: cli.check,
      noPull: cli.noPull,
      sloptimizeMode: cli.sloptimizeMode,
      graphNavigationMode: cli.graphNavigationMode,
      antigravityMode: cli.antigravityMode,
    });
  } catch (err) {
    process.stderr.write(`${err && err.message ? err.message : String(err)}\n`);
    process.exitCode = 1;
    return;
  }
  if (cli.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    process.stdout.write(formatSyncReport(report) + '\n');
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  syncCursorHarness,
  mergeCursorHooksJson,
  PLUGIN_ID,
  PERSONA_MANIFEST_FILE,
  SYNC_ITEMS,
  VALID_PLUGIN_ID_RE,
  DANGEROUS_ENV_KEYS,
  resolveCrewConfigDir,
  loadPersonaManifest,
  registerPersonaPresence,
  normalizeToolingMode,
  resolveToolingPolicy,
  evaluateToolingRuntime,
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
  resolveCmdShim,
  buildSafeSpawnSpec,
  scrubChildEnv,
  mergeGrokEnabledPluginsToml,
  mergeCodexConfigToml,
  mergeClaudeSettingsJson,
  copyTreeFiltered,
  findBinaryOnPath,
  syncAllHarnesses,
  formatSyncReport,
  parseCliArgs,
};
