#!/usr/bin/env node
'use strict';

const { migrateCodexConfig } = require('./codex-config');
// Hermetic cross-platform 9-harness installer & cache pruner for RedLine (Juris Jules).
// Zero external dependencies (Node >=18 built-ins only).
// Security invariants:
//   - RT-GATE-10: All subprocesses execute with `shell: false`, scrubbed environment, and
//     validated Windows .cmd/.bat shim containment via process.execPath.
//   - Fail-closed filesystem I/O via lib/fs-safe.js (O_NOFOLLOW, bounded reads,
//     exclusive atomic writes, staged directory swaps).
//   - Peer-safe merges: Never clobbers sibling Crew plugins in Claude settings.json,
//     Codex config.toml, or Grok config.toml.
//   - Superseded cache pruning across Claude Code, OpenAI Codex (+ plugin-install-*),
//     and duplicate Grok folders/registry keys.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { syncCursorHarness, mergeCursorHooksJson } = require('./cursor-sync');
const {
  DEFAULT_MAX_BYTES,
  isPlainObject,
  assertNoSymlinkAncestors,
  assertRealOrMissingNoSymlink,
  assertNoSymlinksInTree,
  readRegularFileSafe,
  readJsonObjectSafe,
  atomicWriteFileSafe,
  appendFileSafe,
  stageAndSwapDirSafe,
} = require('../lib/fs-safe');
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
const GROK_CANONICAL_FOLDER = `${PLUGIN_ID}-local`;
const CODEX_REPO_URL = 'https://github.com/openasocket/RedLine.git';
const PERSONA_MANIFEST_FILE = 'crew-persona.json';
const PRESENCE_MAX_LINE_BYTES = 4096;
const CLAUDE_BRIDGE_START = '<!-- crew-claude-bridge:start -->';
const CLAUDE_BRIDGE_END = '<!-- crew-claude-bridge:end -->';
const LEGACY_GRAPH_NAV_START = '<!-- crew-graph-nav:start -->';
const LEGACY_GRAPH_NAV_END = '<!-- crew-graph-nav:end -->';
const CLAUDE_DEFAULT_IMPORT_LINE = '@~/.claude/CLAUDE.md';
const REPO_ROOT = path.resolve(__dirname, '..');

const VALID_HARNESS_IDS = Object.freeze([
  'claude',
  'codex',
  'copilot',
  'grok',
  'antigravity',
  'gemini',
  'pi',
  'opencode',
  'cursor',
]);
const VALID_HARNESS_SET = new Set(VALID_HARNESS_IDS);

const HARNESS_LABELS = Object.freeze({
  claude: 'Claude Code',
  codex: 'OpenAI Codex',
  copilot: 'GitHub Copilot CLI',
  grok: 'Grok CLI',
  antigravity: 'Antigravity CLI',
  gemini: 'Gemini CLI',
  pi: 'Pi / Oh My Pi',
  opencode: 'OpenCode / Kilo Code',
  cursor: 'Cursor',
});

const SYNC_ITEMS = Object.freeze([
  'AGENTS.md',
  'README.md',
  'INSTALL.md',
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
  'lib',
  'engine',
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
  '.propellerhead-graph',
  'rustygraphify-out',
  'flashmob',
  'workflows',
]);

const VALID_PLUGIN_ID_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const CONTROL_CHARS_RE = /[\0\r\n]/;
const SHELL_META_RE = /[&|;<>^%`!"]/;
const TRAVERSAL_SEG_RE = /(?:^|[\\/])\.\.(?:$|[\\/])/;
const SAFE_WIN_PATHEXT = Object.freeze(['.EXE', '.CMD', '.BAT', '.COM']);
const SAFE_WIN_PATHEXT_SET = new Set(SAFE_WIN_PATHEXT);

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

function parseHarnessTokens(rawValue, flagName = '--harness') {
  if (typeof rawValue !== 'string' || !rawValue.trim()) {
    throw makeErr(
      `Invalid ${flagName}: expected one or more canonical harness IDs (${VALID_HARNESS_IDS.join(', ')})`,
      'INVALID_HARNESS'
    );
  }
  const parsed = [];
  for (const rawPart of rawValue.split(',')) {
    const id = rawPart.trim();
    if (!id) {
      throw makeErr(
        `Invalid ${flagName}: empty harness ID in "${rawValue}"; allowed: ${VALID_HARNESS_IDS.join(', ')}`,
        'INVALID_HARNESS'
      );
    }
    if (!VALID_HARNESS_SET.has(id)) {
      throw makeErr(
        `Invalid ${flagName}: unknown harness "${id}"; allowed: ${VALID_HARNESS_IDS.join(', ')}`,
        'INVALID_HARNESS'
      );
    }
    if (!parsed.includes(id)) parsed.push(id);
  }
  return parsed;
}

function normalizeSelectedHarnesses(input, flagName = '--harness') {
  if (input === undefined || input === null) return null;
  const list = Array.isArray(input) ? input : [input];
  if (list.length === 0) {
    throw makeErr(
      `Invalid ${flagName}: at least one harness ID is required (${VALID_HARNESS_IDS.join(', ')})`,
      'INVALID_HARNESS'
    );
  }
  const out = [];
  for (const item of list) {
    if (typeof item !== 'string') {
      throw makeErr(
        `Invalid ${flagName}: harness ID must be a string; allowed: ${VALID_HARNESS_IDS.join(', ')}`,
        'INVALID_HARNESS'
      );
    }
    for (const id of parseHarnessTokens(item, flagName)) {
      if (!out.includes(id)) out.push(id);
    }
  }
  if (out.length === 0) {
    throw makeErr(
      `Invalid ${flagName}: at least one harness ID is required (${VALID_HARNESS_IDS.join(', ')})`,
      'INVALID_HARNESS'
    );
  }
  return out;
}

function readPluginVersion(repoRoot = REPO_ROOT) {
  try {
    const pkg = readJsonObjectSafe(path.join(repoRoot, 'package.json'), {
      maxBytes: DEFAULT_MAX_BYTES,
      label: 'package.json',
    });
    if (pkg && typeof pkg.version === 'string' && pkg.version.trim()) {
      return pkg.version.trim();
    }
  } catch { /* fallback */ }
  return '0.1.0';
}

function atomicWriteFile(filePath, content, mode = 0o600) {
  atomicWriteFileSafe(filePath, content, { mode, label: filePath });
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

function assertSafePathToken(rawPath, label = 'path', platform = process.platform) {
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    throw makeErr(`Invalid ${label}: must be a non-empty string`, 'UNSAFE_PATH');
  }
  if (CONTROL_CHARS_RE.test(rawPath)) {
    throw makeErr(`Rejected ${label} containing control characters (NUL/CR/LF)`, 'UNSAFE_CONTROL_CHAR');
  }
  if (SHELL_META_RE.test(rawPath)) {
    throw makeErr(`Rejected ${label} containing shell metacharacters`, 'UNSAFE_SHELL_META');
  }
  if (rawPath.endsWith('\\')) {
    throw makeErr(`Rejected ${label} with trailing backslash`, 'UNSAFE_TRAILING_CHAR');
  }
  if (platform !== 'win32' && rawPath.includes('\\')) {
    throw makeErr(`Rejected ${label} containing backslash on POSIX`, 'UNSAFE_BACKSLASH');
  }
  if (hasTrailingDotOrSpace(rawPath)) {
    throw makeErr(`Rejected ${label} with trailing dot or space`, 'UNSAFE_TRAILING_CHAR');
  }
  if (TRAVERSAL_SEG_RE.test(rawPath)) {
    throw makeErr(`Rejected ${label} containing path traversal ("..")`, 'UNSAFE_TRAVERSAL');
  }
}

function validateWindowsCmdShimTarget(targetPath, opts = {}) {
  const platform = opts && opts.platform ? opts.platform : 'win32';
  const label = (opts && opts.label) || 'Windows .cmd shim target';
  assertSafePathToken(targetPath, label, platform);
  return targetPath;
}

function formatWindowsCmdShim(targetPath, opts = {}) {
  const safeTarget = validateWindowsCmdShimTarget(targetPath, opts);
  return `@echo off\r\nnode "${safeTarget}" %*\r\n`;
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
  let content;
  try {
    content = readRegularFileSafe(absCmd, {
      maxBytes: 65536,
      encoding: 'utf8',
      label: 'cmd shim',
    });
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw makeErr(`Unresolvable .cmd shim (file not found): ${cmdPath}`, 'SHIM_NOT_FOUND');
    }
    if (err && err.code === 'FILE_TOO_LARGE') {
      throw makeErr(`Refusing oversized .cmd shim (>64KB): ${cmdPath}`, 'SHIM_TOO_LARGE');
    }
    if (err && (err.code === 'SYMLINK_REJECTED' || err.code === 'NOT_REGULAR_FILE')) {
      throw makeErr(`Invalid .cmd shim target (not a regular file): ${cmdPath}`, 'SHIM_INVALID_FILE');
    }
    throw err;
  }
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
      validateWindowsCmdShimTarget(trimmed, { platform: 'win32', label: 'shim target' });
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

  let exts;
  if (platform === 'win32') {
    const rawPathext = env && typeof env.PATHEXT === 'string' && env.PATHEXT.trim()
      ? env.PATHEXT
      : SAFE_WIN_PATHEXT.join(';');
    const filtered = [];
    for (const part of rawPathext.split(';')) {
      const cleaned = part.trim();
      if (!cleaned) continue;
      const upper = cleaned.toUpperCase();
      if (!SAFE_WIN_PATHEXT_SET.has(upper)) continue;
      if (!filtered.includes(upper)) filtered.push(upper);
    }
    exts = filtered;
  } else {
    exts = [''];
  }

  for (const dir of dirs) {
    for (const ext of exts) {
      const variants =
        platform === 'win32' && ext && !binName.toLowerCase().endsWith(ext.toLowerCase())
          ? [...new Set([`${binName}${ext}`, `${binName}${ext.toLowerCase()}`])]
          : [binName];
      for (const candidateName of variants) {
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
  }
  return null;
}

// --- Hardened Grok & Codex TOML + Claude JSON Mergers ---

function findEqualsColumnOutsideQuotes(line) {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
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
    if (ch === '#' && !inDouble && !inSingle) return -1;
    if (ch === '=' && !inDouble && !inSingle) return i;
  }
  return -1;
}

function parseTomlBasicStringAt(line, startCol) {
  // Reject multiline delimiter """ inside single-line array elements
  if (line.startsWith('"""', startCol)) {
    throw makeErr(
      'Invalid [plugins].enabled in Grok config.toml: multiline string delimiters are not supported in plugin list',
      'INVALID_GROK_TOML'
    );
  }
  let out = '';
  let i = startCol + 1;
  while (i < line.length) {
    const ch = line[i];
    if (ch === '"') {
      return { value: out, nextCol: i + 1 };
    }
    if (ch === '\\') {
      if (i + 1 >= line.length) {
        throw makeErr(
          'Invalid [plugins].enabled in Grok config.toml: unterminated escape sequence',
          'INVALID_GROK_TOML'
        );
      }
      const esc = line[i + 1];
      if (esc === 'b') { out += '\b'; i += 2; continue; }
      if (esc === 't') { out += '\t'; i += 2; continue; }
      if (esc === 'n') { out += '\n'; i += 2; continue; }
      if (esc === 'f') { out += '\f'; i += 2; continue; }
      if (esc === 'r') { out += '\r'; i += 2; continue; }
      if (esc === '"') { out += '"'; i += 2; continue; }
      if (esc === '\\') { out += '\\'; i += 2; continue; }
      if (esc === 'u') {
        const hex = line.slice(i + 2, i + 6);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
          throw makeErr(
            'Invalid [plugins].enabled in Grok config.toml: invalid \\u escape',
            'INVALID_GROK_TOML'
          );
        }
        out += String.fromCharCode(parseInt(hex, 16));
        i += 6;
        continue;
      }
      if (esc === 'U') {
        const hex = line.slice(i + 2, i + 10);
        if (!/^[0-9a-fA-F]{8}$/.test(hex)) {
          throw makeErr(
            'Invalid [plugins].enabled in Grok config.toml: invalid \\U escape',
            'INVALID_GROK_TOML'
          );
        }
        const cp = parseInt(hex, 16);
        if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
          throw makeErr(
            'Invalid [plugins].enabled in Grok config.toml: invalid Unicode scalar value',
            'INVALID_GROK_TOML'
          );
        }
        out += String.fromCodePoint(cp);
        i += 10;
        continue;
      }
      throw makeErr(
        `Invalid [plugins].enabled in Grok config.toml: invalid escape "\\${esc}"`,
        'INVALID_GROK_TOML'
      );
    }
    const code = ch.charCodeAt(0);
    if ((code < 0x20 && ch !== '\t') || code === 0x7f) {
      throw makeErr(
        'Invalid [plugins].enabled in Grok config.toml: unescaped control character in string',
        'INVALID_GROK_TOML'
      );
    }
    out += ch;
    i += 1;
  }
  throw makeErr(
    'Invalid [plugins].enabled in Grok config.toml: unclosed double-quoted string',
    'INVALID_GROK_TOML'
  );
}

function parseTomlLiteralStringAt(line, startCol) {
  if (line.startsWith("'''", startCol)) {
    throw makeErr(
      'Invalid [plugins].enabled in Grok config.toml: multiline literal string delimiters are not supported in plugin list',
      'INVALID_GROK_TOML'
    );
  }
  let out = '';
  let i = startCol + 1;
  while (i < line.length) {
    const ch = line[i];
    if (ch === "'") {
      return { value: out, nextCol: i + 1 };
    }
    const code = ch.charCodeAt(0);
    if ((code < 0x20 && ch !== '\t') || code === 0x7f) {
      throw makeErr(
        'Invalid [plugins].enabled in Grok config.toml: unescaped control character in literal string',
        'INVALID_GROK_TOML'
      );
    }
    out += ch;
    i += 1;
  }
  throw makeErr(
    'Invalid [plugins].enabled in Grok config.toml: unclosed single-quoted string',
    'INVALID_GROK_TOML'
  );
}

function parseTomlStringArrayFromLines(lines, startLineIdx, startCol, endLineExclusive) {
  const values = [];
  let state = 'expect_value_or_close';

  for (let li = startLineIdx; li < endLineExclusive; li += 1) {
    const line = lines[li];
    let ci = li === startLineIdx ? startCol + 1 : 0;

    while (ci < line.length) {
      const ch = line[ci];
      if (ch === ' ' || ch === '\t') {
        ci += 1;
        continue;
      }
      if (ch === '#') {
        // Comment to end of line
        break;
      }

      if (state === 'expect_value_or_close') {
        if (ch === ']') {
          const rest = line.slice(ci + 1).trim();
          if (rest && !rest.startsWith('#')) {
            throw makeErr(
              'Invalid [plugins].enabled in Grok config.toml: trailing characters after closing "]"',
              'INVALID_GROK_TOML'
            );
          }
          return { endLineIdx: li, values };
        }
        if (ch === '"') {
          const parsed = parseTomlBasicStringAt(line, ci);
          values.push(parsed.value);
          ci = parsed.nextCol;
          state = 'expect_comma_or_close';
          continue;
        }
        if (ch === "'") {
          const parsed = parseTomlLiteralStringAt(line, ci);
          values.push(parsed.value);
          ci = parsed.nextCol;
          state = 'expect_comma_or_close';
          continue;
        }
        throw makeErr(
          `Invalid [plugins].enabled in Grok config.toml: expected string or "]" near "${line.slice(ci, ci + 16)}"`,
          'INVALID_GROK_TOML'
        );
      }

      // state === 'expect_comma_or_close'
      if (ch === ',') {
        ci += 1;
        state = 'expect_value_or_close';
        continue;
      }
      if (ch === ']') {
        const rest = line.slice(ci + 1).trim();
        if (rest && !rest.startsWith('#')) {
          throw makeErr(
            'Invalid [plugins].enabled in Grok config.toml: trailing characters after closing "]"',
            'INVALID_GROK_TOML'
          );
        }
        return { endLineIdx: li, values };
      }
      throw makeErr(
        `Invalid [plugins].enabled in Grok config.toml: expected "," or "]" near "${line.slice(ci, ci + 16)}"`,
        'INVALID_GROK_TOML'
      );
    }
  }

  throw makeErr(
    'Invalid [plugins].enabled in Grok config.toml: unclosed array before end of [plugins] section',
    'INVALID_GROK_TOML'
  );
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
  if (lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }

  const meta = scanTomlLines(lines);
  const pluginsHeaders = [];
  for (let i = 0; i < lines.length; i += 1) {
    const header = meta[i].header;
    if (!header) continue;
    if (header.segments.length === 1 && header.segments[0] === 'plugins') {
      if (header.isArrayTable) {
        throw makeErr(
          'Invalid Grok config.toml: [[plugins]] array table conflicts with [plugins] table',
          'INVALID_GROK_TOML'
        );
      }
      pluginsHeaders.push(i);
    }
  }

  if (pluginsHeaders.length > 1) {
    throw makeErr(
      'Invalid Grok config.toml: duplicate [plugins] section header',
      'INVALID_GROK_TOML'
    );
  }

  if (pluginsHeaders.length === 0) {
    const base = lines.join('\n').trimEnd();
    return `${base}\n\n[plugins]\nenabled = ["${pluginId}"]\n`;
  }

  const pluginsStart = pluginsHeaders[0];
  let pluginsEnd = lines.length;
  for (let i = pluginsStart + 1; i < lines.length; i += 1) {
    if (meta[i].header !== null) {
      pluginsEnd = i;
      break;
    }
  }

  const collectedIds = [];
  const addUniquePreserved = (id) => {
    const val = String(id);
    if (!collectedIds.includes(val)) collectedIds.push(val);
  };

  const keptSectionLines = [];
  let enabledInsertIdx = -1;

  for (let i = pluginsStart + 1; i < pluginsEnd; i += 1) {
    if (meta[i].startedInMultiline) {
      keptSectionLines.push(lines[i]);
      continue;
    }

    const clean = meta[i].clean;
    const parsed = parseTomlAssignmentLine(clean);

    // Detect malformed empty assignment like `enabled =` or `"enabled" = # comment`
    if (!parsed) {
      const eqCol = findEqualsColumnOutsideQuotes(lines[i]);
      if (eqCol > 0) {
        const keySegs = splitTomlKeyPath(lines[i].slice(0, eqCol));
        if (keySegs && keySegs[0] === 'enabled') {
          throw makeErr(
            'Invalid [plugins].enabled in Grok config.toml: missing array value',
            'INVALID_GROK_TOML'
          );
        }
      }
      keptSectionLines.push(lines[i]);
      continue;
    }

    if (parsed.keySegments[0] === 'enabled') {
      if (parsed.keySegments.length !== 1) {
        throw makeErr(
          'Invalid [plugins].enabled in Grok config.toml: dotted subkey conflicts with enabled array',
          'INVALID_GROK_TOML'
        );
      }

      if (!parsed.rawValue.startsWith('[')) {
        throw makeErr(
          'Invalid [plugins].enabled in Grok config.toml: expected a TOML string array',
          'INVALID_GROK_TOML'
        );
      }

      const eqCol = findEqualsColumnOutsideQuotes(lines[i]);
      let bracketCol = eqCol + 1;
      while (bracketCol < lines[i].length && (lines[i][bracketCol] === ' ' || lines[i][bracketCol] === '\t')) {
        bracketCol += 1;
      }
      if (eqCol < 0 || lines[i][bracketCol] !== '[') {
        throw makeErr(
          'Invalid [plugins].enabled in Grok config.toml: expected "[" after "enabled ="',
          'INVALID_GROK_TOML'
        );
      }

      if (enabledInsertIdx === -1) {
        enabledInsertIdx = keptSectionLines.length;
      }
      const { endLineIdx, values } = parseTomlStringArrayFromLines(lines, i, bracketCol, pluginsEnd);
      for (const existingId of values) {
        addUniquePreserved(existingId);
      }
      i = endLineIdx;
      continue;
    }

    keptSectionLines.push(lines[i]);
  }

  addUniquePreserved(pluginId);
  const mergedLine = `enabled = [${collectedIds.map((id) => JSON.stringify(id)).join(', ')}]`;

  if (enabledInsertIdx === -1) {
    keptSectionLines.unshift(mergedLine);
  } else {
    keptSectionLines.splice(enabledInsertIdx, 0, mergedLine);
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

function parseTomlScalarString(rawValue) {
  const s = String(rawValue || '').trim();
  if (s.length < 2) return null;
  if (s[0] === "'" && s[s.length - 1] === "'") {
    return s.slice(1, -1);
  }
  if (s[0] === '"' && s[s.length - 1] === '"') {
    try {
      const normalized = s.replace(/\\U([0-9a-fA-F]{8})/g, (_, hex) =>
        String.fromCodePoint(parseInt(hex, 16))
      );
      return JSON.parse(normalized);
    } catch {
      return null;
    }
  }
  return null;
}

function splitTomlKeyPath(rawKeyPath) {
  const s = String(rawKeyPath || '').trim();
  if (!s) return null;
  const segments = [];
  let i = 0;
  while (i < s.length) {
    while (i < s.length && /\s/.test(s[i])) i += 1;
    if (i >= s.length) break;
    if (s[i] === '"' || s[i] === "'") {
      const quote = s[i];
      let j = i + 1;
      while (j < s.length) {
        if (quote === '"' && s[j] === '\\') {
          j += 2;
          continue;
        }
        if (s[j] === quote) break;
        j += 1;
      }
      if (j >= s.length) return null;
      const parsed = parseTomlScalarString(s.slice(i, j + 1));
      if (parsed === null) return null;
      segments.push(parsed);
      i = j + 1;
    } else {
      let j = i;
      while (j < s.length && /[A-Za-z0-9_-]/.test(s[j])) j += 1;
      if (j === i) return null;
      segments.push(s.slice(i, j));
      i = j;
    }
    while (i < s.length && /\s/.test(s[i])) i += 1;
    if (i < s.length) {
      if (s[i] !== '.') return null;
      i += 1;
    }
  }
  return segments.length > 0 ? segments : null;
}

function parseTomlTableHeader(cleanLine) {
  const trimmed = String(cleanLine || '').trim();
  if (!trimmed.startsWith('[') || !trimmed.endsWith(']')) return null;
  const isArrayTable = trimmed.startsWith('[[') && trimmed.endsWith(']]');
  const inner = isArrayTable ? trimmed.slice(2, -2) : trimmed.slice(1, -1);
  const segments = splitTomlKeyPath(inner);
  if (!segments) return null;
  return { isArrayTable, segments };
}

function parseTomlAssignmentLine(cleanLine) {
  const s = String(cleanLine || '');
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let eqIdx = -1;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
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
    if (ch === '=' && !inDouble && !inSingle) {
      eqIdx = i;
      break;
    }
  }
  if (eqIdx <= 0) return null;
  const keySegments = splitTomlKeyPath(s.slice(0, eqIdx));
  if (!keySegments) return null;
  const rawValue = s.slice(eqIdx + 1).trim();
  if (!rawValue) return null;
  return {
    keySegments,
    rawValue,
    stringValue: parseTomlScalarString(rawValue),
  };
}

function scanTomlLines(lines) {
  let multilineDelim = null;
  const meta = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const startedInMultiline = multilineDelim !== null;
    let inDouble = false;
    let inSingle = false;
    let escaped = false;
    let clean = '';

    for (let j = 0; j < line.length; j++) {
      if (multilineDelim) {
        if (multilineDelim === '"""' && line[j] === '\\') {
          j += 1;
          continue;
        }
        if (line.startsWith(multilineDelim, j)) {
          multilineDelim = null;
          j += 2;
        }
        continue;
      }
      const ch = line[j];
      if (escaped) {
        escaped = false;
        clean += ch;
        continue;
      }
      if (ch === '\\' && inDouble) {
        escaped = true;
        clean += ch;
        continue;
      }
      if (!inDouble && !inSingle) {
        if (line.startsWith('"""', j)) {
          multilineDelim = '"""';
          clean += '"""';
          j += 2;
          continue;
        }
        if (line.startsWith("'''", j)) {
          multilineDelim = "'''";
          clean += "'''";
          j += 2;
          continue;
        }
        if (ch === '#') break;
      }
      if (ch === '"' && !inSingle) {
        inDouble = !inDouble;
        clean += ch;
        continue;
      }
      if (ch === "'" && !inDouble) {
        inSingle = !inSingle;
        clean += ch;
        continue;
      }
      clean += ch;
    }

    const header = !startedInMultiline ? parseTomlTableHeader(clean) : null;
    meta.push({ startedInMultiline, clean, header });
  }
  return meta;
}

function findTomlSectionBounds(lines, meta, predicate) {
  let start = -1;
  let end = lines.length;
  for (let i = 0; i < lines.length; i++) {
    const header = meta[i].header;
    if (!header) continue;
    if (start === -1) {
      if (!header.isArrayTable && predicate(header.segments)) {
        start = i;
      }
    } else {
      end = i;
      break;
    }
  }
  return start >= 0 ? { start, end } : null;
}

function splitInlineTomlTableEntries(rawInline) {
  const trimmed = String(rawInline || '').trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return null;
  const inner = trimmed.slice(1, -1);
  const entries = [];
  let current = '';
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let bracketDepth = 0;
  let braceDepth = 0;

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (escaped) {
      escaped = false;
      current += ch;
      continue;
    }
    if (ch === '\\' && inDouble) {
      escaped = true;
      current += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      current += ch;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      current += ch;
      continue;
    }
    if (!inDouble && !inSingle) {
      if (ch === '[') bracketDepth += 1;
      else if (ch === ']') bracketDepth -= 1;
      else if (ch === '{') braceDepth += 1;
      else if (ch === '}') braceDepth -= 1;
      else if (ch === ',' && bracketDepth === 0 && braceDepth === 0) {
        if (current.trim()) entries.push(current.trim());
        current = '';
        continue;
      }
    }
    current += ch;
  }
  if (current.trim()) entries.push(current.trim());
  return entries;
}

function isGitMarketplaceSource(src) {
  return /^(?:https?:\/\/|ssh:\/\/|git:\/\/|git@)/i.test(String(src || '').trim());
}

function resolveCodexMarketplaceRepair(state, marketplacePath = CODEX_REPO_URL) {
  const { sourceType, source, legacyPath, hasPathKey } = state;
  const isValidGit =
    sourceType === 'git' && Boolean(source) && source !== 'local' && !hasPathKey;
  const isValidLocal =
    sourceType === 'local' && Boolean(source) && source !== 'local' && !hasPathKey;
  if (isValidGit || isValidLocal) {
    return { needsRepair: false };
  }

  const defaultSource = marketplacePath || CODEX_REPO_URL;
  let nextSourceType = isGitMarketplaceSource(defaultSource) ? 'git' : 'local';
  let nextSource = defaultSource;

  if (sourceType === 'git') {
    if (source && source !== 'local') {
      nextSourceType = 'git';
      nextSource = source;
    } else if (legacyPath && legacyPath !== 'local') {
      nextSourceType = 'local';
      nextSource = legacyPath;
    }
  } else if (sourceType === 'local') {
    nextSourceType = 'local';
    if (source && source !== 'local') nextSource = source;
    else if (legacyPath && legacyPath !== 'local') nextSource = legacyPath;
  } else if (source && isGitMarketplaceSource(source)) {
    nextSourceType = 'git';
    nextSource = source;
  } else if (legacyPath && legacyPath !== 'local') {
    nextSourceType = 'local';
    nextSource = legacyPath;
  } else if (source && source !== 'local') {
    nextSourceType = 'local';
    nextSource = source;
  }

  return {
    needsRepair: true,
    sourceType: nextSourceType,
    source: nextSource,
  };
}

function repairCodexMarketplaceInlineTable(rawInline, marketplacePath) {
  const rawEntries = splitInlineTomlTableEntries(rawInline);
  if (!rawEntries) return null;
  const parsedEntries = rawEntries.map((entry) => ({
    raw: entry,
    parsed: parseTomlAssignmentLine(entry),
  }));
  const state = {
    sourceType: null,
    source: null,
    legacyPath: null,
    hasPathKey: false,
  };
  let insertIdx = -1;
  const kept = [];
  for (const item of parsedEntries) {
    const key =
      item.parsed && item.parsed.keySegments.length === 1 ? item.parsed.keySegments[0] : null;
    if (key === 'source_type' || key === 'source' || key === 'path') {
      if (insertIdx === -1) insertIdx = kept.length;
      if (key === 'source_type') state.sourceType = item.parsed.stringValue;
      else if (key === 'source') state.source = item.parsed.stringValue;
      else if (key === 'path') {
        state.hasPathKey = true;
        state.legacyPath = item.parsed.stringValue;
      }
      continue;
    }
    kept.push(item.raw);
  }
  const decision = resolveCodexMarketplaceRepair(state, marketplacePath);
  if (!decision.needsRepair) return { changed: false, value: rawInline };
  const managed = [
    `source_type = "${decision.sourceType}"`,
    `source = "${escapeTomlString(decision.source)}"`,
  ];
  if (insertIdx === -1) kept.unshift(...managed);
  else kept.splice(insertIdx, 0, ...managed);
  return { changed: true, value: `{ ${kept.join(', ')} }` };
}

function mergeCodexConfigToml(tomlContent, marketplacePath = CODEX_REPO_URL, pluginId = PLUGIN_ID) {
  const rawInput = String(tomlContent || '');
  const normalized = rawInput.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  let lines = normalized ? normalized.split('\n') : [];
  if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
  let changed = false;

  // 1. Ensure/repair [marketplaces.<pluginId>] (preserves valid local/Git entries)
  let meta = scanTomlLines(lines);
  const mpSection = findTomlSectionBounds(
    lines,
    meta,
    (segs) => segs.length === 2 && segs[0] === 'marketplaces' && segs[1] === pluginId
  );

  if (mpSection) {
    const body = lines.slice(mpSection.start + 1, mpSection.end);
    const trailingBlanks = [];
    while (body.length > 0 && body[body.length - 1].trim() === '') {
      trailingBlanks.unshift(body.pop());
    }

    const state = {
      sourceType: null,
      source: null,
      legacyPath: null,
      hasPathKey: false,
    };
    const keptBody = [];
    let firstManagedIdx = -1;

    for (let idx = 0; idx < body.length; idx++) {
      const lineIdx = mpSection.start + 1 + idx;
      const parsed = !meta[lineIdx].startedInMultiline
        ? parseTomlAssignmentLine(meta[lineIdx].clean)
        : null;
      const key = parsed && parsed.keySegments.length === 1 ? parsed.keySegments[0] : null;
      if (key === 'source_type' || key === 'source' || key === 'path') {
        if (firstManagedIdx === -1) firstManagedIdx = keptBody.length;
        if (key === 'source_type') state.sourceType = parsed.stringValue;
        else if (key === 'source') state.source = parsed.stringValue;
        else if (key === 'path') {
          state.hasPathKey = true;
          state.legacyPath = parsed.stringValue;
        }
        continue;
      }
      keptBody.push(body[idx]);
    }

    const decision = resolveCodexMarketplaceRepair(state, marketplacePath);
    if (decision.needsRepair) {
      const repairedLines = [
        `source_type = "${decision.sourceType}"`,
        `source = "${escapeTomlString(decision.source)}"`,
      ];
      if (firstManagedIdx === -1) keptBody.unshift(...repairedLines);
      else keptBody.splice(firstManagedIdx, 0, ...repairedLines);

      const sep =
        mpSection.end < lines.length
          ? trailingBlanks.length > 0
            ? trailingBlanks
            : ['']
          : [];
      lines = [
        ...lines.slice(0, mpSection.start + 1),
        ...keptBody,
        ...sep,
        ...lines.slice(mpSection.end),
      ];
      changed = true;
    }
  } else {
    // Check for inline or dotted marketplaces.<pluginId> definitions before appending a new table
    const firstHeaderIdx = meta.findIndex((m) => m.header !== null);
    const rootEnd = firstHeaderIdx === -1 ? lines.length : firstHeaderIdx;
    const mpRootSection = findTomlSectionBounds(
      lines,
      meta,
      (segs) => segs.length === 1 && segs[0] === 'marketplaces'
    );
    const scopes = [
      { start: 0, end: rootEnd, prefix: ['marketplaces', pluginId] },
      ...(mpRootSection
        ? [{ start: mpRootSection.start + 1, end: mpRootSection.end, prefix: [pluginId] }]
        : []),
    ];

    let handledInlineOrDotted = false;
    for (const scope of scopes) {
      const dottedIndices = [];
      const state = { sourceType: null, source: null, legacyPath: null, hasPathKey: false };
      let inlineIdx = -1;
      let inlineParsed = null;

      for (let i = scope.start; i < scope.end; i++) {
        if (meta[i].startedInMultiline) continue;
        const parsed = parseTomlAssignmentLine(meta[i].clean);
        if (!parsed) continue;
        const segs = parsed.keySegments;
        const matchesPrefix =
          segs.length >= scope.prefix.length &&
          scope.prefix.every((p, idx) => segs[idx] === p);
        if (!matchesPrefix) continue;

        if (segs.length === scope.prefix.length) {
          inlineIdx = i;
          inlineParsed = parsed;
        } else if (segs.length === scope.prefix.length + 1) {
          const subKey = segs[scope.prefix.length];
          if (subKey === 'source_type' || subKey === 'source' || subKey === 'path') {
            dottedIndices.push(i);
            if (subKey === 'source_type') state.sourceType = parsed.stringValue;
            else if (subKey === 'source') state.source = parsed.stringValue;
            else if (subKey === 'path') {
              state.hasPathKey = true;
              state.legacyPath = parsed.stringValue;
            }
          }
        }
      }

      if (inlineIdx >= 0 && inlineParsed) {
        handledInlineOrDotted = true;
        const repaired = repairCodexMarketplaceInlineTable(inlineParsed.rawValue, marketplacePath);
        if (repaired && repaired.changed) {
          const eqIdx = lines[inlineIdx].indexOf('=');
          const lhs = lines[inlineIdx].slice(0, eqIdx).trimEnd();
          lines[inlineIdx] = `${lhs} = ${repaired.value}`;
          changed = true;
        }
        break;
      }

      if (dottedIndices.length > 0) {
        handledInlineOrDotted = true;
        const decision = resolveCodexMarketplaceRepair(state, marketplacePath);
        if (decision.needsRepair) {
          const keyPrefix = scope.prefix.join('.');
          const insertAt = dottedIndices[0];
          const removeSet = new Set(dottedIndices);
          const nextLines = [];
          for (let i = 0; i < lines.length; i++) {
            if (i === insertAt) {
              nextLines.push(`${keyPrefix}.source_type = "${decision.sourceType}"`);
              nextLines.push(`${keyPrefix}.source = "${escapeTomlString(decision.source)}"`);
            }
            if (!removeSet.has(i)) nextLines.push(lines[i]);
          }
          lines = nextLines;
          changed = true;
        }
        break;
      }
    }

    if (!handledInlineOrDotted) {
      while (lines.length > 0 && lines[lines.length - 1].trim() === '') lines.pop();
      if (lines.length > 0) lines.push('');
      const effectiveSource = marketplacePath || CODEX_REPO_URL;
      const effectiveType = isGitMarketplaceSource(effectiveSource) ? 'git' : 'local';
      lines.push(
        `[marketplaces.${pluginId}]`,
        `source_type = "${effectiveType}"`,
        `source = "${escapeTomlString(effectiveSource)}"`
      );
      changed = true;
    }
  }

  // 2. Ensure [plugins."<pluginId>@<pluginId>"] exists while preserving existing enabled state
  meta = scanTomlLines(lines);
  const pluginKey = `${pluginId}@${pluginId}`;
  const pluginSection = findTomlSectionBounds(
    lines,
    meta,
    (segs) => segs.length === 2 && segs[0] === 'plugins' && segs[1] === pluginKey
  );

  if (pluginSection) {
    let hasEnabled = false;
    for (let i = pluginSection.start + 1; i < pluginSection.end; i++) {
      if (meta[i].startedInMultiline) continue;
      const parsed = parseTomlAssignmentLine(meta[i].clean);
      if (parsed && parsed.keySegments.length === 1 && parsed.keySegments[0] === 'enabled') {
        hasEnabled = true;
        break;
      }
    }
    if (!hasEnabled) {
      const body = lines.slice(pluginSection.start + 1, pluginSection.end);
      const trailingBlanks = [];
      while (body.length > 0 && body[body.length - 1].trim() === '') {
        trailingBlanks.unshift(body.pop());
      }
      body.unshift('enabled = true');
      const sep =
        pluginSection.end < lines.length
          ? trailingBlanks.length > 0
            ? trailingBlanks
            : ['']
          : [];
      lines = [
        ...lines.slice(0, pluginSection.start + 1),
        ...body,
        ...sep,
        ...lines.slice(pluginSection.end),
      ];
      changed = true;
    }
  } else {
    // Avoid duplicating if already configured via inline/dotted plugins."<id>@<id>"
    const firstHeaderIdx = meta.findIndex((m) => m.header !== null);
    const rootEnd = firstHeaderIdx === -1 ? lines.length : firstHeaderIdx;
    const pluginsRootSection = findTomlSectionBounds(
      lines,
      meta,
      (segs) => segs.length === 1 && segs[0] === 'plugins'
    );
    let hasInlinePlugin = false;
    for (const [start, end, prefix] of [
      [0, rootEnd, ['plugins', pluginKey]],
      ...(pluginsRootSection
        ? [[pluginsRootSection.start + 1, pluginsRootSection.end, [pluginKey]]]
        : []),
    ]) {
      for (let i = start; i < end; i++) {
        if (meta[i].startedInMultiline) continue;
        const parsed = parseTomlAssignmentLine(meta[i].clean);
        if (
          parsed &&
          parsed.keySegments.length >= prefix.length &&
          prefix.every((p, idx) => parsed.keySegments[idx] === p)
        ) {
          hasInlinePlugin = true;
          break;
        }
      }
      if (hasInlinePlugin) break;
    }

    if (!hasInlinePlugin) {
      while (lines.length > 0 && lines[lines.length - 1].trim() === '') lines.pop();
      if (lines.length > 0) lines.push('');
      lines.push(`[plugins."${pluginKey}"]`, 'enabled = true');
      changed = true;
    }
  }

  if (!changed) return rawInput;
  return lines.join('\n').replace(/\n+$/, '') + '\n';
}

function parseStrictJsonObject(rawContent, label) {
  if (rawContent === null || rawContent === undefined) return {};
  if (isPlainObject(rawContent)) return { ...rawContent };
  if (typeof rawContent !== 'string') {
    throw makeErr(`INVALID_JSON_OBJECT: expected JSON object in ${label}`, 'INVALID_JSON_OBJECT');
  }
  let parsed;
  try {
    parsed = JSON.parse(rawContent);
  } catch (err) {
    throw makeErr(`INVALID_JSON: failed to parse ${label}: ${err.message}`, 'INVALID_JSON');
  }
  if (!isPlainObject(parsed)) {
    throw makeErr(`INVALID_JSON_OBJECT: expected plain JSON object in ${label}`, 'INVALID_JSON_OBJECT');
  }
  return { ...parsed };
}

function mergeClaudeSettingsJson(rawContent, opts = {}) {
  const data = parseStrictJsonObject(rawContent, 'Claude settings.json');
  if (data.enabledPlugins !== undefined && !isPlainObject(data.enabledPlugins)) {
    throw makeErr(
      'INVALID_JSON_OBJECT: Claude settings.json "enabledPlugins" must be a plain JSON object',
      'INVALID_JSON_OBJECT'
    );
  }
  data.enabledPlugins = isPlainObject(data.enabledPlugins) ? { ...data.enabledPlugins } : {};
  data.enabledPlugins[`${PLUGIN_ID}@${PLUGIN_ID}`] = opts && opts.noHooks === true ? false : true;
  return JSON.stringify(data, null, 2) + '\n';
}

function lstatExists(targetPath) {
  try {
    fs.lstatSync(targetPath);
    return true;
  } catch {
    return false;
  }
}

function isClaudeProfileDirectory(dirPath) {
  try {
    const st = fs.lstatSync(dirPath);
    if (st.isSymbolicLink() || !st.isDirectory()) return false;
    for (const marker of ['settings.json', '.claude.json', 'plugins', 'projects']) {
      if (lstatExists(path.join(dirPath, marker))) return true;
    }
    return false;
  } catch {
    return false;
  }
}

function discoverClaudeConfigRoots(home, env = process.env, binPath = null) {
  const explicit =
    env && typeof env.CLAUDE_CONFIG_DIR === 'string' && env.CLAUDE_CONFIG_DIR.trim()
      ? env.CLAUDE_CONFIG_DIR.trim()
      : '';
  if (explicit) {
    const root = path.resolve(explicit);
    return lstatExists(root) || binPath ? [root] : [];
  }

  const roots = [];
  const defaultRoot = path.join(home, '.claude');
  if (lstatExists(defaultRoot) || binPath) {
    roots.push(defaultRoot);
  }

  try {
    const homeSt = fs.lstatSync(home);
    if (!homeSt.isSymbolicLink() && homeSt.isDirectory()) {
      const entries = fs.readdirSync(home).sort();
      for (const name of entries) {
        if (!/^\.claude-[A-Za-z0-9._-]+$/.test(name)) continue;
        const candidate = path.join(home, name);
        if (isClaudeProfileDirectory(candidate)) {
          roots.push(candidate);
        }
      }
    }
  } catch {
    // Ignore unreadable home directory
  }

  return roots;
}

function hasClaudeDefaultImport(text, defaultClaudeRoot = null) {
  const src = String(text || '');
  const resolvedDefaultMd =
    typeof defaultClaudeRoot === 'string' && defaultClaudeRoot.trim()
      ? path.join(path.resolve(defaultClaudeRoot.trim()), 'CLAUDE.md')
      : '';
  for (const rawLine of src.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith('@')) continue;
    const ref = line.slice(1).trim();
    if (
      ref === '~/.claude/CLAUDE.md' ||
      ref === '$HOME/.claude/CLAUDE.md' ||
      (resolvedDefaultMd && ref === resolvedDefaultMd)
    ) {
      return true;
    }
  }
  return false;
}

function stripMarkedBlocksLinear(text, startMarker, endMarker) {
  const src = String(text || '');
  let out = '';
  let pos = 0;
  while (pos < src.length) {
    const startIdx = src.indexOf(startMarker, pos);
    if (startIdx === -1) {
      out += src.slice(pos);
      break;
    }
    const endIdx = src.indexOf(endMarker, startIdx + startMarker.length);
    if (endIdx === -1) {
      out += src.slice(pos);
      break;
    }
    const sliceEnd = startIdx > pos && src[startIdx - 1] === '\n' ? startIdx - 1 : startIdx;
    out += src.slice(pos, sliceEnd);
    out += '\n';
    let nextPos = endIdx + endMarker.length;
    if (nextPos < src.length && src[nextPos] === '\n') {
      nextPos += 1;
    }
    pos = nextPos;
  }
  return out;
}

function syncSecondaryClaudeMdHygiene(claudeRoot, defaultClaudeRoot, opts = {}) {
  if (typeof claudeRoot !== 'string' || !claudeRoot.trim() || claudeRoot.includes('\0')) {
    throw makeErr('Invalid Claude config root', 'INVALID_PATH');
  }
  const safeOpts = opts && typeof opts === 'object' ? opts : {};
  const resolvedRoot = path.resolve(claudeRoot.trim());
  const resolvedDefault =
    typeof defaultClaudeRoot === 'string' && defaultClaudeRoot.trim()
      ? path.resolve(defaultClaudeRoot.trim())
      : '';
  const claudeMdPath = path.join(resolvedRoot, 'CLAUDE.md');
  const isSecondaryProfile = Boolean(resolvedDefault && resolvedDefault !== resolvedRoot);

  if (!isSecondaryProfile) {
    return {
      changed: false,
      isSecondaryProfile: false,
      inheritedDefaultClaudeMd: false,
      deduplicatedBridge: false,
      path: claudeMdPath,
    };
  }

  // Fail closed on symlinked or non-regular CLAUDE.md in the secondary profile.
  const existingStat = assertRealOrMissingNoSymlink(claudeMdPath, 'Claude CLAUDE.md');
  if (existingStat && !existingStat.isFile()) {
    throw makeErr(`NOT_REGULAR_FILE: expected regular file at Claude CLAUDE.md: ${claudeMdPath}`, 'NOT_REGULAR_FILE');
  }
  const existing = existingStat
    ? readRegularFileSafe(claudeMdPath, {
        maxBytes: DEFAULT_MAX_BYTES,
        encoding: 'utf8',
        label: 'Claude CLAUDE.md',
      })
    : '';

  const optEnv = safeOpts.env || process.env;
  const noDefaultImport =
    safeOpts.noDefaultImport === true ||
    String((optEnv && optEnv.CREW_CLAUDE_NO_IMPORT) || '').trim() === '1';

  let defaultMdText = '';
  let defaultClaudeMdExists = false;
  let defaultHasCrewBridge = false;
  let defaultHasLegacyGraphNav = false;
  try {
    const defMdPath = path.join(resolvedDefault, 'CLAUDE.md');
    const rawDef = readRegularFileSafe(defMdPath, {
      maxBytes: DEFAULT_MAX_BYTES,
      allowMissing: true,
      encoding: 'utf8',
      label: 'Default Claude CLAUDE.md',
    });
    if (typeof rawDef === 'string' && rawDef.trim()) {
      defaultMdText = rawDef;
      defaultClaudeMdExists = true;
      defaultHasCrewBridge =
        defaultMdText.includes(CLAUDE_BRIDGE_START) && defaultMdText.includes(CLAUDE_BRIDGE_END);
      defaultHasLegacyGraphNav =
        defaultMdText.includes(LEGACY_GRAPH_NAV_START) && defaultMdText.includes(LEGACY_GRAPH_NAV_END);
    }
  } catch {
    defaultClaudeMdExists = false;
    defaultHasCrewBridge = false;
    defaultHasLegacyGraphNav = false;
  }

  const normalizedExisting = existing.replace(/\r\n/g, '\n');
  let inheritedDefaultClaudeMd = false;
  if (defaultClaudeMdExists && !noDefaultImport) {
    inheritedDefaultClaudeMd = true;
  } else if (hasClaudeDefaultImport(normalizedExisting, resolvedDefault)) {
    inheritedDefaultClaudeMd = true;
  }

  if (!inheritedDefaultClaudeMd) {
    return {
      changed: false,
      isSecondaryProfile: true,
      inheritedDefaultClaudeMd: false,
      deduplicatedBridge: false,
      path: claudeMdPath,
    };
  }

  let working = normalizedExisting;
  let deduplicatedBridge = false;
  if (
    defaultHasCrewBridge &&
    working.includes(CLAUDE_BRIDGE_START) &&
    working.includes(CLAUDE_BRIDGE_END)
  ) {
    working = stripMarkedBlocksLinear(working, CLAUDE_BRIDGE_START, CLAUDE_BRIDGE_END);
    deduplicatedBridge = true;
  }
  if (
    defaultHasLegacyGraphNav &&
    working.includes(LEGACY_GRAPH_NAV_START) &&
    working.includes(LEGACY_GRAPH_NAV_END)
  ) {
    working = stripMarkedBlocksLinear(working, LEGACY_GRAPH_NAV_START, LEGACY_GRAPH_NAV_END);
    deduplicatedBridge = true;
  }
  working = working.replace(/\n{3,}/g, '\n\n').trim();

  if (!hasClaudeDefaultImport(working, resolvedDefault)) {
    working = working
      ? `${CLAUDE_DEFAULT_IMPORT_LINE}\n\n${working}`
      : CLAUDE_DEFAULT_IMPORT_LINE;
  }

  const next = `${working}\n`;
  if (existingStat && next === normalizedExisting) {
    return {
      changed: false,
      isSecondaryProfile: true,
      inheritedDefaultClaudeMd: true,
      deduplicatedBridge,
      path: claudeMdPath,
    };
  }

  if (!safeOpts.dryRun) {
    atomicWriteFileSafe(claudeMdPath, next, { mode: 0o600, label: 'Claude CLAUDE.md' });
  }
  return {
    changed: true,
    isSecondaryProfile: true,
    inheritedDefaultClaudeMd: true,
    deduplicatedBridge,
    path: claudeMdPath,
  };
}

function syncSingleClaudeConfigRoot(claudeRoot, opts) {
  const { repoRoot, home, version, env, dryRun, noHooks } = opts;
  const resolvedRoot = path.resolve(claudeRoot);
  const defaultClaudeRoot = path.join(home, '.claude');
  const rootSt = assertRealOrMissingNoSymlink(resolvedRoot, 'Claude config root');
  if (rootSt && !rootSt.isDirectory()) {
    throw makeErr(`NOT_A_DIRECTORY: Invalid Claude config root: ${resolvedRoot}`, 'NOT_A_DIRECTORY');
  }
  const pluginsRoot = path.join(resolvedRoot, 'plugins');
  const pluginsSt = assertRealOrMissingNoSymlink(pluginsRoot, 'Claude plugins root');
  if (pluginsSt && !pluginsSt.isDirectory()) {
    throw makeErr(`NOT_A_DIRECTORY: Invalid Claude plugins root: ${pluginsRoot}`, 'NOT_A_DIRECTORY');
  }

  const marketplaceDest = path.join(pluginsRoot, 'marketplaces', PLUGIN_ID);
  const cacheDest = path.join(pluginsRoot, 'cache', PLUGIN_ID, PLUGIN_ID, version);
  const settingsPath = path.join(resolvedRoot, 'settings.json');
  const knownMarketplacesPath = path.join(pluginsRoot, 'known_marketplaces.json');
  const installedPluginsPath = path.join(pluginsRoot, 'installed_plugins.json');

  // Validate existing JSON configs & secondary CLAUDE.md symlink safety BEFORE mutating disk.
  const existingSettings = readJsonObjectSafe(settingsPath, {
    allowMissing: true,
    maxBytes: DEFAULT_MAX_BYTES,
    label: 'Claude settings.json',
  });
  const existingMarketplaces = readJsonObjectSafe(knownMarketplacesPath, {
    allowMissing: true,
    maxBytes: DEFAULT_MAX_BYTES,
    label: 'Claude known_marketplaces.json',
  });
  const existingInstalled = readJsonObjectSafe(installedPluginsPath, {
    allowMissing: true,
    maxBytes: DEFAULT_MAX_BYTES,
    label: 'Claude installed_plugins.json',
  });
  const mergedSettings = mergeClaudeSettingsJson(existingSettings, { noHooks });
  const mergedMarketplaces = mergeClaudeKnownMarketplacesJson(
    existingMarketplaces,
    marketplaceDest,
    PLUGIN_ID
  );
  const mergedInstalled = mergeClaudeInstalledPluginsJson(
    existingInstalled,
    cacheDest,
    version,
    PLUGIN_ID
  );

  // Pre-validate secondary CLAUDE.md before mutating plugin directories so symlink attacks fail closed untouched.
  const claudeMdDryCheck = syncSecondaryClaudeMdHygiene(resolvedRoot, defaultClaudeRoot, {
    env,
    dryRun: true,
  });

  const mFiles = copyTreeFiltered(repoRoot, marketplaceDest, { dryRun, label: 'Claude marketplace dir' });
  copyTreeFiltered(repoRoot, cacheDest, { dryRun, label: 'Claude cache dir' });

  let claudeMd = claudeMdDryCheck;
  if (!dryRun) {
    atomicWriteFileSafe(settingsPath, mergedSettings, { mode: 0o600, label: 'Claude settings.json' });
    atomicWriteFileSafe(knownMarketplacesPath, mergedMarketplaces, {
      mode: 0o600,
      label: 'Claude known_marketplaces.json',
    });
    atomicWriteFileSafe(installedPluginsPath, mergedInstalled, {
      mode: 0o600,
      label: 'Claude installed_plugins.json',
    });
    claudeMd = syncSecondaryClaudeMdHygiene(resolvedRoot, defaultClaudeRoot, {
      env,
      dryRun: false,
    });
  }
  const pruned = pruneClaudeSupersededCache(resolvedRoot, version, dryRun);
  const targets = [marketplaceDest, cacheDest, settingsPath, knownMarketplacesPath, installedPluginsPath];
  if (claudeMd.isSecondaryProfile && claudeMd.inheritedDefaultClaudeMd) {
    targets.push(claudeMd.path);
  }
  return {
    claudeRoot: resolvedRoot,
    profile: path.basename(resolvedRoot),
    targets,
    copiedCount: mFiles.length,
    pruned,
    claudeMd,
  };
}

function mergeClaudeKnownMarketplacesJson(rawContent, marketplaceDest, pluginId = PLUGIN_ID) {
  const data = parseStrictJsonObject(rawContent, 'Claude known_marketplaces.json');
  const prev = data[pluginId];
  if (prev !== undefined && !isPlainObject(prev)) {
    throw makeErr(
      `INVALID_JSON_OBJECT: Claude known_marketplaces.json entry "${pluginId}" must be a plain JSON object`,
      'INVALID_JSON_OBJECT'
    );
  }
  const nowIso = new Date().toISOString();
  data[pluginId] = {
    ...(prev || {}),
    source:
      prev && isPlainObject(prev.source)
        ? prev.source
        : { source: 'directory', path: marketplaceDest },
    installLocation: marketplaceDest,
    lastUpdated: nowIso,
  };
  return JSON.stringify(data, null, 2) + '\n';
}

function mergeClaudeInstalledPluginsJson(rawContent, cacheDest, version, pluginId = PLUGIN_ID) {
  const data = parseStrictJsonObject(rawContent, 'Claude installed_plugins.json');
  if (data.plugins !== undefined && !isPlainObject(data.plugins)) {
    throw makeErr(
      'INVALID_JSON_OBJECT: Claude installed_plugins.json "plugins" must be a plain JSON object',
      'INVALID_JSON_OBJECT'
    );
  }
  const plugins = isPlainObject(data.plugins) ? { ...data.plugins } : {};
  const key = `${pluginId}@${pluginId}`;
  const nowIso = new Date().toISOString();
  const existingEntry = plugins[key];
  let priorInstalledAt = nowIso;
  const otherScopes = [];

  if (existingEntry !== undefined) {
    if (Array.isArray(existingEntry)) {
      for (const item of existingEntry) {
        if (!isPlainObject(item)) {
          throw makeErr(
            `INVALID_JSON_OBJECT: Claude installed_plugins.json "${key}" entries must be JSON objects`,
            'INVALID_JSON_OBJECT'
          );
        }
        if (!item.scope || item.scope === 'user') {
          if (typeof item.installedAt === 'string' && item.installedAt) {
            priorInstalledAt = item.installedAt;
          }
        } else {
          otherScopes.push(item);
        }
      }
    } else if (isPlainObject(existingEntry)) {
      if (typeof existingEntry.installedAt === 'string' && existingEntry.installedAt) {
        priorInstalledAt = existingEntry.installedAt;
      }
    } else {
      throw makeErr(
        `INVALID_JSON_OBJECT: Claude installed_plugins.json "${key}" must be an array or JSON object`,
        'INVALID_JSON_OBJECT'
      );
    }
  }

  const userEntry = {
    scope: 'user',
    installPath: cacheDest,
    version: String(version),
    installedAt: priorInstalledAt,
    lastUpdated: nowIso,
  };

  plugins[key] = [userEntry, ...otherScopes];
  const out = {
    ...data,
    version: typeof data.version === 'number' ? data.version : 2,
    plugins,
  };
  return JSON.stringify(out, null, 2) + '\n';
}

// --- Filtered Tree Copy (Clean Tracked Plugin Files Only, Staged & Symlink-Safe) ---

function copyTreeFiltered(srcDir, dstDir, opts = {}) {
  const dryRun = Boolean(opts.dryRun);
  const items = Array.isArray(opts.items) ? opts.items : SYNC_ITEMS;
  const absSrc = path.resolve(srcDir);
  const absDst = path.resolve(dstDir);
  const label = opts.label || absDst;

  // Fail closed on destination symlinks (root, ancestors, or nested) before doing anything.
  assertRealOrMissingNoSymlink(absDst, label);
  assertNoSymlinksInTree(absDst, label);

  const normalizedItems = items
    .map((it) => String(it).replace(/\\/g, '/').replace(/^\/+|\/+$/g, ''))
    .filter(Boolean);

  if (dryRun) {
    const copied = [];
    function collectDryRun(srcPath) {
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
        const entries = fs.readdirSync(srcPath, { withFileTypes: true });
        for (const ent of entries) {
          collectDryRun(path.join(srcPath, ent.name));
        }
        return;
      }

      if (st.isFile()) {
        const rel = path.relative(absSrc, srcPath).replace(/\\/g, '/');
        copied.push(rel);
      }
    }

    for (const item of normalizedItems) {
      const srcItem = path.join(absSrc, item);
      if (!fs.existsSync(srcItem)) continue;
      collectDryRun(srcItem);
    }
    return copied;
  }

  const { copiedFiles } = stageAndSwapDirSafe(absSrc, absDst, {
    skipNames: SKIP_NAMES,
    filter: (_srcEntry, entryName, relPath) => {
      if (entryName.endsWith('.tmp')) return false;
      for (const it of normalizedItems) {
        if (relPath === it || relPath.startsWith(`${it}/`) || it.startsWith(`${relPath}/`)) {
          return true;
        }
      }
      return false;
    },
    label,
    rejectSourceSymlinks: false,
    skipSymlinks: true,
  });

  return copiedFiles;
}

function removeDirIfExists(targetPath, dryRun) {
  assertNoSymlinkAncestors(path.dirname(path.resolve(targetPath)), targetPath);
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
  if (!assertRealOrMissingNoSymlink(cachePkgDir, 'Claude cache directory')) return pruned;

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

  if (assertRealOrMissingNoSymlink(cachePkgDir, 'Codex cache directory')) {
    try {
      for (const ent of fs.readdirSync(cachePkgDir, { withFileTypes: true })) {
        if (ent.name === currentVersion) continue;
        const full = path.join(cachePkgDir, ent.name);
        if (removeDirIfExists(full, dryRun)) pruned.push(full);
      }
    } catch { /* ignore */ }
  }

  for (const tempParent of [cacheBase, cacheOrgDir]) {
    if (!assertRealOrMissingNoSymlink(tempParent, 'Codex cache parent')) continue;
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

function mergeGrokInstalledRegistryJson(
  rawText,
  destPath,
  pluginId = PLUGIN_ID,
  folderName = GROK_CANONICAL_FOLDER
) {
  const rawReg = parseStrictJsonObject(rawText, 'Grok installed-plugins registry.json');
  if (rawReg.repos !== undefined && !isPlainObject(rawReg.repos)) {
    throw makeErr(
      'INVALID_JSON_OBJECT: Grok registry.json "repos" must be a plain JSON object',
      'INVALID_JSON_OBJECT'
    );
  }

  // Strictly preserve only `{ version, repos }` — strip stray top-level persona keys.
  const reg = {
    version: typeof rawReg.version === 'number' ? rawReg.version : 1,
    repos: isPlainObject(rawReg.repos) ? { ...rawReg.repos } : {},
  };

  const lowerId = String(pluginId || PLUGIN_ID).toLowerCase();
  const lowerFolder = String(folderName || GROK_CANONICAL_FOLDER).toLowerCase();
  for (const key of Object.keys(reg.repos)) {
    const lk = key.toLowerCase();
    if (lk !== lowerFolder && (lk === lowerId || lk.startsWith(`${lowerId}-`))) {
      delete reg.repos[key];
    }
  }

  const nowIso = new Date().toISOString();
  const existing = isPlainObject(reg.repos[folderName]) ? reg.repos[folderName] : null;
  reg.repos[folderName] = {
    kind: {
      type: 'Git',
      url: CODEX_REPO_URL.replace(/\.git$/, ''),
      commit: (existing && isPlainObject(existing.kind) && existing.kind.commit) || 'HEAD',
    },
    installed_at: (existing && existing.installed_at) || nowIso,
    updated_at: nowIso,
    path: destPath,
    plugins: { [pluginId]: {} },
  };

  return JSON.stringify(reg, null, 2) + '\n';
}

function pruneGrokDuplicates(grokRoot, dryRun) {
  const pruned = [];
  const installedDir = path.join(grokRoot, 'installed-plugins');
  if (assertRealOrMissingNoSymlink(installedDir, 'Grok installed-plugins dir')) {
    try {
      for (const ent of fs.readdirSync(installedDir, { withFileTypes: true })) {
        const lower = ent.name.toLowerCase();
        if (lower !== GROK_CANONICAL_FOLDER && (lower === PLUGIN_ID || lower.startsWith(`${PLUGIN_ID}-`))) {
          const full = path.join(installedDir, ent.name);
          if (removeDirIfExists(full, dryRun)) pruned.push(full);
        }
      }
    } catch { /* ignore */ }
  }

  // Prune duplicate `redline-*` keys in Grok JSON registries if present.
  for (const regName of ['plugins.json', 'installed-plugins.json']) {
    const regPath = path.join(grokRoot, regName);
    const parsed = readJsonObjectSafe(regPath, {
      allowMissing: true,
      maxBytes: DEFAULT_MAX_BYTES,
      label: `Grok ${regName}`,
    });
    if (parsed === null) continue;
    if (parsed.plugins !== undefined && !isPlainObject(parsed.plugins)) {
      throw makeErr(
        `INVALID_JSON_OBJECT: Grok ${regName} "plugins" must be a plain JSON object`,
        'INVALID_JSON_OBJECT'
      );
    }
    let changed = false;
    const pruneMap = (obj) => {
      if (!isPlainObject(obj)) return;
      for (const key of Object.keys(obj)) {
        const lk = key.toLowerCase();
        if (lk !== GROK_CANONICAL_FOLDER && lk.startsWith(`${PLUGIN_ID}-`)) {
          pruned.push(`${regPath}#${key}`);
          delete obj[key];
          changed = true;
        }
      }
    };
    pruneMap(parsed);
    if (isPlainObject(parsed.plugins)) {
      pruneMap(parsed.plugins);
    }
    if (changed && !dryRun) {
      atomicWriteFileSafe(regPath, JSON.stringify(parsed, null, 2) + '\n', {
        mode: 0o600,
        label: `Grok ${regName}`,
      });
    }
  }

  return pruned;
}

// --- 9-Harness Auto-Discovery & Sync Orchestrator ---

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
  assertRealOrMissingNoSymlink(targetPath, label);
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

  assertRealOrMissingNoSymlink(crewDir, 'CREW_CONFIG_DIR');
  assertRealOrMissingNoSymlink(registryDir, 'registry directory');
  assertRealOrMissingNoSymlink(personasDir, 'personas directory');
  assertRealOrMissingNoSymlink(descriptorPath, 'persona descriptor');
  assertRealOrMissingNoSymlink(presencePath, 'presence log');

  // Strip repo-local installerTargets and tooling before writing drop-in descriptor so Rust
  // #[serde(deny_unknown_fields)] in registry_discovery.rs accepts it cleanly.
  const dropInDescriptor = { ...manifest };
  delete dropInDescriptor.installerTargets;
  delete dropInDescriptor.tooling;

  atomicWriteFileSafe(descriptorPath, JSON.stringify(dropInDescriptor, null, 2) + '\n', {
    mode: 0o600,
    label: 'persona descriptor',
  });
  appendFileSafe(presencePath, presenceLine, {
    mode: 0o600,
    label: 'presence log',
  });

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

function runSafeGit(gitBin, args, repoRoot, env, timeout = 10000) {
  const spec = buildSafeSpawnSpec(gitBin, args, {
    env,
    cwd: repoRoot,
    timeout,
  });
  return spawnSync(spec.command, spec.args, { ...spec.options, encoding: 'utf8' });
}

function attemptSafeAutoPull(repoRoot, env = process.env) {
  if (!fs.existsSync(path.join(repoRoot, '.git'))) {
    return { status: 'skipped', reason: 'not-a-git-repo' };
  }
  const gitBin = findBinaryOnPath('git', env);
  if (!gitBin) {
    return { status: 'skipped', reason: 'no-git-binary' };
  }
  try {
    // 1. Verify current branch is 'main'
    const branchRes = runSafeGit(gitBin, ['rev-parse', '--abbrev-ref', 'HEAD'], repoRoot, env);
    if (branchRes.error || branchRes.status !== 0 || String(branchRes.stdout || '').trim() !== 'main') {
      return { status: 'skipped', reason: 'non-main-branch' };
    }

    // 2. Verify 'origin' remote exists
    const remoteRes = runSafeGit(gitBin, ['remote', 'get-url', 'origin'], repoRoot, env);
    if (remoteRes.error || remoteRes.status !== 0 || !String(remoteRes.stdout || '').trim()) {
      return { status: 'skipped', reason: 'no-origin-remote' };
    }

    // 3. Verify clean worktree
    const statusRes = runSafeGit(gitBin, ['status', '--porcelain'], repoRoot, env);
    if (statusRes.error || statusRes.status !== 0 || String(statusRes.stdout || '').trim() !== '') {
      return { status: 'skipped', reason: 'dirty-worktree' };
    }

    // 4. Perform fast-forward pull from origin main --tags
    const pullRes = runSafeGit(gitBin, ['pull', '--ff-only', 'origin', 'main', '--tags'], repoRoot, env);
    if (pullRes.error || pullRes.status !== 0) {
      return {
        status: 'failed',
        reason: 'pull-failed',
        stderr: String(pullRes.stderr || (pullRes.error && pullRes.error.message) || '').trim(),
      };
    }

    const combined = `${pullRes.stdout || ''}\n${pullRes.stderr || ''}`;
    if (/already up[- ]to[- ]date/i.test(combined)) {
      return { status: 'up-to-date', reason: null };
    }
    return { status: 'updated', reason: null };
  } catch (err) {
    return {
      status: 'failed',
      reason: 'pull-failed',
      stderr: err && err.message ? err.message : String(err),
    };
  }
}

function syncAllHarnesses(opts = {}) {
  const env = opts.env || process.env;
  const repoRoot = path.resolve(opts.repoRoot || REPO_ROOT);
  const home = resolveHomeDir({ homeDir: opts.homeDir, env });
  const configHome = resolveConfigHome(home, env);
  const dryRun = Boolean(opts.dryRun || opts.check);
  const checkOnly = Boolean(opts.check);
  const noHooks =
    Boolean(opts.noHooks) || String((env && env.CREW_MANAGED_INSTALL) || '').trim() === '1';
  // autoPull is OFF by default; opt-in only via explicit autoPull: true (CLI --pull)
  const shouldPull = opts.autoPull === true && !opts.noPull && !dryRun;
  const version = readPluginVersion(repoRoot);

  // Validate selective harness targeting & tri-state tooling policy before mutating
  // any harness state so invalid values fail closed.
  const selectedHarnesses = normalizeSelectedHarnesses(opts.harnesses, '--harness');
  const selectedSet = selectedHarnesses ? new Set(selectedHarnesses) : null;
  const isHarnessSelected = (id) => !selectedSet || selectedSet.has(id);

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

  // Optional guarded fast-forward git pull (OFF by default; opt-in with --pull / autoPull: true)
  let pullStatus = 'skipped';
  let pullReason = dryRun ? 'dry-run' : 'disabled';
  if (shouldPull) {
    const pullOutcome = attemptSafeAutoPull(repoRoot, env);
    pullStatus = pullOutcome.status;
    pullReason = pullOutcome.reason;
  }

  const harnesses = [];

  function runHarnessIsolated(id, fn) {
    if (!isHarnessSelected(id)) return;
    try {
      const res = fn();
      if (res) harnesses.push(res);
    } catch (err) {
      harnesses.push({
        id,
        name: HARNESS_LABELS[id] || id,
        harness: HARNESS_LABELS[id] || id,
        detected: true,
        binary: null,
        status: 'error',
        action: 'error',
        error: err && err.message ? err.message : String(err),
        errorCode: err && err.code ? err.code : undefined,
        targets: [],
        copiedCount: 0,
        pruned: [],
      });
    }
  }

  // 1. Claude Code (multi-profile ~/.claude + ~/.claude-* discovery unless CLAUDE_CONFIG_DIR is set)
  runHarnessIsolated('claude', () => {
    const bin = findBinaryOnPath('claude', env);
    const roots = discoverClaudeConfigRoots(home, env, bin);
    const detected = roots.length > 0;
    const defaultTargets = [
      path.join(claudeRoot, 'plugins', 'marketplaces', PLUGIN_ID),
      path.join(claudeRoot, 'plugins', 'cache', PLUGIN_ID, PLUGIN_ID, version),
      path.join(claudeRoot, 'settings.json'),
      path.join(claudeRoot, 'plugins', 'known_marketplaces.json'),
      path.join(claudeRoot, 'plugins', 'installed_plugins.json'),
    ];
    const result = {
      id: 'claude',
      name: HARNESS_LABELS.claude,
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets: detected ? [] : defaultTargets,
      profiles: roots.map((r) => path.basename(r)),
      noHooks,
      copiedCount: 0,
      pruned: [],
    };
    if (detected) {
      for (let i = 0; i < roots.length; i += 1) {
        const synced = syncSingleClaudeConfigRoot(roots[i], {
          repoRoot,
          home,
          version,
          env,
          dryRun,
          noHooks,
        });
        if (i === 0) result.copiedCount = synced.copiedCount;
        result.targets.push(...synced.targets);
        result.pruned.push(...synced.pruned);
      }
    }
    return result;
  });

  // 2. OpenAI Codex
  runHarnessIsolated('codex', () => {
    const bin = findBinaryOnPath('codex', env);
    migrateCodexConfig({ home, env, binary: bin, dryRun });
    const detected = fs.existsSync(codexRoot) || Boolean(bin);
    const marketplaceDest = path.join(codexRoot, 'plugins', 'marketplaces', PLUGIN_ID);
    const cacheDest = path.join(codexRoot, 'plugins', 'cache', PLUGIN_ID, PLUGIN_ID, version);
    const configPath = path.join(codexRoot, 'config.toml');
    const result = {
      id: 'codex',
      name: HARNESS_LABELS.codex,
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets: [marketplaceDest, cacheDest, configPath],
      copiedCount: 0,
      pruned: [],
    };
    if (detected) {
      const existingTomlRaw = readRegularFileSafe(configPath, {
        allowMissing: true,
        maxBytes: DEFAULT_MAX_BYTES,
        encoding: 'utf8',
        label: 'Codex config.toml',
      });
      const hadConfig = existingTomlRaw !== null;
      const existingToml = hadConfig ? existingTomlRaw : '';
      const mergedToml = mergeCodexConfigToml(existingToml, CODEX_REPO_URL);

      const mFiles = copyTreeFiltered(repoRoot, marketplaceDest, { dryRun, label: 'Codex marketplace dir' });
      copyTreeFiltered(repoRoot, cacheDest, { dryRun, label: 'Codex cache dir' });
      result.copiedCount = mFiles.length;
      if (!dryRun && (!hadConfig || mergedToml !== existingToml)) {
        atomicWriteFileSafe(configPath, mergedToml, { mode: 0o600, label: 'Codex config.toml' });
      }
      result.pruned = pruneCodexSupersededCache(codexRoot, version, dryRun);
    }
    return result;
  });

  // 3. GitHub Copilot CLI
  runHarnessIsolated('copilot', () => {
    const bin = findBinaryOnPath('copilot', env);
    const detected = fs.existsSync(copilotRoot) || Boolean(bin);
    const dest = path.join(copilotRoot, 'installed-plugins', PLUGIN_ID);
    const result = {
      id: 'copilot',
      name: HARNESS_LABELS.copilot,
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets: [dest],
      copiedCount: 0,
      pruned: [],
    };
    if (detected) {
      const files = copyTreeFiltered(repoRoot, dest, { dryRun, label: 'Copilot plugin dir' });
      result.copiedCount = files.length;
    }
    return result;
  });

  // 4. Grok CLI
  runHarnessIsolated('grok', () => {
    const bin = findBinaryOnPath('grok', env);
    const detected = fs.existsSync(grokRoot) || Boolean(bin);
    const dest = path.join(grokRoot, 'installed-plugins', GROK_CANONICAL_FOLDER);
    const registryPath = path.join(grokRoot, 'installed-plugins', 'registry.json');
    const configPath = path.join(grokRoot, 'config.toml');
    const result = {
      id: 'grok',
      name: HARNESS_LABELS.grok,
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets: [dest, registryPath, configPath],
      copiedCount: 0,
      pruned: [],
    };
    if (detected) {
      // Read and validate Grok config.toml and registry.json before writing anything.
      const existingTomlRaw = readRegularFileSafe(configPath, {
        allowMissing: true,
        maxBytes: DEFAULT_MAX_BYTES,
        encoding: 'utf8',
        label: 'Grok config.toml',
      });
      const mergedToml = mergeGrokEnabledPluginsToml(existingTomlRaw || '', PLUGIN_ID);

      const existingReg = readJsonObjectSafe(registryPath, {
        allowMissing: true,
        maxBytes: DEFAULT_MAX_BYTES,
        label: 'Grok registry.json',
      });
      const mergedReg = mergeGrokInstalledRegistryJson(
        existingReg,
        dest,
        PLUGIN_ID,
        GROK_CANONICAL_FOLDER
      );

      const files = copyTreeFiltered(repoRoot, dest, { dryRun, label: 'Grok plugin dir' });
      result.copiedCount = files.length;
      if (!dryRun) {
        assertRealOrMissingNoSymlink(registryPath, 'Grok installed-plugins registry');
        atomicWriteFileSafe(configPath, mergedToml, { mode: 0o600, label: 'Grok config.toml' });
        atomicWriteFileSafe(registryPath, mergedReg, { mode: 0o600, label: 'Grok registry.json' });
      }
      result.pruned = pruneGrokDuplicates(grokRoot, dryRun);
    }
    return result;
  });

  // 5. Antigravity CLI
  runHarnessIsolated('antigravity', () => {
    const bin = findBinaryOnPath('agy', env) || findBinaryOnPath('antigravity', env);
    const detected =
      fs.existsSync(antigravityConfigRoot) ||
      fs.existsSync(path.join(geminiRoot, 'antigravity-cli')) ||
      Boolean(bin);
    const dest = path.join(antigravityConfigRoot, 'plugins', PLUGIN_ID);
    const result = {
      id: 'antigravity',
      name: HARNESS_LABELS.antigravity,
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets: [dest],
      copiedCount: 0,
      pruned: [],
      ...(detected ? { antigravityMode } : {}),
    };
    if (detected) {
      const files = copyTreeFiltered(repoRoot, dest, { dryRun, label: 'Antigravity plugin dir' });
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
    return result;
  });

  // 6. Gemini CLI
  runHarnessIsolated('gemini', () => {
    const bin = findBinaryOnPath('gemini', env);
    const detected = fs.existsSync(geminiRoot) || Boolean(bin);
    const dest = path.join(geminiRoot, 'extensions', PLUGIN_ID);
    const result = {
      id: 'gemini',
      name: HARNESS_LABELS.gemini,
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets: [dest],
      copiedCount: 0,
      pruned: [],
    };
    if (detected) {
      const files = copyTreeFiltered(repoRoot, dest, { dryRun, label: 'Gemini extension dir' });
      result.copiedCount = files.length;
    }
    return result;
  });

  // 7. Pi / Oh My Pi
  runHarnessIsolated('pi', () => {
    const bin = findBinaryOnPath('pi', env) || findBinaryOnPath('omp', env);
    const hasPi = fs.existsSync(piRoot) || Boolean(findBinaryOnPath('pi', env));
    const hasOmp = fs.existsSync(ompRoot) || Boolean(findBinaryOnPath('omp', env));
    const detected = hasPi || hasOmp;
    const targets = [];
    if (hasPi || !hasOmp) targets.push(path.join(piRoot, 'agent', 'extensions', PLUGIN_ID));
    if (hasOmp) targets.push(path.join(ompRoot, 'extensions', PLUGIN_ID));
    const result = {
      id: 'pi',
      name: HARNESS_LABELS.pi,
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets,
      copiedCount: 0,
      pruned: [],
    };
    if (detected) {
      for (const dest of targets) {
        const files = copyTreeFiltered(repoRoot, dest, { dryRun, label: 'Pi extension dir' });
        result.copiedCount = files.length;
      }
    }
    return result;
  });

  // 8. OpenCode / Kilo Code
  runHarnessIsolated('opencode', () => {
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
      name: HARNESS_LABELS.opencode,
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
        const files = copyTreeFiltered(repoRoot, bundleDest, { dryRun, label: 'OpenCode bundle dir' });
        result.copiedCount = files.length;
        if (!dryRun) {
          const shimSource =
            `// Auto-generated RedLine OpenCode/Kilo Code entrypoint.\n` +
            `export { default, assembleContextPayload, loadBundledSkills } from '../${PLUGIN_ID}/.opencode/plugins/${PLUGIN_ID}.mjs';\n`;
          atomicWriteFileSafe(pluginEntry, shimSource, { mode: 0o600, label: 'OpenCode plugin shim' });
        }
      }
    }
    return result;
  });

  // 9. Cursor
  runHarnessIsolated('cursor', () => {
    const cursorResult = syncCursorHarness({
      rootDir: repoRoot,
      pluginId: PLUGIN_ID,
      version,
      env,
      home,
      dryRun,
      noHooks,
      syncItems: SYNC_ITEMS,
    });
    return {
      ...cursorResult,
      id: 'cursor',
      name: cursorResult.name || cursorResult.harness || HARNESS_LABELS.cursor,
    };
  });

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
  const syncedCount = harnesses.filter(
    (h) =>
      h.action === 'synced' ||
      h.action === 'would-sync' ||
      h.status === 'synced' ||
      h.status === 'would-sync'
  ).length;
  const errorCount = harnesses.filter((h) => h.action === 'error' || h.status === 'error').length;
  const totalPruned = harnesses.reduce((acc, h) => acc + (Array.isArray(h.pruned) ? h.pruned.length : 0), 0);

  return {
    ok: errorCount === 0,
    plugin: PLUGIN_ID,
    version,
    dryRun,
    checkOnly,
    noHooks,
    pullStatus,
    pullReason,
    antigravityMode,
    selectedHarnesses,
    syncItems: [...SYNC_ITEMS],
    registry,
    toolingIntegration,
    summary: {
      totalHarnesses: harnesses.length,
      detected: detectedCount,
      synced: syncedCount,
      errors: errorCount,
      errorCount,
      pruned: totalPruned,
    },
    harnesses,
  };
}

function formatSyncReport(report) {
  const mode = report.checkOnly ? 'CHECK' : report.dryRun ? 'DRY-RUN' : 'SYNC';
  const errSuffix = report.summary && report.summary.errorCount > 0 ? ` | Errors: ${report.summary.errorCount}` : '';
  const lines = [
    `RedLine 9-Harness Installer [${mode}] v${report.version}`,
    `Detected: ${report.summary.detected}/${report.summary.totalHarnesses} | Actioned: ${report.summary.synced} | Pruned: ${report.summary.pruned}${errSuffix} | Git Pull: ${report.pullStatus}`,
  ];
  if (Array.isArray(report.selectedHarnesses) && report.selectedHarnesses.length > 0) {
    lines.push(`Target Harnesses: ${report.selectedHarnesses.join(', ')}`);
  }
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
    const label = h.name || h.harness || HARNESS_LABELS[h.id] || h.id;
    const pruneNote = Array.isArray(h.pruned) && h.pruned.length > 0 ? ` (pruned ${h.pruned.length})` : '';
    const fileNote = h.copiedCount > 0 ? ` [${h.copiedCount} files]` : '';
    const profileNote =
      Array.isArray(h.profiles) && h.profiles.length > 1
        ? ` across ${h.profiles.length} profiles (${h.profiles.join(', ')})`
        : '';
    const modeNote = h.antigravityMode ? ` (mode=${h.antigravityMode})` : '';
    const errNote = h.error ? ` — ${h.error}` : '';
    lines.push(`  - ${label} (${h.id}): ${h.action}${profileNote}${fileNote}${modeNote}${pruneNote}${errNote}`);
  }
  return lines.join('\n');
}

function parseCliArgs(argv = []) {
  const opts = {
    dryRun: false,
    check: false,
    json: false,
    autoPull: false,
    noPull: true,
    noHooks: false,
    help: false,
    harnesses: undefined,
    sloptimizeMode: undefined,
    graphNavigationMode: undefined,
    antigravityMode: undefined,
  };
  const appendHarnesses = (ids) => {
    if (!opts.harnesses) opts.harnesses = [];
    for (const id of ids) {
      if (!opts.harnesses.includes(id)) opts.harnesses.push(id);
    }
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = String(argv[i]);
    if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--check') {
      opts.check = true;
      opts.dryRun = true;
    } else if (arg === '--json') opts.json = true;
    else if (arg === '--pull') {
      opts.autoPull = true;
      opts.noPull = false;
    } else if (arg === '--no-pull') {
      opts.autoPull = false;
      opts.noPull = true;
    } else if (arg === '--no-hooks') {
      opts.noHooks = true;
    } else if (arg === '--harness' || arg === '--harnesses') {
      const next = i + 1 < argv.length ? String(argv[i + 1]) : '';
      if (i + 1 >= argv.length || next.startsWith('-')) {
        throw makeErr(
          `Invalid ${arg}: missing value; expected one or more of ${VALID_HARNESS_IDS.join(', ')}`,
          'INVALID_HARNESS'
        );
      }
      i += 1;
      appendHarnesses(parseHarnessTokens(next, arg));
    } else if (arg.startsWith('--harness=') || arg.startsWith('--harnesses=')) {
      const eqIdx = arg.indexOf('=');
      const flagName = arg.slice(0, eqIdx);
      const raw = arg.slice(eqIdx + 1);
      appendHarnesses(parseHarnessTokens(raw, flagName));
    } else if (arg === '--sloptimize') opts.sloptimizeMode = 'enabled';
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
      'Usage: node scripts/install-all.js [--dry-run] [--check] [--json] [--pull] [--no-pull] [--no-hooks] [--harness <id[,id...]>] [--sloptimize[=auto|enabled|disabled]] [--no-sloptimize] [--graph-nav[=auto|enabled|disabled]] [--no-graph-nav] [--antigravity-mode=<skills|agents>] [--antigravity-skills] [--antigravity-agents]\n' +
        '  --pull                   Opt in to guarded fast-forward git pull (origin main --tags; OFF by default)\n' +
        '  --no-pull                Explicitly disable git pull (default)\n' +
        '  --no-hooks               Skip eager per-persona hook/plugin activation (managed mode; also honored via CREW_MANAGED_INSTALL=1)\n' +
        `  --harness <id[,id...]>   Target specific harness(es) only (alias: --harnesses; repeatable or CSV: ${VALID_HARNESS_IDS.join(', ')})\n`
    );
    return;
  }
  let report;
  try {
    report = syncAllHarnesses({
      dryRun: cli.dryRun,
      check: cli.check,
      autoPull: cli.autoPull,
      noPull: cli.noPull,
      noHooks: cli.noHooks,
      harnesses: cli.harnesses,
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
  if (report.ok === false) {
    process.exitCode = 1;
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  syncCursorHarness,
  mergeCursorHooksJson,
  PLUGIN_ID,
  GROK_CANONICAL_FOLDER,
  CODEX_REPO_URL,
  PERSONA_MANIFEST_FILE,
  SYNC_ITEMS,
  SKIP_NAMES,
  SAFE_WIN_PATHEXT,
  VALID_HARNESS_IDS,
  HARNESS_LABELS,
  VALID_PLUGIN_ID_RE,
  DANGEROUS_ENV_KEYS,
  parseHarnessTokens,
  normalizeSelectedHarnesses,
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
  assertSafePathToken,
  validateWindowsCmdShimTarget,
  formatWindowsCmdShim,
  resolveCmdShim,
  buildSafeSpawnSpec,
  scrubChildEnv,
  attemptSafeAutoPull,
  mergeGrokEnabledPluginsToml,
  mergeGrokInstalledRegistryJson,
  mergeCodexConfigToml,
  mergeClaudeSettingsJson,
  mergeClaudeKnownMarketplacesJson,
  mergeClaudeInstalledPluginsJson,
  CLAUDE_BRIDGE_START,
  CLAUDE_BRIDGE_END,
  LEGACY_GRAPH_NAV_START,
  LEGACY_GRAPH_NAV_END,
  CLAUDE_DEFAULT_IMPORT_LINE,
  isClaudeProfileDirectory,
  discoverClaudeConfigRoots,
  hasClaudeDefaultImport,
  syncSecondaryClaudeMdHygiene,
  syncSingleClaudeConfigRoot,
  copyTreeFiltered,
  findBinaryOnPath,
  syncAllHarnesses,
  formatSyncReport,
  parseCliArgs,
};
