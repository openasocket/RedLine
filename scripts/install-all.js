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
const GROK_CANONICAL_FOLDER = `${PLUGIN_ID}-local`;
const CODEX_REPO_URL = 'https://github.com/openasocket/RedLine.git';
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

function mergeGrokInstalledRegistryJson(
  rawText,
  destPath,
  pluginId = PLUGIN_ID,
  folderName = GROK_CANONICAL_FOLDER
) {
  let rawReg = {};
  try {
    const parsed = JSON.parse(String(rawText || '{}'));
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      rawReg = parsed;
    }
  } catch {
    rawReg = {};
  }

  // Strictly preserve only `{ version, repos }` — strip stray top-level persona keys.
  const reg = {
    version: typeof rawReg.version === 'number' ? rawReg.version : 1,
    repos:
      rawReg && rawReg.repos && typeof rawReg.repos === 'object' && !Array.isArray(rawReg.repos)
        ? { ...rawReg.repos }
        : {},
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
  const existing = reg.repos[folderName];
  reg.repos[folderName] = {
    kind: {
      type: 'Git',
      url: CODEX_REPO_URL.replace(/\.git$/, ''),
      commit: (existing && existing.kind && existing.kind.commit) || 'HEAD',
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
  if (fs.existsSync(installedDir)) {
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
    if (!fs.existsSync(regPath)) continue;
    try {
      const raw = fs.readFileSync(regPath, 'utf8');
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue;
      let changed = false;
      const pruneMap = (obj) => {
        if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return;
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
      const hadConfig = fs.existsSync(configPath);
      const existingToml = hadConfig ? fs.readFileSync(configPath, 'utf8') : '';
      const mergedToml = mergeCodexConfigToml(existingToml, CODEX_REPO_URL);
      if (!dryRun && (!hadConfig || mergedToml !== existingToml)) {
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
    const dest = path.join(grokRoot, 'installed-plugins', GROK_CANONICAL_FOLDER);
    const registryPath = path.join(grokRoot, 'installed-plugins', 'registry.json');
    const configPath = path.join(grokRoot, 'config.toml');
    const result = {
      id: 'grok',
      name: 'Grok CLI',
      detected,
      binary: bin,
      action: detected ? (dryRun ? 'would-sync' : 'synced') : 'skipped',
      targets: [dest, registryPath, configPath],
      copiedCount: 0,
      pruned: [],
    };
    if (detected) {
      const files = copyTreeFiltered(repoRoot, dest, { dryRun });
      result.copiedCount = files.length;
      const existingToml = fs.existsSync(configPath) ? fs.readFileSync(configPath, 'utf8') : '';
      const mergedToml = mergeGrokEnabledPluginsToml(existingToml, PLUGIN_ID);
      const existingReg = fs.existsSync(registryPath) ? fs.readFileSync(registryPath, 'utf8') : '{}';
      const mergedReg = mergeGrokInstalledRegistryJson(existingReg, dest, PLUGIN_ID, GROK_CANONICAL_FOLDER);
      if (!dryRun) {
        assertNotSymlinkIfExists(registryPath, 'Grok installed-plugins registry');
        atomicWriteFile(configPath, mergedToml, 0o600);
        atomicWriteFile(registryPath, mergedReg, 0o600);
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
  GROK_CANONICAL_FOLDER,
  CODEX_REPO_URL,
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
  mergeGrokInstalledRegistryJson,
  mergeCodexConfigToml,
  mergeClaudeSettingsJson,
  copyTreeFiltered,
  findBinaryOnPath,
  syncAllHarnesses,
  formatSyncReport,
  parseCliArgs,
};
