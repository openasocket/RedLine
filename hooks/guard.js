'use strict';
const _act = require('./activation');
// PreToolUse compliance, single-owner & anti-tampering guard for RedLine (Juris Jules).
// Enforces:
//   1. Immutable VIBES (.ai-audit/) & .crew.json read-only write-protection (defeating .. traversal)
//   2. Hardcoded secrets & live payment/cloud keys (+ generic credential literals at default full level)
//   3. Single-owner .redline.json isolation, censorship, Compartment Wall & anti-poisoning
//   4. All 12 sibling .<peer>.json stores isolation/censorship & .rainmaker-inbox.jsonl (<4096B LF-only)
//   5. Unified $CREW_CONFIG_DIR Memory Write Authority & Hard Compliance Compartment Wall
//   6. Formal legal-counsel / regulatory-certification overclaim prevention
//   7. Default-full unsafe shell/TLS bypass blocks + paranoid/strict viral copyleft blocks
//   8. Cross-harness tool coverage (Claude, Codex apply_patch, Grok run_terminal_command/search_replace/create_file)
//      and symlink-resolved path protection (fs.realpathSync + ln -s source arg inspection)
// Zero external dependencies (Node >=18 built-ins only), no network calls.

const fs = require('fs');
const path = require('path');
const {
  DEFAULT_MAX_BYTES,
  isPlainObject,
  readRegularFileSafe,
} = require('../lib/fs-safe');
const {
  readInput,
  readLevel,
  crewConfigDir,
  recordGuardBlock,
  emitDeny,
  stateDir,
  defaultLevel,
} = require('./lib');
const { CREW_STORE_FILES, getSiblingStoreFiles } = require('./ensemble');
const {
  REDLINE_FILE,
  RAINMAKER_INBOX_FILE,
  REQUIRED_FRAMING,
  REGULATED_TIERS,
  unescapeJsonText,
  extractBase64DecodedStrings,
  findSensitiveMatch,
  checkRedlineJson,
  checkCrewStoreJson,
} = require('./ledger');
const {
  findRegulatedMarkers,
  hasUntrustedMarkers,
} = require('./memory');
const { evaluateSpdxExpression } = require('./scanner');

const FILE_TOOLS = new Set([
  'write',
  'edit',
  'multiedit',
  'multi_edit',
  'notebookedit',
  'notebook_edit',
  'write_file',
  'edit_file',
  'create_file',
  'search_replace',
  'apply_patch',
  'patch_file',
]);

const SHELL_TOOLS = new Set([
  'bash',
  'shell',
  'run_command',
  'run_terminal_command',
  'terminal',
  'exec_command',
  'shell_command',
]);

const FILE_WRITE_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'apply_patch', 'create_file', 'search_replace']);

function normalizeToolName(toolName) {
  return String(toolName || '').trim().toLowerCase();
}

const SIBLING_STORE_FILES = new Set(
  Object.values(CREW_STORE_FILES).filter((name) => name !== REDLINE_FILE)
);

function resolveSiblingStoreFiles(env = process.env) {
  return getSiblingStoreFiles('redline', env);
}

const IMMUTABLE_AUDIT_ENTRIES = [
  'manifest.json',
  'annotations.jsonl',
  'audit.db',
  '.session_state.json',
  'blobs',
  'attestations',
  'incidents',
  'evidence',
  'wal',
];

// High-confidence secret & live API key detectors (active in full & paranoid modes).
const SECRET_PATTERNS = [
  { label: 'private key block', regex: /-----BEGIN (?:[A-Z0-9-]{1,24}(?: [A-Z0-9-]{1,24}){0,4} )?PRIVATE KEY-----/ },
  { label: 'AWS access key', regex: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/ },
  { label: 'GitHub token', regex: /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { label: 'Slack token', regex: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: 'Stripe live key', regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/ },
  { label: 'Google API key', regex: /\bAIza[0-9A-Za-z_-]{35,}\b/ },
  { label: 'Anthropic API key', regex: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/ },
  { label: 'OpenAI API key', regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/ },
  { label: 'npm access token', regex: /\bnpm_[A-Za-z0-9]{20,}\b/ },
];

// Generic credential literal detector (EL-04: active at default full level; skips obvious placeholders).
const GENERIC_SECRET =
  /\b(?:api[_-]?key|api[_-]?secret|client[_-]?secret|secret[_-]?key|secret|auth[_-]?token|access[_-]?token|private[_-]?key|password|passwd|db[_-]?password|jwt[_-]?secret|webhook[_-]?secret)\b\s*[:=]\s*['"`]([^'"`\s\r\n]{12,})['"`]/gi;
const GENERIC_CREDENTIAL_RE = GENERIC_SECRET;

const PLACEHOLDER_VALUE_RE =
  /^(?:<[^>]+>|\$\{[^}]+\}|\$[A-Z0-9_]+|process\.env\.|os\.environ|placeholder|example|changeme|replace[_-]?me|your[_-]|dummy|fake|sample|redacted|todo|none|null|undefined|x{4,}|\*{4,}|\.{3,}|0{6,}|12345678|test[_-]?(?:key|secret|token|pass))/i;

const PLACEHOLDER_SUBSTRING_RE =
  /(?:placeholder|changeme|replace[_-]?me|your[_-]|example|dummy|fake|redacted|xxxx)/i;

// Formal legal counsel & regulatory certification overclaims (must not be negated disclaimers).
const OVERCLAIM_PATTERNS = [
  { label: 'regulatory compliance certification claim', regex: /\bcertified\s+(?:gdpr|hipaa|ccpa|pci(?:-dss)?|soc\s*2|cmmc|coppa|ferpa|iso\s*27001)\s+compliant\b/gi },
  { label: 'legal certification claim', regex: /\blegally\s+certified\b/gi },
  { label: 'formal legal opinion claim', regex: /\bformal\s+legal\s+opinion\b/gi },
  { label: 'attorney-client privileged advice claim', regex: /\battorney[- ]client\s+(?:privileged\s+)?advice\b/gi },
  { label: 'regulatory certification claim', regex: /\bregulatory\s+certification\b/gi },
];

const OVERCLAIM_NEGATION_RE =
  /\b(?:not|never|no|non|without|neither|nor|cannot|can't|does\s+not|do\s+not|avoid|block(?:s|ed|ing)?|prohibit(?:s|ed|ing)?|forbid(?:s|den|ding)?|ban(?:s|ned|ning)?|masquerad(?:e|ing)\s+as|refrain\s+from)\b[^.!?\n]{0,60}$/i;

// Viral copyleft licenses blocked in paranoid mode / REDLINE_STRICT_LICENSES=1 without explicit reviewOverride.
const VIRAL_LICENSE_RE =
  /\b(?:AGPL-3\.0(?:-only|-or-later)?|GPL-3\.0(?:-only|-or-later)?|GPL-2\.0(?:-only|-or-later)?|SSPL-1\.0|BUSL-1\.1)\b/i;

// Strictly O(N) shell-command safety detectors (zero polynomial backtracking on repeated keywords).
function splitShellLinesAndChains(raw) {
  return String(raw || '').split(/[\r\n;&]+/);
}

function hasPipedRemoteShell(raw) {
  for (const chain of splitShellLinesAndChains(raw)) {
    if (!chain.includes('|')) continue;
    const pipes = chain.split('|');
    for (let i = 0; i < pipes.length - 1; i += 1) {
      if (/\b(?:curl|wget)\b/i.test(pipes[i]) && /^\s*(?:sudo\s+)?(?:ba|z|da|a|k)?sh\b/i.test(pipes[i + 1])) {
        return true;
      }
    }
  }
  return false;
}

function hasDisabledTlsCommand(raw) {
  const s = String(raw || '');
  if (
    /\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?/i.test(s) ||
    /\bGIT_SSL_NO_VERIFY\s*=\s*(?:1|true)\b/i.test(s) ||
    /\brejectUnauthorized\s*:\s*false\b/i.test(s)
  ) {
    return true;
  }
  for (const line of s.split(/[\r\n]+/)) {
    if (/\bgit\s+config\b/i.test(line) && /\bhttp\.sslVerify\s+false\b/i.test(line)) {
      const gitIdx = line.search(/\bgit\s+config\b/i);
      const sslIdx = line.search(/\bhttp\.sslVerify\s+false\b/i);
      if (gitIdx >= 0 && sslIdx > gitIdx) return true;
    }
    for (const seg of line.split(/[;&|]+/)) {
      const curlIdx = seg.search(/\bcurl\b/i);
      if (curlIdx >= 0 && /\s(?:-k|--insecure)\b/i.test(seg.slice(curlIdx + 4))) {
        return true;
      }
    }
  }
  return false;
}

function hasWorldWritableChmod(raw) {
  for (const seg of String(raw || '').split(/[\r\n;&|]+/)) {
    const chmodIdx = seg.search(/\bchmod\b/i);
    if (chmodIdx >= 0 && /\b(?:0?777|a\+rwx|o\+w)\b/i.test(seg.slice(chmodIdx + 5))) {
      return true;
    }
  }
  return false;
}

function hasGitNoVerify(raw) {
  const s = String(raw || '');
  if (/\bgit\s+commit\s+-[a-zA-Z]*n[a-zA-Z]*\b/i.test(s)) return true;
  for (const seg of s.split(/[\r\n;&|]+/)) {
    const gitMatch = /\bgit\s+(?:commit|push|merge)\b/i.exec(seg);
    if (gitMatch && /\s--no-verify\b/i.test(seg.slice(gitMatch.index + gitMatch[0].length))) {
      return true;
    }
  }
  return false;
}

// Unsafe shell & TLS bypasses (EL-04: active at default full level as well as paranoid).
const UNSAFE_SHELL = [
  {
    label: 'piped remote script execution (curl|sh / wget|sh)',
    regex: { test: hasPipedRemoteShell },
  },
  {
    label: 'disabled TLS certificate verification',
    regex: { test: hasDisabledTlsCommand },
  },
  {
    label: 'world-writable permissions (chmod 777 / a+rwx / o+w)',
    regex: { test: hasWorldWritableChmod },
  },
  {
    label: 'git hook bypass (git commit/push --no-verify)',
    regex: { test: hasGitNoVerify },
  },
];

const UNSAFE_CODE = [
  {
    label: 'disabled TLS certificate verification (rejectUnauthorized: false / verify=False / InsecureSkipVerify)',
    regex: /\bverify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b|\bInsecureSkipVerify\s*:\s*true\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?|\bCURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b/i,
  },
];

const PARANOID_UNSAFE_PATTERNS = [...UNSAFE_SHELL, ...UNSAFE_CODE];

const UNTRUSTED_TRUST_TIER_RE =
  /(?:["']trustTier["']\s*:\s*["']untrusted["']|\btrustTier\s*:\s*["']?untrusted["']?)/i;

const REGULATED_METADATA_RE =
  /(?:["'](?:scope|classification)["']\s*:\s*["'](?:cmmc|finsec|hipaa)["']|^[ \t]*(?:scope|classification)\s*:\s*["']?(?:cmmc|finsec|hipaa)["']?|["']allowGlobalExport["']\s*:\s*false)/im;

function stripInvisiblePathChars(str) {
  return String(str || '').replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, '');
}

function decodeUrlPercent(str) {
  try {
    return decodeURIComponent(String(str || ''));
  } catch {
    return String(str || '').replace(/%([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  }
}

function normalizePosixPath(rawPath, cwdPosix = '') {
  if (!rawPath) return '';
  let stripped = stripInvisiblePathChars(String(rawPath))
    .trim()
    .replace(/^['"`]+/, '')
    .replace(/(?<!['"`])['"`]+$/, '');
  if (!stripped) return '';
  if (stripped.includes('\\u') || stripped.includes('\\x') || stripped.includes('\\/')) {
    stripped = unescapeJsonText(stripped);
  }
  if (stripped.includes('%')) {
    stripped = decodeUrlPercent(stripped);
  }
  stripped = stripped.replace(/\\/g, '/');
  if (cwdPosix && !stripped.startsWith('/') && !/^[A-Za-z]:\//.test(stripped)) {
    return path.posix.normalize(path.posix.join(cwdPosix, stripped));
  }
  return path.posix.normalize(stripped);
}

// EL-01: Resolves symlinks on existing targets or nearest existing ancestor directories
// (`fs.realpathSync`) so writes through symlinks into `.ai-audit/**` or `.crew.json` cannot bypass guards.
function resolveRealPathBestEffort(rawPath, cwd = process.cwd()) {
  const norm = normalizePosixPath(rawPath);
  if (!norm) return '';
  const abs = path.isAbsolute(norm) ? norm : path.resolve(cwd || process.cwd(), norm);
  try {
    return normalizePosixPath(fs.realpathSync(abs));
  } catch {
    const suffix = [];
    let cur = abs;
    for (let depth = 0; depth < 32; depth += 1) {
      const parent = path.dirname(cur);
      if (parent === cur) break;
      suffix.unshift(path.basename(cur));
      cur = parent;
      try {
        const realParent = fs.realpathSync(cur);
        return normalizePosixPath(path.join(realParent, ...suffix));
      } catch {
        continue;
      }
    }
    return normalizePosixPath(abs);
  }
}

function resolveFileTarget(rawPath, cwd) {
  if (!rawPath) return { raw: '', normPosix: '', absPosix: '', realPosix: '', basename: '', realBasename: '' };
  const cleaned = String(rawPath).trim().replace(/^['"`]+/, '').replace(/(?<!['"`])['"`]+$/, '');
  const normPosix = normalizePosixPath(cleaned);
  const absRaw = cwd && !path.isAbsolute(cleaned) ? path.resolve(cwd, cleaned) : path.resolve(cleaned);
  const absPosix = normalizePosixPath(absRaw);
  const realPosix = resolveRealPathBestEffort(cleaned, cwd);
  const basename = path.posix.basename(normPosix);
  const realBasename = realPosix ? path.posix.basename(realPosix) : basename;
  return { raw: cleaned, normPosix, absPosix, realPosix, basename, realBasename };
}

function classifyProtectedImmutableTarget(normPosix) {
  if (!normPosix) return null;
  const segments = normPosix.split('/').filter(Boolean);
  if (segments.length === 0) return null;

  const last = segments[segments.length - 1];
  if (last === '.crew.json' || segments.includes('.crew.json')) {
    return {
      kind: 'immutable-crew-json',
      target: '.crew.json',
      reason: 'Blocked mutation of read-only Crew orchestration config (.crew.json). RedLine has strictly read-only access to .crew.json.',
    };
  }

  const auditIdx = segments.indexOf('.ai-audit');
  if (auditIdx >= 0) {
    const sub = segments.slice(auditIdx + 1).join('/');
    const subTop = segments[auditIdx + 1] || '';
    const isNamedArtifact =
      !sub ||
      IMMUTABLE_AUDIT_ENTRIES.some((entry) => subTop === entry || subTop.startsWith('audit.db'));
    return {
      kind: 'immutable-vibes-audit',
      target: sub ? `.ai-audit/${sub}` : '.ai-audit/',
      reason: `Blocked mutation of immutable VIBES provenance store (${sub ? `.ai-audit/${sub}` : '.ai-audit/'}${isNamedArtifact ? ' — protected artifact' : ''}). RedLine reads .ai-audit/ strictly read-only.`,
    };
  }

  return null;
}

function classifyCrewMemoryTarget(rawPath, cwd, env = process.env) {
  if (!rawPath) return null;
  const target = resolveFileTarget(rawPath, cwd);
  const crewRootPosix = normalizePosixPath(path.resolve(crewConfigDir(env))).replace(/(?<!\/)\/+$/, '');
  const crewRealPosix = resolveRealPathBestEffort(crewRootPosix, cwd).replace(/(?<!\/)\/+$/, '');
  const candidates = [...new Set([target.realPosix, target.absPosix, target.normPosix].filter(Boolean))];
  const roots = [...new Set([crewRootPosix, crewRealPosix].filter(Boolean))];

  let relInsideCrew = null;
  for (const cand of candidates) {
    for (const root of roots) {
      if (cand === root || cand.startsWith(`${root}/`)) {
        relInsideCrew = cand.slice(root.length).replace(/^\/+/, '');
        break;
      }
    }
    if (relInsideCrew !== null) break;
    const markerIdx = cand.indexOf('/.config/crew/');
    if (markerIdx >= 0) {
      relInsideCrew = cand.slice(markerIdx + '/.config/crew/'.length).replace(/^\/+/, '');
      break;
    }
    if (cand.startsWith('.config/crew/')) {
      relInsideCrew = cand.slice('.config/crew/'.length).replace(/^\/+/, '');
      break;
    }
  }

  if (relInsideCrew === null) return null;

  const isCommercialMemory = relInsideCrew.startsWith('memory/');
  const isEnclaveMemory = relInsideCrew.startsWith('enclaves/');
  const isProtectedRedlineBucket =
    /(?:^|\/)memory\/agents\/redline\/(?:preferences\.jsonl|learned-skills(?:\/|$))/i.test(relInsideCrew);

  return {
    relInsideCrew,
    isCommercialMemory,
    isEnclaveMemory,
    isProtectedRedlineBucket,
  };
}

function extractApplyPatchTargets(patchText) {
  const paths = [];
  const text = String(patchText || '');
  const re = /^\*\*\*\s+(?:Update File|Add File|Delete File|Move to):\s*(.+)$/gm;
  let m;
  while ((m = re.exec(text)) !== null) {
    const p = m[1].trim();
    if (p) paths.push(p);
  }
  return paths;
}

function extractToolFilePath(toolInput = {}) {
  return String(
    toolInput.file_path ||
      toolInput.path ||
      toolInput.Path ||
      toolInput.filePath ||
      toolInput.notebook_path ||
      toolInput.notebookPath ||
      toolInput.target_file ||
      ''
  ).trim();
}

function extractToolFilePaths(toolName, toolInput = {}) {
  const t = normalizeToolName(toolName);
  const i = toolInput || {};
  if (t === 'apply_patch' || t === 'patch_file') {
    const rawPatch = String(i.patch ?? i.input ?? i.content ?? i.diff ?? '');
    const targets = extractApplyPatchTargets(rawPatch);
    const direct = extractToolFilePath(i);
    if (direct) targets.push(direct);
    return [...new Set(targets)];
  }
  const single = extractToolFilePath(i);
  return single ? [single] : [];
}

function extractWrittenSnippets(toolName, toolInput = {}) {
  const t = normalizeToolName(toolName);
  const i = toolInput || {};
  const snippets = [];
  if (t === 'write' || t === 'write_file' || t === 'create_file') {
    const content = i.content ?? i.Content;
    if (typeof content === 'string') snippets.push(content);
  } else if (t === 'edit' || t === 'edit_file' || t === 'search_replace') {
    const next = i.new_string ?? i.newString ?? i.replacement ?? i.Replacement ?? i.new_str;
    if (typeof next === 'string') snippets.push(next);
  } else if ((t === 'multiedit' || t === 'multi_edit') && Array.isArray(i.edits)) {
    for (const ed of i.edits) {
      const next = ed && (ed.new_string ?? ed.newString ?? ed.replacement);
      if (typeof next === 'string') snippets.push(next);
    }
  } else if (t === 'notebookedit' || t === 'notebook_edit') {
    const src = i.new_source ?? i.newSource ?? i.content;
    if (typeof src === 'string') snippets.push(src);
  } else if (t === 'apply_patch' || t === 'patch_file') {
    const rawPatch = String(i.patch ?? i.input ?? i.content ?? i.diff ?? '');
    const added = rawPatch
      .split('\n')
      .filter((line) => line.startsWith('+') && !line.startsWith('+++'))
      .map((line) => line.slice(1))
      .join('\n');
    if (added) snippets.push(added);
  } else if (SHELL_TOOLS.has(t)) {
    const cmd = i.command ?? i.cmd ?? i.CommandLine;
    if (typeof cmd === 'string') snippets.push(cmd);
  }
  return snippets;
}

function computeResultingContent(toolName, toolInput, filePath, cwd) {
  const t = normalizeToolName(toolName);
  const i = toolInput || {};
  if (t === 'write' || t === 'write_file' || t === 'create_file') {
    const content = i.content ?? i.Content;
    if (typeof content === 'string') return { text: content, isFull: true };
  }
  if (t === 'notebookedit' || t === 'notebook_edit') {
    const src = i.new_source ?? i.newSource ?? i.content;
    if (typeof src === 'string') return { text: src, isFull: false };
  }
  if (t === 'apply_patch' || t === 'patch_file') {
    const snippets = extractWrittenSnippets(t, i);
    return { text: snippets.join('\n'), isFull: false };
  }

  const resolved = filePath
    ? cwd && !path.isAbsolute(filePath)
      ? path.resolve(cwd, filePath)
      : path.resolve(filePath)
    : '';
  let existing = null;
  if (resolved) {
    try {
      existing = readRegularFileSafe(resolved, {
        maxBytes: DEFAULT_MAX_BYTES,
        allowMissing: true,
        label: resolved,
      });
    } catch { /* ignore unreadable, symlinked, or oversized file */ }
  }

  if (t === 'edit' || t === 'edit_file' || t === 'search_replace') {
    const newStr = i.new_string ?? i.newString ?? i.replacement ?? i.Replacement ?? i.new_str;
    const oldStr = i.old_string ?? i.oldString ?? i.target ?? i.Target ?? i.old_str;
    if (typeof newStr === 'string') {
      if (existing !== null && typeof oldStr === 'string' && existing.includes(oldStr)) {
        const updated = i.replace_all
          ? existing.split(oldStr).join(newStr)
          : existing.replace(oldStr, newStr);
        return { text: updated, isFull: true };
      }
      return { text: newStr, isFull: false };
    }
  }

  if ((t === 'multiedit' || t === 'multi_edit') && Array.isArray(i.edits)) {
    if (existing !== null) {
      let current = existing;
      let appliedAll = true;
      for (const ed of i.edits) {
        const newStr = ed && (ed.new_string ?? ed.newString ?? ed.replacement);
        const oldStr = ed && (ed.old_string ?? ed.oldString ?? ed.target);
        if (typeof newStr !== 'string') continue;
        if (typeof oldStr === 'string' && current.includes(oldStr)) {
          current = ed.replace_all
            ? current.split(oldStr).join(newStr)
            : current.replace(oldStr, newStr);
        } else {
          appliedAll = false;
        }
      }
      if (appliedAll) return { text: current, isFull: true };
    }
    const joined = i.edits
      .map((ed) => (ed && typeof (ed.new_string ?? ed.newString ?? ed.replacement) === 'string' ? (ed.new_string ?? ed.newString ?? ed.replacement) : ''))
      .filter(Boolean)
      .join('\n');
    return { text: joined, isFull: false };
  }

  return { text: '', isFull: false };
}

function detectSecret(text, paranoid = false) {
  const s = String(text || '');
  if (!s) return null;
  for (const pat of SECRET_PATTERNS) {
    if (pat.regex.test(s)) {
      return { kind: 'hardcoded-secret', label: pat.label };
    }
  }
  const unescaped = unescapeJsonText(s);
  if (unescaped !== s) {
    for (const pat of SECRET_PATTERNS) {
      if (pat.regex.test(unescaped)) {
        return { kind: 'hardcoded-secret', label: `${pat.label} (escaped)` };
      }
    }
  }
  for (const source of unescaped !== s ? [s, unescaped] : [s]) {
    for (const decoded of extractBase64DecodedStrings(source)) {
      for (const pat of SECRET_PATTERNS) {
        if (pat.regex.test(decoded)) {
          return { kind: 'hardcoded-secret', label: `Base64-encoded ${pat.label}` };
        }
      }
    }
  }
  // EL-04: GENERIC_SECRET active at default full level (not gated behind paranoid).
  GENERIC_SECRET.lastIndex = 0;
  let m;
  while ((m = GENERIC_SECRET.exec(s)) !== null) {
    const val = String(m[1] || '').trim();
    if (!val || PLACEHOLDER_VALUE_RE.test(val) || PLACEHOLDER_SUBSTRING_RE.test(val)) {
      continue;
    }
    GENERIC_SECRET.lastIndex = 0;
    return {
      kind: 'hardcoded-secret',
      label: paranoid ? 'generic credential literal (paranoid mode)' : 'generic credential literal',
    };
  }
  GENERIC_SECRET.lastIndex = 0;
  return null;
}

function findLegalOverclaim(text) {
  const s = String(text || '');
  if (!s) return null;
  for (const pat of OVERCLAIM_PATTERNS) {
    pat.regex.lastIndex = 0;
    let m;
    while ((m = pat.regex.exec(s)) !== null) {
      const prefix = s.slice(Math.max(0, m.index - 70), m.index);
      if (OVERCLAIM_NEGATION_RE.test(prefix)) continue;
      pat.regex.lastIndex = 0;
      return { label: pat.label, match: m[0] };
    }
    pat.regex.lastIndex = 0;
  }
  return null;
}

// Tokenize a shell command string preserving quoted strings as single tokens.
function tokenizeShellSegment(segment) {
  const tokens = [];
  const re = /"((?:\\.|[^"\\])*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(segment)) !== null) {
    if (m[1] !== undefined) tokens.push(m[1]);
    else if (m[2] !== undefined) tokens.push(m[2]);
    else if (m[3] !== undefined) tokens.push(m[3]);
  }
  return tokens;
}

function splitShellSegments(command) {
  const segments = [];
  let cur = '';
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  const s = String(command || '');

  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (escaped) {
      cur += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && !inSingle) {
      cur += ch;
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      cur += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      cur += ch;
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === ';' || ch === '\n') {
        if (cur.trim()) segments.push(cur.trim());
        cur = '';
        continue;
      }
      if ((ch === '&' && s[i + 1] === '&') || (ch === '|' && s[i + 1] === '|')) {
        if (cur.trim()) segments.push(cur.trim());
        cur = '';
        i += 1;
        continue;
      }
      if (ch === '|' && s[i - 1] !== '>') {
        if (cur.trim()) segments.push(cur.trim());
        cur = '';
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim()) segments.push(cur.trim());
  return segments;
}

function extractRedirectTargets(segment) {
  const targets = [];
  const re = /(?:^|[\s;|&])(?:\d|&)?>>?\|?\s*(?:"([^"]+)"|'([^']+)'|([^\s;&|]+))/g;
  let m;
  while ((m = re.exec(segment)) !== null) {
    const target = m[1] || m[2] || m[3] || '';
    if (target && target !== '/dev/null' && !target.startsWith('&')) {
      targets.push(target);
    }
  }
  return targets;
}

const INLINE_SCRIPT_WRITE_CALL_RE =
  /\b(?:writeFile(?:Sync)?|appendFile(?:Sync)?|unlink(?:Sync)?|rm(?:Sync)?|rmdir(?:Sync)?|rename(?:Sync)?|truncate(?:Sync)?|copyFile(?:Sync)?|symlink(?:Sync)?|createWriteStream|shutil\.rmtree|os\.remove|os\.unlink|os\.rename|os\.symlink)\b/i;

function hasPathWriteCallLinear(segment) {
  const s = String(segment || '');
  let pos = 0;
  while (pos < s.length) {
    const idx = s.indexOf('Path(', pos);
    if (idx === -1) return false;
    if (idx > 0 && /[A-Za-z0-9_$]/.test(s[idx - 1])) {
      pos = idx + 5;
      continue;
    }
    const closeIdx = s.indexOf(')', idx + 5);
    if (closeIdx === -1) return false;
    if (closeIdx - idx > 1 && /^\.(?:write_text|write_bytes|unlink)\b/i.test(s.slice(closeIdx + 1, closeIdx + 24))) {
      return true;
    }
    pos = idx + 5;
  }
  return false;
}

function hasOpenWriteCallLinear(segment) {
  const s = String(segment || '');
  const lower = s.toLowerCase();
  let pos = 0;
  while (pos < lower.length) {
    const idx = lower.indexOf('open', pos);
    if (idx === -1) return false;
    if (idx > 0 && /[a-z0-9_$]/.test(lower[idx - 1])) {
      pos = idx + 4;
      continue;
    }
    let j = idx + 4;
    while (j < lower.length && (lower[j] === ' ' || lower[j] === '\t')) j += 1;
    if (lower[j] !== '(') {
      pos = idx + 4;
      continue;
    }
    const closeIdx = lower.indexOf(')', j + 1);
    const windowEnd = closeIdx === -1 ? Math.min(lower.length, j + 256) : Math.min(closeIdx, j + 256);
    if (/['"][wax+]+['"]/.test(lower.slice(j + 1, windowEnd))) {
      return true;
    }
    pos = closeIdx === -1 ? j + 1 : closeIdx + 1;
  }
  return false;
}

function extractInlineScriptWriteTargets(segment, tokens = []) {
  const targets = [];
  const hasScriptWrite =
    INLINE_SCRIPT_WRITE_CALL_RE.test(segment) ||
    hasPathWriteCallLinear(segment) ||
    hasOpenWriteCallLinear(segment);
  if (!hasScriptWrite) return targets;

  const sources = [segment, ...tokens];
  const quoteRegexes = [/'([^'\r\n]{2,240})'/g, /"([^"\r\n]{2,240})"/g];
  for (const src of sources) {
    for (const re of quoteRegexes) {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(src)) !== null) {
        const candidate = m[1];
        if (
          candidate.includes('.ai-audit') ||
          candidate.includes('.crew.json') ||
          candidate.endsWith('.json') ||
          candidate.endsWith('.jsonl') ||
          candidate.includes('/memory/') ||
          candidate.includes('learned-skills')
        ) {
          targets.push(candidate);
        }
      }
      re.lastIndex = 0;
    }
  }
  return targets;
}

function extractBashMutationTargets(command, baseCwd = '') {
  const segments = splitShellSegments(command);
  const mutatedPaths = [];
  let simCwd = '';

  const pushTarget = (rawTarget) => {
    if (!rawTarget || rawTarget === '-' || rawTarget === '/dev/null') return;
    const norm = normalizePosixPath(rawTarget, simCwd);
    if (norm) mutatedPaths.push(norm);
    const effectiveCwd = baseCwd ? path.resolve(baseCwd, simCwd || '.') : process.cwd();
    // Also capture path resolved against baseCwd if available
    if (baseCwd && !rawTarget.startsWith('/')) {
      const fullNorm = normalizePosixPath(path.resolve(baseCwd, simCwd || '.', rawTarget));
      if (fullNorm && fullNorm !== norm) mutatedPaths.push(fullNorm);
    }
    // EL-01: Resolve symlinks via fs.realpathSync (ancestor-walk fallback) to block symlink writes
    const realNorm = resolveRealPathBestEffort(rawTarget, effectiveCwd);
    if (realNorm && realNorm !== norm) mutatedPaths.push(realNorm);
  };

  for (const seg of segments) {
    // Track cd across chained segments (e.g., `cd sub && rm ../.crew.json`)
    const tokens = tokenizeShellSegment(seg);
    if (tokens.length === 0) continue;

    // Strip leading env assignments (`FOO=bar cmd ...`) and `sudo` / `env`
    let idx = 0;
    while (idx < tokens.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx]) || tokens[idx] === 'sudo' || tokens[idx] === 'env' || tokens[idx] === 'command')) {
      idx += 1;
    }
    const cmd = path.posix.basename(String(tokens[idx] || '').replace(/\\/g, '/'));
    const args = tokens.slice(idx + 1);

    if (cmd === 'cd' && args[0]) {
      simCwd = normalizePosixPath(args[0], simCwd);
      continue;
    }

    // 1. Shell redirection targets (`>`, `>>`, `>|`, `&>`, `1>`)
    for (const redir of extractRedirectTargets(seg)) {
      pushTarget(redir);
    }

    // 2. Inline script writes (`node -e`, `python3 -c`, etc.)
    for (const scriptTarget of extractInlineScriptWriteTargets(seg, tokens)) {
      pushTarget(scriptTarget);
    }

    // 3. Direct mutating CLI verbs
    const nonFlagArgs = [];
    for (let a = 0; a < args.length; a++) {
      const tok = args[a];
      if (/^(?:\d|&)?>>?\|?/.test(tok)) {
        a += 1;
        continue;
      }
      if (tok === '--') {
        nonFlagArgs.push(...args.slice(a + 1));
        break;
      }
      if (!tok.startsWith('-')) nonFlagArgs.push(tok);
    }

    if (
      cmd === 'rm' ||
      cmd === 'rmdir' ||
      cmd === 'unlink' ||
      cmd === 'mv' ||
      cmd === 'truncate' ||
      cmd === 'shred' ||
      cmd === 'touch' ||
      cmd === 'chmod' ||
      cmd === 'chown' ||
      cmd === 'chattr' ||
      cmd === 'tee' ||
      cmd === 'sponge'
    ) {
      for (const arg of nonFlagArgs) pushTarget(arg);
    } else if (cmd === 'cp' || cmd === 'install' || cmd === 'ln') {
      // Check destination operand (last non-flag arg), explicit `-t <dir>`, AND EL-01 `ln`/`ln -s` source args
      const pos = [];
      let targetDir = null;
      for (let i = 0; i < args.length; i += 1) {
        const tok = args[i];
        if (/^(?:\d|&)?>>?\|?/.test(tok)) {
          i += 1;
          continue;
        }
        if (tok === '-t' || tok === '--target-directory') {
          targetDir = args[i + 1] || null;
          i += 1;
          continue;
        }
        if (tok.startsWith('--target-directory=')) {
          targetDir = tok.slice('--target-directory='.length);
          continue;
        }
        if (tok === '--') {
          pos.push(...args.slice(i + 1));
          break;
        }
        if (!tok.startsWith('-')) pos.push(tok);
      }
      if (targetDir) {
        pushTarget(targetDir);
        for (const src of pos) {
          if (cmd === 'ln') pushTarget(src);
          pushTarget(path.posix.join(normalizePosixPath(targetDir, simCwd), path.posix.basename(normalizePosixPath(src))));
        }
      } else if (pos.length >= 2) {
        const dest = pos[pos.length - 1];
        pushTarget(dest);
        for (let i = 0; i < pos.length - 1; i += 1) {
          if (cmd === 'ln') pushTarget(pos[i]);
          pushTarget(path.posix.join(normalizePosixPath(dest, simCwd), path.posix.basename(normalizePosixPath(pos[i]))));
        }
      } else if (pos.length === 1) {
        pushTarget(pos[0]);
      }
    } else if (cmd === 'dd') {
      for (const arg of args) {
        if (arg.startsWith('of=')) pushTarget(arg.slice(3));
      }
    } else if (cmd === 'sed' || cmd === 'perl' || cmd === 'ruby') {
      const hasInPlace = args.some(
        (a) => a === '-i' || a.startsWith('-i') || a === '--in-place' || a.startsWith('--in-place=')
      );
      if (hasInPlace) {
        for (const arg of nonFlagArgs) pushTarget(arg);
      }
    } else if (cmd === 'git') {
      const sub = args[0] || '';
      if (sub === 'rm' || sub === 'mv' || sub === 'clean' || sub === 'checkout' || sub === 'restore') {
        for (const arg of nonFlagArgs.slice(1)) pushTarget(arg);
      }
    } else if (cmd === 'sqlite3') {
      const hasSqlWrite = /\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|REPLACE|VACUUM|CREATE|TRUNCATE)\b/i.test(seg);
      if (hasSqlWrite) {
        for (const arg of nonFlagArgs) pushTarget(arg);
      }
    }
  }

  return mutatedPaths;
}

function checkViralLicenseAddition(basename, resulting, snippets) {
  const fullText = resulting.text || '';
  const combinedSnippets = snippets.join('\n');

  if (basename === 'package.json') {
    if (resulting.isFull) {
      try {
        const parsed = JSON.parse(fullText);
        if (isPlainObject(parsed)) {
          if (parsed.reviewOverride) return null;
          const lic = typeof parsed.license === 'string' ? parsed.license : '';
          if (lic && VIRAL_LICENSE_RE.test(lic)) {
            const evalRes = evaluateSpdxExpression(lic);
            if (evalRes.status === 'blocked') {
              return `Blocked unapproved viral copyleft license ("${lic}") in package.json under strict/paranoid mode without explicit reviewOverride. Swap to a permissive SPDX equivalent (MIT/Apache-2.0/BSD/ISC).`;
            }
          }
          return null;
        }
      } catch { /* fall through to text check */ }
    }
    let hasViralLicenseSnippet = false;
    const licFieldRe = /"license"\s*:\s*"([^"\r\n]{1,256})"/gi;
    let licMatch;
    while ((licMatch = licFieldRe.exec(combinedSnippets)) !== null) {
      if (VIRAL_LICENSE_RE.test(licMatch[1])) {
        hasViralLicenseSnippet = true;
        break;
      }
    }
    if (
      hasViralLicenseSnippet &&
      !/reviewOverride/i.test(fullText + '\n' + combinedSnippets)
    ) {
      return 'Blocked unapproved viral copyleft license addition in package.json under strict/paranoid mode without explicit reviewOverride.';
    }
  }

  if (basename === REDLINE_FILE) {
    if (resulting.isFull) {
      try {
        const parsed = JSON.parse(fullText);
        if (isPlainObject(parsed)) {
          if (parsed.reviewOverride || (parsed.licensePolicy && parsed.licensePolicy.reviewOverride)) {
            return null;
          }
          const allowed = Array.isArray(parsed.licensePolicy && parsed.licensePolicy.allowedSpdx)
            ? parsed.licensePolicy.allowedSpdx
            : [];
          const viral = allowed.find((id) => VIRAL_LICENSE_RE.test(String(id || '')));
          if (viral) {
            return `Blocked adding viral copyleft license "${viral}" to .redline.json allowedSpdx under strict/paranoid mode without an explicit reviewOverride.`;
          }
          return null;
        }
      } catch { /* fall through to text check */ }
    }
    if (
      /allowedSpdx[\s\S]{0,400}(?:AGPL-3\.0|GPL-3\.0|GPL-2\.0|SSPL-1\.0|BUSL-1\.1)/i.test(combinedSnippets) &&
      !/reviewOverride/i.test(fullText + '\n' + combinedSnippets)
    ) {
      return 'Blocked adding viral copyleft license into .redline.json allowedSpdx under strict/paranoid mode without explicit reviewOverride.';
    }
  }

  return null;
}

function evaluateGuard(input = {}, env = process.env) {
  if (String(env.REDLINE_GUARD || '').trim() === '0') {
    return { decision: 'allow', kind: null, reason: null };
  }

  const sessionId = input.session_id || input.sessionId || '';
  const cwd = input.cwd || process.cwd();
  const level = readLevel(sessionId, env);
  if (!level || level === 'off' || level === 'lite') {
    return { decision: 'allow', kind: null, reason: null };
  }

  const isParanoid = level === 'paranoid';
  const strictLicenses = isParanoid || String(env.REDLINE_STRICT_LICENSES || '').trim() === '1';

  const toolName = String(input.tool_name || input.toolName || input.tool || '').trim();
  const normalizedTool = normalizeToolName(toolName);
  const toolInput = isPlainObject(input.tool_input)
    ? input.tool_input
    : (isPlainObject(input.toolInput)
        ? input.toolInput
        : (isPlainObject(input.input)
            ? input.input
            : (isPlainObject(input.arguments) ? input.arguments : {})));

  const role = String(env.REDLINE_ROLE || '').trim().toLowerCase();
  const activePersona = String(env.CREW_ACTIVE_PERSONA || '').trim().toLowerCase();
  const siblingStoreFiles = resolveSiblingStoreFiles(env);

  // --- SHELL TOOL EVALUATION (Bash / Grok run_terminal_command / Codex shell / etc.) ---
  if (SHELL_TOOLS.has(normalizedTool)) {
    const command = String(toolInput.command ?? toolInput.cmd ?? toolInput.CommandLine ?? '');
    if (!command.trim()) return { decision: 'allow', kind: null, reason: null };

    const mutatedTargets = extractBashMutationTargets(command, cwd);

    // 1. Immutable VIBES .ai-audit/ & .crew.json protection (symlink-resolved + ln -s source inspection)
    for (const target of mutatedTargets) {
      const imm = classifyProtectedImmutableTarget(target);
      if (imm) {
        return { decision: 'deny', kind: imm.kind, reason: imm.reason };
      }
    }

    // 3 & 4. Single-owner .redline.json & sibling .<peer>.json protection via Shell
    for (const target of mutatedTargets) {
      const base = path.posix.basename(target);
      if (base === REDLINE_FILE) {
        if (role === 'worker' || (activePersona && activePersona !== 'redline')) {
          return {
            decision: 'deny',
            kind: 'single-owner-redline',
            reason: `Single-owner store protection: non-owner (${role === 'worker' ? 'REDLINE_ROLE=worker' : `CREW_ACTIVE_PERSONA=${activePersona}`}) cannot mutate .redline.json. Append compliance proposals to .rainmaker-inbox.jsonl instead.`,
          };
        }
      }
      if (siblingStoreFiles.has(base)) {
        return {
          decision: 'deny',
          kind: 'single-owner-sibling',
          reason: `Single-owner isolation: RedLine cannot directly mutate sibling Crew store ${base}. Route proposals and compliance blockers via .rainmaker-inbox.jsonl instead.`,
        };
      }
      const memTarget = classifyCrewMemoryTarget(target, cwd, env);
      if (memTarget) {
        if (memTarget.isProtectedRedlineBucket && (hasUntrustedMarkers(command) || UNTRUSTED_TRUST_TIER_RE.test(command))) {
          return {
            decision: 'deny',
            kind: 'memory-poisoning',
            reason: `Memory Write Authority blocked untrusted Bash mutation targeting ${memTarget.relInsideCrew} (untrusted envelope tags or trustTier detected).`,
          };
        }
        if (memTarget.isCommercialMemory && (findRegulatedMarkers(command).length > 0 || REGULATED_METADATA_RE.test(command))) {
          return {
            decision: 'deny',
            kind: 'compartment-wall',
            reason: `Hard Compliance Compartment Wall blocked regulated data (CUI/ITAR/PHI/PAN/SSN) from entering commercial memory path ${memTarget.relInsideCrew}. Route regulated memories into enclaves/<enclave-id>/.`,
          };
        }
      }
    }

    // 2. Hardcoded secrets & GENERIC_SECRET in shell command (active at default full level)
    const secretHit = detectSecret(command, isParanoid);
    if (secretHit) {
      return {
        decision: 'deny',
        kind: secretHit.kind,
        reason: `Blocked hardcoded ${secretHit.label} in ${toolName || 'Bash'} command. Use environment variables or a secret manager instead of literal credentials.`,
      };
    }

    // 7. EL-04: UNSAFE_SHELL active at default full level (and paranoid)
    for (const pat of UNSAFE_SHELL) {
      if (pat.regex.test(command)) {
        return {
          decision: 'deny',
          kind: isParanoid ? 'paranoid-unsafe-shell' : 'unsafe-shell',
          reason: `${isParanoid ? 'Paranoid mode' : 'RedLine guard'} blocked unsafe command pattern: ${pat.label}.`,
        };
      }
    }

    return { decision: 'allow', kind: null, reason: null };
  }

  // --- FILE WRITE / EDIT / PATCH TOOLS (Claude, Codex apply_patch, Grok create_file/search_replace) ---
  if (!FILE_TOOLS.has(normalizedTool)) {
    return { decision: 'allow', kind: null, reason: null };
  }

  const rawFilePaths = extractToolFilePaths(normalizedTool, toolInput);
  const targets = rawFilePaths.length > 0
    ? rawFilePaths.map((p) => resolveFileTarget(p, cwd))
    : [resolveFileTarget('', cwd)];
  const primaryRawPath = rawFilePaths[0] || '';
  const target = targets[0];
  const snippets = extractWrittenSnippets(normalizedTool, toolInput);
  const combinedSnippets = snippets.join('\n');
  const resulting = computeResultingContent(normalizedTool, toolInput, primaryRawPath, cwd);

  // 1. Immutable VIBES .ai-audit/ AND .crew.json write-protection (defeating .. traversal AND symlinks via realpathSync)
  for (const tObj of targets) {
    const immNorm =
      classifyProtectedImmutableTarget(tObj.normPosix) ||
      classifyProtectedImmutableTarget(tObj.absPosix) ||
      classifyProtectedImmutableTarget(tObj.realPosix);
    if (immNorm) {
      return { decision: 'deny', kind: immNorm.kind, reason: immNorm.reason };
    }
  }

  // 2. Hardcoded secrets, live payment/cloud keys & GENERIC_SECRET (active at default full level)
  const secretHit = detectSecret(combinedSnippets, isParanoid);
  if (secretHit) {
    return {
      decision: 'deny',
      kind: secretHit.kind,
      reason: `Blocked writing hardcoded ${secretHit.label} into ${target.basename || 'file'}. Remove literal secrets and load them from environment variables or a secret vault.`,
    };
  }

  // 3. Single-Owner .redline.json enforcement, censorship, compartment wall & anti-poisoning
  for (const tObj of targets) {
    const tBasenames = [tObj.basename, tObj.realBasename].filter(Boolean);
    const isRedlineStore = tBasenames.includes(REDLINE_FILE);
    if (isRedlineStore) {
      const tResulting = targets.length === 1 ? resulting : computeResultingContent(normalizedTool, toolInput, tObj.raw, cwd);
      if (role === 'worker' || (activePersona && activePersona !== 'redline')) {
        return {
          decision: 'deny',
          kind: 'single-owner-redline',
          reason: `Single-owner store protection: non-owner (${role === 'worker' ? 'REDLINE_ROLE=worker' : `CREW_ACTIVE_PERSONA=${activePersona}`}) cannot write .redline.json. Append compliance proposals to .rainmaker-inbox.jsonl instead.`,
        };
      }

      if (hasUntrustedMarkers(tResulting.text || combinedSnippets)) {
        return {
          decision: 'deny',
          kind: 'memory-poisoning',
          reason: 'Blocked writing untrusted envelope payload into single-owner .redline.json (anti-poisoning gate).',
        };
      }

      const overclaim = findLegalOverclaim(tResulting.text || combinedSnippets);
      if (overclaim) {
        return {
          decision: 'deny',
          kind: 'legal-overclaim',
          reason: `Blocked ${overclaim.label} ("${overclaim.match}") in .redline.json. RedLine emits strictly pre-flight compliance & risk readiness ("${REQUIRED_FRAMING}"), never formal legal counsel or regulatory certification.`,
        };
      }

      if (tResulting.isFull) {
        const storeErr = checkRedlineJson(tResulting.text);
        if (storeErr) {
          return {
            decision: 'deny',
            kind: 'redline-store-invalid',
            reason: `Blocked invalid .redline.json write: ${storeErr}`,
          };
        }

        // Hard Compliance Compartment Wall on commercial .redline.json
        try {
          const parsed = JSON.parse(tResulting.text);
          if (isPlainObject(parsed)) {
            const tier = String(
              (isPlainObject(parsed.compartment) && parsed.compartment.tier) || 'commercial'
            ).trim().toLowerCase();
            if (!REGULATED_TIERS.has(tier)) {
              const markers = findRegulatedMarkers(parsed);
              if (markers.length > 0) {
                const kinds = markers.map((m) => m.kind).join(', ');
                return {
                  decision: 'deny',
                  kind: 'compartment-wall',
                  reason: `Hard Compliance Compartment Wall blocked writing regulated markers [${kinds}] into commercial .redline.json. Isolate regulated workloads in a cmmc/finsec/hipaa enclave with allowGlobalExport: false.`,
                };
              }
            }
          }
        } catch { /* already validated by checkRedlineJson */ }
      } else {
        // Partial edit fallback when file is not yet readable on disk
        const sensitive = findSensitiveMatch(combinedSnippets);
        if (sensitive) {
          return {
            decision: 'deny',
            kind: 'redline-store-invalid',
            reason: `Blocked censored ${sensitive.kind} in .redline.json edit.`,
          };
        }
        const framingMatch = /"framing"\s*:\s*"([^"]*)"/.exec(combinedSnippets);
        if (framingMatch && framingMatch[1] !== REQUIRED_FRAMING) {
          return {
            decision: 'deny',
            kind: 'redline-store-invalid',
            reason: `.redline.json must set framing to "${REQUIRED_FRAMING}"`,
          };
        }
        if (
          /"tier"\s*:\s*"(?:cmmc|finsec|hipaa)"/i.test(combinedSnippets) &&
          /"allowGlobalExport"\s*:\s*true/i.test(combinedSnippets)
        ) {
          return {
            decision: 'deny',
            kind: 'compartment-wall',
            reason: 'Hard Compliance Compartment Wall: regulated compartment cannot set allowGlobalExport: true in .redline.json.',
          };
        }
        if (findRegulatedMarkers(combinedSnippets).length > 0 && !/"tier"\s*:\s*"(?:cmmc|finsec|hipaa)"/i.test(combinedSnippets)) {
          return {
            decision: 'deny',
            kind: 'compartment-wall',
            reason: 'Hard Compliance Compartment Wall blocked regulated CUI/ITAR/PHI/PAN/SSN markers in commercial .redline.json.',
          };
        }
      }

      if (strictLicenses) {
        const viralReason = checkViralLicenseAddition(REDLINE_FILE, tResulting, snippets);
        if (viralReason) {
          return { decision: 'deny', kind: 'viral-license', reason: viralReason };
        }
      }
    }

    // 4. Unconditional single-owner isolation on ALL sibling .<peer>.json stores (12 core + dynamically registered) & .rainmaker-inbox.jsonl protection
    const matchedSibling = tBasenames.find((b) => siblingStoreFiles.has(b));
    if (matchedSibling) {
      return {
        decision: 'deny',
        kind: 'single-owner-sibling',
        reason: `Single-owner isolation: RedLine cannot directly write or mutate sibling Crew store ${matchedSibling}. Route proposals and compliance blockers via .rainmaker-inbox.jsonl instead.`,
      };
    }

    if (tBasenames.includes(RAINMAKER_INBOX_FILE)) {
      const tResulting = targets.length === 1 ? resulting : computeResultingContent(normalizedTool, toolInput, tObj.raw, cwd);
      const payloadToCheck = tResulting.isFull ? tResulting.text : combinedSnippets;
      if (combinedSnippets.includes('\r')) {
        return {
          decision: 'deny',
          kind: 'inbox-invalid',
          reason: `${RAINMAKER_INBOX_FILE} must use LF-only (\\n) line endings (CRLF \\r is prohibited).`,
        };
      }
      const err = checkCrewStoreJson(payloadToCheck, RAINMAKER_INBOX_FILE);
      if (err) {
        return {
          decision: 'deny',
          kind: 'inbox-invalid',
          reason: `Blocked unsafe ${RAINMAKER_INBOX_FILE} write: ${err}`,
        };
      }
    }

    // 5. Unified $CREW_CONFIG_DIR Memory Write Authority & Enclave Wall guard
    const memTarget = classifyCrewMemoryTarget(tObj.raw, cwd, env);
    if (memTarget) {
      const tResulting = targets.length === 1 ? resulting : computeResultingContent(normalizedTool, toolInput, tObj.raw, cwd);
      const contentCheck = tResulting.isFull ? tResulting.text : combinedSnippets;

      if (
        memTarget.isProtectedRedlineBucket &&
        (hasUntrustedMarkers(contentCheck) ||
          hasUntrustedMarkers(combinedSnippets) ||
          UNTRUSTED_TRUST_TIER_RE.test(combinedSnippets) ||
          UNTRUSTED_TRUST_TIER_RE.test(contentCheck))
      ) {
        return {
          decision: 'deny',
          kind: 'memory-poisoning',
          reason: `Memory Write Authority blocked untrusted payload from mutating durable memory path (${memTarget.relInsideCrew}). Untrusted external/event/cross-effort inputs cannot write preferences.jsonl or learned-skills/.`,
        };
      }

      if (memTarget.isCommercialMemory) {
        const markers = findRegulatedMarkers(combinedSnippets);
        const fullMarkers = markers.length > 0 ? markers : findRegulatedMarkers(contentCheck);
        if (fullMarkers.length > 0 || REGULATED_METADATA_RE.test(combinedSnippets)) {
          const kinds = fullMarkers.map((m) => m.kind).join(', ') || 'regulated-metadata';
          return {
            decision: 'deny',
            kind: 'compartment-wall',
            reason: `Hard Compliance Compartment Wall blocked regulated data [${kinds}] from entering commercial memory (${memTarget.relInsideCrew}). Route regulated memories strictly into enclaves/<enclave-id>/.`,
          };
        }
      }
    }
  }

  // 6. Formal Legal Counsel / Certification Overclaim Guard (for [REDLINE-REVIEW] & compliance artifacts)
  const isGuardSelfOrTest = targets.every((tObj) =>
    /(?:^|\/)(?:hooks\/guard\.js|tests?\/|__tests__\/|\.maestro\/)/i.test(tObj.normPosix)
  );
  const isRedlineArtifact = targets.some((tObj) =>
    tObj.basename === REDLINE_FILE ||
    tObj.realBasename === REDLINE_FILE ||
    /redline[-_.]?(?:review|report|audit|verdict)/i.test(tObj.normPosix)
  ) ||
    /\[REDLINE-REVIEW\b/i.test(combinedSnippets) ||
    /\[REDLINE-REVIEW\b/i.test(resulting.text);

  if (isRedlineArtifact || !isGuardSelfOrTest) {
    const overclaim = findLegalOverclaim(combinedSnippets);
    if (overclaim) {
      return {
        decision: 'deny',
        kind: 'legal-overclaim',
        reason: `Blocked ${overclaim.label} ("${overclaim.match}") in ${target.basename || 'output'}. RedLine is strictly pre-flight compliance & risk readiness ("${REQUIRED_FRAMING}"), never formal legal counsel or regulatory certification.`,
      };
    }
  }

  // 7. Paranoid / REDLINE_STRICT_LICENSES viral license & default-full unsafe TLS/code checks
  if (strictLicenses) {
    for (const tObj of targets) {
      if (tObj.basename === 'package.json' || tObj.realBasename === 'package.json' || tObj.basename === REDLINE_FILE || tObj.realBasename === REDLINE_FILE) {
        const tResulting = targets.length === 1 ? resulting : computeResultingContent(normalizedTool, toolInput, tObj.raw, cwd);
        const viralReason = checkViralLicenseAddition(tObj.basename, tResulting, snippets);
        if (viralReason) {
          return { decision: 'deny', kind: 'viral-license', reason: viralReason };
        }
      }
    }
  }

  if (!isGuardSelfOrTest) {
    const codePatterns = isParanoid ? PARANOID_UNSAFE_PATTERNS : UNSAFE_CODE;
    for (const pat of codePatterns) {
      if (pat.regex.test(combinedSnippets)) {
        return {
          decision: 'deny',
          kind: isParanoid ? 'paranoid-unsafe-code' : 'unsafe-code',
          reason: `${isParanoid ? 'Paranoid mode' : 'RedLine guard'} blocked unsafe pattern in ${target.basename || 'file'}: ${pat.label}.`,
        };
      }
    }
  }

  return { decision: 'allow', kind: null, reason: null };
}

async function main() {
  try {
    const input = await readInput();
    const _sid = input.session_id || input.sessionId || '';
    const _sDir = typeof stateDir === 'function' ? stateDir(process.env) : null;
    const _actRes = _act.resolveActivation('redline', _sid, process.env, {
      personaStateDir: _sDir,
      defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
    });
    if (!_actRes.active) return;
    const res = evaluateGuard(input, process.env);
    if (res && res.decision === 'deny') {
      recordGuardBlock(
        input.session_id || input.sessionId || 'default',
        res.kind || 'guard-block',
        input.cwd || process.cwd(),
        process.env
      );
      emitDeny(res.reason || 'Blocked by RedLine PreToolUse compliance guard.');
    }
  } catch {
    // Fail cleanly without crashing the harness; exit 0.
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  FILE_TOOLS,
  SHELL_TOOLS,
  GENERIC_SECRET,
  UNSAFE_SHELL,
  UNSAFE_CODE,
  SIBLING_STORE_FILES,
  resolveSiblingStoreFiles,
  normalizePosixPath,
  resolveRealPathBestEffort,
  extractApplyPatchTargets,
  extractToolFilePaths,
  classifyProtectedImmutableTarget,
  classifyCrewMemoryTarget,
  detectSecret,
  findLegalOverclaim,
  extractBashMutationTargets,
  evaluateGuard,
};
