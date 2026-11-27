'use strict';
const _act = require('./activation');
// PreToolUse compliance, single-owner & anti-tampering guard for RedLine (Juris Jules).
// Enforces:
//   1. Immutable VIBES (.ai-audit/) & .crew.json read-only write-protection (defeating .. traversal)
//   2. Hardcoded secrets & live payment/cloud keys (+ generic credential literals in paranoid)
//   3. Single-owner .redline.json isolation, censorship, Compartment Wall & anti-poisoning
//   4. All 12 sibling .<peer>.json stores isolation/censorship & .rainmaker-inbox.jsonl (<4096B LF-only)
//   5. Unified $CREW_CONFIG_DIR Memory Write Authority & Hard Compliance Compartment Wall
//   6. Formal legal-counsel / regulatory-certification overclaim prevention
//   7. Paranoid / REDLINE_STRICT_LICENSES viral copyleft & unsafe shell/TLS bypass blocks
// Zero external dependencies (Node >=18 built-ins only), no network calls.

const fs = require('fs');
const path = require('path');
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

const FILE_WRITE_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit']);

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
  { label: 'private key block', regex: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/ },
  { label: 'AWS access key', regex: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/ },
  { label: 'GitHub token', regex: /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { label: 'Slack token', regex: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: 'Stripe live key', regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/ },
  { label: 'Google API key', regex: /\bAIza[0-9A-Za-z_-]{35,}\b/ },
  { label: 'Anthropic API key', regex: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/ },
  { label: 'OpenAI API key', regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/ },
  { label: 'npm access token', regex: /\bnpm_[A-Za-z0-9]{20,}\b/ },
];

// Generic credential literal detector (paranoid mode only; skips obvious placeholders).
const GENERIC_CREDENTIAL_RE =
  /\b(?:api[_-]?key|api[_-]?secret|client[_-]?secret|secret[_-]?key|auth[_-]?token|access[_-]?token|private[_-]?key|password|passwd|db[_-]?password|jwt[_-]?secret|webhook[_-]?secret)\b\s*[:=]\s*['"]([^'"\r\n]{8,})['"]/gi;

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

// Unsafe shell / TLS bypasses blocked in paranoid mode.
const PARANOID_UNSAFE_PATTERNS = [
  {
    label: 'piped remote script execution (curl|sh / wget|sh)',
    regex: /\b(?:curl|wget)\b[^|\n;]*\|\s*(?:sudo\s+)?(?:ba|z|da|a|k)?sh\b/i,
  },
  {
    label: 'disabled TLS certificate verification (rejectUnauthorized: false)',
    regex: /\brejectUnauthorized\s*:\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?/i,
  },
  {
    label: 'world-writable permissions (chmod 777)',
    regex: /\bchmod\b[^;&|\n]*\b0?777\b/i,
  },
  {
    label: 'git hook bypass (git commit/push --no-verify)',
    regex: /\bgit\s+(?:commit|push|merge)\b[^;&|\n]*--no-verify\b|\bgit\s+commit\s+-[a-zA-Z]*n[a-zA-Z]*\b/i,
  },
];

const UNTRUSTED_TRUST_TIER_RE =
  /(?:["']trustTier["']\s*:\s*["']untrusted["']|\btrustTier\s*:\s*["']?untrusted["']?)/i;

const REGULATED_METADATA_RE =
  /(?:["'](?:scope|classification)["']\s*:\s*["'](?:cmmc|finsec|hipaa)["']|^\s*(?:scope|classification)\s*:\s*["']?(?:cmmc|finsec|hipaa)["']?|["']allowGlobalExport["']\s*:\s*false)/im;

function normalizePosixPath(rawPath, cwdPosix = '') {
  if (!rawPath) return '';
  const stripped = String(rawPath)
    .trim()
    .replace(/^['"`]+|['"`]+$/g, '')
    .replace(/\\/g, '/');
  if (!stripped) return '';
  if (cwdPosix && !stripped.startsWith('/') && !/^[A-Za-z]:\//.test(stripped)) {
    return path.posix.normalize(path.posix.join(cwdPosix, stripped));
  }
  return path.posix.normalize(stripped);
}

function resolveFileTarget(rawPath, cwd) {
  if (!rawPath) return { raw: '', normPosix: '', absPosix: '', basename: '' };
  const cleaned = String(rawPath).trim().replace(/^['"`]+|['"`]+$/g, '');
  const normPosix = normalizePosixPath(cleaned);
  const absRaw = cwd && !path.isAbsolute(cleaned) ? path.resolve(cwd, cleaned) : path.resolve(cleaned);
  const absPosix = normalizePosixPath(absRaw);
  const basename = path.posix.basename(normPosix);
  return { raw: cleaned, normPosix, absPosix, basename };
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
  const crewRootPosix = normalizePosixPath(path.resolve(crewConfigDir(env))).replace(/\/+$/, '');
  const candidates = [target.absPosix, target.normPosix].filter(Boolean);

  let relInsideCrew = null;
  for (const cand of candidates) {
    if (crewRootPosix && (cand === crewRootPosix || cand.startsWith(`${crewRootPosix}/`))) {
      relInsideCrew = cand.slice(crewRootPosix.length).replace(/^\/+/, '');
      break;
    }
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

function extractToolFilePath(toolInput = {}) {
  return String(
    toolInput.file_path ||
      toolInput.path ||
      toolInput.filePath ||
      toolInput.notebook_path ||
      toolInput.target_file ||
      ''
  ).trim();
}

function extractWrittenSnippets(toolName, toolInput = {}) {
  const snippets = [];
  if (toolName === 'Write' && typeof toolInput.content === 'string') {
    snippets.push(toolInput.content);
  } else if (toolName === 'Edit' && typeof toolInput.new_string === 'string') {
    snippets.push(toolInput.new_string);
  } else if (toolName === 'MultiEdit' && Array.isArray(toolInput.edits)) {
    for (const ed of toolInput.edits) {
      if (ed && typeof ed.new_string === 'string') snippets.push(ed.new_string);
    }
  } else if (toolName === 'NotebookEdit' && typeof toolInput.new_source === 'string') {
    snippets.push(toolInput.new_source);
  } else if (toolName === 'Bash') {
    const cmd = toolInput.command || toolInput.cmd;
    if (typeof cmd === 'string') snippets.push(cmd);
  }
  return snippets;
}

function computeResultingContent(toolName, toolInput, filePath, cwd) {
  if (toolName === 'Write' && typeof toolInput.content === 'string') {
    return { text: toolInput.content, isFull: true };
  }
  if (toolName === 'NotebookEdit' && typeof toolInput.new_source === 'string') {
    return { text: toolInput.new_source, isFull: false };
  }

  const resolved = filePath
    ? cwd && !path.isAbsolute(filePath)
      ? path.resolve(cwd, filePath)
      : path.resolve(filePath)
    : '';
  let existing = null;
  if (resolved) {
    try {
      if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
        existing = fs.readFileSync(resolved, 'utf8');
      }
    } catch { /* ignore unreadable file */ }
  }

  if (toolName === 'Edit' && typeof toolInput.new_string === 'string') {
    if (existing !== null && typeof toolInput.old_string === 'string' && existing.includes(toolInput.old_string)) {
      const updated = toolInput.replace_all
        ? existing.split(toolInput.old_string).join(toolInput.new_string)
        : existing.replace(toolInput.old_string, toolInput.new_string);
      return { text: updated, isFull: true };
    }
    return { text: toolInput.new_string, isFull: false };
  }

  if (toolName === 'MultiEdit' && Array.isArray(toolInput.edits)) {
    if (existing !== null) {
      let current = existing;
      let appliedAll = true;
      for (const ed of toolInput.edits) {
        if (!ed || typeof ed.new_string !== 'string') continue;
        if (typeof ed.old_string === 'string' && current.includes(ed.old_string)) {
          current = ed.replace_all
            ? current.split(ed.old_string).join(ed.new_string)
            : current.replace(ed.old_string, ed.new_string);
        } else {
          appliedAll = false;
        }
      }
      if (appliedAll) return { text: current, isFull: true };
    }
    const joined = toolInput.edits
      .map((ed) => (ed && typeof ed.new_string === 'string' ? ed.new_string : ''))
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
  if (paranoid) {
    GENERIC_CREDENTIAL_RE.lastIndex = 0;
    let m;
    while ((m = GENERIC_CREDENTIAL_RE.exec(s)) !== null) {
      const val = String(m[1] || '').trim();
      if (!val || PLACEHOLDER_VALUE_RE.test(val) || PLACEHOLDER_SUBSTRING_RE.test(val)) {
        continue;
      }
      GENERIC_CREDENTIAL_RE.lastIndex = 0;
      return { kind: 'hardcoded-secret', label: 'generic credential literal (paranoid mode)' };
    }
    GENERIC_CREDENTIAL_RE.lastIndex = 0;
  }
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

function extractInlineScriptWriteTargets(segment, tokens = []) {
  const targets = [];
  const hasScriptWrite =
    /\b(?:writeFile(?:Sync)?|appendFile(?:Sync)?|unlink(?:Sync)?|rm(?:Sync)?|rmdir(?:Sync)?|rename(?:Sync)?|truncate(?:Sync)?|createWriteStream|shutil\.rmtree|os\.remove|os\.unlink|os\.rename|Path\([^)]+\)\.(?:write_text|write_bytes|unlink)|open\s*\([^)]*['"][wax+]+['"])/i.test(
      segment
    );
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
    // Also capture path resolved against baseCwd if available
    if (baseCwd && !rawTarget.startsWith('/')) {
      const fullNorm = normalizePosixPath(path.resolve(baseCwd, simCwd || '.', rawTarget));
      if (fullNorm && fullNorm !== norm) mutatedPaths.push(fullNorm);
    }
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
      // Check destination operand (last non-flag arg) and explicit `-t <dir>`
      const tIdx = args.findIndex((a) => a === '-t' || a === '--target-directory');
      if (tIdx >= 0 && args[tIdx + 1]) pushTarget(args[tIdx + 1]);
      if (nonFlagArgs.length >= 2) {
        pushTarget(nonFlagArgs[nonFlagArgs.length - 1]);
      } else if (nonFlagArgs.length === 1) {
        pushTarget(nonFlagArgs[0]);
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
        if (parsed && typeof parsed === 'object') {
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
    if (
      /"license"\s*:\s*"[^"]*(?:AGPL-3\.0|GPL-3\.0|GPL-2\.0|SSPL-1\.0|BUSL-1\.1)[^"]*"/i.test(combinedSnippets) &&
      !/reviewOverride/i.test(fullText + '\n' + combinedSnippets)
    ) {
      return 'Blocked unapproved viral copyleft license addition in package.json under strict/paranoid mode without explicit reviewOverride.';
    }
  }

  if (basename === REDLINE_FILE) {
    if (resulting.isFull) {
      try {
        const parsed = JSON.parse(fullText);
        if (parsed && typeof parsed === 'object') {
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

  const toolName = String(input.tool_name || input.toolName || '').trim();
  const toolInput = (input.tool_input && typeof input.tool_input === 'object')
    ? input.tool_input
    : (input.toolInput && typeof input.toolInput === 'object' ? input.toolInput : {});

  const role = String(env.REDLINE_ROLE || '').trim().toLowerCase();
  const activePersona = String(env.CREW_ACTIVE_PERSONA || '').trim().toLowerCase();
  const siblingStoreFiles = resolveSiblingStoreFiles(env);

  // --- BASH TOOL EVALUATION ---
  if (toolName === 'Bash') {
    const command = String(toolInput.command || toolInput.cmd || '');
    if (!command.trim()) return { decision: 'allow', kind: null, reason: null };

    const mutatedTargets = extractBashMutationTargets(command, cwd);

    // 1. Immutable VIBES .ai-audit/ & .crew.json protection
    for (const target of mutatedTargets) {
      const imm = classifyProtectedImmutableTarget(target);
      if (imm) {
        return { decision: 'deny', kind: imm.kind, reason: imm.reason };
      }
    }

    // 3 & 4. Single-owner .redline.json & sibling .<peer>.json protection via Bash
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

    // 2. Hardcoded secrets in Bash command
    const secretHit = detectSecret(command, isParanoid);
    if (secretHit) {
      return {
        decision: 'deny',
        kind: secretHit.kind,
        reason: `Blocked hardcoded ${secretHit.label} in Bash command. Use environment variables or a secret manager instead of literal credentials.`,
      };
    }

    // 7. Paranoid unsafe shell/TLS bypasses
    if (isParanoid) {
      for (const pat of PARANOID_UNSAFE_PATTERNS) {
        if (pat.regex.test(command)) {
          return {
            decision: 'deny',
            kind: 'paranoid-unsafe-shell',
            reason: `Paranoid mode blocked unsafe command pattern: ${pat.label}.`,
          };
        }
      }
    }

    return { decision: 'allow', kind: null, reason: null };
  }

  // --- FILE WRITE / EDIT TOOLS ---
  if (!FILE_WRITE_TOOLS.has(toolName)) {
    return { decision: 'allow', kind: null, reason: null };
  }

  const rawFilePath = extractToolFilePath(toolInput);
  const target = resolveFileTarget(rawFilePath, cwd);
  const snippets = extractWrittenSnippets(toolName, toolInput);
  const combinedSnippets = snippets.join('\n');
  const resulting = computeResultingContent(toolName, toolInput, rawFilePath, cwd);

  // 1. Immutable VIBES .ai-audit/ AND .crew.json write-protection (defeating .. traversal)
  const immNorm = classifyProtectedImmutableTarget(target.normPosix) || classifyProtectedImmutableTarget(target.absPosix);
  if (immNorm) {
    return { decision: 'deny', kind: immNorm.kind, reason: immNorm.reason };
  }

  // 2. Hardcoded secrets & live payment/cloud keys
  const secretHit = detectSecret(combinedSnippets, isParanoid);
  if (secretHit) {
    return {
      decision: 'deny',
      kind: secretHit.kind,
      reason: `Blocked writing hardcoded ${secretHit.label} into ${target.basename || 'file'}. Remove literal secrets and load them from environment variables or a secret vault.`,
    };
  }

  // 3. Single-Owner .redline.json enforcement, censorship, compartment wall & anti-poisoning
  if (target.basename === REDLINE_FILE) {
    if (role === 'worker' || (activePersona && activePersona !== 'redline')) {
      return {
        decision: 'deny',
        kind: 'single-owner-redline',
        reason: `Single-owner store protection: non-owner (${role === 'worker' ? 'REDLINE_ROLE=worker' : `CREW_ACTIVE_PERSONA=${activePersona}`}) cannot write .redline.json. Append compliance proposals to .rainmaker-inbox.jsonl instead.`,
      };
    }

    if (hasUntrustedMarkers(resulting.text || combinedSnippets)) {
      return {
        decision: 'deny',
        kind: 'memory-poisoning',
        reason: 'Blocked writing untrusted envelope payload into single-owner .redline.json (anti-poisoning gate).',
      };
    }

    const overclaim = findLegalOverclaim(resulting.text || combinedSnippets);
    if (overclaim) {
      return {
        decision: 'deny',
        kind: 'legal-overclaim',
        reason: `Blocked ${overclaim.label} ("${overclaim.match}") in .redline.json. RedLine emits strictly pre-flight compliance & risk readiness ("${REQUIRED_FRAMING}"), never formal legal counsel or regulatory certification.`,
      };
    }

    if (resulting.isFull) {
      const storeErr = checkRedlineJson(resulting.text);
      if (storeErr) {
        return {
          decision: 'deny',
          kind: 'redline-store-invalid',
          reason: `Blocked invalid .redline.json write: ${storeErr}`,
        };
      }

      // Hard Compliance Compartment Wall on commercial .redline.json
      try {
        const parsed = JSON.parse(resulting.text);
        const tier = String(
          (parsed && parsed.compartment && parsed.compartment.tier) || 'commercial'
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
      const viralReason = checkViralLicenseAddition(target.basename, resulting, snippets);
      if (viralReason) {
        return { decision: 'deny', kind: 'viral-license', reason: viralReason };
      }
    }
  }

  // 4. Unconditional single-owner isolation on ALL sibling .<peer>.json stores (12 core + dynamically registered) & .rainmaker-inbox.jsonl protection
  if (siblingStoreFiles.has(target.basename)) {
    return {
      decision: 'deny',
      kind: 'single-owner-sibling',
      reason: `Single-owner isolation: RedLine cannot directly write or mutate sibling Crew store ${target.basename}. Route proposals and compliance blockers via .rainmaker-inbox.jsonl instead.`,
    };
  }

  if (target.basename === RAINMAKER_INBOX_FILE) {
    const payloadToCheck = resulting.isFull ? resulting.text : combinedSnippets;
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
  const memTarget = classifyCrewMemoryTarget(rawFilePath, cwd, env);
  if (memTarget) {
    const contentCheck = resulting.isFull ? resulting.text : combinedSnippets;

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

  // 6. Formal Legal Counsel / Certification Overclaim Guard (for [REDLINE-REVIEW] & compliance artifacts)
  const isGuardSelfOrTest =
    /(?:^|\/)(?:hooks\/guard\.js|tests?\/|__tests__\/|\.maestro\/)/i.test(target.normPosix);
  const isRedlineArtifact =
    target.basename === REDLINE_FILE ||
    /\[REDLINE-REVIEW\b/i.test(combinedSnippets) ||
    /\[REDLINE-REVIEW\b/i.test(resulting.text) ||
    /redline[-_.]?(?:review|report|audit|verdict)/i.test(target.normPosix);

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

  // 7. Paranoid / REDLINE_STRICT_LICENSES viral license & unsafe TLS/shell checks
  if (strictLicenses && (target.basename === 'package.json' || target.basename === REDLINE_FILE)) {
    const viralReason = checkViralLicenseAddition(target.basename, resulting, snippets);
    if (viralReason) {
      return { decision: 'deny', kind: 'viral-license', reason: viralReason };
    }
  }

  if (isParanoid && !isGuardSelfOrTest) {
    for (const pat of PARANOID_UNSAFE_PATTERNS) {
      if (pat.regex.test(combinedSnippets)) {
        return {
          decision: 'deny',
          kind: 'paranoid-unsafe-code',
          reason: `Paranoid mode blocked unsafe pattern in ${target.basename || 'file'}: ${pat.label}.`,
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
  SIBLING_STORE_FILES,
  resolveSiblingStoreFiles,
  normalizePosixPath,
  classifyProtectedImmutableTarget,
  classifyCrewMemoryTarget,
  detectSecret,
  findLegalOverclaim,
  extractBashMutationTargets,
  evaluateGuard,
};
