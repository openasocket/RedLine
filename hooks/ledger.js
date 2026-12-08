'use strict';
// Single-owner compliance store (.redline.json), strict censorship, atomic <4096B LF-only
// .rainmaker-inbox.jsonl escalation, canonical [CREW-PUSHBACK] & [CREW-SYNC] envelopes,
// read-only .ai-audit/ VIBES interop, Crew Spark path resolution, and compact <=800-tok digests.
// Zero external dependencies (Node >=18 built-ins only).

const fs = require('fs');
const path = require('path');
const { createHash, randomBytes } = require('crypto');
const { execFileSync } = require('child_process');
const {
  DEFAULT_MAX_BYTES,
  isPlainObject,
  readRegularFileSafe,
  appendFileSafe,
} = require('../lib/fs-safe');
const {
  FRAMING,
  normalizePersona,
  personaLabel,
  configBase,
  defaultPersona,
  atomicWriteFileSync,
} = require('./lib');
const { CREW_PIPELINE_ORDER, CREW_STORE_FILES, loadRegisteredPersonas } = require('./ensemble');

const REDLINE_FILE = '.redline.json';
const RAINMAKER_INBOX_FILE = '.rainmaker-inbox.jsonl';
const REQUIRED_FRAMING = FRAMING;
const INBOX_MAX_LINE_BYTES = 4096;
const DEFAULT_CONTEXT_CHARS = 2400;
const HARD_MAX_CONTEXT_CHARS = 3200; // <= 800 tokens (~4 chars/token)
const REGULATED_TIERS = new Set(['cmmc', 'finsec', 'hipaa']);

const DEFAULT_LICENSE_POLICY = {
  allowedSpdx: ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', '0BSD', 'CC0-1.0'],
  reviewRequiredSpdx: ['LGPL-2.1-only', 'LGPL-3.0-only', 'MPL-2.0', 'EPL-2.0'],
  blockedSpdx: [
    'GPL-2.0-only',
    'GPL-3.0-only',
    'AGPL-3.0-only',
    'SSPL-1.0',
    'BUSL-1.1',
    'NonCommercial',
    'UNLICENSED',
  ],
};

// Censorship detectors: secrets, raw URLs, IPv4, IPv6, emails, internal hostnames, local absolute paths.
const SENSITIVE_CHECKS = [
  {
    kind: 'secret',
    regex: /-----BEGIN (?:[A-Z0-9-]{1,24}(?: [A-Z0-9-]{1,24}){0,4} )?PRIVATE KEY-----|(?:\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk|pk)_live_[A-Za-z0-9]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|xox[abprs]-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{20,})\b)/g,
  },
  {
    kind: 'url',
    regex: /\bhttps?:\/\/[^\s"'<>]+/gi,
  },
  {
    kind: 'ipv4',
    regex: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
  },
  {
    kind: 'ipv6',
    regex: /(?:^|(?<=[\s"'(\[,=]))(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,5}(?::[0-9a-f]{1,4}){1,2}|(?:[0-9a-f]{1,4}:){1,4}(?::[0-9a-f]{1,4}){1,3}|(?:[0-9a-f]{1,4}:){1,3}(?::[0-9a-f]{1,4}){1,4}|(?:[0-9a-f]{1,4}:){1,2}(?::[0-9a-f]{1,4}){1,5}|[0-9a-f]{1,4}:(?::[0-9a-f]{1,4}){1,6}|::(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4}|::1)(?=$|[\s"'\)\],;/])/gi,
  },
  {
    kind: 'email',
    regex: /(?<![A-Za-z0-9_.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b/g,
  },
  {
    kind: 'internal-hostname',
    regex: /(?<![A-Za-z0-9_.-])[\w-]+(?:\.[\w-]+)*\.(?:internal|corp|local|lan|amazonaws\.com|rds\.amazonaws\.com|svc\.cluster\.local)\b/gi,
  },
  {
    kind: 'local-path',
    regex: /(?:^|(?<=[\s"'(\[,=:]))\/(?:Users|home|private|var\/folders|root|Volumes|etc|tmp)\/[^\s"'<>]*|\bfile:\/\/[^\s"'<>]+|\b[A-Za-z]:\\{1,2}[^\s"'<>]+/g,
  },
];

const BASE64_TOKEN_RE = /[A-Za-z0-9+/_-]{16,4096}={0,2}/g;
const PRINTABLE_ASCII_RE = /^[\x09\x0a\x0d\x20-\x7e]+$/;

function unescapeJsonText(text) {
  const s = String(text || '');
  if (!s.includes('\\')) return s;
  return s
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\\//g, '/');
}

function decodeBase64Candidate(token) {
  if (!token || token.length < 16 || token.length > 4096) return null;
  const hasStd = /[+/]/.test(token);
  const hasUrl = /[-_]/.test(token);
  if (hasStd && hasUrl) return null;
  const stripped = token.replace(/(?<!=)=+$/, '');
  if (stripped.length < 16 || stripped.length % 4 === 1) return null;
  const std = hasUrl ? stripped.replace(/-/g, '+').replace(/_/g, '/') : stripped;
  const padLen = (4 - (std.length % 4)) % 4;
  const padded = std + '='.repeat(padLen);
  let buf;
  try {
    buf = Buffer.from(padded, 'base64');
  } catch {
    return null;
  }
  if (!buf || buf.length < 12) return null;
  const decoded = buf.toString('utf8');
  if (!PRINTABLE_ASCII_RE.test(decoded)) return null;
  return decoded;
}

function extractBase64DecodedStrings(text) {
  const s = String(text || '');
  if (s.length < 16) return [];
  const results = [];
  const seen = new Set();
  BASE64_TOKEN_RE.lastIndex = 0;
  let m;
  while ((m = BASE64_TOKEN_RE.exec(s)) !== null) {
    const tok = m[0];
    if (seen.has(tok)) continue;
    seen.add(tok);
    const decoded = decodeBase64Candidate(tok);
    if (decoded) results.push(decoded);
  }
  BASE64_TOKEN_RE.lastIndex = 0;
  return results;
}

const MAX_COLLECT_DEPTH = 32;
const MAX_COLLECT_NODES = 10000;

function collectJsonStrings(value, out = [], seen = new WeakSet(), depth = 0, state = { nodes: 0 }) {
  if (depth > MAX_COLLECT_DEPTH || state.nodes >= MAX_COLLECT_NODES) return out;
  state.nodes += 1;
  if (typeof value === 'string') {
    if (value) out.push(value);
    return out;
  }
  if (!value || typeof value !== 'object') return out;
  if (seen.has(value)) return out;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      if (state.nodes >= MAX_COLLECT_NODES) break;
      collectJsonStrings(item, out, seen, depth + 1, state);
    }
  } else {
    for (const [k, v] of Object.entries(value)) {
      if (state.nodes >= MAX_COLLECT_NODES) break;
      if (k) out.push(k);
      collectJsonStrings(v, out, seen, depth + 1, state);
    }
  }
  return out;
}

function matchSensitiveRaw(s) {
  for (const check of SENSITIVE_CHECKS) {
    check.regex.lastIndex = 0;
    const m = check.regex.exec(s);
    check.regex.lastIndex = 0;
    if (m) {
      return { kind: check.kind, match: m[0] };
    }
  }
  return null;
}

function findSensitiveMatch(text) {
  const s = String(text || '');
  if (!s) return null;

  const direct = matchSensitiveRaw(s);
  if (direct) return direct;

  const unescaped = unescapeJsonText(s);
  if (unescaped !== s) {
    const escapedHit = matchSensitiveRaw(unescaped);
    if (escapedHit) return escapedHit;
  }

  for (const source of unescaped !== s ? [s, unescaped] : [s]) {
    for (const decoded of extractBase64DecodedStrings(source)) {
      const b64Hit = matchSensitiveRaw(decoded);
      if (b64Hit) {
        return { kind: `base64-${b64Hit.kind}`, match: b64Hit.match };
      }
    }
  }
  return null;
}

function safeSlice(str, maxLen) {
  if (typeof str !== 'string' || maxLen <= 0) return '';
  if (str.length <= maxLen) return str;
  let sliced = str.slice(0, maxLen);
  const lastCode = sliced.charCodeAt(sliced.length - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    sliced = sliced.slice(0, -1);
  }
  return sliced;
}

function sanitizeText(text, maxLen = 200) {
  if (typeof text !== 'string') return '';
  let out = text;
  for (const check of SENSITIVE_CHECKS) {
    check.regex.lastIndex = 0;
    out = out.replace(check.regex, '[redacted]');
    check.regex.lastIndex = 0;
  }
  return safeSlice(
    out
      .replace(/[\r\n\t]+/g, ' ')
      .replace(/\s{2,}/g, ' ')
      .trim(),
    maxLen
  );
}

function sanitizeStringList(list, maxItems = 24, maxLen = 180) {
  if (!Array.isArray(list)) return [];
  const out = [];
  for (const item of list) {
    const clean = sanitizeText(String(item || ''), maxLen);
    if (clean && !out.includes(clean) && out.length < maxItems) {
      out.push(clean);
    }
  }
  return out;
}

function sanitizeSlug(raw, fallback = 'default') {
  const cleaned = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+/, '')
    .replace(/(?<!-)-+$/, '')
    .slice(0, 64);
  return /^[a-z0-9][a-z0-9_-]{0,63}$/.test(cleaned) ? cleaned : fallback;
}

function sanitizeSubprocessor(entry = {}) {
  if (!entry || typeof entry !== 'object') return null;
  const name = sanitizeText(String(entry.name || ''), 80);
  if (!name) return null;
  return {
    name,
    purpose: sanitizeText(String(entry.purpose || 'unspecified'), 120),
    dataClasses: sanitizeStringList(entry.dataClasses, 12, 64),
    disclosedInPolicy: Boolean(entry.disclosedInPolicy),
    codeLocations: sanitizeStringList(entry.codeLocations, 16, 120),
  };
}

function sanitizeReviewRecord(entry = {}, index = 0) {
  if (!entry || typeof entry !== 'object') return null;
  const allowedVerdicts = new Set(['CLEAR', 'HOLD', 'BLOCK']);
  const allowedRisks = new Set(['LOW', 'MED', 'HIGH', 'CRITICAL']);
  const allowedGates = new Set(['PASS', 'WARN', 'FAIL']);
  const verdict = allowedVerdicts.has(String(entry.verdict || '').toUpperCase())
    ? String(entry.verdict).toUpperCase()
    : 'HOLD';
  const risk = allowedRisks.has(String(entry.risk || '').toUpperCase())
    ? String(entry.risk).toUpperCase()
    : verdict === 'BLOCK'
      ? 'CRITICAL'
      : verdict === 'HOLD'
        ? 'HIGH'
        : 'LOW';
  const gatesIn = entry.gates && typeof entry.gates === 'object' ? entry.gates : {};
  const normGate = (v) => {
    const u = String(v || 'PASS').toUpperCase();
    return allowedGates.has(u) ? u : 'WARN';
  };
  return {
    id: sanitizeText(String(entry.id || `RL-${String(index + 1).padStart(2, '0')}`), 32),
    scope: sanitizeText(String(entry.scope || 'workspace-preflight'), 140),
    verdict,
    risk,
    gates: {
      policyMatchesCode: normGate(gatesIn.policyMatchesCode || gatesIn.policy),
      licenseClean: normGate(gatesIn.licenseClean || gatesIn.license),
      regulatoryReady: normGate(gatesIn.regulatoryReady || gatesIn.regulatory),
    },
    counselEscalations: sanitizeStringList(entry.counselEscalations, 12, 180),
    ...(entry.recordedAt ? { recordedAt: sanitizeText(String(entry.recordedAt), 40) } : {}),
  };
}

function defaultLedger(env = process.env) {
  return {
    schemaVersion: 1,
    shared: true,
    persona: defaultPersona(env),
    framing: REQUIRED_FRAMING,
    compartment: {
      tier: 'commercial',
      enclaveId: 'default',
      teamSlug: 'default',
      allowGlobalExport: true,
    },
    distributionModel: 'open-source-plugin',
    jurisdictions: ['US-CA', 'EU-EEA'],
    platforms: ['github'],
    licensePolicy: {
      allowedSpdx: [...DEFAULT_LICENSE_POLICY.allowedSpdx],
      reviewRequiredSpdx: [...DEFAULT_LICENSE_POLICY.reviewRequiredSpdx],
      blockedSpdx: [...DEFAULT_LICENSE_POLICY.blockedSpdx],
    },
    subprocessors: [],
    policyParity: {
      status: 'aligned',
      lastAudited: new Date().toISOString().slice(0, 10),
      openDeltas: [],
    },
    reviews: [],
  };
}

function sanitizeLedger(cfg = {}, env = process.env) {
  const base = defaultLedger(env);
  const compIn = cfg.compartment && typeof cfg.compartment === 'object' ? cfg.compartment : {};
  const tierRaw = String(compIn.tier || base.compartment.tier).trim().toLowerCase();
  const tier = REGULATED_TIERS.has(tierRaw) ? tierRaw : 'commercial';
  const allowGlobalExport = REGULATED_TIERS.has(tier) ? false : compIn.allowGlobalExport !== false;

  const lpIn = cfg.licensePolicy && typeof cfg.licensePolicy === 'object' ? cfg.licensePolicy : {};
  const ppIn = cfg.policyParity && typeof cfg.policyParity === 'object' ? cfg.policyParity : {};
  const allowedParity = new Set(['aligned', 'drift', 'blocked', 'uninitialized']);
  const parityStatus = allowedParity.has(String(ppIn.status || '').toLowerCase())
    ? String(ppIn.status).toLowerCase()
    : 'aligned';

  return {
    schemaVersion: Number(cfg.schemaVersion) || 1,
    shared: cfg.shared !== false,
    persona: normalizePersona(cfg.persona) || base.persona,
    framing: REQUIRED_FRAMING,
    compartment: {
      tier,
      enclaveId: sanitizeSlug(compIn.enclaveId, 'default'),
      teamSlug: sanitizeSlug(compIn.teamSlug, 'default'),
      allowGlobalExport,
    },
    distributionModel: sanitizeText(String(cfg.distributionModel || base.distributionModel), 64) || base.distributionModel,
    jurisdictions: Array.isArray(cfg.jurisdictions)
      ? sanitizeStringList(cfg.jurisdictions, 24, 32)
      : [...base.jurisdictions],
    platforms: Array.isArray(cfg.platforms)
      ? sanitizeStringList(cfg.platforms, 24, 48)
      : [...base.platforms],
    licensePolicy: {
      allowedSpdx: Array.isArray(lpIn.allowedSpdx)
        ? sanitizeStringList(lpIn.allowedSpdx, 48, 48)
        : [...DEFAULT_LICENSE_POLICY.allowedSpdx],
      reviewRequiredSpdx: Array.isArray(lpIn.reviewRequiredSpdx)
        ? sanitizeStringList(lpIn.reviewRequiredSpdx, 32, 48)
        : [...DEFAULT_LICENSE_POLICY.reviewRequiredSpdx],
      blockedSpdx: Array.isArray(lpIn.blockedSpdx)
        ? sanitizeStringList(lpIn.blockedSpdx, 48, 48)
        : [...DEFAULT_LICENSE_POLICY.blockedSpdx],
    },
    subprocessors: Array.isArray(cfg.subprocessors)
      ? cfg.subprocessors.map(sanitizeSubprocessor).filter(Boolean).slice(0, 64)
      : [],
    policyParity: {
      status: parityStatus,
      lastAudited: sanitizeText(String(ppIn.lastAudited || base.policyParity.lastAudited), 32),
      openDeltas: sanitizeStringList(ppIn.openDeltas, 32, 180),
    },
    reviews: Array.isArray(cfg.reviews)
      ? cfg.reviews.map((r, i) => sanitizeReviewRecord(r, i)).filter(Boolean).slice(-50)
      : [],
  };
}

// Validates a raw JSON payload intended for .redline.json; returns a denial reason string or null if clean.
function checkRedlineJson(rawText, opts = {}) {
  const s = String(rawText || '').trim();
  if (!s) return 'empty .redline.json file';

  const sensitive = findSensitiveMatch(s);
  if (sensitive) {
    return `censored ${sensitive.kind} ("${sensitive.match.slice(0, 28)}") is prohibited in .redline.json`;
  }

  let parsed;
  try {
    parsed = JSON.parse(s);
  } catch {
    return 'invalid JSON in .redline.json';
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return '.redline.json root must be a JSON object';
  }

  for (const val of collectJsonStrings(parsed)) {
    const decodedSensitive = findSensitiveMatch(val);
    if (decodedSensitive) {
      return `censored ${decodedSensitive.kind} ("${decodedSensitive.match.slice(0, 28)}") is prohibited in .redline.json`;
    }
  }

  if (opts.requireFraming !== false && parsed.framing !== REQUIRED_FRAMING) {
    return `.redline.json must set framing to "${REQUIRED_FRAMING}"`;
  }

  if (parsed.compartment && typeof parsed.compartment === 'object') {
    const tier = String(parsed.compartment.tier || '').toLowerCase();
    if (REGULATED_TIERS.has(tier) && parsed.compartment.allowGlobalExport === true) {
      return `regulated compartment "${tier}" cannot set allowGlobalExport: true (Hard Compliance Compartment Wall)`;
    }
  }

  return null;
}

// Validates any Crew store (.redline.json, 12 sibling .<peer>.json stores, or .rainmaker-inbox.jsonl).
function checkCrewStoreJson(rawText, filePath = '', opts = {}) {
  const base = path.basename(String(filePath || ''));
  if (base === REDLINE_FILE) {
    return checkRedlineJson(rawText, opts);
  }

  const raw = String(rawText || '');
  const trimmed = raw.trim();
  if (!trimmed) return `empty crew store file (${base || 'store'})`;

  const sensitive = findSensitiveMatch(raw);
  if (sensitive) {
    return `censored ${sensitive.kind} ("${sensitive.match.slice(0, 28)}") is prohibited in ${base || 'crew store'}`;
  }

  if (base.endsWith('.jsonl')) {
    if (raw.includes('\r')) {
      return `${base} must use LF-only (\\n) line endings (CRLF \\r is prohibited)`;
    }
    const lines = raw.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!line.trim()) continue;
      const bytes = Buffer.byteLength(line, 'utf8');
      if (bytes >= INBOX_MAX_LINE_BYTES) {
        return `${base} line ${i + 1} is ${bytes} bytes (must be strictly < ${INBOX_MAX_LINE_BYTES} bytes UTF-8)`;
      }
      let row;
      try {
        row = JSON.parse(line);
      } catch {
        return `invalid JSONL object on line ${i + 1} of ${base}`;
      }
      if (!row || typeof row !== 'object' || Array.isArray(row)) {
        return `line ${i + 1} of ${base} must be a JSON object`;
      }
      for (const val of collectJsonStrings(row)) {
        const decodedSensitive = findSensitiveMatch(val);
        if (decodedSensitive) {
          return `censored ${decodedSensitive.kind} ("${decodedSensitive.match.slice(0, 28)}") is prohibited in ${base || 'crew store'}`;
        }
      }
    }
    return null;
  }

  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return `invalid JSON in ${base || 'crew store'}`;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return `${base || 'crew store'} root must be a JSON object`;
  }
  for (const val of collectJsonStrings(parsed)) {
    const decodedSensitive = findSensitiveMatch(val);
    if (decodedSensitive) {
      return `censored ${decodedSensitive.kind} ("${decodedSensitive.match.slice(0, 28)}") is prohibited in ${base || 'crew store'}`;
    }
  }
  return null;
}

function localLedgerFile(root = process.cwd(), env = process.env) {
  const base = configBase(env);
  const absRoot = path.resolve(root);
  const key = createHash('sha256').update(absRoot).digest('hex').slice(0, 16);
  const repoName = path.basename(absRoot).replace(/[^\w.-]/g, '_') || 'project';
  return path.join(base, 'redline', 'projects', `${repoName}-${key}.json`);
}

function sharedLedgerFile(root = process.cwd()) {
  return path.join(path.resolve(root), REDLINE_FILE);
}

function resolveStorePath(root = process.cwd(), env = process.env, sharedOverride) {
  const localFile = localLedgerFile(root, env);
  const sharedFile = sharedLedgerFile(root);
  if (sharedOverride === false) return localFile;
  if (sharedOverride === true) return sharedFile;
  try {
    const raw = readRegularFileSafe(localFile, {
      maxBytes: DEFAULT_MAX_BYTES,
      allowMissing: true,
      label: localFile,
    });
    if (raw !== null) {
      const parsed = JSON.parse(raw);
      if (isPlainObject(parsed) && parsed.shared === false) return localFile;
    }
  } catch { /* fall through to shared path */ }
  return sharedFile;
}

function setGitExclude(root, excluded) {
  try {
    const gitDir = path.join(path.resolve(root), '.git');
    let gitSt;
    try {
      gitSt = fs.lstatSync(gitDir);
    } catch {
      return;
    }
    if (gitSt.isSymbolicLink() || !gitSt.isDirectory()) return;
    const infoDir = path.join(gitDir, 'info');
    fs.mkdirSync(infoDir, { recursive: true });
    const excludeFile = path.join(infoDir, 'exclude');
    let current = '';
    try {
      const raw = readRegularFileSafe(excludeFile, {
        maxBytes: DEFAULT_MAX_BYTES,
        allowMissing: true,
        label: excludeFile,
      });
      if (raw !== null) current = raw;
    } catch { /* empty */ }
    const lines = current
      .replace(/\r\n/g, '\n')
      .split('\n')
      .filter((line) => line.trim() !== REDLINE_FILE);
    if (excluded) lines.push(REDLINE_FILE);
    const out = lines.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd() + '\n';
    atomicWriteFileSync(excludeFile, out, { dirMode: 0o755, mode: 0o644 });
  } catch { /* best-effort */ }
}

function readLedger(root = process.cwd(), env = process.env) {
  const localFile = localLedgerFile(root, env);
  const sharedFile = sharedLedgerFile(root);
  try {
    const raw = readRegularFileSafe(localFile, {
      maxBytes: DEFAULT_MAX_BYTES,
      allowMissing: true,
      label: localFile,
    });
    if (raw !== null) {
      const parsed = JSON.parse(raw);
      if (isPlainObject(parsed) && parsed.shared === false) {
        return sanitizeLedger(parsed, env);
      }
    }
  } catch { /* fall through */ }
  try {
    const raw = readRegularFileSafe(sharedFile, {
      maxBytes: DEFAULT_MAX_BYTES,
      allowMissing: true,
      label: sharedFile,
    });
    if (raw !== null) {
      const parsed = JSON.parse(raw);
      if (isPlainObject(parsed)) {
        return sanitizeLedger(parsed, env);
      }
    }
  } catch { /* fall through */ }
  return null;
}

function writeLedger(root = process.cwd(), data = {}, env = process.env) {
  const existing = readLedger(root, env) || defaultLedger(env);
  const merged = sanitizeLedger(
    {
      ...existing,
      ...data,
      compartment: data.compartment
        ? { ...(existing.compartment || {}), ...data.compartment }
        : existing.compartment,
      licensePolicy: data.licensePolicy
        ? { ...(existing.licensePolicy || {}), ...data.licensePolicy }
        : existing.licensePolicy,
      policyParity: data.policyParity
        ? { ...(existing.policyParity || {}), ...data.policyParity }
        : existing.policyParity,
    },
    env
  );

  const payload = JSON.stringify(merged, null, 2) + '\n';
  const err = checkRedlineJson(payload);
  if (err) {
    throw new Error(`Refusing to write unsafe .redline.json: ${err}`);
  }

  const localFile = localLedgerFile(root, env);
  const sharedFile = sharedLedgerFile(root);

  if (merged.shared === false) {
    atomicWriteFileSync(localFile, payload, { dirMode: 0o700, mode: 0o600 });
    try {
      if (fs.existsSync(sharedFile)) fs.unlinkSync(sharedFile);
    } catch { /* ignore */ }
    try {
      execFileSync('git', ['rm', '--cached', '-f', REDLINE_FILE], {
        cwd: path.resolve(root),
        stdio: 'ignore',
        timeout: 1500,
        shell: false,
      });
    } catch { /* not tracked or not a git repo */ }
    setGitExclude(root, true);
  } else {
    setGitExclude(root, false);
    atomicWriteFileSync(sharedFile, payload, { dirMode: 0o755, mode: 0o644 });
    try {
      if (fs.existsSync(localFile)) fs.unlinkSync(localFile);
    } catch { /* ignore */ }
  }

  return merged;
}

function setSharing(root = process.cwd(), enabled = true, env = process.env) {
  const existing = readLedger(root, env) || defaultLedger(env);
  const ledger = writeLedger(root, { ...existing, shared: Boolean(enabled) }, env);
  return {
    shared: ledger.shared,
    storePath: resolveStorePath(root, env),
    ledger,
  };
}

function recordReview(root = process.cwd(), review = {}, env = process.env) {
  const existing = readLedger(root, env) || defaultLedger(env);
  const reviews = Array.isArray(existing.reviews) ? [...existing.reviews] : [];
  const next = sanitizeReviewRecord(
    {
      ...review,
      recordedAt: review.recordedAt || new Date().toISOString().slice(0, 10),
    },
    reviews.length
  );
  const idx = reviews.findIndex((r) => r.id === next.id);
  if (idx >= 0) {
    reviews[idx] = next;
  } else {
    reviews.push(next);
  }
  const updated = writeLedger(root, { reviews: reviews.slice(-50) }, env);
  return { review: next, ledger: updated };
}

// Appends a single censored, LF-only, strictly <4096B UTF-8 escalation line to .rainmaker-inbox.jsonl.
// Never reads or mutates .rainmaker.json.
function appendInboxEscalation(root = process.cwd(), finding = {}, env = process.env) {
  void env;
  const kind = sanitizeText(String(finding.kind || 'policy-breach').toLowerCase(), 32) || 'policy-breach';
  const verdict = String(finding.verdict || '').toUpperCase();
  const risk = String(finding.risk || '').toUpperCase();
  const isDomainFloorHazard =
    verdict === 'BLOCK' ||
    risk === 'CRITICAL' ||
    finding.isSafeGateFailure === true ||
    (finding.isSafeGateFailure !== false &&
      ['policy-breach', 'license-trap', 'regulatory-gap', 'platform-rejection'].includes(kind));

  const record = {
    id: sanitizeText(
      String(finding.id || `rl-${Date.now().toString(36)}-${randomBytes(2).toString('hex')}`),
      32
    ),
    timestampIso: sanitizeText(String(finding.timestampIso || new Date().toISOString()), 40),
    from: 'redline',
    persona: sanitizeText(String(finding.persona || 'Juris Jules'), 32) || 'Juris Jules',
    kind,
    isSafeGateFailure: Boolean(isDomainFloorHazard),
    boundary: sanitizeText(String(finding.boundary || 'compliance-gate'), 96),
    ePatch: sanitizeText(String(finding.ePatch || '30m (20 LOC)'), 48),
    summary: sanitizeText(String(finding.summary || finding.title || 'Pre-flight compliance floor blocker'), 240),
    status: 'pending',
  };

  let line = JSON.stringify(record).replace(/\r/g, '');
  // Guarantee atomic POSIX append stays strictly < 4096 bytes UTF-8 (including trailing LF).
  while (Buffer.byteLength(line + '\n', 'utf8') >= INBOX_MAX_LINE_BYTES && record.summary.length > 16) {
    record.summary = record.summary.slice(0, Math.max(16, Math.floor(record.summary.length * 0.75)));
    line = JSON.stringify(record).replace(/\r/g, '');
  }
  if (Buffer.byteLength(line + '\n', 'utf8') >= INBOX_MAX_LINE_BYTES) {
    record.boundary = record.boundary.slice(0, 32);
    record.summary = record.summary.slice(0, 16);
    line = JSON.stringify(record).replace(/\r/g, '');
  }

  const inboxErr = checkCrewStoreJson(line + '\n', RAINMAKER_INBOX_FILE);
  if (inboxErr) {
    throw new Error(`Refusing to append unsafe .rainmaker-inbox.jsonl record: ${inboxErr}`);
  }

  const inboxPath = path.join(path.resolve(root), RAINMAKER_INBOX_FILE);
  appendFileSafe(inboxPath, line + '\n', {
    mode: 0o600,
    encoding: 'utf8',
    label: inboxPath,
  });
  return record;
}

function readPendingInboxCount(root = process.cwd()) {
  const inboxPath = path.join(path.resolve(root), RAINMAKER_INBOX_FILE);
  let count = 0;
  try {
    const raw = readRegularFileSafe(inboxPath, {
      maxBytes: DEFAULT_MAX_BYTES,
      allowMissing: true,
      label: inboxPath,
    });
    if (raw === null) return 0;
    for (const line of raw.split('\n')) {
      const t = line.trim();
      if (!t.startsWith('{')) continue;
      try {
        const row = JSON.parse(t);
        if (!isPlainObject(row)) continue;
        const st = String(row.status || 'pending').toLowerCase();
        if (st === 'pending' || st === 'proposed') count += 1;
      } catch { /* skip malformed line */ }
    }
  } catch { /* ignore */ }
  return count;
}

// Emits canonical [CREW-PUSHBACK id=<id> from=redline severity=<critical|strategic|hard-block>].
function formatCrewPushback({
  id = 'PB-RL-01',
  severity = 'hard-block',
  askChallenged = 'Ship change with unresolved compliance floor gap',
  reason = 'Conflicts with RedLine Domain Floor (Policy-Matches-Code / License-Clean / Regulatory-Ready).',
  recommendation = 'Remediate the compliance delta in code and policy docs before release.',
  impactDelta = 'Eliminates launch rejection, IP contamination, or privacy drift risk before merge.',
  overrideNote = '',
} = {}) {
  const allowedSev = new Set(['critical', 'strategic', 'hard-block']);
  const sev = allowedSev.has(String(severity || '').toLowerCase())
    ? String(severity).toLowerCase()
    : 'hard-block';

  const cleanId = sanitizeText(String(id || 'PB-RL-01'), 32) || 'PB-RL-01';
  const cleanAsk = sanitizeText(String(askChallenged || ''), 240);
  const cleanReason = sanitizeText(String(reason || ''), 360);
  const cleanRec = sanitizeText(String(recommendation || ''), 240);
  const cleanDelta = sanitizeText(String(impactDelta || ''), 200);
  const cleanOverride = sanitizeText(String(overrideNote || ''), 240);

  const option2 =
    sev === 'hard-block'
      ? cleanOverride
        ? `Not overridable (Domain Floor Lock) — ${cleanOverride}; requires written qualified legal counsel waiver prior to release.`
        : 'Not overridable (Domain Floor Lock); escalate to qualified legal counsel for a written waiver before any release.'
      : cleanOverride || 'Executive Override — Confirm risk acceptance in writing and escalate open questions to qualified legal counsel.';

  return [
    `[CREW-PUSHBACK id=${cleanId} from=redline severity=${sev}]`,
    `Executive Ask Challenged: ${cleanAsk}`,
    `Why the Crew Is Pushing Back: ${cleanReason}`,
    `Crew's Recommended Call: ${cleanRec}`,
    `Impact Delta: ${cleanDelta}`,
    'Options:',
    `1. (Recommended) Approve Crew's Call — ${cleanRec}`,
    `2. Executive Override — ${option2}`,
  ].join('\n');
}

// Emits sanitized [CREW-SYNC id=<id> from=redline to=<targets> kind=<kind> vv=<vv>].
function formatCrewSync({
  id = 'SYNC-RL-01',
  to = 'rainmaker',
  kind = 'canon',
  vv = '4.0',
  topic = 'RedLine compliance floor update',
  impact = 'Align license policy and privacy parity across sibling repos.',
  action = 'Review .redline.json policy updates via Value Val.',
} = {}) {
  const cleanId = sanitizeText(String(id || 'SYNC-RL-01'), 32) || 'SYNC-RL-01';
  const targets = Array.isArray(to)
    ? to.map((t) => sanitizeSlug(t, '')).filter(Boolean).join(',') || 'rainmaker'
    : String(to || 'rainmaker')
        .split(',')
        .map((t) => sanitizeSlug(t, ''))
        .filter(Boolean)
        .join(',') || 'rainmaker';
  const cleanKind = sanitizeSlug(kind, 'canon');
  const cleanVv = sanitizeText(String(vv || '4.0'), 16) || '4.0';

  return [
    `[CREW-SYNC id=${cleanId} from=redline to=${targets} kind=${cleanKind} vv=${cleanVv}]`,
    `Topic: ${sanitizeText(String(topic || ''), 160)}`,
    `Impact: ${sanitizeText(String(impact || ''), 200)}`,
    `Action: ${sanitizeText(String(action || ''), 180)}`,
  ].join('\n');
}

// Strictly read-only reader on .ai-audit/ VIBES provenance. Never creates or mutates .ai-audit/.
function readVibesSummary(root = process.cwd()) {
  const auditDir = path.join(path.resolve(root), '.ai-audit');
  if (!fs.existsSync(auditDir)) {
    return { present: false, annotations: 0, verifiedCount: 0, incidents: 0 };
  }

  let annotations = 0;
  let verifiedCount = 0;
  const annFile = path.join(auditDir, 'annotations.jsonl');
  try {
    const raw = readRegularFileSafe(annFile, {
      maxBytes: DEFAULT_MAX_BYTES,
      allowMissing: true,
      label: annFile,
    });
    if (raw !== null) {
      for (const line of raw.split('\n')) {
        const t = line.trim();
        if (!t.startsWith('{')) continue;
        try {
          const row = JSON.parse(t);
          if (isPlainObject(row)) {
            annotations += 1;
            if (row.verified === true) verifiedCount += 1;
          }
        } catch { /* skip malformed line */ }
      }
    }
  } catch { /* ignore unreadable file */ }

  let incidents = 0;
  const incidentsDir = path.join(auditDir, 'incidents');
  if (fs.existsSync(incidentsDir)) {
    try {
      const incSt = fs.lstatSync(incidentsDir);
      if (!incSt.isSymbolicLink() && incSt.isDirectory()) {
        incidents = fs
          .readdirSync(incidentsDir)
          .filter((name) => !name.startsWith('.'))
          .length;
      }
    } catch { /* ignore unreadable dir */ }
  }

  return { present: true, annotations, verifiedCount, incidents };
}

// Primary Crew Spark (.crew/sparks.yaml) with read-only fallback to .maestro/cue.yaml.
function resolveSparkConfigPath(root = process.cwd()) {
  const absRoot = path.resolve(root);
  const sparkPath = path.join(absRoot, '.crew', 'sparks.yaml');
  if (fs.existsSync(sparkPath)) {
    return { path: sparkPath, source: 'crew-spark' };
  }
  const cueFallback = path.join(absRoot, '.maestro', 'cue.yaml');
  if (fs.existsSync(cueFallback)) {
    return { path: cueFallback, source: 'maestro-cue-fallback' };
  }
  return { path: null, source: null };
}

function summarizePeerStore(id, data) {
  switch (id) {
    case 'headhoncho':
      return sanitizeText(String(data.charter || data.mode || 'governance armed'), 50);
    case 'rainmaker': {
      const count = Array.isArray(data.approvedBacklog) ? data.approvedBacklog.length : 0;
      return sanitizeText(String(data.activeOutcome || `${count} backlog item(s)`), 50);
    }
    case 'propellerhead': {
      const firstInv = Array.isArray(data.invariants) && data.invariants[0];
      return sanitizeText(
        String((firstInv && (firstInv.rule || firstInv)) || data.activeInvariant || data.activeSlice || 'DAG armed'),
        50
      );
    }
    case 'neckbeard':
      return sanitizeText(`load=${String(data.load || 'unset')}`, 50);
    case 'hipster':
      return sanitizeText(String(data.glassStatus || data.activeFlow || 'UX/DX armed'), 50);
    case 'edgelord': {
      const breaches = Number(data.openBreaches || (Array.isArray(data.breaches) ? data.breaches.length : 0)) || 0;
      return `${breaches} open breach(es)`;
    }
    case 'infrasmith':
      return sanitizeText(String(data.slo || data.region || 'IaC/SRE armed'), 50);
    case 'storyteller':
      return sanitizeText(String(data.positioning || data.campaign || 'launch narrative'), 50);
    case 'cloutchaser':
      return sanitizeText(String(data.channel || data.voice || 'comms ready'), 50);
    case 'userchamp':
      return sanitizeText(String(data.queueStatus || data.sla || 'support loop'), 50);
    case 'measureup':
      return sanitizeText(String(data.northStarMetric || data.cohort || 'metrics armed'), 50);
    case 'dealmaker':
      return sanitizeText(String(data.icp || data.stage || 'pipeline ready'), 50);
    default:
      return 'active';
  }
}

// Reads all sibling .<peer>.json stores (12 core + dynamically registered) in deterministic (pipelinePriority, id) order.
function readCrewPeerSummaries(root = process.cwd(), env = process.env) {
  const absRoot = path.resolve(root);
  const summaries = [];
  const { personas } = loadRegisteredPersonas(env);
  for (const persona of personas) {
    const { id, storeFile: file } = persona;
    if (id === 'redline' || !file) continue;
    const fp = path.join(absRoot, file);
    try {
      const raw = readRegularFileSafe(fp, {
        maxBytes: DEFAULT_MAX_BYTES,
        allowMissing: true,
        label: fp,
      });
      if (raw === null) continue;
      const parsed = JSON.parse(raw);
      if (isPlainObject(parsed)) {
        summaries.push({
          id,
          file,
          summary: summarizePeerStore(id, parsed),
        });
      }
    } catch { /* skip malformed sibling store */ }
  }
  return summaries;
}

// Emits a compact digest of .redline.json strictly capped <= 800 tokens (<= 3200 chars, default 2400).
// Never dumps raw .json files.
function formatLedgerContext(root = process.cwd(), env = process.env, opts = {}) {
  const requestedChars = Number(opts.maxChars || env.REDLINE_CONTEXT_CHARS || DEFAULT_CONTEXT_CHARS);
  const maxChars = Math.min(
    Math.max(200, Number.isFinite(requestedChars) && requestedChars > 0 ? requestedChars : DEFAULT_CONTEXT_CHARS),
    HARD_MAX_CONTEXT_CHARS
  );

  const cfg = readLedger(root, env);
  const lines = [];

  if (cfg) {
    const mode = cfg.shared === false ? 'local' : '.redline.json, shared';
    const pName = personaLabel(cfg.persona);
    const comp = cfg.compartment || { tier: 'commercial', enclaveId: 'default', allowGlobalExport: true };
    const subs = Array.isArray(cfg.subprocessors) ? cfg.subprocessors : [];
    const undisclosed = subs.filter((s) => !s.disclosedInPolicy).length;
    const openDeltas = Array.isArray(cfg.policyParity && cfg.policyParity.openDeltas)
      ? cfg.policyParity.openDeltas
      : [];
    const blockedSpdx = Array.isArray(cfg.licensePolicy && cfg.licensePolicy.blockedSpdx)
      ? cfg.licensePolicy.blockedSpdx
      : [];

    lines.push(`RedLine Store (${mode} · ${pName}):`);
    lines.push(`Framing: ${cfg.framing}`);
    lines.push(
      `Compartment: ${comp.tier} (enclave=${comp.enclaveId}, export=${comp.allowGlobalExport ? 'yes' : 'no'}) | Model: ${cfg.distributionModel}`
    );
    lines.push(
      `Jurisdictions: ${(cfg.jurisdictions || []).join(', ') || 'none'} | Platforms: ${(cfg.platforms || []).join(', ') || 'none'}`
    );
    lines.push(
      `Policy Parity: ${(cfg.policyParity && cfg.policyParity.status) || 'aligned'} (${openDeltas.length} open delta(s)) | Subprocessors: ${subs.length}${undisclosed ? ` (${undisclosed} undisclosed)` : ''}`
    );
    if (openDeltas.length > 0) {
      lines.push(`Open Deltas: ${openDeltas.slice(0, 3).join(' | ')}`);
    }
    if (blockedSpdx.length > 0) {
      lines.push(`Blocked SPDX: ${blockedSpdx.join(', ')}`);
    }
    if (Array.isArray(cfg.reviews) && cfg.reviews.length > 0) {
      const latest = cfg.reviews[cfg.reviews.length - 1];
      lines.push(
        `Latest Review: ${latest.id} [${latest.verdict}/${latest.risk}] policy:${latest.gates.policyMatchesCode}, license:${latest.gates.licenseClean}, reg:${latest.gates.regulatoryReady}`
      );
    }
  }

  const pendingInbox = readPendingInboxCount(root);
  if (pendingInbox > 0) {
    lines.push(`Shared Inbox (.rainmaker-inbox.jsonl): ${pendingInbox} pending item(s)`);
  }

  const vibes = readVibesSummary(root);
  if (vibes.present) {
    lines.push(
      `VIBES (.ai-audit/ RO): ${vibes.annotations} annotation(s) (${vibes.verifiedCount} verified), ${vibes.incidents} incident(s)`
    );
  }

  const spark = resolveSparkConfigPath(root);
  if (spark.source) {
    lines.push(`Automation: ${spark.source}`);
  }

  const includeCrew =
    opts.includeCrew !== undefined ? Boolean(opts.includeCrew) : opts.includeCrewPeers !== false;
  if (includeCrew) {
    const peers = readCrewPeerSummaries(root, env);
    if (peers.length > 0) {
      const peerLine = peers.map((p) => `${p.id}:${p.summary}`).join(' | ');
      lines.push(`Crew Peers [active] ${peerLine}`);
    }
  }

  const full = lines.join('\n');
  if (full.length <= maxChars) return full;
  return full.slice(0, maxChars - 3).trimEnd() + '...';
}

module.exports = {
  REDLINE_FILE,
  RAINMAKER_INBOX_FILE,
  REQUIRED_FRAMING,
  INBOX_MAX_LINE_BYTES,
  DEFAULT_CONTEXT_CHARS,
  HARD_MAX_CONTEXT_CHARS,
  REGULATED_TIERS,
  DEFAULT_LICENSE_POLICY,
  unescapeJsonText,
  decodeBase64Candidate,
  extractBase64DecodedStrings,
  collectJsonStrings,
  findSensitiveMatch,
  sanitizeText,
  sanitizeStringList,
  sanitizeSlug,
  defaultLedger,
  sanitizeLedger,
  checkRedlineJson,
  checkCrewStoreJson,
  localLedgerFile,
  sharedLedgerFile,
  resolveStorePath,
  setGitExclude,
  readLedger,
  writeLedger,
  setSharing,
  recordReview,
  appendInboxEscalation,
  readPendingInboxCount,
  formatCrewPushback,
  formatCrewSync,
  readVibesSummary,
  resolveSparkConfigPath,
  readCrewPeerSummaries,
  formatLedgerContext,
};
