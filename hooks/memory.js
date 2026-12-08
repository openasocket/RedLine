'use strict';
// Canonical $CREW_CONFIG_DIR 3-Tier Memory engine for RedLine (Juris Jules — Julian <-> Julia).
// Implements Crew/docs/11 §4.3 & CREW_PROTOCOL.md §4 storage layout, Unified JSONL Record
// Envelope (<4096B UTF-8, LF-only, censored), Tier 1 bounded buckets, Tier 2 team memory,
// and transparent Human Inspector controls (inspect/list, pin, edit, forget, reset).
// Zero external dependencies (Node >=18 built-ins only), no network calls.

const fs = require('fs');
const path = require('path');
const { randomBytes } = require('crypto');
const {
  DEFAULT_MAX_BYTES,
  isPlainObject,
  readRegularFileSafe,
  appendFileSafe,
} = require('../lib/fs-safe');
const { crewConfigDir, atomicWriteFileSync } = require('./lib');
const {
  REGULATED_TIERS,
  sanitizeText,
  sanitizeStringList,
} = require('./ledger');

const PERSONA_ID = 'redline';
const SAFE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const MAX_JSONL_LINE_BYTES = 4096;

const MAX_PREFERENCES = 24;
const MAX_INSIGHTS = 32;
const MAX_LEARNED_SKILLS = 16;
const MAX_DEAD_ENDS = 24;

const BUCKET_CAPS = Object.freeze({
  preferences: MAX_PREFERENCES,
  insights: MAX_INSIGHTS,
  'learned-skills': MAX_LEARNED_SKILLS,
  'dead-ends': MAX_DEAD_ENDS,
});

const BUCKETS = Object.freeze([
  'preferences',
  'insights',
  'learned-skills',
  'dead-ends',
]);

const DEFAULT_STALE_AFTER_DAYS = 45;
const MS_PER_DAY = 24 * 60 * 60 * 1000;
const DEFAULT_MEMORY_MAX_TOKENS = 1500;
const HARD_MEMORY_MAX_TOKENS = 2500;
const CHARS_PER_TOKEN = 4;

const GRPO_SIGNAL_DELTAS = Object.freeze({
  vv_accepted: 0.15,
  rejection_prevented: 0.20,
  license_ci_pass: 0.10,
  user_pinned: 0.15,
  user_reverted_or_edited: -0.15,
  false_positive: -0.20,
  compliance_miss: -0.35,
});

const QUERY_STOPWORDS = new Set([
  'the', 'and', 'for', 'with', 'this', 'that', 'from', 'into', 'your',
  'have', 'will', 'are', 'not', 'our', 'all', 'any', 'but', 'can', 'has',
  'was', 'were', 'been', 'being', 'about', 'over', 'under', 'only', 'also',
]);

const PROTECTED_WRITE_BUCKETS = new Set(['preferences', 'learned-skills']);
const UNTRUSTED_SOURCES = new Set([
  'untrusted',
  'external-human',
  'webhook',
  'cross-effort',
  'spark-event',
]);

const UNTRUSTED_TAG_PATTERNS = [
  /<untrusted_external_human_data\b/i,
  /<untrusted_event_data\b/i,
  /<untrusted_cross_effort_data\b/i,
  /\buntrusted_data\s*=\s*["']true["']/i,
];

const REGULATED_MARKER_PATTERNS = [
  {
    kind: 'cui-itar',
    regex: /\bCUI\/\/[A-Za-z0-9 _/-]+\b|\bCUI\b|\bCONTROLLED\s+UNCLASSIFIED\s+INFORMATION\b|\bITAR\b|\bDFARS\s*252\.204-7012\b|\bNIST\s+SP\s+800-171\b|\bEXPORT[\s-]CONTROLLED\b|\bNOFORN\b|\bFOUO\b/,
  },
  {
    kind: 'cui-itar',
    regex: /\b(?:cui\/\/[a-z0-9 _/-]+|controlled\s+unclassified\s+information|dfars\s*252\.204-7012|nist\s+sp\s+800-171|export[\s-]controlled)\b/i,
  },
  {
    kind: 'pci-cvv',
    regex: /\b(?:CVV|CVC|CVV2|CVC2)\s*[:=#]?\s*\d{3,4}\b/i,
  },
  {
    kind: 'pci-pan',
    regex: /\b(?:PAN|PRIMARY\s+ACCOUNT\s+NUMBER|CARD[\s_-]?NUMBER)\s*[:=#]?\s*(?:\d[ -]?){13,19}\b/i,
  },
  {
    kind: 'hipaa-phi',
    regex: /\b(?:ePHI|PHI)\b/,
  },
  {
    kind: 'hipaa-phi',
    regex: /\b(?:HIPAA[\s-]*(?:SAFE[\s-]*HARBOR|PHI|COVERED[\s-]+ENTITY|PATIENT|BAA)|PROTECTED\s+HEALTH\s+INFORMATION)\b|\b(?:MRN|MEDICAL\s+RECORD(?:\s+NUMBER)?|PATIENT[\s_-]?ID|PATIENT\s+NAME|HEALTH\s+PLAN\s+BENEFICIARY)\s*[:=#]\s*[^\s,;]+/i,
  },
  {
    kind: 'ssn',
    regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b|\bSSN\s*[:=#]?\s*\d{3}[-\s]?\d{2}[-\s]?\d{4}\b/i,
  },
];

// Matches candidate 13-19 digit PAN sequences (contiguous or grouped by space/hyphen).
const PAN_CANDIDATE_RE = /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g;
const MAJOR_IIN_PAN_RE =
  /^(?:4\d{12,18}|5[1-5]\d{11,17}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{9,15}|3[47]\d{11,17}|3(?:0[0-5]|[68]\d)\d{10,16}|6(?:011|5\d{2})\d{9,15}|35\d{11,17})$/;
const GROUPED_CARD_RE = /^\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{1,7}$/;

function collectStrings(value, out = [], seen = new WeakSet()) {
  if (typeof value === 'string') {
    if (value) out.push(value);
    return out;
  }
  if (!value || typeof value !== 'object') return out;
  if (seen.has(value)) return out;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out, seen);
  } else {
    for (const val of Object.values(value)) collectStrings(val, out, seen);
  }
  return out;
}

function luhnValid(digits) {
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

function detectPanInText(text) {
  PAN_CANDIDATE_RE.lastIndex = 0;
  let match;
  while ((match = PAN_CANDIDATE_RE.exec(text)) !== null) {
    const raw = match[0].trim();
    const digits = raw.replace(/[ -]/g, '');
    if (digits.length < 13 || digits.length > 19) continue;
    if (/^(\d)\1+$/.test(digits)) continue;
    if (MAJOR_IIN_PAN_RE.test(digits) || GROUPED_CARD_RE.test(raw)) {
      PAN_CANDIDATE_RE.lastIndex = 0;
      return true;
    }
    // Reject bare 13-digit Unix epoch timestamps unless grouped or IIN-matched.
    if (digits.length >= 14 && digits.length <= 19 && luhnValid(digits)) {
      PAN_CANDIDATE_RE.lastIndex = 0;
      return true;
    }
  }
  PAN_CANDIDATE_RE.lastIndex = 0;
  return false;
}

function findRegulatedMarkers(input) {
  const strings = collectStrings(input);
  const found = [];
  const seenKinds = new Set();

  for (const text of strings) {
    for (const check of REGULATED_MARKER_PATTERNS) {
      if (check.regex.test(text) && !seenKinds.has(check.kind)) {
        seenKinds.add(check.kind);
        found.push({ kind: check.kind });
      }
    }
    if (!seenKinds.has('pci-pan') && detectPanInText(text)) {
      seenKinds.add('pci-pan');
      found.push({ kind: 'pci-pan' });
    }
  }
  return found;
}

function containsRegulatedMarkers(input) {
  return findRegulatedMarkers(input).length > 0;
}

function hasUntrustedMarkers(input) {
  const strings = collectStrings(input);
  for (const text of strings) {
    for (const re of UNTRUSTED_TAG_PATTERNS) {
      if (re.test(text)) return true;
    }
  }
  return false;
}

// Hard Compliance Compartment Wall (INV-DC-10): blocks regulated records or markers from
// entering commercial memory or global GRPO pools, and blocks cross-enclave leakage.
function validateCompartmentTransfer(record, targetScope = 'commercial') {
  const targetObj =
    targetScope && typeof targetScope === 'object'
      ? targetScope
      : { scope: String(targetScope || 'commercial') };
  const targetNorm = String(targetObj.scope || 'commercial').trim().toLowerCase();
  const targetIsCommercial =
    targetNorm === 'commercial' ||
    targetNorm === 'default' ||
    targetNorm === 'global' ||
    targetNorm === 'commercial-grpo';

  const recObj = record && typeof record === 'object' ? record : null;
  const recScope = recObj ? String(recObj.scope || '').trim().toLowerCase() : '';
  const recClass = recObj ? String(recObj.classification || '').trim().toLowerCase() : '';
  const recTier =
    recObj && recObj.compartment && typeof recObj.compartment === 'object'
      ? String(recObj.compartment.tier || '').trim().toLowerCase()
      : '';
  const recEnclaveId = recObj ? String(recObj.enclaveId || '').trim().toLowerCase() : '';
  const recAllowExport = recObj ? recObj.allowGlobalExport : undefined;

  if (targetIsCommercial) {
    const regulatedOrigin =
      (REGULATED_TIERS.has(recScope) && recScope) ||
      (REGULATED_TIERS.has(recClass) && recClass) ||
      (REGULATED_TIERS.has(recTier) && recTier) ||
      (recAllowExport === false ? 'restricted-enclave' : null);

    if (regulatedOrigin) {
      return {
        allowed: false,
        code: 'COMPARTMENT_WALL_BLOCKED',
        reason: `Hard Compliance Compartment Wall (INV-DC-10): regulated "${regulatedOrigin}" memory cannot be written, exported, synced, or promoted into commercial scope`,
      };
    }

    const markers = findRegulatedMarkers(record);
    if (markers.length > 0) {
      const kinds = markers.map((m) => m.kind).join(', ');
      return {
        allowed: false,
        code: 'COMPARTMENT_WALL_BLOCKED',
        reason: `Hard Compliance Compartment Wall (INV-DC-10): payload contains regulated marker(s) [${kinds}] and cannot enter commercial memory or global GRPO pool`,
      };
    }
    return { allowed: true, code: 'OK', reason: null };
  }

  // Target is a regulated enclave: prevent cross-compartment or cross-enclave bleed.
  if (REGULATED_TIERS.has(targetNorm)) {
    if (REGULATED_TIERS.has(recScope) && recScope !== targetNorm) {
      return {
        allowed: false,
        code: 'COMPARTMENT_WALL_BLOCKED',
        reason: `Hard Compliance Compartment Wall (INV-DC-10): cannot transfer "${recScope}" record into "${targetNorm}" enclave`,
      };
    }
    if (REGULATED_TIERS.has(recClass) && recClass !== targetNorm) {
      return {
        allowed: false,
        code: 'COMPARTMENT_WALL_BLOCKED',
        reason: `Hard Compliance Compartment Wall (INV-DC-10): cannot downgrade or cross-transfer classification "${recClass}" into "${targetNorm}" enclave`,
      };
    }
    const targetEnclave = String(targetObj.enclaveId || '').trim().toLowerCase();
    if (recEnclaveId && targetEnclave && recEnclaveId !== 'default' && recEnclaveId !== targetEnclave) {
      return {
        allowed: false,
        code: 'COMPARTMENT_WALL_BLOCKED',
        reason: `Hard Compliance Compartment Wall (INV-DC-10): cannot transfer memory from enclave "${recEnclaveId}" into enclave "${targetEnclave}"`,
      };
    }
  }

  return { allowed: true, code: 'OK', reason: null };
}

// Tier 3 Memory Write Authority (Anti-Memory-Poisoning Gate): hard-blocks untrusted payloads
// from mutating durable preferences or learned-skills, and enforces Compartment Wall when scoped.
function validateMemoryWrite(bucket, payload, writeContext = {}) {
  const rawBucket = String(bucket || '').trim().toLowerCase();
  let normBucket = rawBucket;
  if (rawBucket === 'preference' || rawBucket === 'preferences') normBucket = 'preferences';
  else if (
    rawBucket === 'learned-skill' ||
    rawBucket === 'learned-skills' ||
    rawBucket === 'skill' ||
    rawBucket === 'skills'
  ) {
    normBucket = 'learned-skills';
  }

  const ctx = writeContext && typeof writeContext === 'object' ? writeContext : {};
  const payloadObj = payload && typeof payload === 'object' ? payload : null;

  const ctxTrust = String(ctx.trustTier || '').trim().toLowerCase();
  const payloadTrust = payloadObj ? String(payloadObj.trustTier || '').trim().toLowerCase() : '';
  const ctxSource = String(ctx.source || '').trim().toLowerCase();
  const payloadSource = payloadObj ? String(payloadObj.source || '').trim().toLowerCase() : '';

  const isUntrusted =
    hasUntrustedMarkers(payload) ||
    hasUntrustedMarkers(ctx) ||
    ctxTrust === 'untrusted' ||
    payloadTrust === 'untrusted' ||
    UNTRUSTED_SOURCES.has(ctxSource) ||
    UNTRUSTED_SOURCES.has(payloadSource);

  if (PROTECTED_WRITE_BUCKETS.has(normBucket) && isUntrusted) {
    return {
      allowed: false,
      code: 'MEMORY_POISONING_BLOCKED',
      reason: `Memory Write Authority blocked untrusted mutation of durable bucket "${normBucket}" (untrusted envelope tag, trustTier, or source detected)`,
    };
  }

  if (ctx.targetScope !== undefined || ctx.scope !== undefined) {
    const transfer = validateCompartmentTransfer(
      payload,
      ctx.targetScope !== undefined
        ? ctx.targetScope
        : { scope: ctx.scope, enclaveId: ctx.enclaveId }
    );
    if (!transfer.allowed) return transfer;
  }

  return { allowed: true, code: 'OK', reason: null };
}

function makeError(message, code) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function validateSlug(value, label = 'slug') {
  if (typeof value !== 'string' || !SAFE_SLUG_RE.test(value)) {
    throw makeError(
      `Invalid ${label} "${String(value)}": must match ${SAFE_SLUG_RE.toString()} (path traversal blocked)`,
      'INVALID_SLUG'
    );
  }
  return value;
}

function normalizeScope(scope) {
  if (scope === undefined || scope === null || scope === '') {
    return { scope: 'commercial', isRegulated: false };
  }
  const s = String(scope).trim().toLowerCase();
  if (s === 'commercial' || s === 'default') {
    return { scope: 'commercial', isRegulated: false };
  }
  if (REGULATED_TIERS.has(s)) {
    return { scope: s, isRegulated: true };
  }
  if (s === 'regulated' || s === 'enclave') {
    return { scope: s, isRegulated: true };
  }
  throw makeError(
    `Invalid memory scope "${String(scope)}": expected commercial, cmmc, finsec, or hipaa`,
    'INVALID_SCOPE'
  );
}

function normalizeBucket(bucket) {
  const b = String(bucket || '').trim().toLowerCase();
  if (b === 'preference' || b === 'preferences') return 'preferences';
  if (b === 'insight' || b === 'insights') return 'insights';
  if (b === 'learned-skill' || b === 'learned-skills' || b === 'skills' || b === 'skill') {
    return 'learned-skills';
  }
  if (b === 'dead-end' || b === 'dead-ends' || b === 'deadends') return 'dead-ends';
  throw makeError(
    `Invalid memory bucket "${String(bucket)}": expected one of ${BUCKETS.join(', ')}`,
    'INVALID_BUCKET'
  );
}

function clampUnit(value, fallback = 0.5) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(0.0, Math.min(1.0, Number(n.toFixed(4))));
}

function safeIso(value, fallbackIso) {
  const candidate = String(value || '').trim();
  if (candidate && !Number.isNaN(Date.parse(candidate))) {
    return new Date(candidate).toISOString();
  }
  return fallbackIso || new Date().toISOString();
}

function generateRecordId(bucket) {
  const prefixMap = {
    preferences: 'pref',
    insights: 'ins',
    'learned-skills': 'skill',
    'dead-ends': 'de',
    'causal-graph': 'edge',
    'grpo-signals': 'grpo',
  };
  const prefix = prefixMap[bucket] || 'mem';
  return `${prefix}-${Date.now().toString(36)}-${randomBytes(3).toString('hex')}`;
}

function sanitizeMultilineMarkdown(text, maxLen = 12000) {
  const raw = String(text || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const lines = raw.split('\n').map((line) => {
    const match = line.match(/^([ ]*)(.*)$/);
    const indent = match ? match[1] : '';
    const rest = match ? match[2] : line;
    if (!rest.trim()) return '';
    return indent + sanitizeText(rest, 1000);
  });
  return lines.join('\n').trim().slice(0, maxLen);
}

function resolveMemoryPaths({ scope = 'commercial', enclaveId, teamSlug, env = process.env } = {}) {
  const root = path.resolve(crewConfigDir(env));
  const { scope: normScope, isRegulated } = normalizeScope(scope);

  const resolvedTeamSlug =
    teamSlug === undefined ? 'default' : validateSlug(teamSlug, 'teamSlug');
  const resolvedEnclaveId =
    enclaveId === undefined
      ? isRegulated
        ? (REGULATED_TIERS.has(normScope) ? normScope : 'regulated')
        : 'default'
      : validateSlug(enclaveId, 'enclaveId');

  if (isRegulated) {
    const baseDir = path.join(root, 'enclaves', resolvedEnclaveId);
    const agentDir = path.join(baseDir, 'memory', 'agents', PERSONA_ID);
    const teamDir = path.join(baseDir, 'team-memory');
    return {
      root,
      scope: normScope,
      isRegulated: true,
      allowGlobalExport: false,
      enclaveId: resolvedEnclaveId,
      teamSlug: resolvedTeamSlug,
      baseDir,
      agentDir,
      preferencesFile: path.join(agentDir, 'preferences.jsonl'),
      insightsFile: path.join(agentDir, 'insights.jsonl'),
      learnedSkillsDir: path.join(agentDir, 'learned-skills'),
      deadEndsFile: path.join(agentDir, 'dead-ends.jsonl'),
      teamDir,
      canonTruthFile: path.join(teamDir, 'canon-truth.json'),
      causalGraphFile: path.join(teamDir, 'causal-graph.jsonl'),
      grpoSignalsFile: path.join(baseDir, 'grpo-signals.jsonl'),
    };
  }

  const baseDir = path.join(root, 'memory');
  const agentDir = path.join(baseDir, 'agents', PERSONA_ID);
  const teamDir = path.join(baseDir, 'teams', resolvedTeamSlug);
  return {
    root,
    scope: 'commercial',
    isRegulated: false,
    allowGlobalExport: true,
    enclaveId: resolvedEnclaveId,
    teamSlug: resolvedTeamSlug,
    baseDir,
    agentDir,
    preferencesFile: path.join(agentDir, 'preferences.jsonl'),
    insightsFile: path.join(agentDir, 'insights.jsonl'),
    learnedSkillsDir: path.join(agentDir, 'learned-skills'),
    deadEndsFile: path.join(agentDir, 'dead-ends.jsonl'),
    teamDir,
    canonTruthFile: path.join(teamDir, 'canon-truth.json'),
    causalGraphFile: path.join(teamDir, 'causal-graph.jsonl'),
    grpoSignalsFile: path.join(baseDir, 'grpo-signals.jsonl'),
  };
}

function resolveLearnedSkillPath(slug, paths) {
  const validSlug = validateSlug(slug, 'learned-skill slug');
  const dir = path.resolve(paths.learnedSkillsDir);
  const filePath = path.resolve(path.join(dir, `${validSlug}.md`));
  if (!filePath.startsWith(dir + path.sep)) {
    throw makeError(`Learned skill path escapes target directory: ${validSlug}`, 'INVALID_SLUG');
  }
  return filePath;
}

function bucketFileFor(bucket, paths) {
  switch (bucket) {
    case 'preferences':
      return paths.preferencesFile;
    case 'insights':
      return paths.insightsFile;
    case 'dead-ends':
      return paths.deadEndsFile;
    default:
      return null;
  }
}

// Serializes one JSONL record strictly < 4096 bytes UTF-8 with LF-only guarantees (zero \r).
function serializeJsonlLine(record) {
  const clone = { ...record };
  const shrinkOrder = [
    'summary',
    'verifiedOutcome',
    'context',
    'hypothesis',
    'action',
    'failure',
    'avoidance',
    'value',
    'outcomeSummary',
  ];

  let line = JSON.stringify(clone).replace(/\r/g, '');
  let guard = 0;
  while (Buffer.byteLength(line + '\n', 'utf8') >= MAX_JSONL_LINE_BYTES && guard < 24) {
    guard += 1;
    let shrunk = false;
    for (const field of shrinkOrder) {
      if (typeof clone[field] === 'string' && clone[field].length > 24) {
        clone[field] = clone[field].slice(0, Math.max(24, Math.floor(clone[field].length * 0.7)));
        shrunk = true;
      }
    }
    if (!shrunk && Array.isArray(clone.tags) && clone.tags.length > 0) {
      clone.tags = clone.tags.slice(0, Math.max(0, clone.tags.length - 1));
      shrunk = true;
    }
    line = JSON.stringify(clone).replace(/\r/g, '');
    if (!shrunk) break;
  }

  if (Buffer.byteLength(line + '\n', 'utf8') >= MAX_JSONL_LINE_BYTES) {
    throw makeError(
      `JSONL record exceeds hard ${MAX_JSONL_LINE_BYTES}-byte UTF-8 ceiling`,
      'RECORD_TOO_LARGE'
    );
  }
  if (line.includes('\r') || line.includes('\n')) {
    throw makeError('JSONL record must be single-line LF-only (no CR/LF inside payload)', 'INVALID_JSONL');
  }
  return line;
}

function readJsonlFile(filePath) {
  if (!filePath) return [];
  try {
    const raw = readRegularFileSafe(filePath, {
      maxBytes: DEFAULT_MAX_BYTES,
      allowMissing: true,
      label: filePath,
    });
    if (raw === null) return [];
    const records = [];
    for (const line of raw.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed.startsWith('{')) continue;
      try {
        const parsed = JSON.parse(trimmed);
        if (isPlainObject(parsed)) {
          records.push(parsed);
        }
      } catch { /* skip malformed line */ }
    }
    return records;
  } catch {
    return [];
  }
}

function writeJsonlFile(filePath, records) {
  const lines = records.map((rec) => serializeJsonlLine(rec));
  const payload = lines.length > 0 ? lines.join('\n') + '\n' : '';
  atomicWriteFileSync(filePath, payload, { dirMode: 0o700, mode: 0o600 });
}

function buildRecordEnvelope(bucket, input = {}, paths, existing = null) {
  const normBucket = normalizeBucket(bucket);
  const nowIso = new Date().toISOString();
  const base = existing && typeof existing === 'object' ? existing : {};

  const classification =
    paths.isRegulated
      ? paths.scope
      : sanitizeText(String(input.classification || base.classification || 'commercial'), 32).toLowerCase() || 'commercial';

  const trustTier =
    sanitizeText(String(input.trustTier || base.trustTier || 'verified-internal'), 32).toLowerCase() ||
    'verified-internal';

  const envelope = {
    id:
      normBucket === 'learned-skills'
        ? validateSlug(String(input.slug || input.id || base.slug || base.id || ''), 'learned-skill slug')
        : sanitizeText(String(input.id || base.id || generateRecordId(normBucket)), 64),
    personaId: PERSONA_ID,
    bucket: normBucket,
    scope: paths.scope,
    trustTier,
    classification,
    confidence: clampUnit(
      input.confidence !== undefined ? input.confidence : base.confidence,
      0.85
    ),
    grpoScore: clampUnit(
      input.grpoScore !== undefined ? input.grpoScore : base.grpoScore,
      0.5
    ),
    supersedes:
      input.supersedes !== undefined
        ? (input.supersedes ? sanitizeText(String(input.supersedes), 64) : null)
        : (base.supersedes || null),
    createdAtIso: safeIso(base.createdAtIso || input.createdAtIso, nowIso),
    lastConfirmedIso: safeIso(input.lastConfirmedIso || nowIso, nowIso),
    summary: sanitizeText(String(input.summary !== undefined ? input.summary : base.summary || ''), 360),
    tags: sanitizeStringList(
      input.tags !== undefined ? input.tags : base.tags || [],
      16,
      48
    ),
  };

  if (normBucket === 'preferences') {
    const key = sanitizeText(String(input.key !== undefined ? input.key : base.key || envelope.id), 96);
    const value = sanitizeText(String(input.value !== undefined ? input.value : base.value || envelope.summary), 240);
    const staleDaysRaw = Number(
      input.staleAfterDays !== undefined ? input.staleAfterDays : base.staleAfterDays
    );
    envelope.key = key;
    envelope.value = value;
    envelope.pinned =
      input.pinned !== undefined ? Boolean(input.pinned) : Boolean(base.pinned);
    envelope.staleAfterDays =
      Number.isFinite(staleDaysRaw) && staleDaysRaw > 0
        ? Math.floor(staleDaysRaw)
        : DEFAULT_STALE_AFTER_DAYS;
    if (!envelope.summary) {
      envelope.summary = sanitizeText(`${key}: ${value}`, 360);
    }
  } else if (normBucket === 'insights') {
    envelope.context = sanitizeText(String(input.context !== undefined ? input.context : base.context || ''), 280);
    envelope.hypothesis = sanitizeText(String(input.hypothesis !== undefined ? input.hypothesis : base.hypothesis || ''), 280);
    envelope.action = sanitizeText(String(input.action !== undefined ? input.action : base.action || ''), 280);
    envelope.verifiedOutcome = sanitizeText(
      String(input.verifiedOutcome !== undefined ? input.verifiedOutcome : base.verifiedOutcome || ''),
      280
    );
    envelope.pinned =
      input.pinned !== undefined ? Boolean(input.pinned) : Boolean(base.pinned);
    if (!envelope.summary) {
      envelope.summary = sanitizeText(
        [envelope.context, envelope.action, envelope.verifiedOutcome].filter(Boolean).join(' -> '),
        360
      );
    }
  } else if (normBucket === 'dead-ends') {
    const rawSig = input.signature !== undefined ? input.signature : base.signature || envelope.summary || envelope.id;
    envelope.signature = sanitizeText(String(rawSig), 140).toLowerCase();
    envelope.failure = sanitizeText(String(input.failure !== undefined ? input.failure : base.failure || ''), 280);
    envelope.avoidance = sanitizeText(String(input.avoidance !== undefined ? input.avoidance : base.avoidance || ''), 280);
    const occRaw = Number(input.occurrences !== undefined ? input.occurrences : base.occurrences);
    envelope.occurrences = Number.isFinite(occRaw) && occRaw >= 1 ? Math.floor(occRaw) : 1;
    envelope.pinned =
      input.pinned !== undefined ? Boolean(input.pinned) : Boolean(base.pinned);
    if (!envelope.summary) {
      envelope.summary = sanitizeText(
        [envelope.failure, envelope.avoidance].filter(Boolean).join(' — '),
        360
      );
    }
  } else if (normBucket === 'learned-skills') {
    envelope.slug = envelope.id;
    envelope.pinned =
      input.pinned !== undefined ? Boolean(input.pinned) : Boolean(base.pinned);
    envelope.body = sanitizeMultilineMarkdown(
      input.body !== undefined ? input.body : base.body || envelope.summary || ''
    );
    if (!envelope.summary) {
      const firstLine = envelope.body.split('\n').find((l) => l.trim()) || envelope.slug;
      envelope.summary = sanitizeText(firstLine.replace(/^#+\s*/, ''), 360);
    }
  }

  return envelope;
}

// Compact YAML frontmatter serialization & parsing for learned-skills/<slug>.md (zero external deps).
function formatLearnedSkillMarkdown(record) {
  const fmLines = [
    '---',
    `id: ${JSON.stringify(record.id)}`,
    `slug: ${JSON.stringify(record.slug || record.id)}`,
    `personaId: ${JSON.stringify(record.personaId || PERSONA_ID)}`,
    `bucket: ${JSON.stringify('learned-skills')}`,
    `scope: ${JSON.stringify(record.scope || 'commercial')}`,
    `trustTier: ${JSON.stringify(record.trustTier || 'verified-internal')}`,
    `classification: ${JSON.stringify(record.classification || record.scope || 'commercial')}`,
    `confidence: ${clampUnit(record.confidence, 0.85)}`,
    `grpoScore: ${clampUnit(record.grpoScore, 0.5)}`,
    `supersedes: ${record.supersedes ? JSON.stringify(record.supersedes) : 'null'}`,
    `pinned: ${Boolean(record.pinned)}`,
    `createdAtIso: ${JSON.stringify(record.createdAtIso)}`,
    `lastConfirmedIso: ${JSON.stringify(record.lastConfirmedIso)}`,
    `summary: ${JSON.stringify(sanitizeText(record.summary || '', 360))}`,
    `tags: ${JSON.stringify(Array.isArray(record.tags) ? record.tags : [])}`,
    '---',
  ];
  const body = sanitizeMultilineMarkdown(record.body || record.summary || '');
  return `${fmLines.join('\n')}\n\n${body}\n`;
}

function parseYamlScalar(rawValue) {
  const trimmed = String(rawValue || '').trim();
  if (trimmed === 'null' || trimmed === '~' || trimmed === '') return null;
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) return Number(trimmed);
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']'))
  ) {
    try {
      return JSON.parse(trimmed);
    } catch { /* fall through */ }
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function parseLearnedSkillMarkdown(rawText, slug, fallbackScope = 'commercial') {
  const normalized = String(rawText || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const fmMatch = normalized.match(/^---\n([\s\S]*?)\n---\n?([\s\S]*)$/);
  const meta = {};
  let body = normalized.trim();
  if (fmMatch) {
    for (const line of fmMatch[1].split('\n')) {
      const idx = line.indexOf(':');
      if (idx <= 0) continue;
      const key = line.slice(0, idx).trim();
      const val = line.slice(idx + 1).trim();
      if (key) meta[key] = parseYamlScalar(val);
    }
    body = fmMatch[2].trim();
  }
  const nowIso = new Date().toISOString();
  const id = typeof meta.id === 'string' && SAFE_SLUG_RE.test(meta.id) ? meta.id : slug;
  return {
    id,
    slug,
    personaId: PERSONA_ID,
    bucket: 'learned-skills',
    scope: typeof meta.scope === 'string' ? meta.scope : fallbackScope,
    trustTier: typeof meta.trustTier === 'string' ? meta.trustTier : 'verified-internal',
    classification: typeof meta.classification === 'string' ? meta.classification : fallbackScope,
    confidence: clampUnit(meta.confidence, 0.85),
    grpoScore: clampUnit(meta.grpoScore, 0.5),
    supersedes: typeof meta.supersedes === 'string' ? meta.supersedes : null,
    pinned: Boolean(meta.pinned),
    createdAtIso: safeIso(meta.createdAtIso, nowIso),
    lastConfirmedIso: safeIso(meta.lastConfirmedIso, nowIso),
    summary: sanitizeText(String(meta.summary || body.split('\n')[0] || slug), 360),
    tags: Array.isArray(meta.tags) ? sanitizeStringList(meta.tags, 16, 48) : [],
    body,
  };
}

function readLearnedSkills(paths) {
  if (!fs.existsSync(paths.learnedSkillsDir)) return [];
  let entries = [];
  try {
    entries = fs.readdirSync(paths.learnedSkillsDir, { withFileTypes: true });
  } catch {
    return [];
  }
  const records = [];
  for (const ent of entries) {
    if (!ent.isFile() || !ent.name.endsWith('.md')) continue;
    const slug = ent.name.slice(0, -3);
    if (!SAFE_SLUG_RE.test(slug)) continue;
    try {
      const skillPath = path.join(paths.learnedSkillsDir, ent.name);
      const raw = readRegularFileSafe(skillPath, {
        maxBytes: DEFAULT_MAX_BYTES,
        allowMissing: true,
        label: skillPath,
      });
      if (raw !== null) {
        records.push(parseLearnedSkillMarkdown(raw, slug, paths.scope));
      }
    } catch { /* skip unreadable file */ }
  }
  records.sort((a, b) => String(a.createdAtIso).localeCompare(String(b.createdAtIso)));
  return records;
}

// Anti-rut staleness decay: lowers unpinned stale preference confidence without touching pinned: true.
function applyStalenessDecay(records, nowIso) {
  const nowMs = nowIso ? Date.parse(nowIso) : Date.now();
  const safeNowMs = Number.isFinite(nowMs) ? nowMs : Date.now();
  return (Array.isArray(records) ? records : []).map((rec) => {
    if (!rec || typeof rec !== 'object') return rec;
    if (rec.pinned === true) {
      return { ...rec, isStale: false };
    }
    const staleAfterDays =
      Number.isFinite(Number(rec.staleAfterDays)) && Number(rec.staleAfterDays) > 0
        ? Number(rec.staleAfterDays)
        : DEFAULT_STALE_AFTER_DAYS;
    const refMs = Date.parse(rec.lastConfirmedIso || rec.createdAtIso || '');
    if (!Number.isFinite(refMs)) {
      return { ...rec, isStale: false };
    }
    const ageDays = Math.max(0, (safeNowMs - refMs) / MS_PER_DAY);
    if (ageDays <= staleAfterDays) {
      return { ...rec, isStale: false };
    }
    const overdueRatio = (ageDays - staleAfterDays) / staleAfterDays;
    const baseConfidence = clampUnit(rec.confidence, 0.85);
    const decayedConfidence = Math.max(
      0.0,
      Number((baseConfidence - overdueRatio * 0.5).toFixed(4))
    );
    return {
      ...rec,
      confidence: decayedConfidence,
      isStale: true,
    };
  });
}

// HYPERAGENT supersedes resolution: filters out insights superseded by newer records.
function resolveSupersededInsights(insights) {
  const list = Array.isArray(insights) ? insights : [];
  const supersededIds = new Set();
  for (const item of list) {
    if (item && typeof item.supersedes === 'string' && item.supersedes.trim()) {
      supersededIds.add(item.supersedes.trim());
    }
  }
  return {
    active: list.filter((item) => item && !supersededIds.has(item.id)),
    supersededIds,
  };
}

function evictToCap(records, cap, bucket) {
  if (records.length <= cap) return records;
  const supersededIds =
    bucket === 'insights' ? resolveSupersededInsights(records).supersededIds : new Set();

  const ranked = records.map((rec, idx) => ({
    rec,
    idx,
    pinned: rec.pinned === true ? 1 : 0,
    superseded: supersededIds.has(rec.id) ? 1 : 0,
    score: clampUnit(rec.confidence, 0.5) * 0.5 + clampUnit(rec.grpoScore, 0.5) * 0.5,
    ts: Date.parse(rec.lastConfirmedIso || rec.createdAtIso || '') || 0,
  }));

  // Lowest priority first: unpinned before pinned, superseded before active, lower score, older timestamp.
  ranked.sort((a, b) => {
    if (a.pinned !== b.pinned) return a.pinned - b.pinned;
    if (a.superseded !== b.superseded) return b.superseded - a.superseded;
    if (a.score !== b.score) return a.score - b.score;
    if (a.ts !== b.ts) return a.ts - b.ts;
    return a.idx - b.idx;
  });

  const dropSet = new Set(ranked.slice(0, records.length - cap).map((entry) => entry.idx));
  return records.filter((_, idx) => !dropSet.has(idx));
}

function readBucket(bucket, opts = {}) {
  const normBucket = normalizeBucket(bucket);
  const paths = resolveMemoryPaths(opts);
  if (normBucket === 'learned-skills') {
    return readLearnedSkills(paths);
  }
  return readJsonlFile(bucketFileFor(normBucket, paths));
}

// Enforces both Tier 3 Memory Write Authority (anti-poisoning) and Tier 2 Hard Compliance
// Compartment Wall (INV-DC-10) on every write/edit entrypoint so callers cannot bypass them.
function enforceWriteSecurityGates(bucket, payload, paths, writeContext = {}, opts = {}) {
  const mergedCtx = {
    ...(writeContext && typeof writeContext === 'object' ? writeContext : {}),
    ...(opts.trustTier && !(writeContext && writeContext.trustTier) ? { trustTier: opts.trustTier } : {}),
    ...(opts.source && !(writeContext && writeContext.source) ? { source: opts.source } : {}),
    targetScope: {
      scope: paths.scope,
      enclaveId: paths.enclaveId,
      allowGlobalExport: paths.allowGlobalExport,
    },
  };

  const writeCheck = validateMemoryWrite(bucket, payload, mergedCtx);
  if (!writeCheck.allowed) return writeCheck;

  const compartmentCheck = validateCompartmentTransfer(payload, mergedCtx.targetScope);
  if (!compartmentCheck.allowed) return compartmentCheck;

  return { allowed: true, code: 'OK', reason: null };
}

function writeMemory(bucket, payload = {}, opts = {}) {
  const normBucket = normalizeBucket(bucket);
  const paths = resolveMemoryPaths(opts);
  const writeContext = opts.writeContext || {};

  const gate = enforceWriteSecurityGates(normBucket, payload, paths, writeContext, opts);
  if (!gate.allowed) {
    return { ok: false, allowed: false, code: gate.code, reason: gate.reason };
  }

  if (normBucket === 'learned-skills') {
    const slug = validateSlug(
      String(payload.slug || payload.id || ''),
      'learned-skill slug'
    );
    const existingList = readLearnedSkills(paths);
    const existing = existingList.find((item) => item.slug === slug || item.id === slug) || null;
    const record = buildRecordEnvelope('learned-skills', { ...payload, slug, id: slug }, paths, existing);

    const filePath = resolveLearnedSkillPath(slug, paths);
    atomicWriteFileSync(filePath, formatLearnedSkillMarkdown(record), { dirMode: 0o700, mode: 0o600 });

    const after = readLearnedSkills(paths);
    if (after.length > MAX_LEARNED_SKILLS) {
      const kept = evictToCap(after, MAX_LEARNED_SKILLS, 'learned-skills');
      const keptSlugs = new Set(kept.map((item) => item.slug));
      for (const item of after) {
        if (!keptSlugs.has(item.slug)) {
          try {
            fs.unlinkSync(resolveLearnedSkillPath(item.slug, paths));
          } catch { /* ignore */ }
        }
      }
    }

    return { ok: true, allowed: true, bucket: normBucket, path: filePath, record };
  }

  const filePath = bucketFileFor(normBucket, paths);
  const existingList = readJsonlFile(filePath);
  const cap = BUCKET_CAPS[normBucket];

  if (normBucket === 'dead-ends') {
    const normalizedSig = sanitizeText(
      String(payload.signature || payload.summary || payload.failure || ''),
      140
    ).toLowerCase();
    const matchIdx = normalizedSig
      ? existingList.findIndex(
          (item) => String(item.signature || '').trim().toLowerCase() === normalizedSig
        )
      : -1;

    if (matchIdx >= 0) {
      const prev = existingList[matchIdx];
      const merged = buildRecordEnvelope(
        'dead-ends',
        {
          ...payload,
          id: prev.id,
          signature: prev.signature,
          occurrences: (Number(prev.occurrences) || 1) + 1,
          confidence: clampUnit((Number(prev.confidence) || 0.85) + 0.05, 0.9),
          tags: [...(prev.tags || []), ...(payload.tags || [])],
        },
        paths,
        prev
      );
      const nextList = [...existingList];
      nextList[matchIdx] = merged;
      writeJsonlFile(filePath, evictToCap(nextList, cap, normBucket));
      return { ok: true, allowed: true, bucket: normBucket, path: filePath, deduplicated: true, record: merged };
    }
  }

  const existingIdx = payload.id
    ? existingList.findIndex((item) => item.id === payload.id)
    : normBucket === 'preferences' && payload.key
      ? existingList.findIndex(
          (item) => String(item.key || '').toLowerCase() === sanitizeText(String(payload.key), 96).toLowerCase()
        )
      : -1;

  const existing = existingIdx >= 0 ? existingList[existingIdx] : null;
  const record = buildRecordEnvelope(normBucket, payload, paths, existing);

  const nextList = [...existingList];
  if (existingIdx >= 0) {
    nextList[existingIdx] = record;
  } else {
    nextList.push(record);
  }

  const capped = evictToCap(nextList, cap, normBucket);
  writeJsonlFile(filePath, capped);
  return {
    ok: true,
    allowed: true,
    bucket: normBucket,
    path: filePath,
    deduplicated: false,
    record,
  };
}

function addPreference(payload, opts = {}) {
  return writeMemory('preferences', payload, opts);
}

function addInsight(payload, opts = {}) {
  return writeMemory('insights', payload, opts);
}

function addLearnedSkill(payload, opts = {}) {
  return writeMemory('learned-skills', payload, opts);
}

function addDeadEnd(payload, opts = {}) {
  return writeMemory('dead-ends', payload, opts);
}

// Tier 2 Team Shared Memory (canon-truth.json & causal-graph.jsonl).
function sanitizeCanonData(data = {}, paths) {
  const nowIso = new Date().toISOString();
  const safeData = data && typeof data === 'object' && !Array.isArray(data) ? data : {};
  const rules = Array.isArray(safeData.rules)
    ? sanitizeStringList(safeData.rules, 48, 220)
    : [];
  const allowedSpdx = Array.isArray(safeData.allowedSpdx)
    ? sanitizeStringList(safeData.allowedSpdx, 48, 48)
    : [];
  const blockedSpdx = Array.isArray(safeData.blockedSpdx)
    ? sanitizeStringList(safeData.blockedSpdx, 48, 48)
    : [];
  const subprocessors = Array.isArray(safeData.subprocessors)
    ? sanitizeStringList(safeData.subprocessors, 48, 80)
    : [];
  const notes = sanitizeText(String(safeData.notes || safeData.summary || ''), 360);

  return {
    schemaVersion: 1,
    personaId: PERSONA_ID,
    scope: paths.scope,
    enclaveId: paths.isRegulated ? paths.enclaveId : 'default',
    teamSlug: paths.teamSlug,
    allowGlobalExport: paths.allowGlobalExport,
    updatedAtIso: safeIso(safeData.updatedAtIso, nowIso),
    summary: sanitizeText(String(safeData.summary || notes || 'Team compliance canon'), 300),
    rules,
    allowedSpdx,
    blockedSpdx,
    subprocessors,
    notes,
  };
}

function readTeamCanon(opts = {}) {
  const paths = resolveMemoryPaths(opts);
  try {
    const raw = readRegularFileSafe(paths.canonTruthFile, {
      maxBytes: DEFAULT_MAX_BYTES,
      allowMissing: true,
      label: paths.canonTruthFile,
    });
    if (raw === null) return null;
    const parsed = JSON.parse(raw);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function writeTeamCanon(canonData = {}, opts = {}) {
  const paths = resolveMemoryPaths(opts);
  const gate = enforceWriteSecurityGates('team-canon', canonData, paths, opts.writeContext || {}, opts);
  if (!gate.allowed) {
    return { ok: false, allowed: false, code: gate.code, reason: gate.reason };
  }
  const clean = sanitizeCanonData(canonData, paths);
  atomicWriteFileSync(paths.canonTruthFile, JSON.stringify(clean, null, 2) + '\n', {
    dirMode: 0o700,
    mode: 0o600,
  });
  return { ok: true, allowed: true, path: paths.canonTruthFile, canon: clean };
}

function readCausalGraph(opts = {}) {
  const paths = resolveMemoryPaths(opts);
  return readJsonlFile(paths.causalGraphFile);
}

function appendCausalGraphEdge(edge = {}, opts = {}) {
  const paths = resolveMemoryPaths(opts);
  const gate = enforceWriteSecurityGates('causal-graph', edge, paths, opts.writeContext || {}, opts);
  if (!gate.allowed) {
    return { ok: false, allowed: false, code: gate.code, reason: gate.reason };
  }
  const nowIso = new Date().toISOString();
  const record = {
    id: sanitizeText(String(edge.id || generateRecordId('causal-graph')), 64),
    personaId: PERSONA_ID,
    bucket: 'causal-graph',
    scope: paths.scope,
    trustTier: sanitizeText(String(edge.trustTier || 'verified-internal'), 32).toLowerCase() || 'verified-internal',
    classification: paths.scope,
    from: sanitizeText(String(edge.from || PERSONA_ID), 64) || PERSONA_ID,
    to: sanitizeText(String(edge.to || 'rainmaker'), 64) || 'rainmaker',
    relation: sanitizeText(String(edge.relation || 'escalated-to'), 64) || 'escalated-to',
    summary: sanitizeText(String(edge.summary || ''), 360),
    tags: sanitizeStringList(edge.tags || [], 12, 48),
    createdAtIso: safeIso(edge.createdAtIso, nowIso),
  };

  const line = serializeJsonlLine(record);
  appendFileSafe(paths.causalGraphFile, line + '\n', {
    mode: 0o600,
    dirMode: 0o700,
    encoding: 'utf8',
    label: paths.causalGraphFile,
  });
  return { ok: true, allowed: true, path: paths.causalGraphFile, edge: record };
}

// Human Inspector controls across all 4 Tier 1 buckets (including learned-skills/<slug>.md).
function findRecordById(id, paths) {
  const needle = String(id || '').trim();
  if (!needle) return null;

  for (const bucket of ['preferences', 'insights', 'dead-ends']) {
    const filePath = bucketFileFor(bucket, paths);
    const list = readJsonlFile(filePath);
    const index = list.findIndex((item) => item && item.id === needle);
    if (index >= 0) {
      return { bucket, filePath, list, index, record: list[index] };
    }
  }

  const skills = readLearnedSkills(paths);
  const skill = skills.find((item) => item.id === needle || item.slug === needle);
  if (skill) {
    return {
      bucket: 'learned-skills',
      filePath: resolveLearnedSkillPath(skill.slug, paths),
      list: skills,
      index: skills.indexOf(skill),
      record: skill,
    };
  }
  return null;
}

function inspectMemories(opts = {}) {
  const paths = resolveMemoryPaths(opts);
  const rawPrefs = readJsonlFile(paths.preferencesFile);
  const preferences = applyStalenessDecay(rawPrefs, opts.nowIso);
  const rawInsights = readJsonlFile(paths.insightsFile);
  const { supersededIds } = resolveSupersededInsights(rawInsights);
  const insights = rawInsights.map((item) => ({
    ...item,
    superseded: supersededIds.has(item.id),
  }));
  const learnedSkills = readLearnedSkills(paths);
  const deadEnds = readJsonlFile(paths.deadEndsFile);

  const counts = {
    preferences: preferences.length,
    insights: insights.length,
    'learned-skills': learnedSkills.length,
    'dead-ends': deadEnds.length,
    total: preferences.length + insights.length + learnedSkills.length + deadEnds.length,
  };

  const lines = [
    `RedLine 3-Tier Memory Inspector (scope=${paths.scope}${paths.isRegulated ? `, enclave=${paths.enclaveId}` : ''}, team=${paths.teamSlug}):`,
    `Buckets: preferences=${counts.preferences}/${MAX_PREFERENCES}, insights=${counts.insights}/${MAX_INSIGHTS}, learned-skills=${counts['learned-skills']}/${MAX_LEARNED_SKILLS}, dead-ends=${counts['dead-ends']}/${MAX_DEAD_ENDS}`,
  ];

  const appendBucketLines = (label, items) => {
    if (items.length === 0) return;
    lines.push(`[${label}]`);
    for (const item of items) {
      const flags = [];
      if (item.pinned) flags.push('pinned');
      if (item.superseded) flags.push('superseded');
      if (item.isStale) flags.push('stale');
      if (item.occurrences && item.occurrences > 1) flags.push(`x${item.occurrences}`);
      const meta = flags.length ? ` (${flags.join(',')})` : '';
      lines.push(
        `- ${item.id}${meta} [conf=${clampUnit(item.confidence, 0.85).toFixed(2)}, grpo=${clampUnit(item.grpoScore, 0.5).toFixed(2)}]: ${sanitizeText(item.summary || '', 160)}`
      );
    }
  };

  appendBucketLines('preferences', preferences);
  appendBucketLines('insights', insights);
  appendBucketLines('learned-skills', learnedSkills);
  appendBucketLines('dead-ends', deadEnds);

  if (counts.total === 0) {
    lines.push('No stored RedLine memories in this scope yet.');
  }

  return {
    scope: paths.scope,
    isRegulated: paths.isRegulated,
    enclaveId: paths.enclaveId,
    teamSlug: paths.teamSlug,
    paths,
    counts,
    buckets: {
      preferences,
      insights,
      'learned-skills': learnedSkills,
      'dead-ends': deadEnds,
    },
    summaryText: lines.join('\n'),
  };
}

const listMemories = inspectMemories;

function pinMemory(idOrOpts, pinnedArg, optsArg) {
  let id;
  let pinned = true;
  let opts = {};

  if (idOrOpts && typeof idOrOpts === 'object') {
    id = idOrOpts.id;
    pinned = idOrOpts.pinned !== undefined ? Boolean(idOrOpts.pinned) : true;
    opts = idOrOpts;
  } else {
    id = idOrOpts;
    if (pinnedArg && typeof pinnedArg === 'object') {
      opts = pinnedArg;
      pinned = pinnedArg.pinned !== undefined ? Boolean(pinnedArg.pinned) : true;
    } else {
      pinned = pinnedArg !== undefined ? Boolean(pinnedArg) : true;
      opts = optsArg || {};
    }
  }

  const paths = resolveMemoryPaths(opts);
  const found = findRecordById(id, paths);
  if (!found) {
    return { ok: false, code: 'NOT_FOUND', reason: `Memory "${String(id || '')}" not found in scope ${paths.scope}` };
  }

  const gate = enforceWriteSecurityGates(found.bucket, { pinned: Boolean(pinned) }, paths, opts.writeContext || {}, opts);
  if (!gate.allowed) {
    return { ok: false, allowed: false, code: gate.code, reason: gate.reason };
  }

  const nowIso = new Date().toISOString();
  const updated = {
    ...found.record,
    pinned: Boolean(pinned),
    lastConfirmedIso: nowIso,
  };

  if (found.bucket === 'learned-skills') {
    atomicWriteFileSync(found.filePath, formatLearnedSkillMarkdown(updated), { dirMode: 0o700, mode: 0o600 });
  } else {
    const nextList = [...found.list];
    nextList[found.index] = updated;
    writeJsonlFile(found.filePath, nextList);
  }

  return { ok: true, id: updated.id, bucket: found.bucket, pinned: updated.pinned, record: updated };
}

function editMemory(idOrOpts, updatesArg, optsArg) {
  let id;
  let updates;
  let opts = {};

  if (idOrOpts && typeof idOrOpts === 'object') {
    id = idOrOpts.id;
    updates =
      idOrOpts.updates !== undefined
        ? idOrOpts.updates
        : idOrOpts.text !== undefined
          ? idOrOpts.text
          : idOrOpts;
    opts = idOrOpts;
  } else {
    id = idOrOpts;
    updates = updatesArg;
    opts = optsArg || {};
  }

  const paths = resolveMemoryPaths(opts);
  const found = findRecordById(id, paths);
  if (!found) {
    return { ok: false, code: 'NOT_FOUND', reason: `Memory "${String(id || '')}" not found in scope ${paths.scope}` };
  }

  const patchObj =
    typeof updates === 'string'
      ? found.bucket === 'learned-skills'
        ? { summary: updates.split('\n')[0], body: updates }
        : found.bucket === 'preferences'
          ? { summary: updates, value: updates }
          : { summary: updates }
      : (updates && typeof updates === 'object' ? updates : {});

  const gate = enforceWriteSecurityGates(found.bucket, patchObj, paths, opts.writeContext || {}, opts);
  if (!gate.allowed) {
    return { ok: false, allowed: false, code: gate.code, reason: gate.reason };
  }

  const merged = buildRecordEnvelope(
    found.bucket,
    {
      ...patchObj,
      id: found.record.id,
      ...(found.bucket === 'learned-skills' ? { slug: found.record.slug } : {}),
      lastConfirmedIso: new Date().toISOString(),
    },
    paths,
    found.record
  );

  if (found.bucket === 'learned-skills') {
    atomicWriteFileSync(found.filePath, formatLearnedSkillMarkdown(merged), { dirMode: 0o700, mode: 0o600 });
  } else {
    const nextList = [...found.list];
    nextList[found.index] = merged;
    writeJsonlFile(found.filePath, nextList);
  }

  return { ok: true, allowed: true, id: merged.id, bucket: found.bucket, record: merged };
}

function forgetMemory(idOrOpts, optsArg) {
  let id;
  let opts = {};
  if (idOrOpts && typeof idOrOpts === 'object') {
    id = idOrOpts.id;
    opts = idOrOpts;
  } else {
    id = idOrOpts;
    opts = optsArg || {};
  }

  const paths = resolveMemoryPaths(opts);
  const found = findRecordById(id, paths);
  if (!found) {
    return { ok: false, code: 'NOT_FOUND', reason: `Memory "${String(id || '')}" not found in scope ${paths.scope}` };
  }

  if (found.bucket === 'learned-skills') {
    try {
      if (fs.existsSync(found.filePath)) fs.unlinkSync(found.filePath);
    } catch { /* ignore */ }
  } else {
    const nextList = found.list.filter((_, idx) => idx !== found.index);
    writeJsonlFile(found.filePath, nextList);
  }

  return { ok: true, id: found.record.id, bucket: found.bucket, removed: true };
}

function resetMemory(opts = {}) {
  const paths = resolveMemoryPaths(opts);
  const keepPinned = opts.keepPinned !== false;
  const targetBuckets = Array.isArray(opts.buckets) && opts.buckets.length > 0
    ? opts.buckets.map((b) => normalizeBucket(b))
    : [...BUCKETS];

  let removedCount = 0;
  let keptCount = 0;

  for (const bucket of targetBuckets) {
    if (bucket === 'learned-skills') {
      const skills = readLearnedSkills(paths);
      for (const skill of skills) {
        if (keepPinned && skill.pinned === true) {
          keptCount += 1;
        } else {
          try {
            fs.unlinkSync(resolveLearnedSkillPath(skill.slug, paths));
            removedCount += 1;
          } catch { /* ignore */ }
        }
      }
      continue;
    }

    const filePath = bucketFileFor(bucket, paths);
    if (!fs.existsSync(filePath)) continue;
    const list = readJsonlFile(filePath);
    const kept = keepPinned ? list.filter((item) => item && item.pinned === true) : [];
    removedCount += Math.max(0, list.length - kept.length);
    keptCount += kept.length;
    writeJsonlFile(filePath, kept);
  }

  return {
    ok: true,
    scope: paths.scope,
    enclaveId: paths.enclaveId,
    keepPinned,
    removedCount,
    keptCount,
  };
}

// Tier 3 Training-Free GRPO Passive Scoring (scope-isolated grpo-signals.jsonl).
function readGrpoSignals(opts = {}) {
  const paths = resolveMemoryPaths(opts);
  return readJsonlFile(paths.grpoSignalsFile);
}

function recordGrpoSignal({
  memoryId,
  signal,
  outcomeSummary = '',
  scope = 'commercial',
  enclaveId,
  teamSlug,
  env = process.env,
  writeContext = {},
} = {}) {
  const normSignal = String(signal || '').trim().toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(GRPO_SIGNAL_DELTAS, normSignal)) {
    return {
      ok: false,
      allowed: false,
      code: 'INVALID_GRPO_SIGNAL',
      reason: `Unknown GRPO signal "${String(signal || '')}". Expected one of: ${Object.keys(GRPO_SIGNAL_DELTAS).join(', ')}`,
    };
  }

  const paths = resolveMemoryPaths({ scope, enclaveId, teamSlug, env });

  // Enforce Hard Compliance Compartment Wall (never leak regulated signals into commercial global pool).
  const transfer = validateCompartmentTransfer(
    {
      memoryId,
      signal: normSignal,
      outcomeSummary,
      ...(writeContext && typeof writeContext === 'object' ? writeContext : {}),
    },
    {
      scope: paths.scope,
      enclaveId: paths.enclaveId,
      allowGlobalExport: paths.allowGlobalExport,
    }
  );
  if (!transfer.allowed) {
    return { ok: false, allowed: false, code: transfer.code, reason: transfer.reason };
  }

  const delta = GRPO_SIGNAL_DELTAS[normSignal];
  const nowIso = new Date().toISOString();
  const found = memoryId ? findRecordById(memoryId, paths) : null;

  let previousScore = null;
  let nextScore = clampUnit(0.5 + delta, 0.5);
  let updatedMemory = null;

  if (found) {
    previousScore = clampUnit(found.record.grpoScore, 0.5);
    nextScore = clampUnit(previousScore + delta, previousScore);
    updatedMemory = {
      ...found.record,
      grpoScore: nextScore,
      ...(delta > 0 ? { lastConfirmedIso: nowIso } : {}),
    };
    if (found.bucket === 'learned-skills') {
      atomicWriteFileSync(found.filePath, formatLearnedSkillMarkdown(updatedMemory), {
        dirMode: 0o700,
        mode: 0o600,
      });
    } else {
      const nextList = [...found.list];
      nextList[found.index] = updatedMemory;
      writeJsonlFile(found.filePath, nextList);
    }
  }

  const cleanOutcome = sanitizeText(String(outcomeSummary || ''), 280);
  const signalRecord = {
    id: generateRecordId('grpo-signals'),
    personaId: PERSONA_ID,
    bucket: 'grpo-signals',
    memoryId: memoryId ? sanitizeText(String(memoryId), 64) : null,
    signal: normSignal,
    delta,
    previousScore,
    nextScore,
    scope: paths.scope,
    trustTier: 'verified-internal',
    classification: paths.scope,
    confidence: 1.0,
    grpoScore: nextScore,
    supersedes: null,
    createdAtIso: nowIso,
    lastConfirmedIso: nowIso,
    summary: sanitizeText(
      cleanOutcome || `GRPO signal ${normSignal} (${delta >= 0 ? '+' : ''}${delta.toFixed(2)})`,
      360
    ),
    outcomeSummary: cleanOutcome,
    tags: sanitizeStringList(['grpo', normSignal, paths.scope], 12, 48),
  };

  const line = serializeJsonlLine(signalRecord);
  appendFileSafe(paths.grpoSignalsFile, line + '\n', {
    mode: 0o600,
    dirMode: 0o700,
    encoding: 'utf8',
    label: paths.grpoSignalsFile,
  });

  return {
    ok: true,
    allowed: true,
    filePath: paths.grpoSignalsFile,
    signalRecord,
    updatedMemory,
    previousScore,
    nextScore,
  };
}

// Tier 3 Deviation-Driven Token-Bounded Memory Selection (<= 1500 tok default, <= 2500 tok hard cap).
function extractTokens(input) {
  const text = Array.isArray(input) ? input.join(' ') : String(input || '');
  const tokens = new Set();
  for (const part of text.toLowerCase().split(/[^a-z0-9._-]+/)) {
    const trimmed = part.replace(/^[-._]+/, '').replace(/(?<![-._])[-._]+$/, '');
    if (trimmed.length >= 2 && !QUERY_STOPWORDS.has(trimmed)) {
      tokens.add(trimmed);
    }
    for (const sub of trimmed.split(/[._-]+/)) {
      if (sub.length >= 2 && !QUERY_STOPWORDS.has(sub)) {
        tokens.add(sub);
      }
    }
  }
  return tokens;
}

function extractFileTokens(files) {
  const list = Array.isArray(files) ? files : files ? [files] : [];
  const tokens = new Set();
  for (const f of list) {
    const norm = String(f || '').replace(/\\/g, '/').trim().toLowerCase();
    if (!norm) continue;
    const base = path.posix.basename(norm);
    if (base) tokens.add(base);
    for (const tok of extractTokens(norm)) tokens.add(tok);
  }
  return tokens;
}

function searchableTokensForRecord(record) {
  const fields = [
    record.id,
    record.slug,
    record.summary,
    record.key,
    record.value,
    record.context,
    record.hypothesis,
    record.action,
    record.verifiedOutcome,
    record.signature,
    record.failure,
    record.avoidance,
    record.body,
    ...(Array.isArray(record.tags) ? record.tags : []),
  ];
  return extractTokens(fields.filter(Boolean).join(' '));
}

function scoreMemoryCandidate(record, queryTokens, fileTokens, domainTokens, nowMs) {
  const recTokens = searchableTokensForRecord(record);
  const tagSet = new Set(
    (Array.isArray(record.tags) ? record.tags : []).map((t) => String(t).toLowerCase())
  );

  let domainHits = 0;
  for (const tok of domainTokens) {
    if (tagSet.has(tok) || recTokens.has(tok)) domainHits += 1;
  }

  let fileHits = 0;
  for (const tok of fileTokens) {
    if (recTokens.has(tok)) fileHits += 1;
  }

  let keywordHits = 0;
  for (const tok of queryTokens) {
    if (recTokens.has(tok)) keywordHits += 1;
  }

  const refMs = Date.parse(record.lastConfirmedIso || record.createdAtIso || '');
  const ageDays = Number.isFinite(refMs) ? Math.max(0, (nowMs - refMs) / MS_PER_DAY) : 90;
  const recencyBoost = Math.max(0, 0.15 * (1 - Math.min(ageDays, 90) / 90));
  const grpoBoost = clampUnit(record.grpoScore, 0.5) * 0.45;
  const confBoost = clampUnit(record.confidence, 0.85) * 0.20;
  const pinnedBoost = record.pinned === true ? 0.55 : 0;
  const recurrenceBoost =
    record.bucket === 'dead-ends' && Number(record.occurrences) > 1
      ? Math.min(0.20, (Number(record.occurrences) - 1) * 0.05)
      : 0;

  const relevanceBoost =
    Math.min(0.80, domainHits * 0.40) +
    Math.min(0.80, fileHits * 0.30) +
    Math.min(1.00, keywordHits * 0.20);

  return Number(
    (relevanceBoost + grpoBoost + confBoost + pinnedBoost + recencyBoost + recurrenceBoost).toFixed(4)
  );
}

function formatMemoryBullet(record) {
  const grpo = clampUnit(record.grpoScore, 0.5).toFixed(2);
  const pinTag = record.pinned ? '|pinned' : '';
  const tags =
    Array.isArray(record.tags) && record.tags.length > 0
      ? ` [${record.tags.slice(0, 4).join(',')}]`
      : '';

  if (record.bucket === 'preferences') {
    const detail = sanitizeText(
      record.key && record.value ? `${record.key}=${record.value}` : record.summary || '',
      180
    );
    return `- [pref${pinTag}|grpo=${grpo}] (${record.id}) ${detail}${tags}`;
  }
  if (record.bucket === 'insights') {
    const detail = sanitizeText(record.summary || record.action || record.verifiedOutcome || '', 190);
    return `- [insight${pinTag}|grpo=${grpo}] (${record.id}) ${detail}${tags}`;
  }
  if (record.bucket === 'learned-skills') {
    const detail = sanitizeText(record.summary || record.slug || '', 190);
    return `- [skill${pinTag}|grpo=${grpo}] (${record.slug || record.id}) ${detail}${tags}`;
  }
  const occTag = Number(record.occurrences) > 1 ? ` x${Math.floor(record.occurrences)}` : '';
  const detail = sanitizeText(
    record.signature && record.avoidance
      ? `${record.signature}: ${record.avoidance}`
      : record.summary || record.failure || '',
    190
  );
  return `- [dead-end${occTag}${pinTag}|grpo=${grpo}] (${record.id}) ${detail}${tags}`;
}

function selectRelevantMemoriesDetailed({
  taskText = '',
  files = [],
  domain = '',
  scope = 'commercial',
  enclaveId,
  teamSlug,
  maxTokens = DEFAULT_MEMORY_MAX_TOKENS,
  nowIso,
  env = process.env,
} = {}) {
  const paths = resolveMemoryPaths({ scope, enclaveId, teamSlug, env });
  const reqTokens = Number(maxTokens);
  const effectiveTokens =
    Number.isFinite(reqTokens) && reqTokens > 0
      ? Math.min(reqTokens, HARD_MEMORY_MAX_TOKENS)
      : DEFAULT_MEMORY_MAX_TOKENS;
  const maxChars = Math.max(0, Math.floor(effectiveTokens * CHARS_PER_TOKEN));

  const nowMs = nowIso && !Number.isNaN(Date.parse(nowIso)) ? Date.parse(nowIso) : Date.now();
  const queryTokens = extractTokens(taskText);
  const fileTokens = extractFileTokens(files);
  const domainTokens = extractTokens(domain);

  // Read strictly from authorized scope only (commercial OR matching enclaveId).
  const rawPrefs = applyStalenessDecay(readJsonlFile(paths.preferencesFile), nowIso);
  const activePrefs = rawPrefs.filter(
    (rec) => rec && (rec.pinned === true || clampUnit(rec.confidence, 0) > 0)
  );

  const { active: activeInsightsRaw } = resolveSupersededInsights(readJsonlFile(paths.insightsFile));
  const activeInsights = activeInsightsRaw.filter(
    (rec) => rec && (rec.pinned === true || clampUnit(rec.confidence, 0) > 0)
  );

  const rawSkills = readLearnedSkills(paths);
  const supersededSkillIds = new Set(
    rawSkills.map((s) => s.supersedes).filter((id) => typeof id === 'string' && id.trim())
  );
  const activeSkills = rawSkills.filter(
    (rec) =>
      rec &&
      !supersededSkillIds.has(rec.id) &&
      !supersededSkillIds.has(rec.slug) &&
      (rec.pinned === true || clampUnit(rec.confidence, 0) > 0)
  );

  const activeDeadEnds = readJsonlFile(paths.deadEndsFile).filter(
    (rec) => rec && (rec.pinned === true || clampUnit(rec.confidence, 0) > 0)
  );

  const candidates = [...activePrefs, ...activeInsights, ...activeSkills, ...activeDeadEnds]
    .map((record) => ({
      record,
      score: scoreMemoryCandidate(record, queryTokens, fileTokens, domainTokens, nowMs),
    }))
    .sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      const pinDiff = (b.record.pinned ? 1 : 0) - (a.record.pinned ? 1 : 0);
      if (pinDiff !== 0) return pinDiff;
      const grpoDiff = clampUnit(b.record.grpoScore, 0.5) - clampUnit(a.record.grpoScore, 0.5);
      if (grpoDiff !== 0) return grpoDiff;
      return String(b.record.lastConfirmedIso || '').localeCompare(String(a.record.lastConfirmedIso || ''));
    });

  const canon = readTeamCanon({ scope, enclaveId, teamSlug, env });
  if (candidates.length === 0 && !canon) {
    return {
      digest: '',
      selected: [],
      omittedCount: 0,
      charCount: 0,
      maxChars,
      estimatedTokens: 0,
      maxTokens: effectiveTokens,
      scope: paths.scope,
      enclaveId: paths.enclaveId,
    };
  }

  const header = `## RedLine 3-Tier Memory Digest (scope=${paths.scope}${paths.isRegulated ? `, enclave=${paths.enclaveId}` : ''})`;
  if (maxChars === 0) {
    return {
      digest: '',
      selected: [],
      omittedCount: candidates.length,
      charCount: 0,
      maxChars: 0,
      estimatedTokens: 0,
      maxTokens: effectiveTokens,
      scope: paths.scope,
      enclaveId: paths.enclaveId,
    };
  }

  const lines = [];
  let usedChars = 0;

  const tryPush = (line) => {
    const addition = (lines.length > 0 ? 1 : 0) + line.length;
    if (usedChars + addition <= maxChars) {
      lines.push(line);
      usedChars += addition;
      return true;
    }
    return false;
  };

  if (!tryPush(header)) {
    const clipped = header.slice(0, maxChars);
    return {
      digest: clipped,
      selected: [],
      omittedCount: candidates.length,
      charCount: clipped.length,
      maxChars,
      estimatedTokens: Math.ceil(clipped.length / CHARS_PER_TOKEN),
      maxTokens: effectiveTokens,
      scope: paths.scope,
      enclaveId: paths.enclaveId,
    };
  }

  if (canon) {
    const canonParts = [sanitizeText(canon.summary || 'Team canon active', 140)];
    if (Array.isArray(canon.blockedSpdx) && canon.blockedSpdx.length > 0) {
      canonParts.push(`blockedSpdx=${canon.blockedSpdx.slice(0, 6).join(',')}`);
    }
    if (Array.isArray(canon.rules) && canon.rules.length > 0) {
      canonParts.push(`rules=${canon.rules.slice(0, 2).join('; ')}`);
    }
    tryPush(`- [team-canon] ${sanitizeText(canonParts.join(' | '), 220)}`);
  }

  const selected = [];
  for (const entry of candidates) {
    const bullet = formatMemoryBullet(entry.record);
    if (tryPush(bullet)) {
      selected.push({ ...entry.record, relevanceScore: entry.score });
    } else {
      const remaining = maxChars - usedChars - (lines.length > 0 ? 1 : 0);
      if (remaining >= 48) {
        const clipped = bullet.slice(0, remaining - 3).trimEnd() + '...';
        if (tryPush(clipped)) {
          selected.push({ ...entry.record, relevanceScore: entry.score, truncated: true });
        }
      }
      break;
    }
  }

  let digest = lines.join('\n');
  if (digest.length > maxChars) {
    digest = digest.slice(0, maxChars);
  }

  return {
    digest,
    selected,
    omittedCount: Math.max(0, candidates.length - selected.length),
    charCount: digest.length,
    maxChars,
    estimatedTokens: Math.ceil(digest.length / CHARS_PER_TOKEN),
    maxTokens: effectiveTokens,
    scope: paths.scope,
    enclaveId: paths.enclaveId,
  };
}

function selectRelevantMemories(opts = {}) {
  return selectRelevantMemoriesDetailed(opts).digest;
}

module.exports = {
  PERSONA_ID,
  SAFE_SLUG_RE,
  MAX_JSONL_LINE_BYTES,
  MAX_PREFERENCES,
  MAX_INSIGHTS,
  MAX_LEARNED_SKILLS,
  MAX_DEAD_ENDS,
  BUCKET_CAPS,
  BUCKETS,
  DEFAULT_STALE_AFTER_DAYS,
  DEFAULT_MEMORY_MAX_TOKENS,
  HARD_MEMORY_MAX_TOKENS,
  CHARS_PER_TOKEN,
  GRPO_SIGNAL_DELTAS,
  REGULATED_TIERS,
  PROTECTED_WRITE_BUCKETS,
  UNTRUSTED_SOURCES,
  validateSlug,
  normalizeScope,
  normalizeBucket,
  resolveMemoryPaths,
  resolveLearnedSkillPath,
  findRegulatedMarkers,
  containsRegulatedMarkers,
  hasUntrustedMarkers,
  validateCompartmentTransfer,
  validateMemoryWrite,
  serializeJsonlLine,
  buildRecordEnvelope,
  formatLearnedSkillMarkdown,
  parseLearnedSkillMarkdown,
  applyStalenessDecay,
  resolveSupersededInsights,
  readBucket,
  writeMemory,
  addPreference,
  addInsight,
  addLearnedSkill,
  addDeadEnd,
  readTeamCanon,
  writeTeamCanon,
  readCausalGraph,
  appendCausalGraphEdge,
  inspectMemories,
  listMemories,
  pinMemory,
  editMemory,
  forgetMemory,
  resetMemory,
  readGrpoSignals,
  recordGrpoSignal,
  selectRelevantMemories,
  selectRelevantMemoriesDetailed,
};
