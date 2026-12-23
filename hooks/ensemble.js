'use strict';
// Dynamic N-Persona Crew Universe Presence Discovery & Ensemble Coexistence Helper (`hooks/ensemble.js`).
// Implements Crew/docs/11 §4.1 (canonical 13-persona fallback order) and §4.5
// (Dynamic Self-Describing Persona Manifest & Drop-In Presence Registry):
//
// 1. Dynamic Registry Discovery (`$CREW_CONFIG_DIR/registry/personas/*.json`):
//    - Merges all valid drop-in persona descriptors with the built-in 13-persona
//      fallback map (headhoncho:10 .. dealmaker:130).
//    - Enforces all §4.5 anti-hijack invariants on load:
//      * Rejects symlinks (`lstatSync().isSymbolicLink()` + `O_NOFOLLOW`),
//        files > 32768 bytes, NUL bytes, secrets/URLs/local paths, invalid JSON,
//        prototype-pollution keys, invalid `id` (`^[a-z][a-z0-9-]{1,47}$`),
//        reserved IDs (`.crew.json` / `.ai-audit` spoofing), and any
//        `storeFile !== "." + id + ".json"`.
//      * Clamps any non-core/unsigned descriptor (`kind !== "universal"` or `id`
//        outside the official 13 core IDs) whose `pipelinePriority < 200` to `200`.
//      * Prevents core universal personas from lowering priority below canonical rank.
//    - Sorts all peers deterministically by `(pipelinePriority ASC, id ASC)`.
// 2. Singleton / Solo Persona vs. Multi-Peer Ensemble:
//    - Elects a single deterministic Ensemble Leader across ANY N personas.
//    - Exposes `installedPeers`, `leaderId`, `isEnsembleLeader`, `peerOrder`,
//      and dynamic sibling store sets for `hooks/guard.js`.

const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  DEFAULT_MAX_BYTES,
  isPlainObject,
  assertRealOrMissingNoSymlink,
  readJsonObjectSafe,
} = require('../lib/fs-safe');

const SUPPORTED_ENSEMBLE_HARNESSES = Object.freeze([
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

const HARNESS_ALIASES = Object.freeze({
  claude: 'claude',
  'claude-code': 'claude',
  claudecode: 'claude',
  codex: 'codex',
  'openai-codex': 'codex',
  grok: 'grok',
  'grok-cli': 'grok',
  antigravity: 'antigravity',
  agy: 'antigravity',
  'antigravity-cli': 'antigravity',
  cursor: 'cursor',
  'cursor-agent': 'cursor',
  copilot: 'copilot',
  'github-copilot': 'copilot',
  gemini: 'gemini',
  'gemini-cli': 'gemini',
  pi: 'pi',
  omp: 'pi',
  'oh-my-pi': 'pi',
  opencode: 'opencode',
  kilo: 'opencode',
  kilocode: 'opencode',
  crew: 'crew',
  'crew-app': 'crew',
});

// Layer 2 (<1 ms) runtime harness detection (matching Crew/scripts/crew-ensemble.js & harness-detect.js).
// Zero filesystem reads, zero subprocesses.
function detectHarness(env = process.env) {
  const safe = env || {};
  if (typeof safe.CREW_HARNESS === 'string' && safe.CREW_HARNESS.trim()) {
    const key = safe.CREW_HARNESS.trim().toLowerCase().replace(/[_\s]+/g, '-');
    if (Object.prototype.hasOwnProperty.call(HARNESS_ALIASES, key)) {
      return HARNESS_ALIASES[key];
    }
    return key;
  }
  if (safe.CLAUDE_PLUGIN_ROOT || safe.CLAUDECODE || safe.CLAUDE_CODE_ENTRYPOINT) return 'claude';
  if (safe.CODEX_THREAD_ID || safe.CODEX_SANDBOX || safe.CODEX_CI) return 'codex';
  if (safe.GROK_SESSION_ID || safe.GROK_WORKSPACE_ROOT || safe.GROK_HOOK_EVENT) return 'grok';
  if (safe.ANTIGRAVITY_CLI || safe.ANTIGRAVITY_AGENT || safe.AGY_SESSION_ID) return 'antigravity';
  if (safe.CURSOR_PLUGIN_ROOT || safe.CURSOR_TRACE_ID) return 'cursor';
  if (safe.COPILOT_CLI || safe.GITHUB_COPILOT_CLI) return 'copilot';
  if (safe.GEMINI_CLI || safe.GEMINI_EXTENSION_ROOT) return 'gemini';
  if (safe.PI_CODING_AGENT_DIR || safe.OMP_SESSION_ID) return 'pi';
  if (safe.OPENCODE_SESSION_ID || safe.KILO_SESSION_ID) return 'opencode';
  if (safe.CREW_APP || safe.CREW_RUN_ID) return 'crew';
  return null;
}

const CORE_PERSONA_PRIORITIES = Object.freeze({
  headhoncho: 10,
  rainmaker: 20,
  propellerhead: 30,
  neckbeard: 40,
  hipster: 50,
  edgelord: 60,
  infrasmith: 70,
  storyteller: 80,
  cloutchaser: 90,
  userchamp: 100,
  redline: 110,
  measureup: 120,
  dealmaker: 130,
});

const CREW_PIPELINE_ORDER = Object.keys(CORE_PERSONA_PRIORITIES);

const OFFICIAL_CORE_IDS = new Set(CREW_PIPELINE_ORDER);

const CREW_STORE_FILES = {
  headhoncho: '.headhoncho.json',
  rainmaker: '.rainmaker.json',
  propellerhead: '.propellerhead.json',
  neckbeard: '.neckbeard.json',
  hipster: '.hipster.json',
  edgelord: '.edgelord.json',
  infrasmith: '.infrasmith.json',
  storyteller: '.storyteller.json',
  cloutchaser: '.cloutchaser.json',
  userchamp: '.userchamp.json',
  redline: '.redline.json',
  measureup: '.measureup.json',
  dealmaker: '.dealmaker.json',
};

const CORE_HANDLES = Object.freeze({
  headhoncho: 'HeadHoncho',
  rainmaker: 'RainMaker',
  propellerhead: 'PropellerHead',
  neckbeard: 'NeckBeard',
  hipster: 'Hipster',
  edgelord: 'EdgeLord',
  infrasmith: 'InfraSmith',
  storyteller: 'StoryTeller',
  cloutchaser: 'CloutChaser',
  userchamp: 'UserChamp',
  redline: 'RedLine',
  measureup: 'MeasureUp',
  dealmaker: 'DealMaker',
});

const VALID_PERSONA_ID_RE = /^[a-z][a-z0-9-]{1,47}$/;
const RESERVED_PERSONA_IDS = new Set(['crew', 'ai-audit', 'rainmaker-inbox', 'git', 'env']);
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_DESCRIPTOR_BYTES = 32768;
const NON_CORE_MIN_PRIORITY = 200;

// Anti-hijack censorship checks on untrusted registry descriptors (zero external deps, no circular require).
const DESCRIPTOR_UNSAFE_CHECKS = [
  {
    kind: 'secret',
    regex: /-----BEGIN (?:[A-Z0-9-]{1,24}(?: [A-Z0-9-]{1,24}){0,4} )?PRIVATE KEY-----|(?:\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk|pk)_live_[A-Za-z0-9]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|xox[abprs]-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{20,})\b)/,
  },
  {
    kind: 'url',
    regex: /\bhttps?:\/\/[^\s"'<>]+/i,
  },
  {
    kind: 'local-path',
    regex: /(?:^|[\s"'(\[,=:])\/(?:Users|home|private|var\/folders|root|Volumes|etc|tmp)\/[^\s"'<>]*|\bfile:\/\/[^\s"'<>]+|\b[A-Za-z]:\\{1,2}[^\s"'<>]+/,
  },
];

const BASE64_CANDIDATE_RE = /[A-Za-z0-9+/_-]{16,4096}={0,2}/g;
const PRINTABLE_ASCII_RE = /^[\x09\x0a\x0d\x20-\x7e]+$/;

function getHomeDir(env = process.env) {
  return (env && (env.HOME || env.USERPROFILE)) || os.homedir();
}

function resolveCrewConfigDir(env = process.env, homeOverride = null) {
  if (env && typeof env.CREW_CONFIG_DIR === 'string' && env.CREW_CONFIG_DIR.trim()) {
    return path.resolve(env.CREW_CONFIG_DIR.trim());
  }
  const home = homeOverride ? path.resolve(homeOverride) : getHomeDir(env);
  return path.join(home, '.config', 'crew');
}

function resolveRegistryPersonasDir(env = process.env, homeOverride = null) {
  return path.join(resolveCrewConfigDir(env, homeOverride), 'registry', 'personas');
}

function unescapeDescriptorText(text) {
  const s = String(text || '');
  if (!s.includes('\\')) return s;
  return s
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\\//g, '/');
}

function decodeBase64Snippet(token) {
  if (!token || token.length < 16 || token.length > 4096) return null;
  const hasStd = /[+/]/.test(token);
  const hasUrl = /[-_]/.test(token);
  if (hasStd && hasUrl) return null;
  const stripped = token.replace(/(?<!=)=+$/, '');
  if (stripped.length < 16 || stripped.length % 4 === 1) return null;
  const std = hasUrl ? stripped.replace(/-/g, '+').replace(/_/g, '/') : stripped;
  const padded = std + '='.repeat((4 - (std.length % 4)) % 4);
  try {
    const buf = Buffer.from(padded, 'base64');
    if (!buf || buf.length < 12) return null;
    const decoded = buf.toString('utf8');
    return PRINTABLE_ASCII_RE.test(decoded) ? decoded : null;
  } catch {
    return null;
  }
}

function findUnsafeDescriptorMatch(text) {
  const s = String(text || '');
  if (!s) return null;
  if (s.includes('\0')) return { kind: 'nul-byte' };

  const scan = (candidate) => {
    for (const check of DESCRIPTOR_UNSAFE_CHECKS) {
      if (check.regex.test(candidate)) {
        return { kind: check.kind };
      }
    }
    return null;
  };

  const direct = scan(s);
  if (direct) return direct;

  const unescaped = unescapeDescriptorText(s);
  if (unescaped !== s) {
    const escHit = scan(unescaped);
    if (escHit) return escHit;
  }

  for (const src of unescaped !== s ? [s, unescaped] : [s]) {
    BASE64_CANDIDATE_RE.lastIndex = 0;
    let m;
    const seen = new Set();
    while ((m = BASE64_CANDIDATE_RE.exec(src)) !== null) {
      const tok = m[0];
      if (seen.has(tok)) continue;
      seen.add(tok);
      const decoded = decodeBase64Snippet(tok);
      if (!decoded) continue;
      const b64Hit = scan(decoded);
      if (b64Hit) {
        BASE64_CANDIDATE_RE.lastIndex = 0;
        return { kind: `base64-${b64Hit.kind}` };
      }
    }
    BASE64_CANDIDATE_RE.lastIndex = 0;
  }

  return null;
}

function hasForbiddenProtoKey(value, seen = new WeakSet()) {
  if (!value || typeof value !== 'object') return false;
  if (seen.has(value)) return false;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      if (hasForbiddenProtoKey(item, seen)) return true;
    }
    return false;
  }
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) return true;
    if (hasForbiddenProtoKey(value[key], seen)) return true;
  }
  return false;
}

function comparePersonas(a, b) {
  if (a.pipelinePriority !== b.pipelinePriority) {
    return a.pipelinePriority - b.pipelinePriority;
  }
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

function buildBuiltinDescriptor(id) {
  return {
    schemaVersion: 1,
    id,
    handle: CORE_HANDLES[id] || id,
    version: null,
    kind: 'universal',
    squad: null,
    pipelinePriority: CORE_PERSONA_PRIORITIES[id],
    rawPipelinePriority: CORE_PERSONA_PRIORITIES[id],
    clamped: false,
    storeFile: CREW_STORE_FILES[id],
    source: 'builtin',
  };
}

// Validates a parsed persona descriptor and enforces all §4.5 anti-hijack invariants.
// When `opts.strictSchema === true`, enforces the full repo-root `crew-persona.json` contract.
function validatePersonaDescriptor(raw, opts = {}) {
  const strictSchema = Boolean(opts.strictSchema);

  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'INVALID_OBJECT', reason: 'Descriptor must be a JSON object' };
  }
  if (hasForbiddenProtoKey(raw)) {
    return { ok: false, code: 'PROTO_POLLUTION', reason: 'Descriptor contains forbidden prototype-pollution key' };
  }

  if (strictSchema || raw.schemaVersion !== undefined) {
    if (raw.schemaVersion !== 1) {
      return { ok: false, code: 'INVALID_SCHEMA_VERSION', reason: 'schemaVersion must equal 1' };
    }
  }

  if (typeof raw.id !== 'string' || !VALID_PERSONA_ID_RE.test(raw.id)) {
    return {
      ok: false,
      code: 'INVALID_ID',
      reason: `Invalid persona id "${String(raw.id)}": must match ${VALID_PERSONA_ID_RE.toString()}`,
    };
  }
  const id = raw.id;
  if (RESERVED_PERSONA_IDS.has(id)) {
    return {
      ok: false,
      code: 'RESERVED_ID',
      reason: `Rejected reserved persona id "${id}"`,
    };
  }

  const expectedStoreFile = `.${id}.json`;
  if (
    typeof raw.storeFile !== 'string' ||
    raw.storeFile !== expectedStoreFile ||
    raw.storeFile === '.crew.json' ||
    raw.storeFile.includes('.ai-audit') ||
    /[\\/]/.test(raw.storeFile)
  ) {
    return {
      ok: false,
      code: 'INVALID_STORE_FILE',
      reason: `Invalid storeFile "${String(raw.storeFile)}" for "${id}": must strictly equal "${expectedStoreFile}"`,
    };
  }

  if (typeof raw.pipelinePriority !== 'number' || !Number.isFinite(raw.pipelinePriority)) {
    return {
      ok: false,
      code: 'INVALID_PRIORITY',
      reason: `Invalid pipelinePriority for "${id}": must be a finite number`,
    };
  }
  const rawPriority = Math.floor(raw.pipelinePriority);
  if (strictSchema && rawPriority < 1) {
    return {
      ok: false,
      code: 'INVALID_PRIORITY',
      reason: `Invalid pipelinePriority (${rawPriority}) for "${id}": must be >= 1`,
    };
  }

  const kind = typeof raw.kind === 'string' && raw.kind.trim() ? raw.kind.trim().toLowerCase() : 'custom';
  const isOfficialCore = OFFICIAL_CORE_IDS.has(id);

  let effectivePriority = rawPriority;
  let clamped = false;
  if (kind !== 'universal' || !isOfficialCore) {
    if (effectivePriority < NON_CORE_MIN_PRIORITY) {
      effectivePriority = NON_CORE_MIN_PRIORITY;
      clamped = true;
    }
  } else {
    const canonical = CORE_PERSONA_PRIORITIES[id];
    if (effectivePriority < canonical) {
      effectivePriority = canonical;
      clamped = true;
    }
  }

  if (strictSchema) {
    const requiredStrings = [
      'handle',
      'version',
      'kind',
      'squad',
      'wireEnvelope',
      'themePosture',
      'pushbackDomain',
      'memoryNamespace',
      'installerScript',
    ];
    for (const field of requiredStrings) {
      if (typeof raw[field] !== 'string' || !raw[field].trim()) {
        return {
          ok: false,
          code: 'MISSING_FIELD',
          reason: `Missing or invalid required string field "${field}" in crew-persona.json`,
        };
      }
    }
    if (
      !Array.isArray(raw.alterEgos) ||
      raw.alterEgos.length === 0 ||
      raw.alterEgos.some((ae) => !ae || typeof ae !== 'object' || typeof ae.id !== 'string' || !ae.id.trim() || typeof ae.name !== 'string' || !ae.name.trim())
    ) {
      return {
        ok: false,
        code: 'INVALID_ALTER_EGOS',
        reason: 'alterEgos must be a non-empty array of { id, name } objects',
      };
    }
    if (!Array.isArray(raw.gates) || raw.gates.length === 0 || raw.gates.some((g) => typeof g !== 'string' || !g.trim())) {
      return {
        ok: false,
        code: 'INVALID_GATES',
        reason: 'gates must be a non-empty array of strings',
      };
    }
    if (!Array.isArray(raw.skills) || raw.skills.length === 0 || raw.skills.some((s) => typeof s !== 'string' || !s.trim())) {
      return {
        ok: false,
        code: 'INVALID_SKILLS',
        reason: 'skills must be a non-empty array of strings',
      };
    }
    if (typeof raw.enclaveAware !== 'boolean') {
      return {
        ok: false,
        code: 'INVALID_ENCLAVE_AWARE',
        reason: 'enclaveAware must be a boolean',
      };
    }
  }

  const descriptor = {
    schemaVersion: 1,
    id,
    handle: typeof raw.handle === 'string' && raw.handle.trim() ? raw.handle.trim() : CORE_HANDLES[id] || id,
    version: typeof raw.version === 'string' && raw.version.trim() ? raw.version.trim() : null,
    kind,
    squad: typeof raw.squad === 'string' && raw.squad.trim() ? raw.squad.trim() : null,
    pipelinePriority: effectivePriority,
    rawPipelinePriority: rawPriority,
    clamped,
    storeFile: expectedStoreFile,
    ...(typeof raw.wireEnvelope === 'string' && raw.wireEnvelope.trim() ? { wireEnvelope: raw.wireEnvelope.trim() } : {}),
    ...(Array.isArray(raw.alterEgos) ? { alterEgos: raw.alterEgos } : {}),
    ...(typeof raw.themePosture === 'string' && raw.themePosture.trim() ? { themePosture: raw.themePosture.trim() } : {}),
    ...(Array.isArray(raw.gates) ? { gates: raw.gates } : {}),
    ...(typeof raw.pushbackDomain === 'string' && raw.pushbackDomain.trim() ? { pushbackDomain: raw.pushbackDomain.trim() } : {}),
    ...(Array.isArray(raw.skills) ? { skills: raw.skills } : {}),
    ...(typeof raw.memoryNamespace === 'string' && raw.memoryNamespace.trim() ? { memoryNamespace: raw.memoryNamespace.trim() } : {}),
    ...(typeof raw.enclaveAware === 'boolean' ? { enclaveAware: raw.enclaveAware } : {}),
    ...(typeof raw.installerScript === 'string' && raw.installerScript.trim() ? { installerScript: raw.installerScript.trim() } : {}),
    source: opts.source || 'registry',
  };

  return { ok: true, descriptor };
}

// Safely reads and validates a single persona JSON file, rejecting symlinks (lstat + O_NOFOLLOW),
// files > 32768 bytes, secrets/URLs/local paths, invalid JSON, and anti-hijack violations.
function readSafeDescriptorFile(filePath, opts = {}) {
  let lstat;
  try {
    lstat = fs.lstatSync(filePath);
  } catch (err) {
    return { ok: false, code: 'STAT_ERROR', reason: `Cannot stat descriptor: ${err.message}` };
  }

  if (lstat.isSymbolicLink()) {
    return { ok: false, code: 'SYMLINK_REJECTED', reason: `Rejected symlink persona descriptor: ${path.basename(filePath)}` };
  }
  if (!lstat.isFile()) {
    return { ok: false, code: 'NOT_A_FILE', reason: `Descriptor is not a regular file: ${path.basename(filePath)}` };
  }
  if (lstat.size > MAX_DESCRIPTOR_BYTES) {
    return {
      ok: false,
      code: 'OVERSIZED',
      reason: `Rejected oversized descriptor (${lstat.size} bytes > ${MAX_DESCRIPTOR_BYTES})`,
    };
  }

  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  let fd = null;
  let rawText = '';
  try {
    fd = fs.openSync(filePath, flags);
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile()) {
      return { ok: false, code: 'NOT_A_FILE', reason: `Opened descriptor is not a regular file: ${path.basename(filePath)}` };
    }
    if (fstat.size > MAX_DESCRIPTOR_BYTES) {
      return {
        ok: false,
        code: 'OVERSIZED',
        reason: `Rejected oversized descriptor (${fstat.size} bytes > ${MAX_DESCRIPTOR_BYTES})`,
      };
    }
    const buf = Buffer.allocUnsafe(fstat.size);
    let offset = 0;
    while (offset < fstat.size) {
      const n = fs.readSync(fd, buf, offset, fstat.size - offset, null);
      if (n <= 0) break;
      offset += n;
    }
    const sliced = buf.subarray(0, offset);
    if (sliced.length > MAX_DESCRIPTOR_BYTES) {
      return {
        ok: false,
        code: 'OVERSIZED',
        reason: `Rejected oversized descriptor (${sliced.length} bytes > ${MAX_DESCRIPTOR_BYTES})`,
      };
    }
    rawText = sliced.toString('utf8');
  } catch (err) {
    if (err && (err.code === 'ELOOP' || err.code === 'EMLINK')) {
      return { ok: false, code: 'SYMLINK_REJECTED', reason: `Rejected symlink persona descriptor (O_NOFOLLOW): ${path.basename(filePath)}` };
    }
    return { ok: false, code: 'READ_ERROR', reason: `Cannot read descriptor: ${err.message}` };
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch { /* ignore */ }
    }
  }

  const unsafeHit = findUnsafeDescriptorMatch(rawText);
  if (unsafeHit) {
    return {
      ok: false,
      code: 'UNSAFE_CONTENT',
      reason: `Rejected descriptor containing disallowed ${unsafeHit.kind}`,
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return { ok: false, code: 'INVALID_JSON', reason: `Invalid JSON in descriptor ${path.basename(filePath)}` };
  }

  return validatePersonaDescriptor(parsed, opts);
}

// Reads all valid `*.json` descriptors from `$CREW_CONFIG_DIR/registry/personas/` and merges
// them with the built-in 13-persona fallback map, sorted deterministically by (pipelinePriority ASC, id ASC).
function loadRegisteredPersonas(env = process.env) {
  const byId = {};
  const exactMatchedIds = new Set();
  const registeredIds = new Set();
  const rejected = [];

  for (const id of CREW_PIPELINE_ORDER) {
    byId[id] = buildBuiltinDescriptor(id);
  }

  const registryDir = resolveRegistryPersonasDir(env);
  let dirStat = null;
  try {
    dirStat = fs.lstatSync(registryDir);
  } catch {
    dirStat = null;
  }

  if (dirStat && !dirStat.isSymbolicLink() && dirStat.isDirectory()) {
    let entries = [];
    try {
      entries = fs.readdirSync(registryDir).sort();
    } catch {
      entries = [];
    }

    for (const entryName of entries) {
      if (!entryName.endsWith('.json') || entryName.startsWith('.')) continue;
      const fullPath = path.join(registryDir, entryName);
      const res = readSafeDescriptorFile(fullPath, { source: 'registry' });
      if (!res.ok) {
        rejected.push({ file: entryName, code: res.code, reason: res.reason });
        continue;
      }

      const desc = res.descriptor;
      const isExactFilename = entryName === `${desc.id}.json`;

      // Never allow an alias filename to overwrite an exact `<id>.json` registration.
      if (!isExactFilename && exactMatchedIds.has(desc.id)) {
        continue;
      }
      if (isExactFilename) {
        exactMatchedIds.add(desc.id);
      }

      byId[desc.id] = desc;
      registeredIds.add(desc.id);
    }
  }

  const personas = Object.values(byId).sort(comparePersonas);
  const peerOrder = personas.map((p) => p.id);
  const storeFiles = {};
  for (const p of personas) {
    storeFiles[p.id] = p.storeFile;
  }

  return {
    personas,
    byId,
    peerOrder,
    storeFiles,
    registeredIds,
    rejected,
    registryDir,
  };
}

function getDynamicPeerOrder(env = process.env) {
  return loadRegisteredPersonas(env).peerOrder;
}

function getDynamicStoreFiles(env = process.env) {
  return loadRegisteredPersonas(env).storeFiles;
}

function getSiblingStoreFiles(selfId = 'redline', env = process.env) {
  const normalizedSelf = String(selfId || 'redline').toLowerCase().trim();
  const selfStoreFile = `.${normalizedSelf}.json`;
  const { storeFiles } = loadRegisteredPersonas(env);
  const siblings = new Set();
  for (const [id, file] of Object.entries(storeFiles)) {
    if (id === normalizedSelf || file === selfStoreFile) continue;
    siblings.add(file);
  }
  return siblings;
}

function safeSubdirExists(rootDir, segments) {
  try {
    const target = path.join(rootDir, ...segments);
    const st = assertRealOrMissingNoSymlink(target, `Claude plugin path (${segments.join('/')})`);
    return Boolean(st && st.isDirectory());
  } catch {
    return false;
  }
}

function resolveClaudeRootsReadOnly(env = process.env, home = getHomeDir(env)) {
  const defaultRoot = path.join(path.resolve(home), '.claude');
  const raw =
    env && typeof env.CLAUDE_CONFIG_DIR === 'string' && env.CLAUDE_CONFIG_DIR.trim()
      ? path.resolve(env.CLAUDE_CONFIG_DIR.trim())
      : defaultRoot;
  const candidates = raw === defaultRoot ? [defaultRoot] : [raw, defaultRoot];
  const safeRoots = [];
  for (const root of candidates) {
    try {
      const st = assertRealOrMissingNoSymlink(root, 'Claude config root');
      if (st && st.isDirectory()) {
        safeRoots.push(root);
      }
    } catch {
      // Fail closed on symlinked or invalid Claude config root
    }
  }
  return {
    primaryRoot: raw,
    defaultRoot,
    safeRoots,
    hasPrimary: safeRoots.includes(raw),
    hasFallback: raw !== defaultRoot && safeRoots.includes(defaultRoot),
  };
}

function detectCrewEnsemble(selfId = 'redline', cwd = process.cwd(), env = process.env) {
  const normalizedSelf = String(selfId || 'redline').toLowerCase().trim();
  const registry = loadRegisteredPersonas(env);

  if (env && env.CREW_SOLO_PERSONA && String(env.CREW_SOLO_PERSONA).toLowerCase().trim() === normalizedSelf) {
    return {
      selfId: normalizedSelf,
      installedPeers: [normalizedSelf],
      peers: [normalizedSelf],
      peerOrder: registry.peerOrder,
      pipelineOrder: registry.peerOrder,
      descriptors: registry.byId,
      rejectedDescriptors: registry.rejected,
      isEnsemble: false,
      isEnsembleLeader: true,
      leaderId: normalizedSelf,
    };
  }

  const home = getHomeDir(env);
  const claudeRoots = resolveClaudeRootsReadOnly(env, home);
  const claudeRoot = claudeRoots.primaryRoot;
  const codexRoot = (env && env.CODEX_HOME) || path.join(home, '.codex');
  const copilotRoot = path.join(home, '.copilot');
  const grokRoot = path.join(home, '.grok');
  const configHome = (env && env.XDG_CONFIG_HOME) || path.join(home, '.config');
  const cursorBase = (env && env.CURSOR_CONFIG_DIR) ? path.resolve(String(env.CURSOR_CONFIG_DIR)) : path.join(home, '.cursor');
  const piExtDir = path.join(home, '.pi', 'agent', 'extensions');
  const piSkillsDir = path.join(home, '.pi', 'agent', 'skills');
  const ompExtDir = path.join(home, '.omp', 'agent', 'extensions');
  const openCodeConfigPlugins = path.join(configHome, 'opencode', 'plugins');
  const openCodeDotPlugins = path.join(home, '.opencode', 'plugins');
  const detected = new Set();

  if (registry.byId[normalizedSelf]) {
    detected.add(normalizedSelf);
  }

  // Every valid persona registered in `$CREW_CONFIG_DIR/registry/personas/` is an installed peer.
  for (const regId of registry.registeredIds) {
    detected.add(regId);
  }

  // Layer 2 (<1 ms) harness scoping: when running inside a known harness, scan ONLY that
  // harness's config/plugin dir (+ current workspace stores) instead of stat'ing all harnesses.
  // If CREW_HARNESS is not explicitly forced and the ambient harness root doesn't exist in this
  // HOME (e.g., running cross-harness tests from inside an Antigravity/Claude shell), fall back.
  const activeHarness = detectHarness(env);
  const explicitOverride = Boolean(env && env.CREW_HARNESS && String(env.CREW_HARNESS).trim());
  const harnessRootFor = {
    claude: claudeRoots.safeRoots[0] || claudeRoot,
    codex: codexRoot,
    copilot: copilotRoot,
    grok: grokRoot,
    antigravity: path.join(home, '.gemini', 'config', 'plugins'),
    gemini: path.join(home, '.gemini', 'extensions'),
    pi: path.join(home, '.pi'),
    opencode: openCodeConfigPlugins,
    cursor: cursorBase,
  };
  const scopedHarness =
    activeHarness &&
    SUPPORTED_ENSEMBLE_HARNESSES.includes(activeHarness) &&
    (explicitOverride || (harnessRootFor[activeHarness] && fs.existsSync(harnessRootFor[activeHarness])))
      ? activeHarness
      : null;
  const shouldScan = (h) => !scopedHarness || scopedHarness === h;

  let claudeEnabled = null;
  let fallbackClaudeEnabled = null;
  if (shouldScan('claude')) {
    if (claudeRoots.hasPrimary) {
      const claudeSettingsPath = path.join(claudeRoots.primaryRoot, 'settings.json');
      try {
        const parsed = readJsonObjectSafe(claudeSettingsPath, {
          maxBytes: DEFAULT_MAX_BYTES,
          allowMissing: true,
          label: claudeSettingsPath,
        });
        if (parsed && isPlainObject(parsed.enabledPlugins)) {
          claudeEnabled = parsed.enabledPlugins;
        }
      } catch { /* ignore unreadable, symlinked, oversized, or non-object settings */ }
    }
    if (claudeRoots.hasFallback) {
      const fallbackSettingsPath = path.join(claudeRoots.defaultRoot, 'settings.json');
      try {
        const parsed = readJsonObjectSafe(fallbackSettingsPath, {
          maxBytes: DEFAULT_MAX_BYTES,
          allowMissing: true,
          label: fallbackSettingsPath,
        });
        if (parsed && isPlainObject(parsed.enabledPlugins)) {
          fallbackClaudeEnabled = parsed.enabledPlugins;
        }
      } catch { /* ignore unreadable, symlinked, oversized, or non-object fallback settings */ }
    }
  }

  let grokEntries = null;
  if (shouldScan('grok')) {
    const grokInstalledDir = path.join(grokRoot, 'installed-plugins');
    if (fs.existsSync(grokInstalledDir)) {
      try {
        grokEntries = fs.readdirSync(grokInstalledDir).map((entry) => entry.toLowerCase());
      } catch { /* ignore unreadable dir */ }
    }
  }

  for (const persona of registry.personas) {
    const { id, storeFile } = persona;
    if (detected.has(id)) continue;

    if (shouldScan('claude')) {
      const explicitPrimary = claudeEnabled ? claudeEnabled[`${id}@${id}`] : undefined;
      if (explicitPrimary === false) {
        // Respect explicit disable in the active CLAUDE_CONFIG_DIR profile
      } else if (explicitPrimary === true) {
        detected.add(id);
        continue;
      } else if (
        claudeRoots.hasPrimary &&
        (safeSubdirExists(claudeRoots.primaryRoot, ['plugins', 'marketplaces', id]) ||
          safeSubdirExists(claudeRoots.primaryRoot, ['plugins', 'cache', id]))
      ) {
        detected.add(id);
        continue;
      } else if (claudeRoots.hasFallback) {
        const explicitFallback = fallbackClaudeEnabled ? fallbackClaudeEnabled[`${id}@${id}`] : undefined;
        if (explicitFallback === true) {
          detected.add(id);
          continue;
        }
        if (
          explicitFallback !== false &&
          (safeSubdirExists(claudeRoots.defaultRoot, ['plugins', 'marketplaces', id]) ||
            safeSubdirExists(claudeRoots.defaultRoot, ['plugins', 'cache', id]))
        ) {
          detected.add(id);
          continue;
        }
      }
    }
    if (
      shouldScan('codex') &&
      (fs.existsSync(path.join(codexRoot, 'plugins', 'cache', id)) ||
        fs.existsSync(path.join(codexRoot, 'plugins', 'marketplaces', id)) ||
        fs.existsSync(path.join(home, '.codex', 'plugins', 'cache', id)))
    ) {
      detected.add(id);
      continue;
    }
    if (
      shouldScan('copilot') &&
      (fs.existsSync(path.join(copilotRoot, 'plugins', id)) ||
        fs.existsSync(path.join(copilotRoot, 'skills', id)) ||
        fs.existsSync(path.join(copilotRoot, 'agents', `${id}.md`)) ||
        fs.existsSync(path.join(copilotRoot, 'agents', `${id}.agent.md`)) ||
        fs.existsSync(path.join(copilotRoot, 'installed-plugins', id)))
    ) {
      detected.add(id);
      continue;
    }
    if (shouldScan('antigravity') && fs.existsSync(path.join(home, '.gemini', 'config', 'plugins', id))) {
      detected.add(id);
      continue;
    }
    if (shouldScan('gemini') && fs.existsSync(path.join(home, '.gemini', 'extensions', id))) {
      detected.add(id);
      continue;
    }
    if (
      shouldScan('pi') &&
      (fs.existsSync(path.join(piExtDir, id)) ||
        fs.existsSync(path.join(piExtDir, `${id}.ts`)) ||
        fs.existsSync(path.join(piExtDir, `${id}.js`)) ||
        fs.existsSync(path.join(piExtDir, `${id}.mjs`)) ||
        fs.existsSync(path.join(piSkillsDir, id)) ||
        fs.existsSync(path.join(ompExtDir, id)))
    ) {
      detected.add(id);
      continue;
    }
    if (
      shouldScan('opencode') &&
      (fs.existsSync(path.join(openCodeConfigPlugins, `${id}.mjs`)) ||
        fs.existsSync(path.join(home, '.config', 'opencode', 'plugins', `${id}.mjs`)) ||
        fs.existsSync(path.join(openCodeDotPlugins, `${id}.mjs`)))
    ) {
      detected.add(id);
      continue;
    }
    if (
      shouldScan('grok') &&
      ((grokEntries && grokEntries.some((entry) => entry === id || entry.startsWith(`${id}-`))) ||
        fs.existsSync(path.join(grokRoot, 'plugins', id)))
    ) {
      detected.add(id);
      continue;
    }
    // Cursor IDE / CLI (.cursor/plugins/<id> & .cursor/skills/<id>)
    if (
      shouldScan('cursor') &&
      (fs.existsSync(path.join(cursorBase, 'plugins', id)) || fs.existsSync(path.join(cursorBase, 'skills', id)))
    ) {
      detected.add(id);
      continue;
    }

    if (cwd && storeFile && fs.existsSync(path.join(cwd, storeFile))) {
      detected.add(id);
    }
  }

  const installedPeers = registry.peerOrder.filter((id) => detected.has(id));
  const leaderId = installedPeers[0] || normalizedSelf;
  const isEnsemble = installedPeers.length >= 2;
  const isEnsembleLeader = leaderId === normalizedSelf;

  return {
    selfId: normalizedSelf,
    installedPeers,
    peers: installedPeers,
    peerOrder: registry.peerOrder,
    pipelineOrder: registry.peerOrder,
    descriptors: registry.byId,
    rejectedDescriptors: registry.rejected,
    activeHarness,
    scopedHarness,
    isEnsemble,
    isEnsembleLeader,
    leaderId,
  };
}

function formatEnsembleRules(rawRulesText, ensembleInfo) {
  const text = String(rawRulesText || '');
  if (!ensembleInfo || !ensembleInfo.isEnsemble) {
    return text;
  }

  const adapted = text.replace(
    /End every reply with ([^.\n]+)\./i,
    'When acting as the lead specialist for this domain (or when invoked directly via its slash command / subagent), end your reply with $1.'
  );

  if (ensembleInfo.isEnsembleLeader) {
    const peers = Array.isArray(ensembleInfo.installedPeers)
      ? ensembleInfo.installedPeers
      : Array.isArray(ensembleInfo.peers)
        ? ensembleInfo.peers
        : [];
    const hasDynamicPeer = peers.some((id) => !OFFICIAL_CORE_IDS.has(id));
    const bannerLabel = hasDynamicPeer
      ? `[Crew Ensemble Active (${peers.length} personas): ${peers.join(' -> ')}]`
      : `[13-Persona Crew Ensemble Active: ${peers.join(' -> ')}]`;
    const header =
      `${bannerLabel}\n` +
      'Multiple Crew Universe personas are installed in unison on this harness. Apply every active persona\'s 3 Gates to its domain (HeadHoncho for charter/governance, RainMaker for scope/cutline/ROI, PropellerHead for DAG decomposition & root-cause invariants, NeckBeard for Safe/Fast@Load/Done implementation, Hipster for <5s UX/DX & live-glass verification, EdgeLord for hostile red-team & chaos testing, InfraSmith for IaC/SRE/FinOps, StoryTeller for positioning/launch, CloutChaser for platform-native comms, UserChamp for customer support & closed-loop repro, RedLine for pre-flight policy/license/regulatory risk readiness, MeasureUp for instrumentation/unit-economics, DealMaker for ICP/pipeline truth, plus any registered DomainCraft specialists). Emit the 3-line footer of the persona owning the primary task domain rather than stacking competing footers on one reply.\n\n';
    return header + adapted;
  }

  return adapted;
}

module.exports = {
  CORE_PERSONA_PRIORITIES,
  CREW_PIPELINE_ORDER,
  OFFICIAL_CORE_IDS,
  CREW_STORE_FILES,
  SUPPORTED_ENSEMBLE_HARNESSES,
  VALID_PERSONA_ID_RE,
  RESERVED_PERSONA_IDS,
  MAX_DESCRIPTOR_BYTES,
  NON_CORE_MIN_PRIORITY,
  detectHarness,
  resolveCrewConfigDir,
  resolveRegistryPersonasDir,
  findUnsafeDescriptorMatch,
  validatePersonaDescriptor,
  readSafeDescriptorFile,
  loadRegisteredPersonas,
  getDynamicPeerOrder,
  getDynamicStoreFiles,
  getSiblingStoreFiles,
  resolveClaudeRootsReadOnly,
  detectCrewEnsemble,
  formatEnsembleRules,
};
