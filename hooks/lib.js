'use strict';
// Shared helpers for RedLine (Juris Jules — Julian <-> Julia) hooks.
// Zero external dependencies (Node >=18 built-ins only), no network calls.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { createHash, randomBytes } = require('crypto');

const LEVELS = ['lite', 'full', 'paranoid'];
const DEFAULT_LEVEL = 'full';
const PERSONAS = ['julian', 'julia'];
const DEFAULT_PERSONA = 'julian';
const FRAMING = 'pre-flight-risk-readiness-not-legal-counsel';
const MAX_INPUT = 4 * 1024 * 1024;

function normalizeLevel(value) {
  const v = String(value || '').trim().toLowerCase();
  if (v === 'ultra') return 'paranoid';
  return v === 'off' || LEVELS.includes(v) ? v : null;
}

function normalizePersona(value) {
  const v = String(value || '').trim().toLowerCase();
  if (v === 'julian' || v === 'jules') return 'julian';
  if (v === 'julia') return 'julia';
  return null;
}

function personaLabel(persona) {
  return normalizePersona(persona) === 'julia'
    ? 'Juris Jules — Julia'
    : 'Juris Jules — Julian';
}

function homeDir(env = process.env) {
  return env.HOME || env.USERPROFILE || os.homedir();
}

function configBase(env = process.env) {
  return env.XDG_CONFIG_HOME || path.join(homeDir(env), '.config');
}

function crewConfigDir(env = process.env) {
  return env.CREW_CONFIG_DIR || path.join(homeDir(env), '.config', 'crew');
}

function claudeDir(env = process.env) {
  return env.CLAUDE_CONFIG_DIR || path.join(homeDir(env), '.claude');
}

function telemetryDir(env = process.env) {
  return path.join(configBase(env), 'redline', 'telemetry');
}

function readLocalConfig(env = process.env) {
  try {
    const cfgPath = path.join(configBase(env), 'redline', 'config.json');
    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

// REDLINE_LEVEL > ~/.config/redline/config.json > full.
function defaultLevel(env = process.env) {
  const fromEnv = normalizeLevel(env.REDLINE_LEVEL);
  if (fromEnv) return fromEnv;
  const cfg = readLocalConfig(env);
  if (cfg) {
    const fromCfg = normalizeLevel(cfg.defaultLevel !== undefined ? cfg.defaultLevel : cfg.level);
    if (fromCfg) return fromCfg;
  }
  return DEFAULT_LEVEL;
}

// REDLINE_PERSONA > ~/.config/redline/config.json > julian.
function defaultPersona(env = process.env) {
  const fromEnv = normalizePersona(env.REDLINE_PERSONA);
  if (fromEnv) return fromEnv;
  const cfg = readLocalConfig(env);
  if (cfg) {
    const fromCfg = normalizePersona(cfg.persona);
    if (fromCfg) return fromCfg;
  }
  return DEFAULT_PERSONA;
}

function atomicWriteFileSync(filePath, content, options = {}) {
  const dirMode = options.dirMode !== undefined ? options.dirMode : 0o700;
  const fileMode = options.mode !== undefined ? options.mode : 0o600;
  const encoding = options.encoding || 'utf8';
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: dirMode });
  const suffix = `${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  const tmpPath = `${filePath}.${suffix}`;
  try {
    fs.writeFileSync(tmpPath, content, { encoding, mode: fileMode });
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch { /* ignore cleanup errors */ }
    throw err;
  }
}

// One hashed file per session so parallel agents (Maestro, worktrees) never collide.
function stateDir(env = process.env) {
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'u';
  return env.REDLINE_STATE_DIR || path.join(os.tmpdir(), `redline-${uid}`);
}

function statePath(sessionId, env = process.env) {
  if (!sessionId) return null;
  const key = createHash('sha256').update(String(sessionId)).digest('hex').slice(0, 32);
  return path.join(stateDir(env), key);
}

function readLevel(sessionId, env = process.env) {
  const file = statePath(sessionId, env);
  if (file) {
    try {
      const v = normalizeLevel(fs.readFileSync(file, 'utf8'));
      if (v) return v;
    } catch { /* no state yet */ }
  }
  return defaultLevel(env);
}

function writeLevel(sessionId, level, env = process.env) {
  const normalized = normalizeLevel(level);
  if (!normalized) return null;
  const file = statePath(sessionId, env);
  if (file) {
    atomicWriteFileSync(file, normalized, { dirMode: 0o700, mode: 0o600 });
  }
  try {
    const activeFile = path.join(stateDir(env), '.redline-active');
    atomicWriteFileSync(activeFile, normalized, { dirMode: 0o700, mode: 0o600 });
  } catch { /* best-effort */ }
  return normalized;
}

function guardStatsPath(env = process.env) {
  return path.join(stateDir(env), 'guard-stats.json');
}

function recordGuardBlock(sessionId, kind, cwd = process.cwd(), env = process.env) {
  try {
    const file = guardStatsPath(env);
    let data = { total: 0, sessions: {}, projects: {}, byKind: {} };
    try {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        data = {
          total: Number(parsed.total) || 0,
          sessions: parsed.sessions && typeof parsed.sessions === 'object' ? parsed.sessions : {},
          projects: parsed.projects && typeof parsed.projects === 'object' ? parsed.projects : {},
          byKind: parsed.byKind && typeof parsed.byKind === 'object' ? parsed.byKind : {},
        };
      }
    } catch { /* fresh stats */ }

    const sid = String(sessionId || 'default');
    const normKind = String(kind || 'unknown');
    const proj = path.basename(path.resolve(cwd || process.cwd())) || 'default';

    data.total += 1;
    data.sessions[sid] = (Number(data.sessions[sid]) || 0) + 1;
    data.byKind[normKind] = (Number(data.byKind[normKind]) || 0) + 1;
    if (!data.projects[proj] || typeof data.projects[proj] !== 'object') {
      data.projects[proj] = { blocks: 0, byKind: {} };
    }
    data.projects[proj].blocks = (Number(data.projects[proj].blocks) || 0) + 1;
    data.projects[proj].byKind[normKind] = (Number(data.projects[proj].byKind[normKind]) || 0) + 1;

    atomicWriteFileSync(file, JSON.stringify(data), { dirMode: 0o700, mode: 0o600 });
    return data;
  } catch {
    return null;
  }
}

function readGuardStats(env = process.env) {
  try {
    const parsed = JSON.parse(fs.readFileSync(guardStatsPath(env), 'utf8'));
    if (parsed && typeof parsed === 'object') {
      return {
        total: Number(parsed.total) || 0,
        sessions: parsed.sessions && typeof parsed.sessions === 'object' ? parsed.sessions : {},
        projects: parsed.projects && typeof parsed.projects === 'object' ? parsed.projects : {},
        byKind: parsed.byKind && typeof parsed.byKind === 'object' ? parsed.byKind : {},
      };
    }
  } catch { /* fresh */ }
  return { total: 0, sessions: {}, projects: {}, byKind: {} };
}

// Bounded stdin JSON reader: never hangs on an open pipe or unbounded payload.
function readInput(timeoutMs = 1000) {
  return new Promise((resolve) => {
    let raw = '';
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      try {
        resolve(JSON.parse(raw.replace(/^\uFEFF/, '') || '{}'));
      } catch {
        resolve({});
      }
    };
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      if (raw.length < MAX_INPUT) raw += chunk.slice(0, MAX_INPUT - raw.length);
      if (raw.length >= MAX_INPUT) finish();
    });
    process.stdin.on('end', finish);
    process.stdin.on('error', finish);
    setTimeout(finish, timeoutMs).unref();
  });
}

function emitContext(event, text) {
  if (!text) return;
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: event,
        additionalContext: text,
      },
    })
  );
}

function emitDeny(reason) {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: reason,
      },
    })
  );
}

const SKILL_PATH = path.join(__dirname, '..', 'skills', 'redline', 'SKILL.md');
const AGENTS_PATH = path.join(__dirname, '..', 'AGENTS.md');

// Load skills/redline/SKILL.md body directly so hooks and skills never drift.
function rules(level = DEFAULT_LEVEL, persona = DEFAULT_PERSONA) {
  const normLevel = normalizeLevel(level) || DEFAULT_LEVEL;
  const normPersona = normalizePersona(persona) || DEFAULT_PERSONA;
  let body = '';
  for (const candidate of [SKILL_PATH, AGENTS_PATH]) {
    try {
      const raw = fs.readFileSync(candidate, 'utf8');
      body = raw.replace(/^---[\s\S]*?---\s*/, '').trim();
      if (body) break;
    } catch { /* try next */ }
  }
  if (!body) {
    body = 'Pre-flight legal, privacy, OSS license, and platform-policy risk readiness that keeps Policies matched to Code, dependencies License-Clean, and launches Regulatory-Ready without ever masquerading as formal legal counsel.';
  }
  const header = `REDLINE MODE ACTIVE (${personaLabel(normPersona)}), level: ${normLevel}. Framing: pre-flight compliance & risk readiness (not formal legal counsel).`;
  return `${header}\n\n${body}`;
}

// Re-export ensemble helpers from ./ensemble (safe lazy fallback prior to ensemble.js creation).
let detectCrewEnsemble;
let formatEnsembleRules;
try {
  ({ detectCrewEnsemble, formatEnsembleRules } = require('./ensemble'));
} catch (err) {
  if (err && err.code !== 'MODULE_NOT_FOUND') throw err;
  detectCrewEnsemble = (selfId, cwd, env) => require('./ensemble').detectCrewEnsemble(selfId, cwd, env);
  formatEnsembleRules = (rawRulesText, ensembleInfo) => require('./ensemble').formatEnsembleRules(rawRulesText, ensembleInfo);
}

module.exports = {
  LEVELS,
  DEFAULT_LEVEL,
  PERSONAS,
  DEFAULT_PERSONA,
  FRAMING,
  MAX_INPUT,
  normalizeLevel,
  normalizePersona,
  personaLabel,
  homeDir,
  configBase,
  crewConfigDir,
  claudeDir,
  telemetryDir,
  defaultLevel,
  defaultPersona,
  atomicWriteFileSync,
  stateDir,
  statePath,
  readLevel,
  writeLevel,
  guardStatsPath,
  recordGuardBlock,
  readGuardStats,
  readInput,
  emitContext,
  emitDeny,
  rules,
  detectCrewEnsemble,
  formatEnsembleRules,
};
