'use strict';
const _act = require('./activation');
// SessionStart lifecycle hook for RedLine (Juris Jules — Julian <-> Julia).
// Persists per-session rigor level, loads .redline.json, resolves persona and
// active compartment (commercial vs regulated enclave), detects 13-persona Crew
// ensemble, formats ensemble-aware rules, appends compact .redline.json digest
// (<= 800 tokens) + deviation-driven Tier 1-3 memory digest (<= 1,500 tok default /
// <= 2,500 tok max), emits Crew Peers summary only when isEnsembleLeader === true,
// and emits SessionStart context. Zero external dependencies.

const {
  normalizePersona,
  defaultPersona,
  readLevel,
  writeLevel,
  readInput,
  emitContext,
  rules,
  detectCrewEnsemble,
  formatEnsembleRules,
  defaultLevel,
  stateDir,
} = require('./lib');
const {
  REGULATED_TIERS,
  HARD_MAX_CONTEXT_CHARS,
  readLedger,
  formatLedgerContext,
} = require('./ledger');
const {
  DEFAULT_MEMORY_MAX_TOKENS,
  HARD_MEMORY_MAX_TOKENS,
  selectRelevantMemories,
} = require('./memory');
const {
  evaluateToolingRuntime,
  buildToolingContextLine,
} = require('./tooling');
const {
  maybeSpawnBackgroundUpdateCheck,
} = require('../lib/auto-update');

function triggerSoloAutoUpdate(env = process.env, opts = {}) {
  try {
    return maybeSpawnBackgroundUpdateCheck({
      env,
      ...opts,
    });
  } catch {
    return { spawned: false, reason: 'error' };
  }
}

function resolveMemoryBudget(env = process.env) {
  const raw = Number(env.REDLINE_MEMORY_MAX_TOKENS);
  if (Number.isFinite(raw) && raw > 0) {
    return Math.min(Math.floor(raw), HARD_MEMORY_MAX_TOKENS);
  }
  return DEFAULT_MEMORY_MAX_TOKENS;
}

function resolveCompartmentScope(cfg) {
  const comp = (cfg && cfg.compartment && typeof cfg.compartment === 'object')
    ? cfg.compartment
    : {};
  const tierRaw = String(comp.tier || 'commercial').trim().toLowerCase();
  const isRegulated = REGULATED_TIERS.has(tierRaw);
  const scope = isRegulated ? tierRaw : 'commercial';
  const enclaveId = String(comp.enclaveId || (isRegulated ? tierRaw : 'default')).trim() || 'default';
  const teamSlug = String(comp.teamSlug || 'default').trim() || 'default';
  const allowGlobalExport = isRegulated ? false : comp.allowGlobalExport !== false;
  return { scope, isRegulated, enclaveId, teamSlug, allowGlobalExport };
}

function buildSessionStartContext(input = {}, env = process.env) {
  const sessionId = input.session_id || input.sessionId || '';
  const cwd = input.cwd || process.cwd();

  const level = readLevel(sessionId, env);
  if (sessionId) {
    writeLevel(sessionId, level, env);
  }
  if (!level || level === 'off') {
    return { level: 'off', text: '' };
  }

  const cfg = readLedger(cwd, env);
  const persona = normalizePersona(cfg && cfg.persona) || defaultPersona(env);
  const compartment = resolveCompartmentScope(cfg);
  const ensembleInfo = detectCrewEnsemble('redline', cwd, env);

  const rawRules = rules(level, persona);
  const formattedRules = formatEnsembleRules(rawRules, ensembleInfo);

  // Compact .redline.json digest strictly <= 800 tokens (<= 3200 chars).
  // Crew Peers summary is included ONLY when isEnsembleLeader === true.
  const storeDigest = formatLedgerContext(cwd, env, {
    includeCrew: Boolean(ensembleInfo && ensembleInfo.isEnsembleLeader),
    maxChars: Math.min(
      Number(env.REDLINE_CONTEXT_CHARS) || 2400,
      HARD_MAX_CONTEXT_CHARS
    ),
  });

  // Deviation-driven Tier 1-3 memory digest strictly <= 1,500 tokens default / <= 2,500 max.
  const maxTokens = resolveMemoryBudget(env);
  let memoryDigest = '';
  try {
    memoryDigest = selectRelevantMemories({
      taskText: String(input.prompt || input.task || input.source || ''),
      files: Array.isArray(input.files) ? input.files : [],
      domain: String(input.domain || (cfg && Array.isArray(cfg.platforms) ? cfg.platforms.join(' ') : '')),
      scope: compartment.scope,
      enclaveId: compartment.enclaveId,
      teamSlug: compartment.teamSlug,
      maxTokens,
      env,
    });
  } catch { /* never block session start on unreadable memory */ }

  let tooling = null;
  let toolingLine = '';
  try {
    tooling = evaluateToolingRuntime({ cwd, env });
    toolingLine = buildToolingContextLine(tooling);
  } catch { /* never block session start on unreadable tooling config */ }

  const sections = [formattedRules];
  if (toolingLine) sections.push(toolingLine);
  if (storeDigest) sections.push(storeDigest);
  if (memoryDigest) sections.push(memoryDigest);

  return {
    level,
    persona,
    compartment,
    ensembleInfo,
    tooling,
    storeDigest,
    memoryDigest,
    text: sections.filter(Boolean).join('\n\n'),
  };
}

async function main() {
  try {
    const input = await readInput();
    const { text } = buildSessionStartContext(input, process.env);
    if (text) {
      emitContext('SessionStart', text);
    }
  } catch {
    // Never crash session startup; exit 0 cleanly.
  }
}


async function _runActivatedSessionStart() {
  const input = await readInput();
  // Zero-token, <1 ms non-blocking daily solo auto-update trigger (0 extra stdout bytes).
  triggerSoloAutoUpdate(process.env);
  const sessionId = input.session_id || input.sessionId || '';
  const cwd = input.cwd || process.cwd();
  const sDir = typeof stateDir === 'function' ? stateDir(process.env) : null;
  const act = _act.resolveActivation('redline', sessionId, process.env, {
    personaStateDir: sDir,
    defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
  });
  if (!act.active) return;
  try { writeLevel(sessionId, act.level, process.env); } catch { /* best-effort */ }
  const ensembleInfo = detectCrewEnsemble('redline', cwd, process.env);
  if (act.mode === 'crew') {
    if (ensembleInfo.isEnsembleLeader || (ensembleInfo.installedPeers && ensembleInfo.installedPeers.length <= 1)) {
      const roster = _act.formatCrewRosterBanner(ensembleInfo, act.level);
      if (roster) emitContext('SessionStart', roster);
    }
    return;
  }
  const _built = buildSessionStartContext(input, { ...process.env, REDLINE_LEVEL: act.level });
  const text = typeof _built === 'string' ? _built : (_built && typeof _built.text === 'string' ? _built.text : '');
  _act.markHydrated('redline', sessionId, sDir);
  if (text) emitContext('SessionStart', text);
}

if (require.main === module) {
  _runActivatedSessionStart()
    .catch(() => {})
    .finally(() => setTimeout(() => process.exit(0), 0));
}

module.exports = {
  resolveMemoryBudget,
  resolveCompartmentScope,
  buildSessionStartContext,
  triggerSoloAutoUpdate,
};

module.exports.buildFullContext = function buildFullContext(input = {}, env = process.env, _ens = null, levelOverride = null) {
  const e = levelOverride ? { ...(env || process.env), REDLINE_LEVEL: levelOverride } : (env || process.env);
  const _b = buildSessionStartContext(input, e);
  return typeof _b === 'string' ? _b : (_b && typeof _b.text === 'string' ? _b.text : '');
};
