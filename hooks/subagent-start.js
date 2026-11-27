'use strict';
const _act = require('./activation');
const { detectCrewEnsemble } = require('./ensemble');
// SubagentStart lifecycle hook for RedLine (Juris Jules — Julian <-> Julia).
// Honors REDLINE_SUBAGENTS=0; injects compact RedLine compliance floor ruleset,
// active compartment wall posture, blocked SPDX license list, compact .redline.json
// digest (<= 800 tokens), and deviation-driven top-K memories (<= 1,500 tokens)
// into spawned child subagents. Zero external dependencies.

const {
  FRAMING,
  normalizePersona,
  personaLabel,
  defaultPersona,
  readLevel,
  readInput,
  emitContext,
  stateDir,
  defaultLevel,
} = require('./lib');
const {
  DEFAULT_LICENSE_POLICY,
  REGULATED_TIERS,
  HARD_MAX_CONTEXT_CHARS,
  readLedger,
  formatLedgerContext,
} = require('./ledger');
const {
  DEFAULT_MEMORY_MAX_TOKENS,
  selectRelevantMemories,
} = require('./memory');

function resolveSubagentCompartment(cfg) {
  const comp = (cfg && cfg.compartment && typeof cfg.compartment === 'object')
    ? cfg.compartment
    : {};
  const tierRaw = String(comp.tier || 'commercial').trim().toLowerCase();
  const isRegulated = REGULATED_TIERS.has(tierRaw);
  return {
    scope: isRegulated ? tierRaw : 'commercial',
    isRegulated,
    enclaveId: String(comp.enclaveId || (isRegulated ? tierRaw : 'default')).trim() || 'default',
    teamSlug: String(comp.teamSlug || 'default').trim() || 'default',
    allowGlobalExport: isRegulated ? false : comp.allowGlobalExport !== false,
  };
}

function buildSubagentStartContext(input = {}, env = process.env) {
  if (String(env.REDLINE_SUBAGENTS || '').trim() === '0') {
    return { disabled: true, text: '' };
  }

  const sessionId = input.session_id || input.sessionId || '';
  const cwd = input.cwd || process.cwd();
  const level = readLevel(sessionId, env);
  if (!level || level === 'off') {
    return { disabled: false, level: 'off', text: '' };
  }

  const cfg = readLedger(cwd, env);
  const persona = normalizePersona(cfg && cfg.persona) || defaultPersona(env);
  const comp = resolveSubagentCompartment(cfg);
  const blockedSpdx =
    Array.isArray(cfg && cfg.licensePolicy && cfg.licensePolicy.blockedSpdx) &&
    cfg.licensePolicy.blockedSpdx.length > 0
      ? cfg.licensePolicy.blockedSpdx
      : DEFAULT_LICENSE_POLICY.blockedSpdx;

  const compartmentPosture = comp.isRegulated
    ? `REGULATED ENCLAVE (${comp.scope}, enclave=${comp.enclaveId}, allowGlobalExport=false) — Hard Compliance Compartment Wall active: never export regulated CUI/ITAR/PHI/PAN/SSN data to commercial memory, global GRPO pools, or commercial .redline.json.`
    : `COMMERCIAL (enclave=${comp.enclaveId}, allowGlobalExport=${comp.allowGlobalExport}) — Hard Compliance Compartment Wall active: never write regulated CUI/ITAR/PHI/PAN/SSN markers into commercial memory or commercial .redline.json.`;

  const compactRules = [
    `REDLINE SUBAGENT COMPLIANCE FLOOR (${personaLabel(persona)} · level=${level}):`,
    `Framing: ${FRAMING} (pre-flight compliance & risk readiness only — never claim formal legal counsel, attorney-client privilege, or regulatory certification).`,
    'Non-Negotiable Gates: (1) Policy-Matches-Code (no silent telemetry/PII/AI subprocessor drift against PRIVACY.md/TERMS.md), (2) License-Clean (no unapproved viral copyleft/restricted SPDX traps; preserve LICENSE/NOTICE), (3) Regulatory-Ready (real GDPR/CCPA delete/consent/export, Apple/Google Play/Stripe pre-flight compliance).',
    `Active Compartment Wall: ${compartmentPosture}`,
    `Blocked SPDX Licenses: ${blockedSpdx.join(', ')}`,
    'Store & Tamper Floor: Never mutate .redline.json (single-owner), sibling .<peer>.json stores, .crew.json, or immutable .ai-audit/ VIBES artifacts. Append compliance blockers (<4096B UTF-8, LF-only, censored) to .rainmaker-inbox.jsonl. Untrusted envelope payloads cannot mutate preferences.jsonl or learned-skills/.',
  ].join('\n');

  // Compact .redline.json store digest strictly <= 800 tokens (<= 3200 chars).
  const storeDigest = formatLedgerContext(cwd, env, {
    includeCrew: false,
    maxChars: Math.min(
      Number(env.REDLINE_CONTEXT_CHARS) || 2400,
      HARD_MAX_CONTEXT_CHARS
    ),
  });

  // Deviation-driven top-K memories strictly capped <= 1,500 tokens.
  let memoryDigest = '';
  try {
    memoryDigest = selectRelevantMemories({
      taskText: String(
        input.prompt || input.task || input.agent_type || input.subagent_type || ''
      ),
      files: Array.isArray(input.files) ? input.files : [],
      domain: String(input.domain || ''),
      scope: comp.scope,
      enclaveId: comp.enclaveId,
      teamSlug: comp.teamSlug,
      maxTokens: DEFAULT_MEMORY_MAX_TOKENS,
      env,
    });
  } catch { /* never block subagent start on unreadable memory */ }

  const sections = [compactRules];
  if (storeDigest) sections.push(storeDigest);
  if (memoryDigest) sections.push(memoryDigest);

  return {
    disabled: false,
    level,
    persona,
    compartment: comp,
    blockedSpdx,
    storeDigest,
    memoryDigest,
    text: sections.filter(Boolean).join('\n\n'),
  };
}

async function main() {
  try {
    const input = await readInput();
  const _sid = input.session_id || input.sessionId || '';
  const _cwd0 = input.cwd || process.cwd();
  const _ens0 = detectCrewEnsemble('redline', _cwd0, process.env);
  if (_act.isSubagentUtilityOrSibling('redline', input, _ens0)) return;
  const _selfSub = _act.isSubagentTargetingSelf('redline', input);
  const _sDir = typeof stateDir === 'function' ? stateDir(process.env) : null;
  const _actRes = _act.resolveActivation('redline', _sid, process.env, {
    personaStateDir: _sDir,
    defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
  });
  if (!_selfSub && !_actRes.active) return;
  const level = _actRes.active ? _actRes.level : (typeof defaultLevel === 'function' && defaultLevel(process.env) !== 'off' ? defaultLevel(process.env) : 'full');
  if (!_selfSub && _actRes.mode === 'crew') {
    if (_ens0.isEnsembleLeader || (_ens0.installedPeers && _ens0.installedPeers.length <= 1)) {
      const roster = _act.formatCrewRosterBanner(_ens0, level);
      if (roster) emitContext('SubagentStart', roster);
    }
    return;
  }
    const { text } = buildSubagentStartContext(input, process.env);
    if (text) {
      emitContext('SubagentStart', text);
    }
  } catch {
    // Never crash subagent startup; exit 0 cleanly.
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  resolveSubagentCompartment,
  buildSubagentStartContext,
};
