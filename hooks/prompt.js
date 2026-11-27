'use strict';
const _act = require('./activation');
// UserPromptSubmit interactive command router for RedLine (Juris Jules — Julian <-> Julia).
// Parses /redline, /jules, /julian, /julia, $redline, @redline, and /redline-memory
// commands for levels, personas, Zero-Noise scans, $CREW_CONFIG_DIR 3-Tier Memory
// inspector controls, 13-persona Crew status, git sharing, and pre-flight status/help.
// Zero external dependencies (Node >=18 built-ins only), <50ms normal execution.

const path = require('path');
const {
  DEFAULT_LEVEL,
  FRAMING,
  normalizeLevel,
  normalizePersona,
  personaLabel,
  defaultLevel,
  defaultPersona,
  readLevel,
  writeLevel,
  readGuardStats,
  readInput,
  emitContext,
  rules,
  detectCrewEnsemble,
  formatEnsembleRules,
  stateDir,
} = require('./lib');
const { CREW_PIPELINE_ORDER } = require('./ensemble');
const {
  REGULATED_TIERS,
  readLedger,
  writeLedger,
  setSharing,
  readVibesSummary,
  resolveSparkConfigPath,
  readCrewPeerSummaries,
  formatLedgerContext,
} = require('./ledger');
const {
  MAX_PREFERENCES,
  MAX_INSIGHTS,
  MAX_LEARNED_SKILLS,
  MAX_DEAD_ENDS,
  inspectMemories,
  pinMemory,
  editMemory,
  forgetMemory,
  resetMemory,
} = require('./memory');

const TRIGGER_RE = /^\s*(?:(\/(?:redline-memory|redline|jules|julian|julia))|([@$]redline))(?:\s+([\s\S]*))?$/i;

const HELP_TEXT = [
  'RedLine (Juris Jules — Julian <-> Julia) Commands:',
  '  /redline [lite|full|paranoid|off]           Set rigor level for this session',
  '  /redline persona julian|julia               Switch alter-ego persona',
  '  /redline license|policy|regulatory|review   Run live Zero-Noise compliance scan',
  '  /redline memory [inspect|list|pin <id>|unpin <id>|edit <id> <text>|forget <id>|reset]',
  '  /redline crew                               Show 13-persona Crew ensemble & sibling stores',
  '  /redline share on|off                       Toggle repo-shared vs local-only .redline.json',
  '  /redline status | help                      Show compliance posture, memory, VIBES & Spark status',
  `Framing: ${FRAMING} (pre-flight risk readiness only — never formal legal counsel).`,
].join('\n');

function parseMemoryArgs(argsText) {
  const trimmed = String(argsText || '').trim();
  if (!trimmed) return { type: 'memory', op: 'inspect', id: '', text: '', keepPinned: true };

  const parts = trimmed.split(/\s+/);
  const op = parts[0].toLowerCase();

  if (op === 'inspect' || op === 'list') {
    return { type: 'memory', op: 'inspect', id: '', text: '', keepPinned: true };
  }
  if (op === 'pin' || op === 'unpin' || op === 'forget') {
    const id = parts[1] || '';
    if (!id) {
      return {
        type: 'invalid',
        message: `Usage: /redline memory ${op} <memory-id>`,
      };
    }
    return { type: 'memory', op, id, text: '', keepPinned: true };
  }
  if (op === 'edit') {
    const id = parts[1] || '';
    const afterOp = trimmed.slice(parts[0].length).trim();
    const text = id ? afterOp.slice(id.length).trim() : '';
    if (!id || !text) {
      return {
        type: 'invalid',
        message: 'Usage: /redline memory edit <memory-id> <updated text>',
      };
    }
    return { type: 'memory', op: 'edit', id, text, keepPinned: true };
  }
  if (op === 'reset') {
    const flagStr = parts.slice(1).join(' ').toLowerCase();
    const dropPinned = /\b(?:all|hard|force)\b|--all\b|--force\b/.test(flagStr);
    return { type: 'memory', op: 'reset', id: '', text: flagStr, keepPinned: !dropPinned };
  }

  return {
    type: 'invalid',
    message:
      'Usage: /redline memory [inspect|list|pin <id>|unpin <id>|edit <id> <text>|forget <id>|reset]',
  };
}

function parseCommand(rawPrompt) {
  const _rTrim = String(rawPrompt || '').trim();
  const _rMatch = _rTrim.match(/^[/@$](?:redline(?::redline)?|juris|jules|julian|julia)(?:\s+([\s\S]+))?$/i);
  if (_rMatch && _rMatch[1]) {
    const _rRest = _rMatch[1].trim();
    const _rToks = _rRest.split(/\s+/);
    const _rSub = _rToks[0].toLowerCase();
    if (_rToks.length === 1 && (_rSub === 'on' || _rSub === 'enable')) return { type: 'on' };
    if (_rToks.length === 1 && _rSub === 'disable') return { type: 'off' };
    if (_rToks.length === 1 && _rSub === 'status') return { action: 'status' };
    const _knownRedline = new Set(['lite','full','paranoid','ultra','off','on','enable','disable','status','persona','julian','julia','review','license','privacy','ip','enclave','brief','crew','share','memory','signoff','waive']);
    if (_rToks.length >= 2 && !_knownRedline.has(_rSub)) return { action: 'oneshot', prompt: _rRest };
    const _rLvl = normalizeLevel(_rSub);
    if (_rToks.length >= 2 && _rLvl && _rLvl !== 'off') return { action: 'oneshot', level: _rLvl, prompt: _rRest.slice(_rToks[0].length).trim() };
  }
  if (typeof rawPrompt !== 'string') return null;
  const trimmed = rawPrompt.trim();
  if (!trimmed) return null;

  const match = TRIGGER_RE.exec(trimmed);
  if (!match) return null;

  const trigger = String(match[1] || match[2] || '').toLowerCase();
  const rest = String(match[3] || '').trim();

  if (trigger === '/redline-memory') {
    return parseMemoryArgs(rest);
  }

  if ((trigger === '/julian' || trigger === '/julia') && !rest) {
    return { type: 'persona', persona: trigger.slice(1) };
  }

  if (!rest) {
    return { type: 'status', activateIfOff: true };
  }

  const parts = rest.split(/\s+/);
  const verb = parts[0].toLowerCase();
  const tail = rest.slice(parts[0].length).trim();

  if (verb === 'on' && parts.length === 1) {
    return 'on';
  }
  const lvl = normalizeLevel(verb);
  if (lvl && parts.length === 1) {
    return lvl;
  }

  if (verb === 'status' && parts.length === 1) {
    return { type: 'status', activateIfOff: false };
  }
  if (verb === 'help' || verb === '--help' || verb === '-h') {
    return { type: 'help' };
  }
  if (verb === 'crew') {
    return { type: 'crew' };
  }
  if (verb === 'license' || verb === 'policy' || verb === 'regulatory' || verb === 'review') {
    return { type: verb, args: tail };
  }
  if (verb === 'memory') {
    return parseMemoryArgs(tail);
  }
  if (verb === 'persona') {
    const p = normalizePersona(parts[1]);
    if (!p) {
      return { type: 'invalid', message: 'Usage: /redline persona julian|julia' };
    }
    return { type: 'persona', persona: p };
  }
  if (parts.length === 1 && (verb === 'julian' || verb === 'julia')) {
    return { type: 'persona', persona: verb };
  }
  if (verb === 'share') {
    const mode = (parts[1] || '').toLowerCase();
    if (mode !== 'on' && mode !== 'off') {
      return { type: 'invalid', message: 'Usage: /redline share on|off' };
    }
    return { type: 'share', enabled: mode === 'on' };
  }

  // Freeform prompt prefixed with /redline, /jules, @redline, or $redline.
  return {
    type: 'invoke',
    trigger,
    taskText: rest,
  };
}

function resolveMemoryScopeOptions(cfg, env = process.env) {
  const tierRaw = String(
    (cfg && cfg.compartment && cfg.compartment.tier) || 'commercial'
  ).trim().toLowerCase();
  const scope = REGULATED_TIERS.has(tierRaw) ? tierRaw : 'commercial';
  const enclaveId = (cfg && cfg.compartment && cfg.compartment.enclaveId) || (scope === 'commercial' ? 'default' : scope);
  const teamSlug = (cfg && cfg.compartment && cfg.compartment.teamSlug) || 'default';
  return { scope, enclaveId, teamSlug, env };
}

function formatStatusReport(cwd, sessionId, env = process.env) {
  const level = readLevel(sessionId, env);
  const cfg = readLedger(cwd, env);
  const persona = normalizePersona(cfg && cfg.persona) || defaultPersona(env);
  const guardStats = readGuardStats(env);
  const scopeOpts = resolveMemoryScopeOptions(cfg, env);

  let memCounts = { preferences: 0, insights: 0, 'learned-skills': 0, 'dead-ends': 0, total: 0 };
  try {
    const memReport = inspectMemories(scopeOpts);
    if (memReport && memReport.counts) memCounts = memReport.counts;
  } catch { /* ignore unreadable memory dir */ }

  const vibes = readVibesSummary(cwd);
  const spark = resolveSparkConfigPath(cwd);
  const comp = (cfg && cfg.compartment) || {
    tier: 'commercial',
    enclaveId: 'default',
    teamSlug: 'default',
    allowGlobalExport: true,
  };
  const storeMode = !cfg
    ? 'uninitialized'
    : cfg.shared === false
      ? 'local-only (git-excluded)'
      : 'shared (.redline.json)';

  const sparkLabel =
    spark.source === 'crew-spark'
      ? 'active (.crew/sparks.yaml)'
      : spark.source === 'maestro-cue-fallback'
        ? 'active (.maestro/cue.yaml read-fallback)'
        : 'not configured (starter: .crew/sparks.example.yaml)';

  const vibesLabel = vibes.present
    ? `present (RO) — ${vibes.annotations} annotation(s), ${vibes.verifiedCount} verified, ${vibes.incidents} incident(s)`
    : 'absent';

  const sidBlocks = sessionId && guardStats.sessions && guardStats.sessions[String(sessionId)]
    ? ` (session: ${guardStats.sessions[String(sessionId)]})`
    : '';

  return [
    `RedLine Status — ${personaLabel(persona)} | Level: ${level.toUpperCase()}`,
    `Store: ${storeMode} | Compartment: ${comp.tier} (enclave=${comp.enclaveId}, export=${comp.allowGlobalExport ? 'yes' : 'no'})`,
    `PreToolUse Guard Blocks: ${guardStats.total}${sidBlocks}`,
    `3-Tier Memory ($CREW_CONFIG_DIR · scope=${scopeOpts.scope}): preferences=${memCounts.preferences}/${MAX_PREFERENCES}, insights=${memCounts.insights}/${MAX_INSIGHTS}, learned-skills=${memCounts['learned-skills']}/${MAX_LEARNED_SKILLS}, dead-ends=${memCounts['dead-ends']}/${MAX_DEAD_ENDS}`,
    `VIBES (.ai-audit/): ${vibesLabel}`,
    `Crew Spark: ${sparkLabel}`,
    `Framing: ${FRAMING} — pre-flight compliance & risk readiness only (never formal legal counsel or regulatory certification).`,
  ].join('\n');
}

function handleSubcommand(parsed, cwd = process.cwd(), sessionId = '', env = process.env) {
  if (!parsed) return '';

  // Support string shorthand ('lite', 'full', 'paranoid', 'off', 'on') for OpenCode & CLI callers.
  if (typeof parsed === 'string') {
    const targetLevel =
      parsed === 'on'
        ? (defaultLevel(env) === 'off' ? DEFAULT_LEVEL : defaultLevel(env))
        : normalizeLevel(parsed);
    if (!targetLevel) return HELP_TEXT;
    writeLevel(sessionId, targetLevel, env);
    if (targetLevel === 'off') {
      return 'RedLine (Juris Jules) disabled for this session (level: off). Run `/redline full` to re-enable.';
    }
    const cfg = readLedger(cwd, env);
    const persona = normalizePersona(cfg && cfg.persona) || defaultPersona(env);
    return `RedLine level set to ${targetLevel.toUpperCase()} (${personaLabel(persona)}) for this session. Framing: pre-flight compliance & risk readiness (not formal legal counsel).`;
  }

  if (typeof parsed !== 'object') return '';

  if (parsed.type === 'invalid') {
    return `${parsed.message || 'Invalid RedLine command.'}\n\n${HELP_TEXT}`;
  }

  if (parsed.type === 'help') {
    return HELP_TEXT;
  }

  if (parsed.type === 'status') {
    const curLevel = readLevel(sessionId, env);
    if (parsed.activateIfOff && curLevel === 'off') {
      const next = defaultLevel(env) === 'off' ? DEFAULT_LEVEL : defaultLevel(env);
      writeLevel(sessionId, next, env);
      return `RedLine re-enabled at level ${next.toUpperCase()}.\n\n${formatStatusReport(cwd, sessionId, env)}`;
    }
    return formatStatusReport(cwd, sessionId, env);
  }

  if (parsed.type === 'persona') {
    const nextPersona = normalizePersona(parsed.persona);
    if (!nextPersona) return 'Usage: /redline persona julian|julia';
    const existing = readLedger(cwd, env);
    let persistedNote = 'active for this reply (no .redline.json found to persist)';
    if (existing) {
      try {
        writeLedger(cwd, { persona: nextPersona }, env);
        persistedNote = existing.shared === false
          ? 'persisted in local RedLine store'
          : 'persisted in .redline.json';
      } catch (err) {
        persistedNote = `active (${err && err.message ? err.message : 'store update skipped'})`;
      }
    }
    return `RedLine persona switched to ${personaLabel(nextPersona)} (${persistedNote}). Framing: pre-flight compliance & risk readiness (not formal legal counsel).`;
  }

  if (parsed.type === 'license' || parsed.type === 'policy' || parsed.type === 'regulatory' || parsed.type === 'review') {
    const scanner = require('./scanner');
    const cfg = readLedger(cwd, env);

    if (parsed.type === 'license') {
      const license = scanner.scanLicenses(cwd, cfg && cfg.licensePolicy);
      return `RedLine Zero-Noise License Scan:\n${scanner.formatScanDigest({ license })}`;
    }
    if (parsed.type === 'policy') {
      const policy = scanner.scanPolicyCodeParity(cwd);
      return `RedLine Zero-Noise Policy-to-Code Parity Scan:\n${scanner.formatScanDigest({ policy })}`;
    }
    if (parsed.type === 'regulatory') {
      const regulatory = scanner.scanRegulatoryAndPlatform(cwd);
      return `RedLine Zero-Noise Regulatory & Platform Scan:\n${scanner.formatScanDigest({ regulatory })}`;
    }

    const full = scanner.runFullScan(cwd, { licensePolicy: cfg && cfg.licensePolicy });
    const nextNum = Array.isArray(cfg && cfg.reviews) ? cfg.reviews.length + 1 : 1;
    const reviewId = `RL-${String(nextNum).padStart(2, '0')}`;
    const scopeName = parsed.args || path.basename(path.resolve(cwd)) || 'workspace-preflight';
    const review = scanner.buildRedlineReview({
      id: reviewId,
      scope: scopeName,
      licenseReport: full.license,
      policyReport: full.policy,
      regulatoryReport: full.regulatory,
    });
    return review.text;
  }

  if (parsed.type === 'memory') {
    const cfg = readLedger(cwd, env);
    const scopeOpts = resolveMemoryScopeOptions(cfg, env);

    if (parsed.op === 'inspect') {
      const report = inspectMemories(scopeOpts);
      return report.summaryText;
    }
    if (parsed.op === 'pin' || parsed.op === 'unpin') {
      const wantPin = parsed.op === 'pin';
      const res = pinMemory(parsed.id, wantPin, scopeOpts);
      if (!res.ok) {
        return `RedLine Memory ${parsed.op} failed (${res.code || 'ERROR'}): ${res.reason}`;
      }
      return `RedLine Memory ${wantPin ? 'pinned' : 'unpinned'}: ${res.id} (bucket=${res.bucket}, scope=${scopeOpts.scope}).`;
    }
    if (parsed.op === 'edit') {
      const res = editMemory(parsed.id, parsed.text, scopeOpts);
      if (!res.ok) {
        return `RedLine Memory edit blocked/failed (${res.code || 'ERROR'}): ${res.reason}`;
      }
      return `RedLine Memory updated: ${res.id} (bucket=${res.bucket}, scope=${scopeOpts.scope}) -> ${res.record.summary}`;
    }
    if (parsed.op === 'forget') {
      const res = forgetMemory(parsed.id, scopeOpts);
      if (!res.ok) {
        return `RedLine Memory forget failed (${res.code || 'ERROR'}): ${res.reason}`;
      }
      return `RedLine Memory forgotten: ${res.id} (bucket=${res.bucket}, scope=${scopeOpts.scope}).`;
    }
    if (parsed.op === 'reset') {
      const res = resetMemory({ ...scopeOpts, keepPinned: parsed.keepPinned !== false });
      return `RedLine Memory reset complete (scope=${res.scope}${scopeOpts.scope !== 'commercial' ? `, enclave=${res.enclaveId}` : ''}, keepPinned=${res.keepPinned}): removed=${res.removedCount}, kept=${res.keptCount}.`;
    }
    return HELP_TEXT;
  }

  if (parsed.type === 'crew') {
    const ensemble = detectCrewEnsemble('redline', cwd, env);
    const summaries = readCrewPeerSummaries(cwd, env);
    const orderList = Array.isArray(ensemble.peerOrder) && ensemble.peerOrder.length > 0
      ? ensemble.peerOrder
      : CREW_PIPELINE_ORDER;
    const lines = [
      `Crew Universe (${orderList.length} registered personas; order: ${orderList.join(' -> ')})`,
      `Mode: ${ensemble.isEnsemble ? 'Ensemble' : 'Solo'} | Leader: ${ensemble.leaderId} | Active Peers (${ensemble.installedPeers.length}): ${ensemble.installedPeers.join(', ')}`,
    ];
    if (summaries.length > 0) {
      lines.push('Sibling Workspace Stores (read-only):');
      for (const s of summaries) {
        lines.push(`  - ${s.id} (${s.file}): ${s.summary}`);
      }
    } else {
      lines.push('Sibling Workspace Stores (read-only): none detected in current workspace.');
    }
    return lines.join('\n');
  }

  if (parsed.type === 'share') {
    const enabled = Boolean(parsed.enabled);
    const res = setSharing(cwd, enabled, env);
    return enabled
      ? 'RedLine git sharing enabled: compliance store active at .redline.json (removed from .git/info/exclude).'
      : `RedLine git sharing disabled: compliance store moved to local config (shared=${res.shared}) and .redline.json added to .git/info/exclude.`;
  }

  if (parsed.type === 'invoke') {
    const curLevel = readLevel(sessionId, env);
    const effectiveLevel = curLevel === 'off' ? DEFAULT_LEVEL : curLevel;
    const cfg = readLedger(cwd, env);
    const persona = normalizePersona(cfg && cfg.persona) || defaultPersona(env);
    const ensemble = detectCrewEnsemble('redline', cwd, env);
    const formatted = formatEnsembleRules(rules(effectiveLevel, persona), ensemble);
    const digest = formatLedgerContext(cwd, env, { includeCrew: ensemble.isEnsembleLeader });
    return [formatted, digest].filter(Boolean).join('\n\n');
  }

  return '';
}

function handlePromptInput(input = {}, env = process.env) {
  const promptText =
    input.prompt || input.user_prompt || input.message || input.text || '';
  const parsed = parseCommand(promptText);
  if (!parsed) return '';
  const cwd = input.cwd || process.cwd();
  const sessionId = input.session_id || input.sessionId || '';
  return handleSubcommand(parsed, cwd, sessionId, env);
}


function _buildActivationFullContext(input, env, ensembleInfo, level) {
  try {
    const ss = require('./session-start');
    if (typeof ss.buildFullContext === 'function') {
      const out = ss.buildFullContext(input, env, ensembleInfo, level);
      if (out) return typeof out === 'string' ? out : (typeof out.text === 'string' ? out.text : '');
    }
    if (typeof ss.buildSessionStartContext === 'function') {
      const out = ss.buildSessionStartContext(input, { ...(env || process.env), REDLINE_LEVEL: level });
      if (out) return typeof out === 'string' ? out : (typeof out.text === 'string' ? out.text : '');
    }
    if (typeof ss.buildSessionContext === 'function') {
      const out = ss.buildSessionContext(input, { ...(env || process.env), REDLINE_LEVEL: level });
      if (out) return typeof out === 'string' ? out : (typeof out.text === 'string' ? out.text : '');
    }
  } catch { /* fallback to rules */ }
  try {
    return typeof formatEnsembleRules === 'function'
      ? formatEnsembleRules(rules(level), ensembleInfo)
      : rules(level);
  } catch {
    return '';
  }
}

function _handleActivatedPrompt(input, env = process.env) {
  const safeInput = input && typeof input === 'object' ? input : {};
  const safeEnv = env || process.env;
  const promptText = String(safeInput.prompt || '');
  const sessionId = safeInput.session_id || safeInput.sessionId || '';
  const cwd = safeInput.cwd || process.cwd();
  const sDir = typeof stateDir === 'function' ? stateDir(safeEnv) : null;
  const ensembleInfo = detectCrewEnsemble('redline', cwd, safeEnv);
  const isLeader = Boolean(ensembleInfo.isEnsembleLeader || !ensembleInfo.installedPeers || ensembleInfo.installedPeers.length <= 1);
  const defLvl = (typeof defaultLevel === 'function' && defaultLevel(safeEnv) !== 'off') ? defaultLevel(safeEnv) : 'full';

  // 1. Global /crew on | /crew off | /crew status toggle
  const crewCmd = _act.parseCrewCommand(promptText);
  if (crewCmd) {
    if (crewCmd.crewAction === 'on') {
      _act.writeCrewSessionState(sessionId, { enabled: true, level: crewCmd.level || defLvl }, safeEnv);
      _act.writePersonaSessionState('redline', sessionId, { enabled: null, oneShot: false, oneShotLevel: null }, safeEnv, sDir);
      _act.clearHydrated('redline', sessionId, sDir);
      return isLeader ? _act.formatCrewRosterBanner(ensembleInfo, crewCmd.level || defLvl) : '';
    }
    if (crewCmd.crewAction === 'off') {
      _act.writeCrewSessionState(sessionId, { enabled: false }, safeEnv);
      _act.writePersonaSessionState('redline', sessionId, { enabled: false, level: 'off', oneShot: false }, safeEnv, sDir);
      _act.clearHydrated('redline', sessionId, sDir);
      return isLeader
        ? 'CREW MODE OFF for this session. All personas returned to standby (use /<persona> <prompt> for one-shot tasks, /<persona> on to enable one persona, or /crew on to re-enable Crew). Confirm in one short line.'
        : '';
    }
    if (crewCmd.crewAction === 'status') {
      return isLeader ? _act.formatCrewStatusBanner(ensembleInfo, sessionId, safeEnv) : '';
    }
  }

  const cmd = parseCommand(promptText);
  const actBefore = _act.resolveActivation('redline', sessionId, safeEnv, {
    personaStateDir: sDir,
    defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
  });

  // 2. Ordinary prompt (no /<persona> command)
  if (!cmd) {
    if (_act.isPersonaBranchSlash('redline', ["jules","julian","julia","juris"], promptText)) {
      _act.writePersonaSessionState('redline', sessionId, { oneShot: true, oneShotLevel: actBefore.active ? actBefore.level : defLvl }, safeEnv, sDir);
      return '';
    }
    _act.clearPersonaOneShot('redline', sessionId, safeEnv, sDir);
    const act = _act.resolveActivation('redline', sessionId, safeEnv, {
      personaStateDir: sDir,
      defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
    });
    if (!act.active) return '';
    if ((act.mode === 'crew' || act.mode === 'persona') && !_act.isHydrated('redline', sessionId, sDir) && _act.matchesPersonaRelevance('redline', promptText)) {
      _act.markHydrated('redline', sessionId, sDir);
      return _buildActivationFullContext(safeInput, safeEnv, ensembleInfo, act.level);
    }
    return '';
  }

  // 3. One-shot ("onesie-twosie") task invocation: /<id> <prompt>
  if (typeof cmd === 'object' && cmd.action === 'oneshot') {
    const oneLevel = cmd.level || (actBefore.active ? actBefore.level : defLvl);
    _act.writePersonaSessionState('redline', sessionId, { oneShot: true, oneShotLevel: oneLevel }, safeEnv, sDir);
    const fullCtx = _buildActivationFullContext(safeInput, safeEnv, ensembleInfo, oneLevel);
    return _act.formatOneShotHeader('RedLine', 'redline', oneLevel) + (fullCtx ? '\n\n' + fullCtx : '');
  }

  // 4. Status query: /<id> status
  if (typeof cmd === 'object' && cmd.action === 'status') {
    return _act.formatPersonaStatusLine('RedLine', 'redline', actBefore);
  }

  // 5. Known subcommands (map, load, memory, triage, verify, persona, share, etc.)
  if (typeof cmd === 'object' && cmd.action) {
    return null; // delegate to native main() subcommand handler
  }

  // 6. Explicit enable / disable / level switch
  if (cmd === 'off' || (cmd && cmd.type === 'off')) {
    _act.writePersonaSessionState('redline', sessionId, { enabled: false, level: 'off', oneShot: false }, safeEnv, sDir);
    _act.clearHydrated('redline', sessionId, sDir);
    try { writeLevel(sessionId, 'off', safeEnv); } catch { /* best-effort */ }
    return 'REDLINE MODE OFF for this session (returned to standby). Confirm in one short line.';
  }
  const _rlType = cmd && typeof cmd === 'object' ? (cmd.type === 'level' ? cmd.level : cmd.type) : cmd;
  if (_rlType === 'on' || _rlType === 'lite' || _rlType === 'full' || _rlType === 'paranoid') {
    const curLvl = actBefore.active ? actBefore.level : defLvl;
    const next = _rlType === 'on' ? curLvl : _rlType;
    _act.writePersonaSessionState('redline', sessionId, { enabled: true, level: next, oneShot: false }, safeEnv, sDir);
    _act.markHydrated('redline', sessionId, sDir);
    try { writeLevel(sessionId, next, safeEnv); } catch { /* best-effort */ }
    const activeRules = typeof formatEnsembleRules === 'function' ? formatEnsembleRules(rules(next), ensembleInfo) : rules(next);
    return _act.formatPersonaEnabledHeader('RedLine', 'redline', next) + '\n\n' + activeRules;
  }

  return null;
}

async function main() {
  try {
    const input = await readInput();
  const _activatedOut = _handleActivatedPrompt(input, process.env);
  if (_activatedOut !== null) {
    if (_activatedOut) emitContext('UserPromptSubmit', _activatedOut);
    return;
  }
    const text = handlePromptInput(input, process.env);
    if (text) {
      emitContext('UserPromptSubmit', text);
    }
  } catch {
    // Never crash on malformed user input; exit cleanly.
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  HELP_TEXT,
  parseCommand,
  parseMemoryArgs,
  resolveMemoryScopeOptions,
  formatStatusReport,
  handleSubcommand,
  handlePromptInput,
};
