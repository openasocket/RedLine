// RedLine (Juris Jules — Julian <-> Julia) native extension for Pi and Oh My Pi (omp).
// Renders live TUI status strip (redline(julian|julia): FULL), registers /redline, /jules,
// and all 5 branch skill commands, and injects ensemble-aware rules + compact .redline.json
// and $CREW_CONFIG_DIR 3-Tier Memory digests in before_agent_start (with safe Phase 1 fallbacks).

import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const extDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(extDir, '..');
const require = createRequire(import.meta.url);

const FALLBACK_LEVELS = ['lite', 'full', 'paranoid'];
const FALLBACK_DEFAULT_LEVEL = 'full';
const FALLBACK_DEFAULT_PERSONA = 'julian';
const MAX_STORE_DIGEST_CHARS = 3200;
const BRANCH_SKILL_COMMANDS = [
  'redline-policy',
  'redline-license',
  'redline-regulatory',
  'redline-review',
  'redline-memory',
  'redline-web',
];

const moduleCache = Object.create(null);

function safeRequire(relPath) {
  if (Object.prototype.hasOwnProperty.call(moduleCache, relPath)) {
    return moduleCache[relPath];
  }
  try {
    const loaded = require(relPath);
    moduleCache[relPath] = loaded;
    return loaded;
  } catch {
    return null;
  }
}

function getLib() {
  return safeRequire('../hooks/lib.js');
}

function getLedger() {
  return safeRequire('../hooks/ledger.js');
}

function getMemory() {
  return safeRequire('../hooks/memory.js');
}

function getScanner() {
  return safeRequire('../hooks/scanner.js');
}

function resolveLevels() {
  const lib = getLib();
  return (lib && Array.isArray(lib.LEVELS) && lib.LEVELS) || FALLBACK_LEVELS;
}

function resolveDefaultLevelConst() {
  const lib = getLib();
  return (lib && lib.DEFAULT_LEVEL) || FALLBACK_DEFAULT_LEVEL;
}

function normalizeLevelValue(value) {
  const lib = getLib();
  if (lib && typeof lib.normalizeLevel === 'function') return lib.normalizeLevel(value);
  const v = String(value || '').trim().toLowerCase();
  if (v === 'ultra') return 'paranoid';
  if (v === 'off') return 'off';
  return FALLBACK_LEVELS.includes(v) ? v : null;
}

function normalizePersonaValue(value) {
  const lib = getLib();
  if (lib && typeof lib.normalizePersona === 'function') return lib.normalizePersona(value);
  const v = String(value || '').trim().toLowerCase();
  if (v === 'julia') return 'julia';
  if (v === 'julian' || v === 'jules') return 'julian';
  return null;
}

function resolvePersonaLabel(persona) {
  const lib = getLib();
  if (lib && typeof lib.personaLabel === 'function') return lib.personaLabel(persona);
  return normalizePersonaValue(persona) === 'julia'
    ? 'Juris Jules — Julia'
    : 'Juris Jules — Julian';
}

function resolveDefaultLevel() {
  const lib = getLib();
  if (lib && typeof lib.defaultLevel === 'function') return lib.defaultLevel(process.env);
  return normalizeLevelValue(process.env.REDLINE_LEVEL) || FALLBACK_DEFAULT_LEVEL;
}

function resolveDefaultPersona() {
  const lib = getLib();
  if (lib && typeof lib.defaultPersona === 'function') return lib.defaultPersona(process.env);
  return normalizePersonaValue(process.env.REDLINE_PERSONA) || FALLBACK_DEFAULT_PERSONA;
}

function readWorkspaceLedger(cwd) {
  const ledger = getLedger();
  if (ledger && typeof ledger.readLedger === 'function') {
    return ledger.readLedger(cwd, process.env);
  }
  try {
    return JSON.parse(fs.readFileSync(path.join(cwd, '.redline.json'), 'utf8'));
  } catch {
    return null;
  }
}

function fallbackRules(level, persona) {
  const skillPath = path.join(repoRoot, 'skills', 'redline', 'SKILL.md');
  const agentsPath = path.join(repoRoot, 'AGENTS.md');
  let body = '';
  for (const candidate of [skillPath, agentsPath]) {
    try {
      const raw = fs.readFileSync(candidate, 'utf8');
      body = raw.replace(/^---[\s\S]*?---\s*/, '').trim();
      if (body) break;
    } catch {}
  }
  const header = `REDLINE MODE ACTIVE (${resolvePersonaLabel(persona)}), level: ${level}. Framing: pre-flight compliance & risk readiness (not formal legal counsel).`;
  return body ? `${header}\n\n${body}` : header;
}

function fallbackLedgerDigest(cfg) {
  if (!cfg || typeof cfg !== 'object') return '';
  const tier = cfg.compartment?.tier || 'commercial';
  const enclaveId = cfg.compartment?.enclaveId || 'default';
  const blocked = Array.isArray(cfg.licensePolicy?.blockedSpdx)
    ? cfg.licensePolicy.blockedSpdx.join(', ')
    : '';
  const openDeltas = Array.isArray(cfg.policyParity?.openDeltas)
    ? cfg.policyParity.openDeltas.length
    : 0;
  return [
    '[RedLine Store Digest (.redline.json)]',
    `Framing: ${cfg.framing || 'pre-flight-risk-readiness-not-legal-counsel'}`,
    `Persona: ${cfg.persona || FALLBACK_DEFAULT_PERSONA} | Compartment: ${tier} (enclave=${enclaveId})`,
    `Policy Parity: ${cfg.policyParity?.status || 'unknown'} (${openDeltas} open delta(s))`,
    blocked ? `Blocked SPDX: ${blocked}` : '',
  ]
    .filter(Boolean)
    .join('\n')
    .slice(0, MAX_STORE_DIGEST_CHARS);
}

export function parseRedlineCommand(rawInput, currentLevel = resolveDefaultLevelConst()) {
  const trimmed = String(rawInput || '').trim();
  if (!trimmed) {
    return currentLevel && currentLevel !== 'off'
      ? { type: 'status' }
      : { type: 'set-level', level: resolveDefaultLevelConst() };
  }

  const parts = trimmed.split(/\s+/);
  const verb = parts[0].toLowerCase();
  const rest = trimmed.slice(parts[0].length).trim();

  if (verb === 'status') return { type: 'status' };
  if (verb === 'crew') return { type: 'crew' };
  if (verb === 'policy') return { type: 'policy', value: rest };
  if (verb === 'license') return { type: 'license', value: rest };
  if (verb === 'regulatory') return { type: 'regulatory', value: rest };
  if (verb === 'review') return { type: 'review', value: rest };
  if (verb === 'web') return { type: 'web', value: rest };
  if (verb === 'laws') return { type: 'laws', value: rest };

  if (verb === 'persona') {
    const p = normalizePersonaValue(parts[1]);
    return p ? { type: 'persona', value: p } : { type: 'invalid' };
  }

  if (verb === 'share') {
    const toggle = (parts[1] || '').toLowerCase();
    return toggle === 'on' || toggle === 'off'
      ? { type: 'share', value: toggle }
      : { type: 'invalid' };
  }

  if (verb === 'memory') {
    if (parts.length === 1) return { type: 'memory', op: 'inspect', id: '', value: '' };
    const op = parts[1].toLowerCase();
    if (op === 'inspect' || op === 'list') {
      return { type: 'memory', op: 'inspect', id: '', value: '' };
    }
    if (op === 'pin' || op === 'unpin' || op === 'forget') {
      const id = parts[2] || '';
      return id ? { type: 'memory', op, id, value: '' } : { type: 'invalid' };
    }
    if (op === 'edit') {
      const id = parts[2] || '';
      const afterOp = rest.slice(parts[1].length).trim();
      const text = afterOp.slice(id.length).trim();
      return id && text ? { type: 'memory', op: 'edit', id, value: text } : { type: 'invalid' };
    }
    if (op === 'reset') {
      const flag = parts.slice(2).join(' ').toLowerCase();
      return { type: 'memory', op: 'reset', id: '', value: flag };
    }
    return { type: 'invalid' };
  }

  if (verb === 'on' && parts.length === 1) {
    return { type: 'set-level', level: resolveDefaultLevelConst() };
  }

  const directPersona = normalizePersonaValue(verb);
  if (directPersona && parts.length === 1) {
    return { type: 'persona', value: directPersona };
  }

  const normalizedLevel = normalizeLevelValue(verb);
  if (normalizedLevel && parts.length === 1) {
    return { type: 'set-level', level: normalizedLevel };
  }

  return { type: 'invalid' };
}

export default function registerRedlinePi(host) {
  let activeLevel = resolveDefaultLevel();
  let agentBusy = false;

  function renderStatusStrip(ctx) {
    const ui = ctx?.ui;
    if (!ui?.setStatus) return;
    if (!activeLevel || activeLevel === 'off') {
      ui.setStatus('redline', undefined);
      return;
    }
    let paint = (_tone, text) => text;
    try {
      if (ui.theme && typeof ui.theme.fg === 'function') {
        paint = (t, s) => ui.theme.fg(t, s);
      }
    } catch {
      return;
    }
    const cwd = process.cwd();
    const cfg = readWorkspaceLedger(cwd);
    const persona = normalizePersonaValue(cfg?.persona) || resolveDefaultPersona();
    const lib = getLib();
    const guard = lib && typeof lib.readGuardStats === 'function' ? lib.readGuardStats() : null;

    const dot = agentBusy ? paint('accent', '●') : paint('dim', '○');
    const badge = `${dot} ⚖️ ${paint('muted', `redline(${persona}):`)} ${paint('text', activeLevel.toUpperCase())}`;

    const details = [];
    const tier = cfg?.compartment?.tier;
    if (tier && tier !== 'commercial') details.push(`enclave:${tier}`);
    const openDeltas = Array.isArray(cfg?.policyParity?.openDeltas)
      ? cfg.policyParity.openDeltas.length
      : 0;
    if (openDeltas > 0) details.push(`⚠ ${openDeltas} delta`);
    if (guard && guard.total > 0) details.push(`🛡️ ${guard.total} blocked`);

    const suffix = details.length ? paint('muted', ` · ${details.join(' · ')}`) : '';
    ui.setStatus('redline', badge + suffix);
  }

  function dispatchSkill(skillCmd, args, ctx) {
    const trimmed = String(args || '').trim();
    const prompt = trimmed ? `/skill:${skillCmd} ${trimmed}` : `/skill:${skillCmd}`;
    if (ctx?.isIdle?.() === false) {
      host.sendUserMessage(prompt, { expandPromptTemplates: true, deliverAs: 'followUp' });
    } else {
      host.sendUserMessage(prompt, { expandPromptTemplates: true });
    }
  }

  const commandSpec = {
    description:
      'Configure RedLine (Juris Jules) level (lite|full|paranoid|off), persona (julian|julia), compliance scans, 3-Tier Memory, Crew interop, or git sharing',
    getArgumentCompletions: (prefix) => {
      const p = String(prefix || '').trimStart();
      return [
        ...resolveLevels(),
        'ultra',
        'off',
        'status',
        'persona julian',
        'persona julia',
        'policy',
        'license',
        'regulatory',
        'review',
        'web',
        'laws status',
        'laws query ',
        'memory inspect',
        'memory pin ',
        'memory unpin ',
        'memory edit ',
        'memory forget ',
        'memory reset',
        'crew',
        'share on',
        'share off',
      ]
        .filter((opt) => opt.startsWith(p))
        .map((value) => ({ value, label: value }));
    },
    handler: async (args, ctx) => {
      const cwd = process.cwd();
      const cmd = parseRedlineCommand(args, activeLevel);

      if (cmd.type === 'status') {
        const cfg = readWorkspaceLedger(cwd);
        const persona = normalizePersonaValue(cfg?.persona) || resolveDefaultPersona();
        const tier = cfg?.compartment?.tier || 'commercial';
        const parity = cfg?.policyParity?.status || 'uninitialized';
        ctx?.ui?.notify?.(
          `RedLine [${activeLevel}] • ${resolvePersonaLabel(persona)} • compartment: ${tier} • parity: ${parity} (pre-flight risk readiness — not formal legal counsel)`,
          'info'
        );
        return;
      }

      if (cmd.type === 'set-level') {
        activeLevel = cmd.level;
        host.appendEntry?.('redline-level', { level: activeLevel });
        renderStatusStrip(ctx);
        ctx?.ui?.notify?.(`RedLine level switched to ${activeLevel}.`, 'info');
        return;
      }

      if (cmd.type === 'persona') {
        const ledger = getLedger();
        if (ledger && typeof ledger.readLedger === 'function' && typeof ledger.writeLedger === 'function') {
          const current = ledger.readLedger(cwd, process.env) || {};
          ledger.writeLedger(cwd, { ...current, persona: cmd.value }, process.env);
        }
        renderStatusStrip(ctx);
        ctx?.ui?.notify?.(`RedLine persona switched to ${resolvePersonaLabel(cmd.value)}.`, 'info');
        return;
      }

      if (cmd.type === 'policy' || cmd.type === 'license' || cmd.type === 'regulatory' || cmd.type === 'review') {
        const scanner = getScanner();
        if (scanner && typeof scanner.formatScanDigest === 'function') {
          const cfg = readWorkspaceLedger(cwd);
          const scanResult = {};
          if (cmd.type === 'license' || cmd.type === 'review') {
            if (typeof scanner.scanLicenses === 'function') {
              scanResult.license = scanner.scanLicenses(cwd, cfg?.licensePolicy);
            }
          }
          if (cmd.type === 'policy' || cmd.type === 'review') {
            if (typeof scanner.scanPolicyCodeParity === 'function') {
              scanResult.policy = scanner.scanPolicyCodeParity(cwd);
            }
          }
          if (cmd.type === 'regulatory' || cmd.type === 'review') {
            if (typeof scanner.scanRegulatoryAndPlatform === 'function') {
              scanResult.regulatory = scanner.scanRegulatoryAndPlatform(cwd);
            }
          }
          const digest = scanner.formatScanDigest(scanResult);
          ctx?.ui?.notify?.(typeof digest === 'string' ? digest : JSON.stringify(digest), 'info');
          return;
        }
        dispatchSkill(`redline-${cmd.type}`, cmd.value, ctx);
        return;
      }

      if (cmd.type === 'web' || cmd.type === 'laws') {
        const promptHook = safeRequire('../hooks/prompt.js');
        if (promptHook && typeof promptHook.handlePromptInput === 'function') {
          const out = promptHook.handlePromptInput(
            { prompt: `/redline ${cmd.type}${cmd.value ? ` ${cmd.value}` : ''}`, cwd },
            process.env
          );
          if (out) {
            ctx?.ui?.notify?.(out, 'info');
            return;
          }
        }
        dispatchSkill('redline-web', cmd.type === 'laws' ? `laws ${cmd.value}`.trim() : cmd.value, ctx);
        return;
      }

      if (cmd.type === 'memory') {
        const memory = getMemory();
        const cfg = readWorkspaceLedger(cwd);
        const tier = cfg?.compartment?.tier || 'commercial';
        const scopeOpts = {
          scope: tier === 'commercial' ? 'commercial' : tier,
          enclaveId: cfg?.compartment?.enclaveId || 'default',
          teamSlug: cfg?.compartment?.teamSlug || 'default',
          env: process.env,
        };
        if (!memory) {
          dispatchSkill('redline-memory', `${cmd.op} ${cmd.id} ${cmd.value}`.trim(), ctx);
          return;
        }
        if (cmd.op === 'inspect' && typeof memory.inspectMemories === 'function') {
          const report = memory.inspectMemories(scopeOpts);
          ctx?.ui?.notify?.(
            typeof report === 'string' ? report : JSON.stringify(report),
            'info'
          );
          return;
        }
        if ((cmd.op === 'pin' || cmd.op === 'unpin') && typeof memory.pinMemory === 'function') {
          const res = memory.pinMemory(cmd.id, cmd.op === 'pin', scopeOpts);
          ctx?.ui?.notify?.(`Memory ${cmd.op} ${cmd.id}: ${res?.ok ? 'done' : res?.reason || 'not found'}`, res?.ok ? 'info' : 'warning');
          return;
        }
        if (cmd.op === 'edit' && typeof memory.editMemory === 'function') {
          const res = memory.editMemory(cmd.id, cmd.value, scopeOpts);
          ctx?.ui?.notify?.(`Memory edit ${cmd.id}: ${res?.ok ? 'updated' : res?.reason || 'failed'}`, res?.ok ? 'info' : 'warning');
          return;
        }
        if (cmd.op === 'forget' && typeof memory.forgetMemory === 'function') {
          const res = memory.forgetMemory(cmd.id, scopeOpts);
          ctx?.ui?.notify?.(`Memory forget ${cmd.id}: ${res?.ok ? 'removed' : res?.reason || 'not found'}`, res?.ok ? 'info' : 'warning');
          return;
        }
        if (cmd.op === 'reset' && typeof memory.resetMemory === 'function') {
          const keepPinned = !cmd.value.includes('all');
          memory.resetMemory({ ...scopeOpts, keepPinned });
          ctx?.ui?.notify?.(`RedLine memory reset (scope=${scopeOpts.scope}, keepPinned=${keepPinned}).`, 'info');
          return;
        }
        dispatchSkill('redline-memory', `${cmd.op} ${cmd.id} ${cmd.value}`.trim(), ctx);
        return;
      }

      if (cmd.type === 'crew') {
        const lib = getLib();
        const ledger = getLedger();
        const ensemble =
          lib && typeof lib.detectCrewEnsemble === 'function'
            ? lib.detectCrewEnsemble('redline', cwd, process.env)
            : { leaderId: 'redline', peers: ['redline'] };
        const peers = Array.isArray(ensemble.peers) ? ensemble.peers.join(', ') : 'redline';
        const summaries =
          ledger && typeof ledger.readCrewPeerSummaries === 'function'
            ? ledger.readCrewPeerSummaries(cwd)
            : [];
        ctx?.ui?.notify?.(
          `13-Persona Crew Ensemble • leader: ${ensemble.leaderId || 'redline'} • active: ${peers} • sibling stores: ${Array.isArray(summaries) ? summaries.length : 0}`,
          'info'
        );
        return;
      }

      if (cmd.type === 'share') {
        const shared = cmd.value === 'on';
        const ledger = getLedger();
        if (ledger && typeof ledger.setSharing === 'function') {
          ledger.setSharing(cwd, shared, process.env);
        }
        renderStatusStrip(ctx);
        ctx?.ui?.notify?.(
          `Git sharing of .redline.json ${shared ? 'enabled' : 'disabled (moved local)'}.`,
          'info'
        );
        return;
      }

      ctx?.ui?.notify?.(
        'Usage: /redline [lite|full|paranoid|off|persona julian|julia|status|policy|license|regulatory|review|memory inspect|pin|edit|forget|reset|crew|share on|off]',
        'warning'
      );
    },
  };

  for (const mainCmd of ['redline', 'jules']) {
    host.registerCommand(mainCmd, commandSpec);
  }

  for (const skillCmd of BRANCH_SKILL_COMMANDS) {
    host.registerCommand(skillCmd, {
      description: `Run /skill:${skillCmd}`,
      handler: (args, ctx) => dispatchSkill(skillCmd, args, ctx),
    });
  }

  host.on('session_start', async (_evt, ctx) => {
    activeLevel = resolveDefaultLevel();
    renderStatusStrip(ctx);
  });

  host.on('agent_start', async (_evt, ctx) => {
    agentBusy = true;
    renderStatusStrip(ctx);
  });

  host.on('agent_end', async (_evt, ctx) => {
    agentBusy = false;
    renderStatusStrip(ctx);
  });

  host.on('before_agent_start', async (evt) => {
    if (!activeLevel || activeLevel === 'off') {
      if (evt?.systemPromptOptions?.sections) {
        delete evt.systemPromptOptions.sections.redline;
      }
      return;
    }

    const cwd = process.cwd();
    const lib = getLib();
    const ledger = getLedger();
    const memory = getMemory();

    const cfg = readWorkspaceLedger(cwd);
    const persona = normalizePersonaValue(cfg?.persona) || resolveDefaultPersona();
    const ensembleInfo =
      lib && typeof lib.detectCrewEnsemble === 'function'
        ? lib.detectCrewEnsemble('redline', cwd, process.env)
        : { isEnsembleLeader: true, leaderId: 'redline', peers: ['redline'] };

    const rawRules =
      lib && typeof lib.rules === 'function'
        ? lib.rules(activeLevel, persona)
        : fallbackRules(activeLevel, persona);

    const formattedRules =
      lib && typeof lib.formatEnsembleRules === 'function'
        ? lib.formatEnsembleRules(rawRules, ensembleInfo)
        : rawRules;

    const parts = [formattedRules];

    try {
      const storeDigest =
        ledger && typeof ledger.formatLedgerContext === 'function'
          ? ledger.formatLedgerContext(cwd, process.env, {
              includeCrew: Boolean(ensembleInfo && ensembleInfo.isEnsembleLeader),
            })
          : fallbackLedgerDigest(cfg);
      if (storeDigest) parts.push(String(storeDigest).slice(0, MAX_STORE_DIGEST_CHARS));
    } catch {}

    try {
      if (memory && typeof memory.selectRelevantMemories === 'function') {
        const tier = cfg?.compartment?.tier || 'commercial';
        const scope = tier === 'commercial' ? 'commercial' : tier;
        const memDigest = memory.selectRelevantMemories({
          taskText: String(evt?.prompt || ''),
          scope,
          enclaveId: cfg?.compartment?.enclaveId || 'default',
          teamSlug: cfg?.compartment?.teamSlug || 'default',
          maxTokens: 1500,
          env: process.env,
        });
        if (memDigest) parts.push(memDigest);
      }
    } catch {}

    const bundle = parts.filter(Boolean).join('\n\n');
    if (evt?.systemPromptOptions?.sections && typeof evt.systemPromptOptions.sections === 'object') {
      evt.systemPromptOptions.sections.redline = bundle;
      return;
    }
    if (Array.isArray(evt?.systemPrompt)) {
      return { systemPrompt: [...evt.systemPrompt, bundle] };
    }
    const prefix = evt?.systemPrompt ? `${evt.systemPrompt}\n\n` : '';
    return { systemPrompt: `${prefix}${bundle}` };
  });
}
