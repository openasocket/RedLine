// RedLine (Juris Jules — Julian <-> Julia) native plugin for OpenCode & Kilo Code.
// Mounts bundled RedLine skills, registers /redline & /jules commands, and injects
// ensemble-aware rules, compact .redline.json store digest (<= 800 tok), and
// deviation-driven $CREW_CONFIG_DIR 3-Tier Memory (safely falling back if hooks/
// are not yet present during early bootstrap phases).

import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const pluginDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(pluginDir, '../..');
const require = createRequire(import.meta.url);

const FALLBACK_LEVELS = ['lite', 'full', 'paranoid'];
const FALLBACK_DEFAULT_LEVEL = 'full';
const FALLBACK_DEFAULT_PERSONA = 'julian';
const MAX_STORE_DIGEST_CHARS = 3200;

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
  return safeRequire('../../hooks/lib.js');
}

function getLedger() {
  return safeRequire('../../hooks/ledger.js');
}

function getMemory() {
  return safeRequire('../../hooks/memory.js');
}

function getPrompt() {
  return safeRequire('../../hooks/prompt.js');
}

function fallbackNormalizeLevel(value) {
  const v = String(value || '').trim().toLowerCase();
  if (v === 'ultra') return 'paranoid';
  if (v === 'off') return 'off';
  return FALLBACK_LEVELS.includes(v) ? v : null;
}

function fallbackNormalizePersona(value) {
  const v = String(value || '').trim().toLowerCase();
  if (v === 'julia') return 'julia';
  if (v === 'julian' || v === 'jules') return 'julian';
  return null;
}

function fallbackPersonaLabel(persona) {
  return fallbackNormalizePersona(persona) === 'julia'
    ? 'Juris Jules — Julia'
    : 'Juris Jules — Julian';
}

function fallbackReadLedger(workspaceRoot) {
  try {
    const raw = fs.readFileSync(path.join(workspaceRoot, '.redline.json'), 'utf8');
    return JSON.parse(raw);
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
  const header = `REDLINE MODE ACTIVE (${fallbackPersonaLabel(persona)}), level: ${level}. Framing: pre-flight compliance & risk readiness (not formal legal counsel).`;
  return body ? `${header}\n\n${body}` : header;
}

function fallbackLedgerDigest(cfg) {
  if (!cfg || typeof cfg !== 'object') return '';
  const tier = cfg.compartment?.tier || 'commercial';
  const enclaveId = cfg.compartment?.enclaveId || 'default';
  const blocked = Array.isArray(cfg.licensePolicy?.blockedSpdx)
    ? cfg.licensePolicy.blockedSpdx.join(', ')
    : '';
  const parity = cfg.policyParity?.status || 'unknown';
  const openDeltas = Array.isArray(cfg.policyParity?.openDeltas)
    ? cfg.policyParity.openDeltas.length
    : 0;
  const lines = [
    '[RedLine Store Digest (.redline.json)]',
    `Framing: ${cfg.framing || 'pre-flight-risk-readiness-not-legal-counsel'}`,
    `Persona: ${cfg.persona || FALLBACK_DEFAULT_PERSONA} | Compartment: ${tier} (enclave=${enclaveId}) | Distribution: ${cfg.distributionModel || 'unspecified'}`,
    `Jurisdictions: ${(cfg.jurisdictions || []).join(', ') || 'none'} | Platforms: ${(cfg.platforms || []).join(', ') || 'none'}`,
    `Policy Parity: ${parity} (${openDeltas} open delta(s)) | Subprocessors: ${(cfg.subprocessors || []).length}`,
    blocked ? `Blocked SPDX: ${blocked}` : '',
  ].filter(Boolean);
  return lines.join('\n').slice(0, MAX_STORE_DIGEST_CHARS);
}

function resolveDefaultLevel() {
  const lib = getLib();
  if (lib && typeof lib.defaultLevel === 'function') return lib.defaultLevel(process.env);
  return fallbackNormalizeLevel(process.env.REDLINE_LEVEL) || FALLBACK_DEFAULT_LEVEL;
}

function resolveNormalizeLevel(value) {
  const lib = getLib();
  if (lib && typeof lib.normalizeLevel === 'function') return lib.normalizeLevel(value);
  return fallbackNormalizeLevel(value);
}

function resolveDefaultPersona() {
  const lib = getLib();
  if (lib && typeof lib.defaultPersona === 'function') return lib.defaultPersona(process.env);
  return fallbackNormalizePersona(process.env.REDLINE_PERSONA) || FALLBACK_DEFAULT_PERSONA;
}

let sessionLevel = resolveDefaultLevel();

export function assembleContextPayload(workspaceRoot = process.cwd(), taskText = '') {
  if (!sessionLevel || sessionLevel === 'off') return '';

  const lib = getLib();
  const ledger = getLedger();
  const memory = getMemory();

  const cfg =
    ledger && typeof ledger.readLedger === 'function'
      ? ledger.readLedger(workspaceRoot, process.env)
      : fallbackReadLedger(workspaceRoot);

  const persona = (cfg && cfg.persona) || resolveDefaultPersona();
  const ensembleInfo =
    lib && typeof lib.detectCrewEnsemble === 'function'
      ? lib.detectCrewEnsemble('redline', workspaceRoot, process.env)
      : { isEnsembleLeader: true, leaderId: 'redline', peers: ['redline'] };

  const rawRules =
    lib && typeof lib.rules === 'function'
      ? lib.rules(sessionLevel, persona)
      : fallbackRules(sessionLevel, persona);

  const formattedRules =
    lib && typeof lib.formatEnsembleRules === 'function'
      ? lib.formatEnsembleRules(rawRules, ensembleInfo)
      : rawRules;

  const blocks = [formattedRules];

  try {
    const storeDigest =
      ledger && typeof ledger.formatLedgerContext === 'function'
        ? ledger.formatLedgerContext(workspaceRoot, process.env, {
            includeCrew: Boolean(ensembleInfo && ensembleInfo.isEnsembleLeader),
          })
        : fallbackLedgerDigest(cfg);
    if (storeDigest) blocks.push(String(storeDigest).slice(0, MAX_STORE_DIGEST_CHARS));
  } catch {}

  try {
    if (memory && typeof memory.selectRelevantMemories === 'function') {
      const tier = cfg?.compartment?.tier || 'commercial';
      const scope = tier === 'commercial' ? 'commercial' : tier;
      const memDigest = memory.selectRelevantMemories({
        taskText: String(taskText || ''),
        scope,
        enclaveId: cfg?.compartment?.enclaveId || 'default',
        teamSlug: cfg?.compartment?.teamSlug || 'default',
        maxTokens: 1500,
        env: process.env,
      });
      if (memDigest) blocks.push(memDigest);
    }
  } catch {}

  return blocks.filter(Boolean).join('\n\n');
}

function parseSkillDescription(raw, fallback) {
  const fm = raw.match(/^---\s*\n([\s\S]*?)\n---/);
  if (!fm) return fallback;
  const descMatch = fm[1].match(/^description:\s*["']?(.+?)["']?\s*$/m);
  return descMatch && descMatch[1] ? descMatch[1].trim() : fallback;
}

export function loadBundledSkills() {
  const rootSkillsDir = path.resolve(pluginDir, '../../skills');
  try {
    return fs
      .readdirSync(rootSkillsDir, { withFileTypes: true })
      .filter((ent) => ent.isDirectory())
      .map((ent) => {
        const skillPath = path.join(rootSkillsDir, ent.name, 'SKILL.md');
        if (!fs.existsSync(skillPath)) return null;
        const raw = fs.readFileSync(skillPath, 'utf8');
        return {
          id: ent.name,
          name: ent.name,
          description: parseSkillDescription(raw, `RedLine skill (${ent.name})`),
          path: skillPath,
          content: raw.replace(/^---[\s\S]*?---\s*/, '').trim(),
        };
      })
      .filter(Boolean);
  } catch {
    return [];
  }
}

function handleCommandInput(alias, rawText, workspaceRoot = process.cwd()) {
  const promptMod = getPrompt();
  if (promptMod && typeof promptMod.parseCommand === 'function') {
    const parsed = promptMod.parseCommand(`/${alias} ${rawText || ''}`);
    if (typeof parsed === 'string') {
      if (parsed === 'on') {
        sessionLevel = sessionLevel === 'off' ? FALLBACK_DEFAULT_LEVEL : sessionLevel;
        return;
      }
      const next = resolveNormalizeLevel(parsed);
      if (next) {
        sessionLevel = next;
        return;
      }
    }
    if (parsed && typeof parsed === 'object' && typeof promptMod.handleSubcommand === 'function') {
      promptMod.handleSubcommand(parsed, workspaceRoot);
      return;
    }
  }

  const trimmed = String(rawText || '').trim();
  const first = trimmed.split(/\s+/)[0]?.toLowerCase() || '';
  if (first === 'on') {
    sessionLevel = sessionLevel === 'off' ? FALLBACK_DEFAULT_LEVEL : sessionLevel;
    return;
  }
  const lvl = resolveNormalizeLevel(first);
  if (lvl) sessionLevel = lvl;
}

export default {
  id: 'redline',

  async setup(hostCtx) {
    const skills = loadBundledSkills();
    if (hostCtx?.skill?.transform) {
      await hostCtx.skill.transform((registry) => {
        for (const s of skills) registry.add(s);
      });
    }
    if (hostCtx?.command?.transform) {
      await hostCtx.command.transform((registry) => {
        for (const alias of ['redline', 'jules']) {
          registry.add({
            name: alias,
            description:
              'Manage RedLine (Juris Jules) level, persona (julian|julia), compliance scans, 3-Tier Memory, Crew interop, and git sharing',
            execute: async ({ prompt }) => {
              handleCommandInput(alias, (prompt && prompt.text) || '', process.cwd());
            },
          });
        }
      });
    }
    const appendSystemContext = (evt) => {
      const payload = assembleContextPayload(process.cwd(), evt?.prompt || '');
      if (payload && Array.isArray(evt?.system)) {
        evt.system.push({ type: 'text', text: payload });
      }
    };
    if (hostCtx?.session?.hook) {
      await hostCtx.session.hook('context', appendSystemContext);
      await hostCtx.session.hook('compaction', appendSystemContext);
    }
  },

  async server() {
    return {
      config: async (cfg) => {
        cfg.skills = cfg.skills || {};
        cfg.skills.paths = cfg.skills.paths || [];
        const rootSkillsDir = path.resolve(pluginDir, '../../skills');
        if (!cfg.skills.paths.includes(rootSkillsDir)) {
          cfg.skills.paths.push(rootSkillsDir);
        }
      },
      'experimental.chat.system.transform': async (req, res) => {
        const payload = assembleContextPayload(process.cwd(), req?.prompt || '');
        if (!payload || !res || !Array.isArray(res.system)) return;
        if (res.system.length > 0) {
          res.system[res.system.length - 1] += `\n\n${payload}`;
        } else {
          res.system.push(payload);
        }
      },
    };
  },
};
