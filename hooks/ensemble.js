'use strict';
// 13-Persona Crew Universe Singleton vs. Multi-Peer Ensemble Coexistence Helper (`hooks/ensemble.js`).
//
// 1. Singleton / Solo Persona (1 persona detected, or CREW_SOLO_PERSONA=<selfId>):
//    - Emits the full solo ruleset and mandatory 3-line footer unchanged.
// 2. Multi-Peer Ensemble (2+ Crew personas installed or active in workspace):
//    - Elects a single deterministic Ensemble Leader using the exact canonical 13-persona
//      CREW_PIPELINE_ORDER (`Crew/docs/11` §4.1) to prevent leader-election split-brain.
//    - Adapts "End every reply with ..." to domain-routed Ensemble mode so multiple
//      installed Crew plugins never stack competing footers on one reply.
//    - Prepends `[13-Persona Crew Ensemble Active: <peers>]` only when `isEnsembleLeader === true`.

const fs = require('fs');
const os = require('os');
const path = require('path');

const CREW_PIPELINE_ORDER = [
  'headhoncho',
  'rainmaker',
  'propellerhead',
  'neckbeard',
  'hipster',
  'edgelord',
  'infrasmith',
  'storyteller',
  'cloutchaser',
  'userchamp',
  'redline',
  'measureup',
  'dealmaker',
];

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

function getHomeDir(env = process.env) {
  return env.HOME || env.USERPROFILE || os.homedir();
}

function detectCrewEnsemble(selfId = 'redline', cwd = process.cwd(), env = process.env) {
  const normalizedSelf = String(selfId || 'redline').toLowerCase().trim();

  if (env.CREW_SOLO_PERSONA && String(env.CREW_SOLO_PERSONA).toLowerCase().trim() === normalizedSelf) {
    return {
      selfId: normalizedSelf,
      installedPeers: [normalizedSelf],
      peers: [normalizedSelf],
      isEnsemble: false,
      isEnsembleLeader: true,
      leaderId: normalizedSelf,
    };
  }

  const home = getHomeDir(env);
  const claudeRoot = env.CLAUDE_CONFIG_DIR || path.join(home, '.claude');
  const codexRoot = env.CODEX_HOME || path.join(home, '.codex');
  const configHome = env.XDG_CONFIG_HOME || path.join(home, '.config');
  const detected = new Set();

  if (CREW_PIPELINE_ORDER.includes(normalizedSelf)) {
    detected.add(normalizedSelf);
  }

  let claudeEnabled = null;
  const claudeSettingsPath = path.join(claudeRoot, 'settings.json');
  if (fs.existsSync(claudeSettingsPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(claudeSettingsPath, 'utf8'));
      if (parsed && parsed.enabledPlugins && typeof parsed.enabledPlugins === 'object') {
        claudeEnabled = parsed.enabledPlugins;
      }
    } catch { /* ignore unreadable settings */ }
  }

  let grokEntries = null;
  const grokInstalledDir = path.join(home, '.grok', 'installed-plugins');
  if (fs.existsSync(grokInstalledDir)) {
    try {
      grokEntries = fs.readdirSync(grokInstalledDir).map((entry) => entry.toLowerCase());
    } catch { /* ignore unreadable dir */ }
  }

  for (const id of CREW_PIPELINE_ORDER) {
    if (claudeEnabled && claudeEnabled[`${id}@${id}`] === true) {
      detected.add(id);
      continue;
    }
    if (
      fs.existsSync(path.join(claudeRoot, 'plugins', 'marketplaces', id)) ||
      fs.existsSync(path.join(claudeRoot, 'plugins', 'cache', id))
    ) {
      if (!claudeEnabled || claudeEnabled[`${id}@${id}`] !== false) {
        detected.add(id);
        continue;
      }
    }
    if (
      fs.existsSync(path.join(codexRoot, 'plugins', 'cache', id)) ||
      fs.existsSync(path.join(codexRoot, 'plugins', 'marketplaces', id)) ||
      fs.existsSync(path.join(home, '.codex', 'plugins', 'cache', id))
    ) {
      detected.add(id);
      continue;
    }
    if (fs.existsSync(path.join(home, '.gemini', 'config', 'plugins', id))) {
      detected.add(id);
      continue;
    }
    if (fs.existsSync(path.join(home, '.gemini', 'extensions', id))) {
      detected.add(id);
      continue;
    }
    if (
      fs.existsSync(path.join(configHome, 'opencode', 'plugins', `${id}.mjs`)) ||
      fs.existsSync(path.join(home, '.config', 'opencode', 'plugins', `${id}.mjs`))
    ) {
      detected.add(id);
      continue;
    }
    if (grokEntries && grokEntries.some((entry) => entry === id || entry.startsWith(`${id}-`))) {
      detected.add(id);
      continue;
    }
    if (cwd && fs.existsSync(path.join(cwd, CREW_STORE_FILES[id]))) {
      detected.add(id);
    }
  }

  const installedPeers = CREW_PIPELINE_ORDER.filter((id) => detected.has(id));
  const leaderId = installedPeers[0] || normalizedSelf;
  const isEnsemble = installedPeers.length >= 2;
  const isEnsembleLeader = leaderId === normalizedSelf;

  return {
    selfId: normalizedSelf,
    installedPeers,
    peers: installedPeers,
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
    const header =
      `[13-Persona Crew Ensemble Active: ${peers.join(' -> ')}]\n` +
      'Multiple Crew Universe personas are installed in unison on this harness. Apply every active persona\'s 3 Gates to its domain (HeadHoncho for charter/governance, RainMaker for scope/cutline/ROI, PropellerHead for DAG decomposition & root-cause invariants, NeckBeard for Safe/Fast@Load/Done implementation, Hipster for <5s UX/DX & live-glass verification, EdgeLord for hostile red-team & chaos testing, InfraSmith for IaC/SRE/FinOps, StoryTeller for positioning/launch, CloutChaser for platform-native comms, UserChamp for customer support & closed-loop repro, RedLine for pre-flight policy/license/regulatory risk readiness, MeasureUp for instrumentation/unit-economics, DealMaker for ICP/pipeline truth). Emit the 3-line footer of the persona owning the primary task domain rather than stacking competing footers on one reply.\n\n';
    return header + adapted;
  }

  return adapted;
}

module.exports = {
  CREW_PIPELINE_ORDER,
  CREW_STORE_FILES,
  detectCrewEnsemble,
  formatEnsembleRules,
};
