'use strict';

// Reversible Antigravity CLI 1x skills vs 4x custom-agents mode helper.
// Zero external dependencies (Node >=18 built-ins only).
// Security invariants:
//   - Fail closed on symlinks in ancestors, targets, and nested directory trees (lib/fs-safe.js).
//   - Bounded O_NOFOLLOW reads and exclusive O_CREAT|O_EXCL|O_NOFOLLOW atomic writes with fsync.
//   - Staged sibling directory swaps for agents <-> agents.disabled transitions.
//   - Manifest sync keeps plugin.json and .cursor-plugin/plugin.json free of dangling "agents" pointers.

const fs = require('node:fs');
const path = require('node:path');
const {
  DEFAULT_MAX_BYTES,
  makeSafeError,
  assertRealOrMissingNoSymlink,
  assertNoSymlinksInTree,
  readRegularFileSafe,
  readJsonObjectSafe,
  atomicWriteFileSafe,
  stageAndSwapDirSafe,
} = require('../lib/fs-safe');

const VALID_ANTIGRAVITY_MODES = Object.freeze(new Set(['skills', 'agents']));
const MANIFEST_CANDIDATES = Object.freeze([
  'plugin.json',
  '.cursor-plugin/plugin.json',
]);
const MANIFEST_STATE_FILENAME = '.agents-manifest-state.json';
const SKILLS_ALIASES = Object.freeze(
  new Set(['skills', 'skill', '1x', 'off', 'disabled', 'false', '0'])
);
const AGENTS_ALIASES = Object.freeze(
  new Set(['agents', 'agent', 'custom', '4x', 'on', 'enabled', 'true', '1'])
);

const AGY_RULE_START = '<!-- crew-antigravity-1x:start -->';
const AGY_RULE_END = '<!-- crew-antigravity-1x:end -->';
const AGY_RULE_BODY = `${AGY_RULE_START}
# Antigravity 1x Persona Delegation (avoid 4x custom-agent quota tax)

Antigravity CLI >= 1.5.17 bills custom plugin agents and \`define_subagent\` at **4x** quota per token (default agent, built-in \`research\`/\`self\` subagents, rules, and skills remain **1x**).
- Never call \`define_subagent\` or custom plugin agents on Antigravity.
- For quick single-persona checks, read the persona skill inline from \`~/.gemini/config/plugins/<persona>/skills/<skill>/SKILL.md\`.
- For isolated audits, reviews, or parallel work, delegate via built-in \`research\` (read-only sandbox, 1x) or \`self\` (read/write/commands, 1x) and instruct it to read \`~/.gemini/config/plugins/<persona>/agents.disabled/<role>.md\` or \`skills/<skill>/SKILL.md\`.
- To revert if Google removes the 4x multiplier, re-run with \`--antigravity-mode=agents\` (or \`CREW_ANTIGRAVITY_MODE=agents\`).
${AGY_RULE_END}`;

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const AGY_RULE_BLOCK_RE = new RegExp(
  `\\n?${escapeRegExp(AGY_RULE_START)}[\\s\\S]*?${escapeRegExp(AGY_RULE_END)}\\n?`,
  'g'
);

function normalizeAntigravityMode(raw, flagName = '--antigravity-mode', opts = {}) {
  const isEmpty = raw === undefined || raw === null || String(raw).trim() === '';
  if (isEmpty) {
    if (opts && opts.requireValue) {
      throw new Error(`Invalid ${flagName}: expected skills or agents`);
    }
    return 'skills';
  }
  const normalized = String(raw).trim().toLowerCase();
  if (SKILLS_ALIASES.has(normalized)) return 'skills';
  if (AGENTS_ALIASES.has(normalized)) return 'agents';
  throw new Error(`Invalid ${flagName}: expected skills or agents`);
}

function resolveAntigravityMode(options = {}, env = process.env) {
  if (
    options &&
    options.antigravityMode !== undefined &&
    options.antigravityMode !== null &&
    String(options.antigravityMode).trim() !== ''
  ) {
    return normalizeAntigravityMode(options.antigravityMode, '--antigravity-mode');
  }
  if (
    env &&
    env.CREW_ANTIGRAVITY_MODE !== undefined &&
    env.CREW_ANTIGRAVITY_MODE !== null &&
    String(env.CREW_ANTIGRAVITY_MODE).trim() !== ''
  ) {
    return normalizeAntigravityMode(env.CREW_ANTIGRAVITY_MODE, 'CREW_ANTIGRAVITY_MODE');
  }
  return 'skills';
}

function atomicWriteText(filePath, content, mode = 0o600, label = filePath) {
  atomicWriteFileSafe(filePath, content, { mode, encoding: 'utf8', label });
}

function inspectManifestCandidate(resolvedPluginDir, relPath) {
  const parts = relPath.split('/');
  if (parts.length > 1) {
    const parentDir = path.join(resolvedPluginDir, ...parts.slice(0, -1));
    const parentStat = assertRealOrMissingNoSymlink(
      parentDir,
      `Antigravity manifest directory ${parts.slice(0, -1).join('/')}`
    );
    if (!parentStat) return null;
    if (!parentStat.isDirectory()) {
      throw makeSafeError(
        'NOT_A_DIRECTORY',
        `NOT_A_DIRECTORY: expected directory for Antigravity manifest parent: ${parentDir}`
      );
    }
  }
  const manifestPath = path.join(resolvedPluginDir, ...parts);
  const manifestStat = assertRealOrMissingNoSymlink(
    manifestPath,
    `Antigravity manifest ${relPath}`
  );
  if (!manifestStat) return null;
  if (!manifestStat.isFile()) {
    throw makeSafeError(
      'NOT_REGULAR_FILE',
      `NOT_REGULAR_FILE: expected regular file for Antigravity manifest: ${manifestPath}`
    );
  }
  return { relPath, manifestPath };
}

function readManifestStateSidecar(disabledDir, disabledExists) {
  if (!disabledExists) {
    return { exists: false, state: {} };
  }
  const statePath = path.join(disabledDir, MANIFEST_STATE_FILENAME);
  const stateStat = assertRealOrMissingNoSymlink(
    statePath,
    'Antigravity agents manifest state'
  );
  if (!stateStat) {
    return { exists: false, state: {} };
  }
  if (!stateStat.isFile()) {
    throw makeSafeError(
      'NOT_REGULAR_FILE',
      `NOT_REGULAR_FILE: expected regular file for Antigravity manifest state: ${statePath}`
    );
  }
  const loaded = readJsonObjectSafe(statePath, {
    allowMissing: true,
    maxBytes: DEFAULT_MAX_BYTES,
    label: 'Antigravity agents manifest state',
  });
  return loaded ? { exists: true, state: loaded } : { exists: false, state: {} };
}

function syncManifestsForSkillsMode(resolvedPluginDir, disabledDir, disabledExists) {
  const statePath = path.join(disabledDir, MANIFEST_STATE_FILENAME);
  const existingStateInfo = readManifestStateSidecar(disabledDir, disabledExists);
  const state = { ...existingStateInfo.state };
  const hadStateFile = existingStateInfo.exists;

  const manifestsUpdated = [];
  let stateChanged = false;

  for (const relPath of MANIFEST_CANDIDATES) {
    const candidate = inspectManifestCandidate(resolvedPluginDir, relPath);
    if (!candidate) continue;

    const manifest = readJsonObjectSafe(candidate.manifestPath, {
      allowMissing: true,
      maxBytes: DEFAULT_MAX_BYTES,
      label: `Antigravity manifest ${relPath}`,
    });
    if (!manifest) continue;

    if (
      Object.prototype.hasOwnProperty.call(manifest, 'agents') &&
      manifest.agents !== undefined
    ) {
      state[relPath] = manifest.agents;
      stateChanged = true;
      delete manifest.agents;
      atomicWriteFileSafe(
        candidate.manifestPath,
        `${JSON.stringify(manifest, null, 2)}\n`,
        { mode: 0o644, label: `Antigravity manifest ${relPath}` }
      );
      manifestsUpdated.push(relPath);
    }
  }

  if (disabledExists && Object.keys(state).length > 0 && (stateChanged || !hadStateFile)) {
    atomicWriteFileSafe(
      statePath,
      `${JSON.stringify(state, null, 2)}\n`,
      { mode: 0o644, label: 'Antigravity agents manifest state' }
    );
  }

  return manifestsUpdated;
}

function syncManifestsForAgentsMode(resolvedPluginDir, stateInfo) {
  const manifestsUpdated = [];

  for (const relPath of MANIFEST_CANDIDATES) {
    const candidate = inspectManifestCandidate(resolvedPluginDir, relPath);
    if (!candidate) continue;

    const manifest = readJsonObjectSafe(candidate.manifestPath, {
      allowMissing: true,
      maxBytes: DEFAULT_MAX_BYTES,
      label: `Antigravity manifest ${relPath}`,
    });
    if (!manifest) continue;

    if (
      Object.prototype.hasOwnProperty.call(manifest, 'agents') &&
      manifest.agents !== undefined
    ) {
      continue;
    }

    if (
      stateInfo.exists &&
      Object.prototype.hasOwnProperty.call(stateInfo.state, relPath) &&
      stateInfo.state[relPath] !== undefined
    ) {
      manifest.agents = stateInfo.state[relPath];
      atomicWriteFileSafe(
        candidate.manifestPath,
        `${JSON.stringify(manifest, null, 2)}\n`,
        { mode: 0o644, label: `Antigravity manifest ${relPath}` }
      );
      manifestsUpdated.push(relPath);
    } else if (!stateInfo.exists) {
      manifest.agents = './agents';
      atomicWriteFileSafe(
        candidate.manifestPath,
        `${JSON.stringify(manifest, null, 2)}\n`,
        { mode: 0o644, label: `Antigravity manifest ${relPath}` }
      );
      manifestsUpdated.push(relPath);
    }
  }

  return manifestsUpdated;
}

function applyAntigravityPluginMode(pluginDir, mode = 'skills') {
  const normalized = normalizeAntigravityMode(mode, '--antigravity-mode');
  const resolvedPluginDir = path.resolve(pluginDir);
  const pluginStat = assertRealOrMissingNoSymlink(
    resolvedPluginDir,
    'Antigravity plugin directory'
  );
  if (pluginStat && !pluginStat.isDirectory()) {
    throw makeSafeError(
      'NOT_A_DIRECTORY',
      `NOT_A_DIRECTORY: Invalid Antigravity plugin directory: ${resolvedPluginDir}`
    );
  }

  const agentsDir = path.join(resolvedPluginDir, 'agents');
  const disabledDir = path.join(resolvedPluginDir, 'agents.disabled');
  const agentsStat = assertRealOrMissingNoSymlink(agentsDir, 'Antigravity plugin agents');
  const disabledStat = assertRealOrMissingNoSymlink(
    disabledDir,
    'Antigravity plugin agents.disabled'
  );

  if (!pluginStat) {
    return { mode: normalized, changed: false, activeDir: null, manifestsUpdated: [] };
  }

  if (agentsStat && !agentsStat.isDirectory()) {
    throw makeSafeError(
      'NOT_A_DIRECTORY',
      `NOT_A_DIRECTORY: Invalid Antigravity plugin agents path (expected directory): ${agentsDir}`
    );
  }
  if (disabledStat && !disabledStat.isDirectory()) {
    throw makeSafeError(
      'NOT_A_DIRECTORY',
      `NOT_A_DIRECTORY: Invalid Antigravity plugin agents.disabled path (expected directory): ${disabledDir}`
    );
  }

  // Validate both trees and candidate manifest paths fail-closed before any mutation.
  if (agentsStat) {
    assertNoSymlinksInTree(agentsDir, 'Antigravity plugin agents');
  }
  if (disabledStat) {
    assertNoSymlinksInTree(disabledDir, 'Antigravity plugin agents.disabled');
  }
  for (const relPath of MANIFEST_CANDIDATES) {
    inspectManifestCandidate(resolvedPluginDir, relPath);
  }

  if (normalized === 'skills') {
    let dirChanged = false;
    let disabledExists = Boolean(disabledStat);
    if (agentsStat) {
      stageAndSwapDirSafe(agentsDir, disabledDir, {
        label: 'Antigravity plugin agents.disabled',
        mergeExisting: true,
        rejectSourceSymlinks: true,
      });
      fs.rmSync(agentsDir, { recursive: true, force: true });
      dirChanged = true;
      disabledExists = true;
    }

    const manifestsUpdated = syncManifestsForSkillsMode(
      resolvedPluginDir,
      disabledDir,
      disabledExists
    );

    return {
      mode: 'skills',
      changed: dirChanged || manifestsUpdated.length > 0,
      activeDir: disabledExists ? disabledDir : null,
      manifestsUpdated,
    };
  }

  // normalized === 'agents': restore native Antigravity custom agents directory
  let dirChanged = false;
  let agentsExists = Boolean(agentsStat);
  const stateInfo = readManifestStateSidecar(disabledDir, Boolean(disabledStat));

  if (disabledStat) {
    stageAndSwapDirSafe(disabledDir, agentsDir, {
      label: 'Antigravity plugin agents',
      mergeExisting: true,
      skipNames: new Set([MANIFEST_STATE_FILENAME]),
      rejectSourceSymlinks: true,
    });
    dirChanged = true;
    agentsExists = true;
  }

  // Ensure any stray manifest state sidecar is never left inside agents/
  if (agentsExists) {
    const strayStatePath = path.join(agentsDir, MANIFEST_STATE_FILENAME);
    const strayStat = assertRealOrMissingNoSymlink(
      strayStatePath,
      'Antigravity stray manifest state'
    );
    if (strayStat && strayStat.isFile()) {
      fs.unlinkSync(strayStatePath);
    }
  }

  const manifestsUpdated = agentsExists
    ? syncManifestsForAgentsMode(resolvedPluginDir, stateInfo)
    : [];

  if (disabledStat) {
    fs.rmSync(disabledDir, { recursive: true, force: true });
  }

  return {
    mode: 'agents',
    changed: dirChanged || manifestsUpdated.length > 0,
    activeDir: agentsExists ? agentsDir : null,
    manifestsUpdated,
  };
}

function syncAntigravityGlobalRule(home, mode = 'skills') {
  const normalized = normalizeAntigravityMode(mode, '--antigravity-mode');
  const resolvedHome = path.resolve(home);
  const geminiDir = path.join(resolvedHome, '.gemini');
  const geminiMdPath = path.join(geminiDir, 'GEMINI.md');

  const geminiDirStat = assertRealOrMissingNoSymlink(geminiDir, 'Antigravity .gemini directory');
  if (geminiDirStat && !geminiDirStat.isDirectory()) {
    throw makeSafeError(
      'NOT_A_DIRECTORY',
      `NOT_A_DIRECTORY: Invalid Antigravity .gemini path (expected directory): ${geminiDir}`
    );
  }

  const existingRaw = readRegularFileSafe(geminiMdPath, {
    allowMissing: true,
    maxBytes: DEFAULT_MAX_BYTES,
    label: 'GEMINI.md',
  });
  const hasExisting = existingRaw !== null;
  const existing = hasExisting ? existingRaw : '';
  const normalizedExisting = existing.replace(/\r\n/g, '\n');
  const stripped = normalizedExisting
    .replace(AGY_RULE_BLOCK_RE, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  if (normalized === 'agents') {
    if (!hasExisting || stripped === normalizedExisting.trim()) {
      return { mode: 'agents', changed: false, path: geminiMdPath };
    }
    const next = stripped ? `${stripped}\n` : '';
    atomicWriteText(geminiMdPath, next, 0o600, 'GEMINI.md');
    return { mode: 'agents', changed: true, path: geminiMdPath };
  }

  const next = stripped ? `${stripped}\n\n${AGY_RULE_BODY}\n` : `${AGY_RULE_BODY}\n`;
  if (hasExisting && next === normalizedExisting) {
    return { mode: 'skills', changed: false, path: geminiMdPath };
  }
  atomicWriteText(geminiMdPath, next, 0o600, 'GEMINI.md');
  return { mode: 'skills', changed: true, path: geminiMdPath };
}

module.exports = {
  VALID_ANTIGRAVITY_MODES,
  MANIFEST_CANDIDATES,
  MANIFEST_STATE_FILENAME,
  AGY_RULE_START,
  AGY_RULE_END,
  AGY_RULE_BODY,
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
};
