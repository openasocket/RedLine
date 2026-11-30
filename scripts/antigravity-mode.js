'use strict';

// Reversible Antigravity CLI 1x skills vs 4x custom-agents mode helper.
// Zero external dependencies (Node >=18 built-ins only).
// Security invariants:
//   - Fail closed on symlinks for pluginDir, agents, agents.disabled, .gemini, and GEMINI.md.
//   - Atomic same-directory temp write + renameSync for GEMINI.md updates.

const fs = require('fs');
const path = require('path');
const { randomBytes } = require('crypto');

const VALID_ANTIGRAVITY_MODES = Object.freeze(new Set(['skills', 'agents']));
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

function assertRealOrMissingNoSymlink(targetPath, label) {
  let st;
  try {
    st = fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  if (st.isSymbolicLink()) {
    const err = new Error(`Refusing symlink at ${label}: ${targetPath}`);
    err.code = 'SYMLINK_REJECTED';
    throw err;
  }
  return st;
}

function atomicWriteText(filePath, content, mode = 0o600) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(
    dir,
    `.${path.basename(filePath)}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
  );
  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode });
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch { /* ignore */ }
    throw err;
  }
}

function applyAntigravityPluginMode(pluginDir, mode = 'skills') {
  const normalized = normalizeAntigravityMode(mode, '--antigravity-mode');
  const resolvedPluginDir = path.resolve(pluginDir);
  const pluginStat = assertRealOrMissingNoSymlink(
    resolvedPluginDir,
    'Antigravity plugin directory'
  );
  if (pluginStat && !pluginStat.isDirectory()) {
    throw new Error(`Invalid Antigravity plugin directory: ${resolvedPluginDir}`);
  }

  const agentsDir = path.join(resolvedPluginDir, 'agents');
  const disabledDir = path.join(resolvedPluginDir, 'agents.disabled');
  const agentsStat = assertRealOrMissingNoSymlink(agentsDir, 'Antigravity plugin agents');
  const disabledStat = assertRealOrMissingNoSymlink(
    disabledDir,
    'Antigravity plugin agents.disabled'
  );

  if (!pluginStat) {
    return { mode: normalized, changed: false, activeDir: null };
  }

  if (normalized === 'skills') {
    if (agentsStat && agentsStat.isDirectory()) {
      fs.cpSync(agentsDir, disabledDir, { recursive: true, force: true, dereference: false });
      fs.rmSync(agentsDir, { recursive: true, force: true });
      return { mode: 'skills', changed: true, activeDir: disabledDir };
    }
    return {
      mode: 'skills',
      changed: false,
      activeDir: disabledStat && disabledStat.isDirectory() ? disabledDir : null,
    };
  }

  // normalized === 'agents': restore native Antigravity custom agents directory
  if (disabledStat && disabledStat.isDirectory()) {
    fs.cpSync(disabledDir, agentsDir, { recursive: true, force: true, dereference: false });
    fs.rmSync(disabledDir, { recursive: true, force: true });
    return { mode: 'agents', changed: true, activeDir: agentsDir };
  }
  return {
    mode: 'agents',
    changed: false,
    activeDir: agentsStat && agentsStat.isDirectory() ? agentsDir : null,
  };
}

function syncAntigravityGlobalRule(home, mode = 'skills') {
  const normalized = normalizeAntigravityMode(mode, '--antigravity-mode');
  const resolvedHome = path.resolve(home);
  const geminiDir = path.join(resolvedHome, '.gemini');
  const geminiMdPath = path.join(geminiDir, 'GEMINI.md');

  const geminiDirStat = assertRealOrMissingNoSymlink(geminiDir, 'Antigravity .gemini directory');
  if (geminiDirStat && !geminiDirStat.isDirectory()) {
    throw new Error(`Invalid Antigravity .gemini path (expected directory): ${geminiDir}`);
  }
  const existingStat = assertRealOrMissingNoSymlink(geminiMdPath, 'Antigravity GEMINI.md');
  if (existingStat && !existingStat.isFile()) {
    throw new Error(`Invalid Antigravity GEMINI.md path (expected file): ${geminiMdPath}`);
  }

  const existing = existingStat ? fs.readFileSync(geminiMdPath, 'utf8') : '';
  const normalizedExisting = existing.replace(/\r\n/g, '\n');
  const stripped = normalizedExisting
    .replace(AGY_RULE_BLOCK_RE, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  if (normalized === 'agents') {
    if (!existingStat || stripped === normalizedExisting.trim()) {
      return { mode: 'agents', changed: false, path: geminiMdPath };
    }
    const next = stripped ? `${stripped}\n` : '';
    atomicWriteText(geminiMdPath, next, 0o600);
    return { mode: 'agents', changed: true, path: geminiMdPath };
  }

  const next = stripped ? `${stripped}\n\n${AGY_RULE_BODY}\n` : `${AGY_RULE_BODY}\n`;
  if (existingStat && next === normalizedExisting) {
    return { mode: 'skills', changed: false, path: geminiMdPath };
  }
  atomicWriteText(geminiMdPath, next, 0o600);
  return { mode: 'skills', changed: true, path: geminiMdPath };
}

module.exports = {
  VALID_ANTIGRAVITY_MODES,
  AGY_RULE_START,
  AGY_RULE_END,
  AGY_RULE_BODY,
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
};
