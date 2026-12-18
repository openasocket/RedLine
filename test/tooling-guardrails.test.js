'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const installerAll = require('../scripts/install-all');
const installTools = require('../scripts/install-tools');
const webScanner = require('../engine/web-scanner');

const REPO_ROOT = path.resolve(__dirname, '..');
const MAX_SKILL_DESCRIPTION_BYTES = 140;
const MAX_SKILL_FILE_BYTES = 24 * 1024;
const MAX_DEFAULT_CLI_STDOUT_BYTES = 8192;

// ============================================================================
// 1. crew-persona.json Tooling Paths & Drop-In Registry Stripping Guardrails
// ============================================================================

test('crew-persona.json declares repo-contained tooling paths (lawsSync, webScanner, webRulesBlob) and strips them for drop-in registry', () => {
  const manifestPath = path.join(REPO_ROOT, 'crew-persona.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

  assert.ok(manifest.skills.includes('redline-web'), 'crew-persona.json skills must include redline-web');
  assert.ok(manifest.tooling && typeof manifest.tooling === 'object' && !Array.isArray(manifest.tooling));

  const expectedTooling = {
    lawsSync: 'engine/laws-sync.js',
    webScanner: 'engine/web-scanner.js',
    webRulesBlob: 'engine/web-rules-blob.js',
  };
  assert.deepEqual(manifest.tooling, expectedTooling);

  for (const [key, relPath] of Object.entries(expectedTooling)) {
    assert.equal(path.isAbsolute(relPath), false, `tooling.${key} must be a relative path`);
    const absPath = path.resolve(REPO_ROOT, relPath);
    const rel = path.relative(REPO_ROOT, absPath);
    assert.equal(rel.startsWith('..') || path.isAbsolute(rel), false, `tooling.${key} must remain inside REPO_ROOT`);
    const lstat = fs.lstatSync(absPath);
    assert.equal(lstat.isSymbolicLink(), false, `tooling.${key} must not be a symlink`);
    assert.equal(lstat.isFile(), true, `tooling.${key} must exist as a regular file`);
  }

  // Rust #[serde(deny_unknown_fields)] drop-in loader must strip repo-only installerTargets & tooling
  const dropIn = installerAll.loadPersonaManifest(REPO_ROOT);
  assert.equal(Object.prototype.hasOwnProperty.call(dropIn, 'tooling'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(dropIn, 'installerTargets'), false);
  assert.ok(dropIn.skills.includes('redline-web'));
});

// ============================================================================
// 2. Skills Context-Cost & Implicit-Invocation Guardrails (incl. redline-web)
// ============================================================================

test('every skills/*/SKILL.md (including skills/redline-web/) obeys description <= 140B, disable-model-invocation: true, <= 24KiB, and openai.yaml policy', () => {
  const skillsRoot = path.join(REPO_ROOT, 'skills');
  const entries = fs.readdirSync(skillsRoot, { withFileTypes: true }).filter((e) => e.isDirectory());
  const names = entries.map((e) => e.name).sort();
  assert.ok(names.includes('redline-web'), 'skills/redline-web directory must exist');

  for (const name of names) {
    const skillPath = path.join(skillsRoot, name, 'SKILL.md');
    const openaiPath = path.join(skillsRoot, name, 'agents', 'openai.yaml');

    assert.equal(fs.existsSync(skillPath), true, `Missing ${skillPath}`);
    assert.equal(fs.existsSync(openaiPath), true, `Missing ${openaiPath}`);

    const raw = fs.readFileSync(skillPath, 'utf8');
    const fileBytes = Buffer.byteLength(raw, 'utf8');
    assert.ok(
      fileBytes <= MAX_SKILL_FILE_BYTES,
      `skills/${name}/SKILL.md is ${fileBytes} B (must be <= ${MAX_SKILL_FILE_BYTES} B)`
    );

    const fmMatch = raw.match(/^---\r?\n([\s\S]*?)\r?\n---/);
    assert.ok(fmMatch, `skills/${name}/SKILL.md missing YAML frontmatter`);
    const fm = fmMatch[1];

    // Single-line description <= 140 UTF-8 bytes
    const descMatch = fm.match(/^description:\s*"?(.*?)"?\s*$/m);
    assert.ok(descMatch && descMatch[1].length > 0, `skills/${name}/SKILL.md missing single-line description`);
    assert.equal(descMatch[1].includes('\n'), false, `skills/${name}/SKILL.md description must be single-line`);
    assert.equal(/^[>|]-?$/.test(descMatch[1].trim()), false, `skills/${name}/SKILL.md description must not be a YAML block scalar`);
    const descBytes = Buffer.byteLength(descMatch[1], 'utf8');
    assert.ok(
      descBytes <= MAX_SKILL_DESCRIPTION_BYTES,
      `skills/${name}/SKILL.md description is ${descBytes} UTF-8 bytes (must be <= ${MAX_SKILL_DESCRIPTION_BYTES})`
    );

    // Explicit opt-in only
    assert.match(fm, /^disable-model-invocation:\s*true\s*$/m, `skills/${name}/SKILL.md must set disable-model-invocation: true`);

    // Sibling agents/openai.yaml
    const openaiRaw = fs.readFileSync(openaiPath, 'utf8');
    assert.match(
      openaiRaw,
      /allow_implicit_invocation:\s*false/,
      `skills/${name}/agents/openai.yaml must set policy.allow_implicit_invocation: false`
    );
  }

  // skills/redline-web/SKILL.md stays lean (<= 6 KiB, zero inline JSON datasets)
  const webSkillBytes = Buffer.byteLength(
    fs.readFileSync(path.join(skillsRoot, 'redline-web', 'SKILL.md'), 'utf8'),
    'utf8'
  );
  assert.ok(webSkillBytes <= 6144, `skills/redline-web/SKILL.md is ${webSkillBytes} B (aim <= 6 KiB)`);
});

test('primary skills/redline/SKILL.md and AGENTS.md include a compact (<= 480 B) standalone Micro-Spark hook covering gate, triggers, Wave 1 exclusion, format, toggle, and SKILL.md budgets', () => {
  const MAX_MICROSPARK_HOOK_BYTES = 480;
  const MAX_PRIMARY_SKILL_BYTES = 6144;
  const MAX_AGENTS_MD_BYTES = 4400; // keeps hooks/session-start.js empty-workspace stdout <= 1,100 est. tokens
  const agentsPath = path.join(REPO_ROOT, 'AGENTS.md');
  const skillPath = path.join(REPO_ROOT, 'skills', 'redline', 'SKILL.md');
  const openaiPath = path.join(REPO_ROOT, 'skills', 'redline', 'agents', 'openai.yaml');

  const agentsRaw = fs.readFileSync(agentsPath, 'utf8');
  const skillRaw = fs.readFileSync(skillPath, 'utf8');

  // (e) SKILL.md byte budget + disable-model-invocation: true + description <= 140 B
  const skillBytes = Buffer.byteLength(skillRaw, 'utf8');
  const agentsBytes = Buffer.byteLength(agentsRaw, 'utf8');
  assert.ok(
    skillBytes <= MAX_SKILL_FILE_BYTES && skillBytes <= MAX_PRIMARY_SKILL_BYTES,
    `skills/redline/SKILL.md is ${skillBytes} B (must be <= ${MAX_PRIMARY_SKILL_BYTES} B and <= ${MAX_SKILL_FILE_BYTES} B)`
  );
  assert.ok(
    agentsBytes <= MAX_AGENTS_MD_BYTES,
    `AGENTS.md is ${agentsBytes} B (must be <= ${MAX_AGENTS_MD_BYTES} B to preserve session-start token budget)`
  );

  const fmMatch = skillRaw.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n+/);
  assert.ok(fmMatch, 'skills/redline/SKILL.md missing YAML frontmatter');
  const fm = fmMatch[1];
  const descMatch = fm.match(/^description:\s*"?(.*?)"?\s*$/m);
  assert.ok(descMatch && descMatch[1].length > 0, 'skills/redline/SKILL.md missing single-line description');
  assert.equal(descMatch[1].includes('\n'), false, 'skills/redline/SKILL.md description must be single-line');
  const descBytes = Buffer.byteLength(descMatch[1], 'utf8');
  assert.ok(
    descBytes <= MAX_SKILL_DESCRIPTION_BYTES,
    `skills/redline/SKILL.md description is ${descBytes} UTF-8 bytes (must be <= ${MAX_SKILL_DESCRIPTION_BYTES} B)`
  );
  assert.match(fm, /^disable-model-invocation:\s*true\s*$/m, 'skills/redline/SKILL.md must set disable-model-invocation: true');
  assert.match(
    fs.readFileSync(openaiPath, 'utf8'),
    /allow_implicit_invocation:\s*false/,
    'skills/redline/agents/openai.yaml must set allow_implicit_invocation: false'
  );

  const skillBody = skillRaw.slice(fmMatch[0].length);
  assert.equal(skillBody, agentsRaw, 'skills/redline/SKILL.md body must match AGENTS.md byte-for-byte');

  for (const [label, content] of [
    ['AGENTS.md', agentsRaw],
    ['skills/redline/SKILL.md', skillBody],
  ]) {
    const lines = content.split('\n');
    const msIndex = lines.findIndex((line) => /\*\*Micro-Spark:\*\*/.test(line));
    const graphIndex = lines.findIndex((line) => /\*\*Graph Nav:\*\*/.test(line));
    const stIndex = lines.findIndex((line) => /\*\*SlopTimize/.test(line));
    assert.ok(msIndex >= 0, `${label} must include a standalone Micro-Spark bullet`);
    assert.ok(
      graphIndex >= 0 && stIndex >= 0 && Math.abs(msIndex - graphIndex) <= 2,
      `${label} Micro-Spark bullet must sit beside Graph Nav / SlopTimize`
    );

    const msLines = lines.filter((line) => /Micro-Spark|CREW_MICROSPARK|SPARK_HYPOTHESIS/.test(line));
    assert.equal(msLines.length, 1, `${label} Micro-Spark hook must stay a single compact bullet`);

    const hookLine = msLines[0];
    const hookBytes = Buffer.byteLength(`${hookLine}\n`, 'utf8');
    assert.ok(
      hookBytes <= MAX_MICROSPARK_HOOK_BYTES,
      `${label} Micro-Spark hook is ${hookBytes} B (must be <= ${MAX_MICROSPARK_HOOK_BYTES} B)`
    );

    // (a) Gate & zero-bloat skip conditions
    assert.match(hookLine, /CREW_MICROSPARK!=off\/0\/false/, `${label} must gate on CREW_MICROSPARK`);
    assert.match(hookLine, /CREW_MICROSPARK_STANDALONE!=0\/false/, `${label} must gate on CREW_MICROSPARK_STANDALONE`);
    assert.match(hookLine, /\$CREW_CONFIG_DIR\/microspark\.json/, `${label} must reference $CREW_CONFIG_DIR/microspark.json`);
    assert.match(hookLine, /personas\.redline/, `${label} must reference personas.redline override`);
    assert.match(hookLine, /command -v crew-flashmob/, `${label} must check crew-flashmob availability`);
    assert.match(hookLine, /else\/trivial 0-tok skip/, `${label} must enforce zero-token skip when gated off or trivial`);

    // (b) RedLine standalone triggers (WHEN to use)
    const whenMatch = hookLine.match(/When:\s*([^.]+)\./);
    assert.ok(whenMatch, `${label} must state WHEN to use Micro-Spark`);
    const whenClause = whenMatch[1];
    assert.match(whenClause, /privacy\/compliance/i, `${label} must list privacy/compliance trigger`);
    assert.match(whenClause, /data review/i, `${label} must list data review trigger`);
    assert.match(whenClause, /Wave 2 sharpen/i, `${label} must list Wave 2 sharpen trigger`);

    // (d) Wave 1 divergence exclusion (Wave 2 sharpen / standalone only)
    assert.match(whenClause, /(?:no|never)\s+Wave 1/i, `${label} must explicitly exclude Wave 1 divergence`);
    const wave1Matches = hookLine.match(/Wave 1/gi) || [];
    const negatedWave1Matches = hookLine.match(/(?:no|never)\s+Wave 1/gi) || [];
    assert.equal(
      wave1Matches.length,
      negatedWave1Matches.length,
      `${label} must only mention Wave 1 in an explicit exclusion (never as a trigger)`
    );

    // (c) SPARK_HYPOTHESIS | format & toggle command (HOW to use)
    assert.match(
      hookLine,
      /`microspark persona-contract\|toggle --persona redline`/,
      `${label} must document exact crew-flashmob persona-contract and toggle command for redline`
    );
    const howMatch = hookLine.match(/How:\s*(.+)$/);
    assert.ok(howMatch, `${label} must state HOW to use Micro-Spark`);
    const howClause = howMatch[1];
    assert.match(howClause, /1 zero-tool check/i, `${label} must require 1 zero-tool check`);
    assert.match(howClause, /legal\/privacy\/data-min/i, `${label} must anchor the check to RedLine's legal/privacy/data-min lens`);
    assert.match(howClause, /1-3\s+`SPARK_HYPOTHESIS \|/, `${label} must bound output to 1-3 SPARK_HYPOTHESIS lines`);
    assert.match(
      howClause,
      /`SPARK_HYPOTHESIS \| id=SPK-## \| breaks=A#\|none \| target= \| hypothesis= \| check=`/,
      `${label} must include exact canonical SPARK_HYPOTHESIS wire format`
    );
  }

  // Zero-bloat guarantee: secondary skills must not duplicate the standalone Micro-Spark hook
  const skillsRoot = path.join(REPO_ROOT, 'skills');
  for (const entry of fs.readdirSync(skillsRoot, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name === 'redline') continue;
    const siblingRaw = fs.readFileSync(path.join(skillsRoot, entry.name, 'SKILL.md'), 'utf8');
    assert.equal(
      /CREW_MICROSPARK|SPARK_HYPOTHESIS/.test(siblingRaw),
      false,
      `skills/${entry.name}/SKILL.md must not duplicate the standalone Micro-Spark hook`
    );
  }
});

test('primary skills/redline/SKILL.md and AGENTS.md Graph Nav gate bootstraps missing .crew/graph.json (no skip-before-build) and emits GRAPH-ABSENT', () => {
  const MAX_GRAPH_NAV_BYTES = 400;
  const agentsRaw = fs.readFileSync(path.join(REPO_ROOT, 'AGENTS.md'), 'utf8');
  const skillRaw = fs.readFileSync(path.join(REPO_ROOT, 'skills', 'redline', 'SKILL.md'), 'utf8');
  const fmMatch = skillRaw.match(/^---\r?\n[\s\S]*?\r?\n---\r?\n+/);
  assert.ok(fmMatch, 'skills/redline/SKILL.md missing YAML frontmatter');
  const skillBody = skillRaw.slice(fmMatch[0].length);
  assert.equal(skillBody, agentsRaw, 'skills/redline/SKILL.md body must match AGENTS.md byte-for-byte');

  for (const [label, content] of [
    ['AGENTS.md', agentsRaw],
    ['skills/redline/SKILL.md', skillBody],
  ]) {
    const graphLines = content.split('\n').filter((line) => /\*\*Graph Nav:\*\*/.test(line));
    assert.equal(graphLines.length, 1, `${label} must have one compact Graph Nav bullet`);
    const line = graphLines[0];
    assert.ok(
      Buffer.byteLength(line, 'utf8') <= MAX_GRAPH_NAV_BYTES,
      `${label} Graph Nav bullet is ${Buffer.byteLength(line, 'utf8')} B (must be <= ${MAX_GRAPH_NAV_BYTES} B)`
    );
    assert.equal(/test -f \.crew\/graph\.json/.test(line), false, `${label} must not AND-gate crew-graph with test -f .crew/graph.json`);
    assert.match(line, /CREW_GRAPH_NAVIGATION_MODE=disabled/, `${label} must skip when CREW_GRAPH_NAVIGATION_MODE=disabled`);
    assert.match(line, /command -v crew-graph/, `${label} must probe command -v crew-graph first`);
    assert.match(line, /\.crew\/graph\.json/, `${label} must bootstrap missing .crew/graph.json`);
    assert.match(line, /crew-flashmob graph build/, `${label} must run crew-flashmob graph build under crew-flashmob ownership`);
    assert.match(line, /crew-graph build --json --owner redline --respect-owner/, `${label} must bootstrap solo via crew-graph build`);
    assert.match(line, /GRAPH-ABSENT:\s*reason=/, `${label} must emit GRAPH-ABSENT: reason=<...> on code-repo skip/fail`);
  }
});

// ============================================================================
// 3. Chromium Keychain/Password-Store & Subprocess Guardrails
// ============================================================================

test('engine/web-scanner.js strictly enforces --use-mock-keychain, --password-store=basic, headless/incognito, and shell: false guardrails', () => {
  assert.ok(Array.isArray(webScanner.CHROMIUM_REQUIRED_ARGS));
  assert.ok(
    webScanner.CHROMIUM_REQUIRED_ARGS.includes('--use-mock-keychain'),
    'CHROMIUM_REQUIRED_ARGS must include --use-mock-keychain'
  );
  assert.ok(
    webScanner.CHROMIUM_REQUIRED_ARGS.includes('--password-store=basic'),
    'CHROMIUM_REQUIRED_ARGS must include --password-store=basic'
  );

  // Even when a caller tries to override or inject hostile flags/env, launch config preserves both flags & scrubs env
  const cfg = webScanner.buildChromiumLaunchConfig({
    extraArgs: ['--password-store=gnome', '--no-sandbox', '--window-size=1280,720'],
    env: {
      PATH: '/usr/bin',
      NODE_OPTIONS: '--require /tmp/evil.js',
      LD_PRELOAD: '/tmp/evil.so',
      DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib',
      HTTPS_PROXY: 'http://127.0.0.1:9999',
      AWS_SECRET_ACCESS_KEY: 'super-secret-value',
    },
  });

  assert.equal(cfg.headless, true);
  assert.equal(cfg.incognito, true);
  assert.ok(cfg.args.includes('--use-mock-keychain'), 'launch config args must include --use-mock-keychain');
  assert.ok(cfg.args.includes('--password-store=basic'), 'launch config args must include --password-store=basic');
  assert.equal(cfg.args.includes('--password-store=gnome'), false, 'hostile password-store override must be rejected');
  assert.equal(cfg.args.includes('--no-sandbox'), false, 'disallowed extraArg --no-sandbox must be rejected');
  assert.equal(Object.prototype.hasOwnProperty.call(cfg.env, 'NODE_OPTIONS'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(cfg.env, 'LD_PRELOAD'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(cfg.env, 'DYLD_INSERT_LIBRARIES'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(cfg.env, 'HTTPS_PROXY'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(cfg.env, 'AWS_SECRET_ACCESS_KEY'), false);

  // Static check across new Phase 1-3 engines and scripts/install-tools.js: zero shell: true or execSync
  for (const rel of [
    'engine/laws-sync.js',
    'engine/web-rules-blob.js',
    'engine/web-scanner.js',
    'scripts/install-tools.js',
  ]) {
    const src = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
    assert.equal(/shell\s*:\s*true/i.test(src), false, `${rel} must never set shell: true`);
    assert.equal(/\bexecSync\s*\(/.test(src), false, `${rel} must never invoke execSync`);
  }

  // scripts/install-tools.js registers playwright (web) and crew-graph (graph) strictly as optional (never in core)
  assert.equal(installTools.TOOL_CATALOG.playwright.category, 'web');
  assert.equal(installTools.TOOL_CATALOG.playwright.optional, true);
  assert.equal(installTools.TOOL_CATALOG['crew-graph'].category, 'graph');
  assert.equal(installTools.TOOL_CATALOG['crew-graph'].optional, true);
  assert.equal(installTools.TOOL_CATALOG['crew-graph'].homepage, 'https://github.com/openasocket/crew-graph');
  const coreSelection = installTools.selectTargetTools({ categories: ['core'] });
  assert.equal(coreSelection.includes('playwright'), false, 'playwright must never be auto-selected in core category');
  assert.equal(coreSelection.includes('crew-graph'), false, 'crew-graph must never be auto-selected in core category');
});

// ============================================================================
// 4. Default CLI Stdout <= 8192 UTF-8 Bytes Guardrail
// ============================================================================

test('all Phase 1-3 offline CLIs stay strictly <= 8192 UTF-8 bytes on default stdout', () => {
  const cliCases = [
    ['engine/laws-sync.js', 'status', '--enclave', '--json'],
    ['engine/web-rules-blob.js', '--enclave', '--format', 'summary'],
    ['scripts/install-tools.js', '--check', '--json'],
  ];

  for (const args of cliCases) {
    const proc = spawnSync(process.execPath, [path.join(REPO_ROOT, args[0]), ...args.slice(1)], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      shell: false,
      timeout: 15000,
    });
    assert.equal(proc.status, 0, `${args.join(' ')} exited ${proc.status}: ${proc.stderr}`);
    const outBytes = Buffer.byteLength(proc.stdout, 'utf8');
    assert.ok(
      outBytes > 0 && outBytes <= MAX_DEFAULT_CLI_STDOUT_BYTES,
      `${args.join(' ')} stdout was ${outBytes} bytes (must be 1..${MAX_DEFAULT_CLI_STDOUT_BYTES})`
    );
  }
});
