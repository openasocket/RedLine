'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const promptHook = require('../hooks/prompt');
const { FRAMING } = require('../hooks/lib');

const REPO_ROOT = path.resolve(__dirname, '..');
const PROMPT_HOOK_PATH = path.join(REPO_ROOT, 'hooks', 'prompt.js');
const SESSION_START_HOOK_PATH = path.join(REPO_ROOT, 'hooks', 'session-start.js');
const WEB_SKILL_PATH = path.join(REPO_ROOT, 'skills', 'redline-web', 'SKILL.md');
const WEB_OPENAI_YAML_PATH = path.join(REPO_ROOT, 'skills', 'redline-web', 'agents', 'openai.yaml');

function makeTempDir(prefix = 'redline-web-cmd-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function makeStandbyEnv(tmpDir, extra = {}) {
  const env = { ...process.env };
  for (const k of [
    'REDLINE_LEVEL',
    'REDLINE_AUTO_ACTIVATE',
    'REDLINE_ENCLAVE',
    'CREW_ENCLAVE',
    'CREW_ENABLED',
    'CREW_EAGER_LOAD',
    'CREW_ACTIVE_PERSONA',
    'CREW_SOLO_PERSONA',
  ]) {
    delete env[k];
  }
  return {
    ...env,
    HOME: tmpDir,
    USERPROFILE: tmpDir,
    XDG_CONFIG_HOME: path.join(tmpDir, '.config'),
    CREW_CONFIG_DIR: path.join(tmpDir, '.config', 'crew'),
    CREW_SESSION_STATE_DIR: path.join(tmpDir, 'session-state'),
    ...extra,
  };
}

function runHookSubprocess(scriptPath, payload, env) {
  return spawnSync(process.execPath, [scriptPath], {
    cwd: payload.cwd || REPO_ROOT,
    input: JSON.stringify(payload),
    encoding: 'utf8',
    env,
    shell: false,
    timeout: 10000,
  });
}

// ============================================================================
// 1. /redline web & /redline laws Routing (< 50ms, Zero Network Calls)
// ============================================================================

test('hooks/prompt.js routes /redline web, /redline-web, and /redline laws [status|query|sync] cleanly in < 50ms with zero network calls', (t) => {
  const tmp = makeTempDir('rl-web-route-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const env = makeStandbyEnv(tmp);

  // Poison globalThis.fetch to guarantee zero network calls occur inside hooks/prompt.js
  const origFetch = globalThis.fetch;
  let fetchCalled = 0;
  globalThis.fetch = () => {
    fetchCalled += 1;
    throw new Error('hooks/prompt.js must NEVER invoke fetch()');
  };
  t.after(() => {
    globalThis.fetch = origFetch;
  });

  // Warm lazy require once before latency measurement, then assert < 50ms per routed call
  promptHook.handlePromptInput({ prompt: '/redline laws status', cwd: tmp }, env);

  const cases = [
    { prompt: '/redline web', expectType: 'web', expectPattern: /RedLine Web Privacy Scanner/ },
    { prompt: '/redline web http://localhost:3000', expectType: 'web', expectPattern: /Loopback target/ },
    { prompt: '/redline-web https://staging.example.com/app?token=TOPSECRET#frag', expectType: 'web', expectPattern: /--authorized/ },
    { prompt: '/redline laws', expectType: 'laws', expectPattern: /networkIo=false/ },
    { prompt: '/redline laws status', expectType: 'laws', expectPattern: /RedLine Privacy Laws Status/ },
    { prompt: '/redline laws query consent', expectType: 'laws', expectPattern: /RedLine Privacy Laws Offline Query/ },
    { prompt: '/redline laws sync', expectType: 'laws', expectPattern: /Never Auto-Executed From Hooks/ },
  ];

  for (const c of cases) {
    const parsed = promptHook.parseCommand(c.prompt);
    assert.ok(parsed && typeof parsed === 'object', `Expected parsed object for "${c.prompt}"`);
    assert.equal(parsed.type, c.expectType, `Expected type=${c.expectType} for "${c.prompt}", got ${JSON.stringify(parsed)}`);

    const t0 = performance.now();
    const out = promptHook.handlePromptInput({ prompt: c.prompt, cwd: tmp }, env);
    const elapsedMs = performance.now() - t0;

    assert.ok(elapsedMs < 50, `"${c.prompt}" took ${elapsedMs.toFixed(2)}ms (must be < 50ms)`);
    assert.match(out, c.expectPattern, `Unexpected output for "${c.prompt}": ${out}`);
    assert.ok(out.includes(FRAMING), `Output for "${c.prompt}" must include required framing`);
    assert.ok(Buffer.byteLength(out, 'utf8') <= 8192, `Output for "${c.prompt}" exceeded 8 KiB`);
    assert.equal(out.includes('TOPSECRET'), false, 'Query secrets must never be echoed in hook guidance');
  }

  assert.equal(fetchCalled, 0, 'hooks/prompt.js must never call fetch()');

  // Adversarial target checks: cloud metadata SSRF warning, userinfo stripping, wire-tag neutralization
  const metaOut = promptHook.handlePromptInput(
    { prompt: '/redline web http://169.254.169.254/latest/meta-data', cwd: tmp },
    env
  );
  assert.match(metaOut, /hard-blocked by SSRF defense/i);
  assert.equal(metaOut.includes('node engine/web-scanner.js http://169.254.169.254'), false);

  const secretUrlOut = promptHook.handlePromptInput(
    { prompt: '/redline web https://alice:hunter2@app.example.com/login?api_key=sk_live_123', cwd: tmp },
    env
  );
  assert.equal(secretUrlOut.includes('hunter2'), false, 'URL userinfo password must not echo');
  assert.equal(secretUrlOut.includes('sk_live_123'), false, 'URL query key must not echo');

  // Enclave posture via env and regulated .redline.json suppresses live scan command
  const enclaveOut = promptHook.handlePromptInput(
    { prompt: '/redline web https://staging.example.com', cwd: tmp },
    makeStandbyEnv(tmp, { REDLINE_ENCLAVE: '1' })
  );
  assert.match(enclaveOut, /BLOCKED/);
  assert.equal(enclaveOut.includes('node engine/web-scanner.js'), false);
  assert.ok(enclaveOut.includes('node engine/web-rules-blob.js --enclave --format summary'));

  // Subprocess E2E verification through main() + _handleActivatedPrompt
  for (const p of ['/redline web http://localhost:3000', '/redline-web https://staging.example.com', '/redline laws status']) {
    const res = runHookSubprocess(PROMPT_HOOK_PATH, { prompt: p, session_id: 'web-cmd-e2e', cwd: tmp }, env);
    assert.equal(res.status, 0, `Subprocess failed for "${p}": ${res.stderr}`);
    const json = JSON.parse(res.stdout);
    const ctx = json.hookSpecificOutput && json.hookSpecificOutput.additionalContext;
    assert.ok(typeof ctx === 'string' && ctx.length > 0, `Expected non-empty additionalContext for "${p}"`);
    assert.ok(ctx.includes(FRAMING));
  }

  // HELP_TEXT lists both new subcommands
  assert.match(promptHook.HELP_TEXT, /\/redline web/);
  assert.match(promptHook.HELP_TEXT, /\/redline laws/);
});

// ============================================================================
// 2. Strict 0-Byte Standby Invariant on Ordinary Non-Trigger Prompts
// ============================================================================

test('ordinary non-trigger prompts emit exactly 0 bytes from hooks/prompt.js and hooks/session-start.js', (t) => {
  const tmp = makeTempDir('rl-standby-0b-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const env = makeStandbyEnv(tmp);

  const sessionRes = runHookSubprocess(
    SESSION_START_HOOK_PATH,
    { session_id: 'standby-zero-1', cwd: tmp, source: 'startup' },
    env
  );
  assert.equal(sessionRes.status, 0, `session-start failed: ${sessionRes.stderr}`);
  assert.equal(Buffer.byteLength(sessionRes.stdout, 'utf8'), 0, 'hooks/session-start.js must emit 0 bytes in standby');

  const ordinaryPrompts = [
    'fix the off-by-one bug in pagination.js',
    'add unit tests for the checkout reducer',
    'explain how web sockets work in Node',
    'what are the laws of thermodynamics?',
  ];

  for (const prompt of ordinaryPrompts) {
    const res = runHookSubprocess(
      PROMPT_HOOK_PATH,
      { session_id: 'standby-zero-1', cwd: tmp, prompt },
      env
    );
    assert.equal(res.status, 0, `prompt hook failed for "${prompt}": ${res.stderr}`);
    assert.equal(
      Buffer.byteLength(res.stdout, 'utf8'),
      0,
      `hooks/prompt.js emitted ${Buffer.byteLength(res.stdout, 'utf8')} bytes on ordinary prompt "${prompt}"`
    );
  }
});

// ============================================================================
// 3. skills/redline-web/SKILL.md & agents/openai.yaml Invariants
// ============================================================================

test('skills/redline-web/SKILL.md obeys description <= 140B, disable-model-invocation: true, <= 24KiB, footer, and openai.yaml policy', () => {
  assert.equal(fs.existsSync(WEB_SKILL_PATH), true, 'skills/redline-web/SKILL.md must exist');
  assert.equal(fs.existsSync(WEB_OPENAI_YAML_PATH), true, 'skills/redline-web/agents/openai.yaml must exist');

  const raw = fs.readFileSync(WEB_SKILL_PATH, 'utf8');
  const totalBytes = Buffer.byteLength(raw, 'utf8');
  assert.ok(totalBytes <= 24 * 1024, `SKILL.md is ${totalBytes} bytes (must be <= 24 KiB)`);
  assert.ok(totalBytes <= 6 * 1024, `SKILL.md is ${totalBytes} bytes (should stay <= 6 KiB)`);

  const fmMatch = raw.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  assert.ok(fmMatch, 'skills/redline-web/SKILL.md must begin with YAML frontmatter');
  const fm = fmMatch[1];

  assert.match(fm, /^name:\s*redline-web\s*$/m);
  assert.match(fm, /^disable-model-invocation:\s*true\s*$/m);

  const descMatch = fm.match(/^description:\s*"?(.*?)"?\s*$/m);
  assert.ok(descMatch && descMatch[1].trim().length > 0, 'Missing single-line description');
  assert.equal(descMatch[1].includes('\n'), false, 'description must be single-line');
  const descBytes = Buffer.byteLength(descMatch[1], 'utf8');
  assert.ok(descBytes <= 140, `description is ${descBytes} UTF-8 bytes (must be <= 140)`);

  // Required on-demand engine references & mandatory 3-line Juris Jules footer
  assert.ok(raw.includes('engine/web-scanner.js'));
  assert.ok(raw.includes('engine/web-rules-blob.js'));
  assert.ok(raw.includes('engine/laws-sync.js'));
  assert.ok(raw.includes('--format sarif'));
  assert.ok(raw.includes('Verdict:'));
  assert.ok(raw.includes('Policy/license/regulatory deltas:'));
  assert.ok(raw.includes('Counsel escalations:'));

  // Zero forbidden harness tokens
  assert.equal(raw.includes('CLAUDE_' + 'PLUGIN_ROOT'), false);
  assert.equal(raw.includes('hookSpecific' + 'Output'), false);

  // Sibling openai.yaml
  const openaiRaw = fs.readFileSync(WEB_OPENAI_YAML_PATH, 'utf8');
  assert.match(openaiRaw, /policy:\s*\r?\n\s+allow_implicit_invocation:\s*false/);
});
