'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const HOOKS = path.join(ROOT, 'hooks');
const FAKE_AWS_KEY = 'AKIA' + '1234567890ABCDEF';

function makeStandaloneEnv(extra = {}) {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'redline-standby-'));
  const env = { ...process.env, HOME: tmpHome, USERPROFILE: tmpHome, CREW_CONFIG_DIR: path.join(tmpHome, '.config', 'crew'), REDLINE_STATE_DIR: path.join(tmpHome, 'state') };
  delete env.CREW_ACTIVE_PERSONA;
  delete env.CREW_SOLO_PERSONA;
  delete env.CREW_ENABLED;
  delete env.CREW_EAGER_LOAD;
  delete env.REDLINE_LEVEL;
  delete env.REDLINE_AUTO_ACTIVATE;
  delete env.REDLINE_GUARD;
  delete env.REDLINE_SUBAGENTS;
  delete env.CREW_SESSION_STATE_DIR;
  Object.assign(env, extra);
  return { tmpHome, env };
}

function runHook(script, input, env) {
  const res = spawnSync(process.execPath, [path.join(HOOKS, script)], {
    input: JSON.stringify(input),
    encoding: 'utf8',
    env,
    timeout: 8000,
    shell: false,
  });
  assert.strictEqual(res.status, 0, `${script} failed: ${res.stderr}`);
  return res.stdout && res.stdout.trim() ? JSON.parse(res.stdout) : null;
}

test('RedLine standalone mode defaults to silent standby (0 bytes on SessionStart, ordinary prompts, generic subagents, and guard)', () => {
  const { tmpHome, env } = makeStandaloneEnv();
  try {
    const sid = 'standby-sess-1';
    assert.strictEqual(runHook('session-start.js', { session_id: sid, cwd: tmpHome, source: 'startup' }, env), null);
    assert.strictEqual(runHook('prompt.js', { session_id: sid, cwd: tmpHome, prompt: "review our GDPR privacy DPA and open-source licensing compliance" }, env), null);
    assert.strictEqual(runHook('subagent-start.js', { session_id: sid, cwd: tmpHome, agent_type: 'Explore' }, env), null);
    assert.strictEqual(runHook('subagent-start.js', { session_id: sid, cwd: tmpHome }, env), null);
    assert.strictEqual(runHook('guard.js', { session_id: sid, cwd: tmpHome, tool_name: 'Write', tool_input: { file_path: 'a.js', content: `const k = "${FAKE_AWS_KEY}";` } }, env), null);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('RedLine one-shot /redline <prompt> runs for that turn only and returns to standby on the next ordinary prompt', () => {
  const { tmpHome, env } = makeStandaloneEnv();
  try {
    const sid = 'oneshot-sess-1';
    // 1. One-shot task while standby
    const oneOut = runHook('prompt.js', { session_id: sid, cwd: tmpHome, prompt: '/redline ' + "check our GDPR privacy DPA and open-source licensing compliance" }, env);
    assert.ok(oneOut && oneOut.hookSpecificOutput && oneOut.hookSpecificOutput.additionalContext, 'one-shot must inject persona context');
    assert.match(oneOut.hookSpecificOutput.additionalContext, /ONE-SHOT TASK ACTIVE/i);

    // 2. PreToolUse guard is active during the one-shot turn
    const denyOut = runHook('guard.js', { session_id: sid, cwd: tmpHome, tool_name: 'Write', tool_input: { file_path: 'src/app.js', content: `const k = "${FAKE_AWS_KEY}";` } }, env);
    assert.ok(denyOut && denyOut.hookSpecificOutput && denyOut.hookSpecificOutput.permissionDecision === 'deny', 'guard must enforce during one-shot turn');

    // 3. Next ordinary prompt clears one-shot and returns to 0-byte standby
    assert.strictEqual(runHook('prompt.js', { session_id: sid, cwd: tmpHome, prompt: "write a haiku about autumn leaves" }, env), null);
    assert.strictEqual(runHook('guard.js', { session_id: sid, cwd: tmpHome, tool_name: 'Write', tool_input: { file_path: 'src/app.js', content: `const k = "${FAKE_AWS_KEY}";` } }, env), null);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('RedLine explicit enable (/redline on / off) and whole-Crew (/crew on / off) relevance-gated activation work end-to-end', () => {
  const { tmpHome, env } = makeStandaloneEnv();
  try {
    // Part A: Explicit single-persona enable & disable
    const sidA = 'persona-enable-sess';
    const onOut = runHook('prompt.js', { session_id: sidA, cwd: tmpHome, prompt: '/redline on' }, env);
    assert.ok(onOut && onOut.hookSpecificOutput && onOut.hookSpecificOutput.additionalContext);
    const guardOn = runHook('guard.js', { session_id: sidA, cwd: tmpHome, tool_name: 'Write', tool_input: { file_path: 'src/app.js', content: `const k = "${FAKE_AWS_KEY}";` } }, env);
    assert.strictEqual(guardOn.hookSpecificOutput.permissionDecision, 'deny');

    const offOut = runHook('prompt.js', { session_id: sidA, cwd: tmpHome, prompt: '/redline off' }, env);
    assert.match(offOut.hookSpecificOutput.additionalContext, /OFF/i);
    assert.strictEqual(runHook('guard.js', { session_id: sidA, cwd: tmpHome, tool_name: 'Write', tool_input: { file_path: 'src/app.js', content: `const k = "${FAKE_AWS_KEY}";` } }, env), null);

    // Part B: Whole-Crew /crew on -> hydrates ONLY on relevant prompt, ignores irrelevant prompt, /crew off returns to standby
    const sidB = 'crew-enable-sess';
    const crewOn = runHook('prompt.js', { session_id: sidB, cwd: tmpHome, prompt: '/crew on' }, env);
    assert.ok(crewOn && crewOn.hookSpecificOutput && crewOn.hookSpecificOutput.additionalContext);
    assert.match(crewOn.hookSpecificOutput.additionalContext, /Crew Universe ENABLED/i);

    assert.strictEqual(runHook('prompt.js', { session_id: sidB, cwd: tmpHome, prompt: "write a haiku about autumn leaves" }, env), null);
    const relOut = runHook('prompt.js', { session_id: sidB, cwd: tmpHome, prompt: "review our GDPR privacy DPA and open-source licensing compliance" }, env);
    assert.ok(relOut && relOut.hookSpecificOutput && relOut.hookSpecificOutput.additionalContext, 'relevant prompt under /crew on must hydrate persona');
    // Subsequent relevant prompt does not re-dump full rules (already hydrated)
    assert.strictEqual(runHook('prompt.js', { session_id: sidB, cwd: tmpHome, prompt: "review our GDPR privacy DPA and open-source licensing compliance" }, env), null);

    const crewOff = runHook('prompt.js', { session_id: sidB, cwd: tmpHome, prompt: '/crew off' }, env);
    assert.match(crewOff.hookSpecificOutput.additionalContext, /CREW MODE OFF/i);
    assert.strictEqual(runHook('prompt.js', { session_id: sidB, cwd: tmpHome, prompt: "review our GDPR privacy DPA and open-source licensing compliance" }, env), null);

    // Part C: Crew Studio CREW_ACTIVE_PERSONA isolation
    const otherEnv = { ...env, CREW_ACTIVE_PERSONA: 'neckbeard' };
    assert.strictEqual(runHook('session-start.js', { session_id: 'orch-other', cwd: tmpHome, source: 'startup' }, otherEnv), null);
    const selfEnv = { ...env, CREW_ACTIVE_PERSONA: 'redline' };
    const selfOut = runHook('session-start.js', { session_id: 'orch-self', cwd: tmpHome, source: 'startup' }, selfEnv);
    assert.ok(selfOut && selfOut.hookSpecificOutput && selfOut.hookSpecificOutput.additionalContext);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('all skills/*/SKILL.md declare disable-model-invocation: true so standalone hosts never auto-invoke uninvited', () => {
  const skillsDir = path.join(ROOT, 'skills');
  for (const ent of fs.readdirSync(skillsDir, { withFileTypes: true })) {
    if (!ent.isDirectory()) continue;
    const p = path.join(skillsDir, ent.name, 'SKILL.md');
    if (!fs.existsSync(p)) continue;
    const raw = fs.readFileSync(p, 'utf8');
    const fm = raw.match(/^---\r?\n([\s\S]*?)\r?\n---/);
    assert.ok(fm, `${ent.name}/SKILL.md missing frontmatter`);
    assert.match(fm[1], /^disable-model-invocation:\s*true$/m, `${ent.name}/SKILL.md must set disable-model-invocation: true`);
  }
});

test('hooks/activation.js hardening: zero Math.random(), symlink rejection with zero .tmp leaks, and non-object JSON safety', () => {
  const actSource = fs.readFileSync(path.join(HOOKS, 'activation.js'), 'utf8');
  assert.strictEqual(actSource.includes('Math.random'), false, 'hooks/activation.js must not use Math.random()');

  const act = require('../hooks/activation');
  const { createHash } = require('crypto');
  const { tmpHome, env } = makeStandaloneEnv();
  try {
    const stateDir = path.join(tmpHome, 'sess-state');
    fs.mkdirSync(stateDir, { recursive: true });
    const scopedEnv = { ...env, CREW_SESSION_STATE_DIR: stateDir };
    const sid = 'hardening-sess-1';
    const hash = createHash('sha256').update(sid).digest('hex').slice(0, 32);

    // 1. Symlinked crew state file rejected cleanly with zero .tmp leaks and untouched target
    const victim = path.join(tmpHome, 'victim.txt');
    fs.writeFileSync(victim, 'UNTOUCHED', 'utf8');
    const crewStateFile = path.join(stateDir, `${hash}.crew.json`);
    fs.symlinkSync(victim, crewStateFile);

    const writeCrewRes = act.writeCrewSessionState(sid, { enabled: true, level: 'full' }, scopedEnv);
    assert.strictEqual(writeCrewRes, null, 'writeCrewSessionState must reject symlinked state file');
    assert.strictEqual(fs.readFileSync(victim, 'utf8'), 'UNTOUCHED');
    assert.strictEqual(fs.lstatSync(crewStateFile).isSymbolicLink(), true);
    assert.deepStrictEqual(
      fs.readdirSync(stateDir).filter((n) => n.endsWith('.tmp')),
      [],
      'zero .tmp files may remain after rejected write'
    );

    // 2. Symlinked persona state file & hydration marker rejected cleanly with zero .tmp leaks
    const personaStateFile = path.join(stateDir, `${hash}.redline.activation.json`);
    fs.symlinkSync(victim, personaStateFile);
    const writePersonaRes = act.writePersonaSessionState('redline', sid, { enabled: true, level: 'full' }, scopedEnv);
    assert.strictEqual(writePersonaRes, null, 'writePersonaSessionState must reject symlinked state file');
    assert.strictEqual(fs.readFileSync(victim, 'utf8'), 'UNTOUCHED');

    const hydFile = path.join(stateDir, `${hash}.redline.hydrated`);
    fs.symlinkSync(victim, hydFile);
    act.markHydrated('redline', sid, stateDir);
    assert.strictEqual(fs.readFileSync(victim, 'utf8'), 'UNTOUCHED');
    assert.strictEqual(act.isHydrated('redline', sid, stateDir), false);
    assert.deepStrictEqual(
      fs.readdirSync(stateDir).filter((n) => n.endsWith('.tmp')),
      [],
      'zero .tmp files may remain after rejected hydration write'
    );

    // 3. Symlinked session state directory rejected before creating/writing
    const realDir = path.join(tmpHome, 'real-target-dir');
    fs.mkdirSync(realDir, { recursive: true });
    const symStateDir = path.join(tmpHome, 'sym-state-dir');
    fs.symlinkSync(realDir, symStateDir);
    const symDirEnv = { ...env, CREW_SESSION_STATE_DIR: symStateDir };
    assert.strictEqual(act.writeCrewSessionState('sym-dir-sess', { enabled: true }, symDirEnv), null);
    assert.deepStrictEqual(fs.readdirSync(realDir), [], 'symlinked state dir must never be written into');

    // 4. Non-object JSON (array, null, string, number) in session state files safely ignored
    const cleanDir = path.join(tmpHome, 'non-obj-state');
    fs.mkdirSync(cleanDir, { recursive: true });
    const nonObjEnv = { ...env, CREW_SESSION_STATE_DIR: cleanDir };
    const sid2 = 'non-obj-sess';
    const hash2 = createHash('sha256').update(sid2).digest('hex').slice(0, 32);
    const crewFile2 = path.join(cleanDir, `${hash2}.crew.json`);
    const personaFile2 = path.join(cleanDir, `${hash2}.redline.activation.json`);

    for (const payload of ['[]', 'null', '"enabled"', '123', 'true']) {
      fs.writeFileSync(crewFile2, payload, 'utf8');
      fs.writeFileSync(personaFile2, payload, 'utf8');
      assert.strictEqual(act.readCrewSessionState(sid2, nonObjEnv), null, `array/primitive ${payload} must return null`);
      assert.strictEqual(act.readPersonaSessionState('redline', sid2, nonObjEnv), null);
      const resolved = act.resolveActivation('redline', sid2, nonObjEnv);
      assert.strictEqual(resolved.active, false);
      assert.strictEqual(resolved.mode, 'standby');
    }
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});
