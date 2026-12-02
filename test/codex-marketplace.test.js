'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

const installer = require('../scripts/install-all');

const REPO_ROOT = path.resolve(__dirname, '..');

function makeTempDir(prefix = 'redline-codex-mp-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function readAppServerState(codexBin, codexHome, cwd) {
  return new Promise((resolve, reject) => {
    const child = spawn(codexBin, ['app-server'], {
      cwd,
      env: {
        ...process.env,
        CODEX_HOME: codexHome,
        CODEX_PROFILE: '',
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stderr = '';
    let stdoutBuf = '';
    const warnings = [];
    let configResult = null;
    let skillsResult = null;
    let settled = false;

    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { child.stdin.end(); } catch { /* ignore */ }
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      if (err) reject(err);
      else resolve(value);
    };

    const timer = setTimeout(() => finish(new Error('codex app-server timed out')), 15000);
    child.on('error', (err) => finish(err));
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });
    child.stdout.on('data', (chunk) => {
      stdoutBuf += chunk.toString('utf8');
      let nl;
      while ((nl = stdoutBuf.indexOf('\n')) !== -1) {
        const line = stdoutBuf.slice(0, nl).trim();
        stdoutBuf = stdoutBuf.slice(nl + 1);
        if (!line) continue;
        let msg;
        try {
          msg = JSON.parse(line);
        } catch {
          continue;
        }
        if (msg.method === 'configWarning') {
          warnings.push(msg.params);
        } else if (msg.id === 1) {
          child.stdin.write(JSON.stringify({ method: 'initialized' }) + '\n');
          child.stdin.write(
            JSON.stringify({ id: 2, method: 'config/read', params: { includeLayers: true } }) + '\n'
          );
        } else if (msg.id === 2) {
          configResult = msg.result;
          child.stdin.write(
            JSON.stringify({ id: 3, method: 'skills/list', params: { cwds: [cwd] } }) + '\n'
          );
        } else if (msg.id === 3) {
          skillsResult = msg.result;
          finish(null, { stderr, warnings, configResult, skillsResult });
        }
      }
    });

    child.stdin.write(
      JSON.stringify({
        id: 1,
        method: 'initialize',
        params: { clientInfo: { name: 'redline_codex_mp_test', version: '1.0.0' } },
      }) + '\n'
    );
  });
}

test('mergeCodexConfigToml defaults fresh config to git marketplace URL and preserves local path when explicitly passed', () => {
  const defaultFresh = installer.mergeCodexConfigToml('');
  assert.equal(
    defaultFresh,
    [
      '[marketplaces.redline]',
      'source_type = "git"',
      'source = "https://github.com/openasocket/RedLine.git"',
      '',
      '[plugins."redline@redline"]',
      'enabled = true',
      '',
    ].join('\n')
  );
  assert.equal(installer.mergeCodexConfigToml(defaultFresh), defaultFresh);

  const mpPath = '/opt/codex-test/plugins/marketplaces/redline';
  const fresh = installer.mergeCodexConfigToml('', mpPath);

  assert.equal(
    fresh,
    [
      '[marketplaces.redline]',
      'source_type = "local"',
      `source = "${mpPath}"`,
      '',
      '[plugins."redline@redline"]',
      'enabled = true',
      '',
    ].join('\n')
  );
  assert.equal(installer.mergeCodexConfigToml(fresh, mpPath), fresh);
});

test('mergeCodexConfigToml migrates malformed local marketplace entry, removes path, and preserves unrelated settings & enabled state', () => {
  const mpPath = '/opt/codex-test/plugins/marketplaces/redline';
  const malformed = [
    'model = "gpt-5.4"',
    '',
    '[agents]',
    'enabled = false',
    '',
    '[marketplaces.neckbeard]',
    'source_type = "git"',
    'source = "https://github.com/openasocket/NeckBeard.git"',
    '',
    '[marketplaces.redline]',
    '# user comment inside section',
    'source = "local"',
    `path = "${mpPath}"`,
    'auto_update = false',
    '',
    '[plugins."redline@redline"]',
    'enabled = true',
    '',
    '[marketplaces.dealmaker]',
    'source_type = "git"',
    'source = "https://github.com/openasocket/DealMaker.git"',
    '',
  ].join('\n');

  const repaired = installer.mergeCodexConfigToml(malformed, '/opt/codex-test/fallback/redline');

  assert.ok(repaired.includes('model = "gpt-5.4"'));
  assert.ok(repaired.includes('[agents]\nenabled = false'));
  assert.ok(repaired.includes('[marketplaces.neckbeard]\nsource_type = "git"'));
  assert.ok(repaired.includes('[marketplaces.dealmaker]\nsource_type = "git"'));
  assert.ok(
    repaired.includes(
      [
        '[marketplaces.redline]',
        '# user comment inside section',
        'source_type = "local"',
        `source = "${mpPath}"`,
        'auto_update = false',
      ].join('\n')
    )
  );
  assert.equal(/^\s*path\s*=/m.test(repaired), false, 'obsolete path key must be removed');
  assert.ok(repaired.includes('[plugins."redline@redline"]\nenabled = true'));

  // Reinstall must be strictly idempotent
  assert.equal(installer.mergeCodexConfigToml(repaired, mpPath), repaired);
});

test('mergeCodexConfigToml preserves valid Git and local entries and explicit disabled plugin state', () => {
  const mpPath = '/opt/codex-test/plugins/marketplaces/redline';

  // Valid Git entry + explicit disabled plugin state remain byte-for-byte intact
  const validGit = [
    '[marketplaces.redline]',
    'source_type = "git"',
    'source = "https://github.com/openasocket/RedLine.git"',
    'ref = "main"',
    '',
    '[plugins."redline@redline"]',
    'enabled = false',
    '',
  ].join('\n');
  assert.equal(installer.mergeCodexConfigToml(validGit, mpPath), validGit);

  // Valid custom local entry remains byte-for-byte intact
  const validCustomLocal = [
    '[marketplaces.redline]',
    'source_type = "local"',
    'source = "/srv/custom/redline-marketplace"',
    '',
    '[plugins."redline@redline"]',
    'enabled = true',
    '',
  ].join('\n');
  assert.equal(installer.mergeCodexConfigToml(validCustomLocal, mpPath), validCustomLocal);

  // Valid Git entry with a stray obsolete path key strips only path
  const gitWithStrayPath = [
    '[marketplaces.redline]',
    'source_type = "git"',
    'source = "https://github.com/openasocket/RedLine.git"',
    'path = "/stale/path"',
    '',
    '[plugins."redline@redline"]',
    'enabled = true',
    '',
  ].join('\n');
  const cleanedGit = installer.mergeCodexConfigToml(gitWithStrayPath, mpPath);
  assert.ok(cleanedGit.includes('source_type = "git"'));
  assert.ok(cleanedGit.includes('source = "https://github.com/openasocket/RedLine.git"'));
  assert.equal(/^\s*path\s*=/m.test(cleanedGit), false);
});

test('mergeCodexConfigToml repairs quoted headers, inline tables, dotted keys, and ignores headers inside multiline strings', () => {
  const mpPath = '/opt/codex-test/plugins/marketplaces/redline';

  // Quoted header
  const quoted = [
    '[marketplaces."redline"]',
    'source = "local"',
    `path = "${mpPath}"`,
    '',
  ].join('\n');
  const fixedQuoted = installer.mergeCodexConfigToml(quoted, '/fallback');
  assert.ok(fixedQuoted.includes('source_type = "local"'));
  assert.ok(fixedQuoted.includes(`source = "${mpPath}"`));
  assert.equal(/^\s*path\s*=/m.test(fixedQuoted), false);
  assert.ok(fixedQuoted.includes('[plugins."redline@redline"]\nenabled = true'));

  // Inline table
  const inline = `marketplaces.redline = { source = "local", path = "${mpPath}", auto_update = false }\n`;
  const fixedInline = installer.mergeCodexConfigToml(inline, '/fallback');
  assert.ok(
    fixedInline.includes(
      `marketplaces.redline = { source_type = "local", source = "${mpPath}", auto_update = false }`
    )
  );
  assert.equal(fixedInline.includes('path ='), false);
  assert.equal(installer.mergeCodexConfigToml(fixedInline, '/fallback'), fixedInline);

  // Dotted keys
  const dotted = [
    'marketplaces.redline.source = "local"',
    `marketplaces.redline.path = "${mpPath}"`,
    '',
  ].join('\n');
  const fixedDotted = installer.mergeCodexConfigToml(dotted, '/fallback');
  assert.ok(fixedDotted.includes('marketplaces.redline.source_type = "local"'));
  assert.ok(fixedDotted.includes(`marketplaces.redline.source = "${mpPath}"`));
  assert.equal(fixedDotted.includes('.path ='), false);
  assert.equal(installer.mergeCodexConfigToml(fixedDotted, '/fallback'), fixedDotted);

  // Multiline string containing fake header must not be clobbered or mistaken for real section
  const withMultiline = [
    'developer_instructions = """',
    '[marketplaces.redline]',
    'source = "local"',
    'path = "/fake/inside/string"',
    '"""',
    '',
  ].join('\n');
  const fixedMulti = installer.mergeCodexConfigToml(withMultiline, mpPath);
  assert.ok(fixedMulti.includes('path = "/fake/inside/string"'), 'multiline string body must remain untouched');
  assert.ok(
    fixedMulti.endsWith(
      [
        '[marketplaces.redline]',
        'source_type = "local"',
        `source = "${mpPath}"`,
        '',
        '[plugins."redline@redline"]',
        'enabled = true',
        '',
      ].join('\n')
    )
  );
});

const detectedCodexBin = installer.findBinaryOnPath('codex', process.env);

test(
  'live Codex CLI resolves repaired local RedLine marketplace, loads plugin and skills, and emits zero unrecognized-path warnings',
  { skip: !detectedCodexBin },
  async (t) => {
    const tmp = makeTempDir('redline-codex-live-');
    t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

    const fakeHome = path.join(tmp, 'home');
    const codexHome = path.join(fakeHome, '.codex');
    const marketplaceDest = path.join(codexHome, 'plugins', 'marketplaces', 'redline');
    const configPath = path.join(codexHome, 'config.toml');
    fs.mkdirSync(codexHome, { recursive: true });

    // Seed the exact broken configuration observed on Codex CLI 0.172.0
    const brokenConfig = [
      'model = "gpt-5.4"',
      '',
      '[agents]',
      'enabled = false',
      '',
      '[marketplaces.redline]',
      'source = "local"',
      `path = "${marketplaceDest.replace(/\\/g, '\\\\')}"`,
      '',
      '[plugins."redline@redline"]',
      'enabled = true',
      '',
    ].join('\n');
    fs.writeFileSync(configPath, brokenConfig, { mode: 0o600 });

    const codexEnv = {
      ...process.env,
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: path.join(fakeHome, '.config'),
      CREW_CONFIG_DIR: path.join(fakeHome, '.config', 'crew'),
      CLAUDE_CONFIG_DIR: path.join(fakeHome, '.claude'),
      CODEX_HOME: codexHome,
      CODEX_PROFILE: '',
    };

    // Before repair: Codex fails to load the redline marketplace and reports unrecognized path
    const preMpList = spawnSync(detectedCodexBin, ['plugin', 'marketplace', 'list', '--json'], {
      encoding: 'utf8',
      env: codexEnv,
      shell: false,
      timeout: 15000,
    });
    assert.notEqual(preMpList.status, 0, 'broken config should fail marketplace list before repair');

    const preServer = await readAppServerState(detectedCodexBin, codexHome, tmp);
    assert.match(
      preServer.stderr,
      /marketplaces\.redline\.path/,
      'broken config should emit unrecognized marketplaces.redline.path error before repair'
    );

    // Run RedLine installer sync (repairs config, copies marketplace & cache)
    const sync1 = installer.syncAllHarnesses({
      repoRoot: REPO_ROOT,
      homeDir: fakeHome,
      env: codexEnv,
      dryRun: false,
      noPull: true,
    });
    const after1 = fs.readFileSync(configPath, 'utf8');
    assert.ok(after1.includes('model = "gpt-5.4"'));
    assert.ok(after1.includes('[agents]\nenabled = false'));
    assert.ok(after1.includes('source_type = "local"'));
    assert.ok(after1.includes(`source = "${marketplaceDest.replace(/\\/g, '\\\\')}"`));
    assert.equal(/^\s*path\s*=/m.test(after1), false);
    assert.ok(after1.includes('[plugins."redline@redline"]\nenabled = true'));

    // Reinstall idempotency
    const statBefore2 = fs.statSync(configPath);
    installer.syncAllHarnesses({
      repoRoot: REPO_ROOT,
      homeDir: fakeHome,
      env: codexEnv,
      dryRun: false,
      noPull: true,
    });
    const after2 = fs.readFileSync(configPath, 'utf8');
    assert.equal(after2, after1);
    assert.equal(fs.statSync(configPath).mtimeMs, statBefore2.mtimeMs, 'idempotent reinstall should not rewrite unchanged config.toml');

    // After repair: unmodified Codex resolves redline marketplace cleanly
    const postMpList = spawnSync(detectedCodexBin, ['plugin', 'marketplace', 'list', '--json'], {
      encoding: 'utf8',
      env: codexEnv,
      shell: false,
      timeout: 15000,
    });
    assert.equal(postMpList.status, 0, `marketplace list failed: ${postMpList.stderr}`);
    const mpJson = JSON.parse(postMpList.stdout);
    const redlineMp = mpJson.marketplaces.find((m) => m.name === 'redline');
    assert.ok(redlineMp, 'redline marketplace must be listed');
    assert.equal(redlineMp.root, marketplaceDest);
    assert.deepEqual(redlineMp.marketplaceSource, {
      sourceType: 'local',
      source: marketplaceDest,
    });

    // After repair: Codex resolves redline@redline as installed & enabled
    const postPluginList = spawnSync(
      detectedCodexBin,
      ['plugin', 'list', '--marketplace', 'redline', '--json'],
      {
        encoding: 'utf8',
        env: codexEnv,
        shell: false,
        timeout: 15000,
      }
    );
    assert.equal(postPluginList.status, 0, `plugin list failed: ${postPluginList.stderr}`);
    const pluginJson = JSON.parse(postPluginList.stdout);
    const installed = pluginJson.installed.find((p) => p.pluginId === 'redline@redline');
    assert.ok(installed, 'redline@redline must be installed');
    assert.equal(installed.enabled, true);
    assert.equal(installed.version, sync1.version);

    // After repair: app-server emits ZERO unrecognized-path warnings and discovers RedLine skills
    const postServer = await readAppServerState(detectedCodexBin, codexHome, tmp);
    assert.equal(
      postServer.stderr.includes('marketplaces.redline.path'),
      false,
      `unexpected stderr warning after repair: ${postServer.stderr}`
    );
    assert.equal(
      postServer.warnings.some((w) => JSON.stringify(w).includes('marketplaces.redline.path')),
      false,
      `unexpected configWarning after repair: ${JSON.stringify(postServer.warnings)}`
    );

    const skillNames = new Set();
    const entries = (postServer.skillsResult && postServer.skillsResult.data) || [];
    for (const entry of entries) {
      for (const skill of entry.skills || []) {
        if (skill && skill.name) skillNames.add(skill.name);
      }
    }
    for (const expectedSkill of [
      'redline:redline',
      'redline:redline-policy',
      'redline:redline-license',
      'redline:redline-regulatory',
      'redline:redline-review',
      'redline:redline-memory',
    ]) {
      assert.ok(
        skillNames.has(expectedSkill),
        `expected Codex to load RedLine skill "${expectedSkill}", got: ${[...skillNames].join(', ')}`
      );
    }
  }
);
