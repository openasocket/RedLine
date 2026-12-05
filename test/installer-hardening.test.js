'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const installer = require('../scripts/install-all');
const cursorSync = require('../scripts/cursor-sync');
const codexConfig = require('../scripts/codex-config');

const REPO_ROOT = path.resolve(__dirname, '..');

function makeTempDir(prefix = 'redline-hardening-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function makeIsolatedEnv(tmpRoot, overrides = {}) {
  const fakeHome = path.join(tmpRoot, 'home');
  const fakeXdg = path.join(fakeHome, '.config');
  fs.mkdirSync(fakeHome, { recursive: true });
  return {
    fakeHome,
    env: {
      ...process.env,
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: fakeXdg,
      CREW_CONFIG_DIR: path.join(fakeXdg, 'crew'),
      CLAUDE_CONFIG_DIR: path.join(fakeHome, '.claude'),
      CODEX_HOME: path.join(fakeHome, '.codex'),
      CURSOR_CONFIG_DIR: path.join(fakeHome, '.cursor'),
      CREW_ANTIGRAVITY_MODE: '',
      CREW_SLOPTIMIZE_MODE: '',
      CREW_GRAPH_NAVIGATION_MODE: '',
      PATH: '',
      ...overrides,
    },
  };
}

// ============================================================================
// 1. Nested Destination Symlink Escape, SYNC_ITEMS / SKIP_NAMES, Stale Cleanup
// ============================================================================

test('Bug Class 1: copyTreeFiltered and cursor-sync reject nested destination symlinks, ship lib/fs-safe.js, and exclude flashmob/workflows', (t) => {
  const tmp = makeTempDir('rl-bc1-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  // Verify SYNC_ITEMS & SKIP_NAMES constants
  assert.ok(installer.SYNC_ITEMS.includes('lib'), 'SYNC_ITEMS must include lib');
  assert.ok(installer.SYNC_ITEMS.includes('INSTALL.md'), 'SYNC_ITEMS must include INSTALL.md');
  assert.ok(installer.SKIP_NAMES.has('flashmob'), 'SKIP_NAMES must exclude flashmob');
  assert.ok(installer.SKIP_NAMES.has('workflows'), 'SKIP_NAMES must exclude workflows');

  // Build synthetic source tree with .crew/flashmob, .github/workflows, and lib/fs-safe.js
  const srcTree = path.join(tmp, 'src');
  fs.mkdirSync(path.join(srcTree, '.crew', 'flashmob', 'session-1'), { recursive: true });
  fs.mkdirSync(path.join(srcTree, '.github', 'workflows'), { recursive: true });
  fs.mkdirSync(path.join(srcTree, '.github', 'plugin'), { recursive: true });
  fs.mkdirSync(path.join(srcTree, 'lib'), { recursive: true });
  fs.mkdirSync(path.join(srcTree, 'skills', 'redline'), { recursive: true });
  fs.mkdirSync(path.join(srcTree, 'agents'), { recursive: true });
  fs.mkdirSync(path.join(srcTree, 'rules'), { recursive: true });
  fs.mkdirSync(path.join(srcTree, 'hooks'), { recursive: true });

  fs.writeFileSync(path.join(srcTree, 'AGENTS.md'), '# agents\n');
  fs.writeFileSync(path.join(srcTree, 'lib', 'fs-safe.js'), '// safe\n');
  fs.writeFileSync(path.join(srcTree, '.crew', 'universe-links.json'), '{}\n');
  fs.writeFileSync(path.join(srcTree, '.crew', 'flashmob', 'session-1', 'board.md'), 'secret-board\n');
  fs.writeFileSync(path.join(srcTree, '.github', 'workflows', 'ci.yml'), 'name: ci\n');
  fs.writeFileSync(path.join(srcTree, '.github', 'plugin', 'plugin.json'), '{"name":"redline"}\n');
  fs.writeFileSync(path.join(srcTree, 'skills', 'redline', 'SKILL.md'), '# skill\n');
  fs.writeFileSync(path.join(srcTree, 'agents', 'redline.md'), '# agent\n');
  fs.writeFileSync(path.join(srcTree, 'rules', 'redline.mdc'), '---\nalwaysApply: false\n---\n');
  fs.writeFileSync(path.join(srcTree, 'hooks', 'cursor-adapter.js'), '// adapter\n');

  // 1a. copyTreeFiltered copies lib/fs-safe.js, skips missing INSTALL.md cleanly, excludes flashmob & workflows, replaces stale files
  const dstClean = path.join(tmp, 'dst-clean');
  fs.mkdirSync(dstClean, { recursive: true });
  fs.writeFileSync(path.join(dstClean, 'stale-file.txt'), 'should-be-removed\n');
  const copied = installer.copyTreeFiltered(srcTree, dstClean, { dryRun: false });
  assert.ok(copied.includes('lib/fs-safe.js'));
  assert.equal(fs.existsSync(path.join(dstClean, 'lib', 'fs-safe.js')), true);
  assert.equal(fs.existsSync(path.join(dstClean, '.crew', 'universe-links.json')), true);
  assert.equal(fs.existsSync(path.join(dstClean, '.crew', 'flashmob')), false, '.crew/flashmob must NEVER be copied');
  assert.equal(fs.existsSync(path.join(dstClean, '.github', 'workflows')), false, '.github/workflows must NEVER be copied');
  assert.equal(fs.existsSync(path.join(dstClean, '.github', 'plugin', 'plugin.json')), true);
  assert.equal(fs.existsSync(path.join(dstClean, 'stale-file.txt')), false, 'staged swap must clean stale files');

  // 1b. Nested destination symlink escape rejected in install-all copyTreeFiltered without modifying victim
  const victim = path.join(tmp, 'victim.txt');
  fs.writeFileSync(victim, 'UNTOUCHED-VICTIM\n');
  const trapDst = path.join(tmp, 'trap-dst');
  fs.mkdirSync(path.join(trapDst, 'lib'), { recursive: true });
  fs.symlinkSync(victim, path.join(trapDst, 'lib', 'fs-safe.js'));

  assert.throws(
    () => installer.copyTreeFiltered(srcTree, trapDst, { dryRun: false }),
    (err) => err && err.code === 'SYMLINK_REJECTED'
  );
  assert.equal(fs.readFileSync(victim, 'utf8'), 'UNTOUCHED-VICTIM\n');

  // 1c. Nested destination symlink escape rejected in cursor-sync (plugin dir, skill dir, agent file, rule file)
  const cursorHome = path.join(tmp, 'cursor-trap-home');
  const cursorRoot = path.join(cursorHome, '.cursor');
  const cursorPluginDest = path.join(cursorRoot, 'plugins', 'redline');
  fs.mkdirSync(path.join(cursorPluginDest, 'lib'), { recursive: true });
  fs.symlinkSync(victim, path.join(cursorPluginDest, 'lib', 'fs-safe.js'));

  assert.throws(
    () =>
      cursorSync.syncCursorHarness({
        rootDir: srcTree,
        pluginId: 'redline',
        version: '1.0.0',
        env: { ...process.env, HOME: cursorHome, PATH: '', CURSOR_CONFIG_DIR: cursorRoot },
        home: cursorHome,
        dryRun: false,
        syncItems: installer.SYNC_ITEMS,
      }),
    (err) => err && err.code === 'SYMLINK_REJECTED'
  );
  assert.equal(fs.readFileSync(victim, 'utf8'), 'UNTOUCHED-VICTIM\n');

  // Nested symlink inside ~/.cursor/skills/redline/SKILL.md rejected too
  fs.rmSync(cursorPluginDest, { recursive: true, force: true });
  fs.mkdirSync(path.join(cursorRoot, 'skills', 'redline'), { recursive: true });
  fs.symlinkSync(victim, path.join(cursorRoot, 'skills', 'redline', 'SKILL.md'));
  assert.throws(
    () =>
      cursorSync.syncCursorHarness({
        rootDir: srcTree,
        pluginId: 'redline',
        version: '1.0.0',
        env: { ...process.env, HOME: cursorHome, PATH: '', CURSOR_CONFIG_DIR: cursorRoot },
        home: cursorHome,
        dryRun: false,
        syncItems: installer.SYNC_ITEMS,
      }),
    (err) => err && err.code === 'SYMLINK_REJECTED'
  );
  assert.equal(fs.readFileSync(victim, 'utf8'), 'UNTOUCHED-VICTIM\n');

  // Symlink at ~/.cursor/agents/redline.md rejected too
  fs.rmSync(path.join(cursorRoot, 'skills'), { recursive: true, force: true });
  fs.mkdirSync(path.join(cursorRoot, 'agents'), { recursive: true });
  fs.symlinkSync(victim, path.join(cursorRoot, 'agents', 'redline.md'));
  assert.throws(
    () =>
      cursorSync.syncCursorHarness({
        rootDir: srcTree,
        pluginId: 'redline',
        version: '1.0.0',
        env: { ...process.env, HOME: cursorHome, PATH: '', CURSOR_CONFIG_DIR: cursorRoot },
        home: cursorHome,
        dryRun: false,
        syncItems: installer.SYNC_ITEMS,
      }),
    (err) => err && err.code === 'SYMLINK_REJECTED'
  );
  assert.equal(fs.readFileSync(victim, 'utf8'), 'UNTOUCHED-VICTIM\n');

  // Clean cursor sync excludes flashmob and workflows while including lib/fs-safe.js
  fs.rmSync(path.join(cursorRoot, 'agents'), { recursive: true, force: true });
  const okCursor = cursorSync.syncCursorHarness({
    rootDir: srcTree,
    pluginId: 'redline',
    version: '1.0.0',
    env: { ...process.env, HOME: cursorHome, PATH: '', CURSOR_CONFIG_DIR: cursorRoot },
    home: cursorHome,
    dryRun: false,
    syncItems: installer.SYNC_ITEMS,
  });
  assert.equal(okCursor.status, 'synced');
  assert.equal(fs.existsSync(path.join(cursorPluginDest, 'lib', 'fs-safe.js')), true);
  assert.equal(fs.existsSync(path.join(cursorPluginDest, '.crew', 'flashmob')), false);
  assert.equal(fs.existsSync(path.join(cursorPluginDest, '.github', 'workflows')), false);
});

// ============================================================================
// 2. Multiline [plugins].enabled TOML Parsing & Fail-Closed Validation
// ============================================================================

test('Bug Class 2: mergeGrokEnabledPluginsToml parses multiline arrays, preserves diverse IDs, and fails closed without overwriting file', (t) => {
  const tmp = makeTempDir('rl-bc2-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  // Fresh/empty creates canonical section
  assert.equal(
    installer.mergeGrokEnabledPluginsToml('', 'redline'),
    '[plugins]\nenabled = ["redline"]\n'
  );

  // Multiline string containing fake [plugins] header must be ignored
  const withMultilineString = [
    'prompt = """',
    '[plugins]',
    'enabled = "not-an-array"',
    '"""',
    '',
    '[plugins]',
    '# comment before enabled',
    'enabled = [',
    '  "Vendor_Tool.V2", # uppercase, underscore, dot must be preserved',
    '  "escaped\\"quote",',
    "  'literal_plugin', # trailing comma + comment",
    ']',
    'auto_update = true',
    '',
    '[other]',
    'enabled = ["keep-separate"]',
    '',
  ].join('\n');

  const merged = installer.mergeGrokEnabledPluginsToml(withMultilineString, 'redline');
  assert.ok(merged.includes('enabled = "not-an-array"'), 'multiline string body must remain untouched');
  assert.ok(
    merged.includes('enabled = ["Vendor_Tool.V2", "escaped\\"quote", "literal_plugin", "redline"]'),
    `unexpected merged enabled line:\n${merged}`
  );
  assert.ok(merged.includes('auto_update = true'));
  assert.ok(merged.includes('[other]\nenabled = ["keep-separate"]'));

  // Quoted "enabled" / 'enabled' key inside [plugins]
  const quotedKey = '[plugins]\n"enabled" = [\n  "neckbeard",\n]\n';
  assert.equal(
    installer.mergeGrokEnabledPluginsToml(quotedKey, 'redline'),
    '[plugins]\nenabled = ["neckbeard", "redline"]\n'
  );

  // Multiple valid enabled = [...] string arrays inside a single [plugins] section collapse cleanly at first position
  const duplicateValidArrays = [
    '[plugins]',
    '# header comment',
    'enabled = [',
    '  "neckbeard",',
    '  "hipster",',
    ']',
    'auto_update = true',
    'enabled = ["edgelord", "neckbeard"] # second valid array',
    '',
  ].join('\n');
  assert.equal(
    installer.mergeGrokEnabledPluginsToml(duplicateValidArrays, 'redline'),
    [
      '[plugins]',
      '# header comment',
      'enabled = ["neckbeard", "hipster", "edgelord", "redline"]',
      'auto_update = true',
      '',
    ].join('\n')
  );

  // Fail-closed cases (all must throw INVALID_GROK_TOML)
  const invalidCases = [
    ['duplicate [plugins] header', '[plugins]\nenabled = ["a"]\n\n[plugins]\nfoo = 1\n'],
    ['non-array string enabled', '[plugins]\nenabled = "foo"\n'],
    ['non-array boolean enabled', '[plugins]\n"enabled" = true\n'],
    ['non-array single-quoted key', "[plugins]\n'enabled' = 42\n"],
    ['empty enabled assignment', '[plugins]\nenabled =\n'],
    ['dotted enabled subkey', '[plugins]\nenabled.sub = ["a"]\n'],
    ['second enabled key non-array', '[plugins]\nenabled = ["a"]\nenabled = "bad"\n'],
    ['unclosed array at EOF', '[plugins]\nenabled = [\n  "a",\n  "b"\n'],
    ['unclosed array before next section', '[plugins]\nenabled = [\n  "a",\n[other]\nx = 1\n'],
    ['missing comma between elements', '[plugins]\nenabled = [\n  "a" "b"\n]\n'],
    ['unclosed double quote', '[plugins]\nenabled = ["unclosed]\n'],
    ['unclosed single quote', "[plugins]\nenabled = ['unclosed]\n"],
    ['non-string element (number)', '[plugins]\nenabled = ["a", 123]\n'],
    ['non-string element (boolean)', '[plugins]\nenabled = ["a", true]\n'],
    ['nested array', '[plugins]\nenabled = [["a"]]\n'],
    ['trailing non-comment junk after ]', '[plugins]\nenabled = ["a"] junk\n'],
  ];

  for (const [label, badToml] of invalidCases) {
    assert.throws(
      () => installer.mergeGrokEnabledPluginsToml(badToml, 'redline'),
      (err) => err && err.code === 'INVALID_GROK_TOML',
      `Expected INVALID_GROK_TOML for: ${label}`
    );
  }

  // End-to-end: corrupt Grok config.toml is NOT overwritten on sync and error is isolated to Grok
  const { fakeHome, env } = makeIsolatedEnv(tmp);
  const grokDir = path.join(fakeHome, '.grok');
  fs.mkdirSync(grokDir, { recursive: true });
  const badGrokToml = '[plugins]\nenabled = [\n  "unclosed-plugin"\n';
  const grokCfgPath = path.join(grokDir, 'config.toml');
  fs.writeFileSync(grokCfgPath, badGrokToml, 'utf8');

  const report = installer.syncAllHarnesses({
    repoRoot: REPO_ROOT,
    homeDir: fakeHome,
    env,
    dryRun: false,
    harnesses: ['grok'],
  });
  assert.equal(report.ok, false);
  assert.equal(report.summary.errorCount, 1);
  const grokRes = report.harnesses.find((h) => h.id === 'grok');
  assert.equal(grokRes.status, 'error');
  assert.equal(grokRes.action, 'error');
  assert.equal(grokRes.errorCode, 'INVALID_GROK_TOML');
  assert.equal(fs.readFileSync(grokCfgPath, 'utf8'), badGrokToml, 'corrupt config.toml must NOT be overwritten');
});

// ============================================================================
// 3. Windows .cmd Shim Quoting, PATHEXT Allowlist, & Cursor adapterPath Safety
// ============================================================================

test('Bug Class 4: assertSafePathToken, Windows .cmd helpers, PATHEXT allowlist, and Cursor adapterPath validation', (t) => {
  const tmp = makeTempDir('rl-bc4-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  // Valid Windows drive path allowed when targeting win32
  assert.doesNotThrow(() => installer.assertSafePathToken('C:\\Tools\\bin\\tool.cmd', 'binary', 'win32'));
  assert.equal(
    installer.validateWindowsCmdShimTarget('C:\\Tools\\bin\\cli.js', { platform: 'win32' }),
    'C:\\Tools\\bin\\cli.js'
  );
  assert.equal(
    installer.formatWindowsCmdShim('C:\\Tools\\bin\\cli.js', { platform: 'win32' }),
    '@echo off\r\nnode "C:\\Tools\\bin\\cli.js" %*\r\n'
  );

  // Reject ", %, \r, \n, \0, trailing \, and shell metacharacters on BOTH win32 and posix
  const universallyUnsafe = [
    'C:\\Tools\\bad"quote\\tool.cmd',
    'C:\\Tools\\%COMSPEC%\\tool.cmd',
    'C:\\Tools\\bad\r\\tool.cmd',
    'C:\\Tools\\bad\n\\tool.cmd',
    'C:\\Tools\\bad\0\\tool.cmd',
    'C:\\Tools\\trailing\\',
    'C:\\Tools\\bad&calc\\tool.cmd',
    'C:\\Tools\\bad|pipe\\tool.cmd',
  ];
  for (const bad of universallyUnsafe) {
    assert.throws(
      () => installer.assertSafePathToken(bad, 'path', 'win32'),
      `Expected win32 assertSafePathToken rejection for ${JSON.stringify(bad)}`
    );
    assert.throws(
      () => installer.validateWindowsCmdShimTarget(bad, { platform: 'win32' }),
      `Expected validateWindowsCmdShimTarget rejection for ${JSON.stringify(bad)}`
    );
    assert.throws(
      () => installer.formatWindowsCmdShim(bad, { platform: 'win32' }),
      `Expected formatWindowsCmdShim rejection for ${JSON.stringify(bad)}`
    );
  }

  // On POSIX, backslashes anywhere in path token are rejected
  assert.throws(
    () => installer.assertSafePathToken('/opt/bin/foo\\bar', 'path', 'linux'),
    (err) => err && err.code === 'UNSAFE_BACKSLASH'
  );
  assert.throws(
    () => installer.validateWindowsCmdShimTarget('/opt/bin/foo\\bar', { platform: 'darwin' }),
    (err) => err && err.code === 'UNSAFE_BACKSLASH'
  );

  // findBinaryOnPath filters Windows PATHEXT through safe allowlist (drops .PS1, .VBS, .WSH, .JS)
  const winBinDir = path.join(tmp, 'win-bin');
  fs.mkdirSync(winBinDir, { recursive: true });
  fs.writeFileSync(path.join(winBinDir, 'mytool.ps1'), 'Write-Host evil\n');
  fs.writeFileSync(path.join(winBinDir, 'mytool.vbs'), 'MsgBox "evil"\n');
  fs.writeFileSync(path.join(winBinDir, 'mytool.js'), 'console.log("evil")\n');

  const psOnlyEnv = { PATH: winBinDir, PATHEXT: '.PS1;.VBS;.WSH;.JS' };
  assert.equal(
    installer.findBinaryOnPath('mytool', psOnlyEnv, 'win32'),
    null,
    'findBinaryOnPath must drop .PS1/.VBS/.WSH/.JS even when present in PATHEXT'
  );

  // When .CMD is also present, .PS1 is skipped and .CMD is selected
  fs.writeFileSync(path.join(winBinDir, 'mytool.cmd'), '@echo ok\r\n');
  const mixedEnv = { PATH: winBinDir, PATHEXT: '.PS1;.VBS;.CMD;.EXE' };
  const resolved = installer.findBinaryOnPath('mytool', mixedEnv, 'win32');
  assert.ok(resolved && resolved.toLowerCase().endsWith('mytool.cmd'), `expected mytool.cmd, got ${resolved}`);

  // cursor-sync rejects unsafe adapterPath / pluginDir before shell command interpolation
  for (const badDir of [
    '/tmp/bad"quote/redline',
    '/tmp/bad$var/redline',
    '/tmp/bad`cmd`/redline',
    '/tmp/bad%PATH%/redline',
    '/tmp/bad\nline/redline',
    '/tmp/bad\rline/redline',
    '/tmp/bad\0nul/redline',
    '/tmp/bad&semi;/redline',
    '/tmp/trailing\\',
  ]) {
    assert.throws(
      () => cursorSync.mergeCursorHooksJson({}, 'redline', badDir),
      (err) => err && (err.code === 'UNSAFE_ADAPTER_PATH' || err.code === 'UNSAFE_PATH'),
      `Expected mergeCursorHooksJson rejection for ${JSON.stringify(badDir)}`
    );
  }
  assert.throws(
    () => cursorSync.validateCursorAdapterPath('C:\\Tools\\adapter.js\\'),
    (err) => err && err.code === 'UNSAFE_ADAPTER_PATH'
  );
});

// ============================================================================
// 4. Fresh-Install Activation, Corrupt JSON Fail-Closed, & Error Isolation
// ============================================================================

test('Bug Class 5 & 6: Fresh-install creates Claude/Codex/Grok/Gemini/Cursor configs cleanly and dry-run writes nothing', (t) => {
  const tmp = makeTempDir('rl-bc5-fresh-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const { fakeHome, env } = makeIsolatedEnv(tmp);

  // Create bare empty harness directories (simulating fresh installs before any plugins/configs exist)
  fs.mkdirSync(path.join(fakeHome, '.claude'), { recursive: true });
  fs.mkdirSync(path.join(fakeHome, '.codex'), { recursive: true });
  fs.mkdirSync(path.join(fakeHome, '.grok'), { recursive: true });
  fs.mkdirSync(path.join(fakeHome, '.gemini'), { recursive: true }); // NO extensions/ subdir yet!
  fs.mkdirSync(path.join(fakeHome, '.cursor'), { recursive: true });

  // Dry-run detects all 5 including bare ~/.gemini and writes ZERO files
  const dryReport = installer.syncAllHarnesses({
    repoRoot: REPO_ROOT,
    homeDir: fakeHome,
    env,
    dryRun: true,
  });
  assert.equal(dryReport.ok, true);
  assert.equal(dryReport.harnesses.find((h) => h.id === 'gemini').detected, true);
  assert.equal(fs.existsSync(path.join(fakeHome, '.claude', 'settings.json')), false);
  assert.equal(fs.existsSync(path.join(fakeHome, '.claude', 'plugins', 'known_marketplaces.json')), false);
  assert.equal(fs.existsSync(path.join(fakeHome, '.claude', 'plugins', 'installed_plugins.json')), false);
  assert.equal(fs.existsSync(path.join(fakeHome, '.codex', 'config.toml')), false);
  assert.equal(fs.existsSync(path.join(fakeHome, '.grok', 'config.toml')), false);
  assert.equal(fs.existsSync(path.join(fakeHome, '.grok', 'installed-plugins', 'registry.json')), false);
  assert.equal(fs.existsSync(path.join(fakeHome, '.gemini', 'extensions')), false);
  assert.equal(fs.existsSync(path.join(fakeHome, '.cursor', 'hooks.json')), false);

  // Live sync creates all missing activation configs
  const liveReport = installer.syncAllHarnesses({
    repoRoot: REPO_ROOT,
    homeDir: fakeHome,
    env,
    dryRun: false,
  });
  assert.equal(liveReport.ok, true);
  assert.equal(liveReport.summary.errorCount, 0);
  assert.ok(
    installer.formatSyncReport(liveReport).includes('RedLine 9-Harness Installer'),
    'Banner must say RedLine 9-Harness Installer'
  );

  // Claude: settings.json + known_marketplaces.json + installed_plugins.json
  const claudeSettings = JSON.parse(fs.readFileSync(path.join(fakeHome, '.claude', 'settings.json'), 'utf8'));
  assert.equal(claudeSettings.enabledPlugins['redline@redline'], true);

  const knownMp = JSON.parse(
    fs.readFileSync(path.join(fakeHome, '.claude', 'plugins', 'known_marketplaces.json'), 'utf8')
  );
  assert.equal(
    knownMp.redline.installLocation,
    path.join(fakeHome, '.claude', 'plugins', 'marketplaces', 'redline')
  );
  assert.equal(knownMp.redline.source.source, 'directory');

  const installedPlugins = JSON.parse(
    fs.readFileSync(path.join(fakeHome, '.claude', 'plugins', 'installed_plugins.json'), 'utf8')
  );
  assert.equal(installedPlugins.version, 2);
  assert.ok(Array.isArray(installedPlugins.plugins['redline@redline']));
  assert.equal(
    installedPlugins.plugins['redline@redline'][0].installPath,
    path.join(fakeHome, '.claude', 'plugins', 'cache', 'redline', 'redline', liveReport.version)
  );
  assert.equal(installedPlugins.plugins['redline@redline'][0].version, liveReport.version);

  // Codex: config.toml
  const codexToml = fs.readFileSync(path.join(fakeHome, '.codex', 'config.toml'), 'utf8');
  assert.ok(codexToml.includes('[marketplaces.redline]'));
  assert.ok(codexToml.includes('[plugins."redline@redline"]'));

  // Grok: config.toml + registry.json
  const grokToml = fs.readFileSync(path.join(fakeHome, '.grok', 'config.toml'), 'utf8');
  assert.equal(grokToml, '[plugins]\nenabled = ["redline"]\n');
  const grokReg = JSON.parse(
    fs.readFileSync(path.join(fakeHome, '.grok', 'installed-plugins', 'registry.json'), 'utf8')
  );
  assert.ok(grokReg.repos['redline-local']);

  // Gemini: extensions/redline created from bare ~/.gemini
  assert.equal(
    fs.existsSync(path.join(fakeHome, '.gemini', 'extensions', 'redline', 'gemini-extension.json')),
    true
  );

  // Cursor: hooks.json created cleanly without leftover .tmp files
  const cursorHooks = JSON.parse(fs.readFileSync(path.join(fakeHome, '.cursor', 'hooks.json'), 'utf8'));
  assert.equal(cursorHooks.version, 1);
  assert.ok(cursorHooks.hooks.sessionStart.some((h) => h.command.includes('cursor-adapter.js')));
  const cursorEntries = fs.readdirSync(path.join(fakeHome, '.cursor'));
  assert.equal(cursorEntries.some((n) => n.endsWith('.tmp')), false, 'must not leak .tmp files');
});

test('Bug Class 5 & 6: Corrupt/non-object JSON fails closed without wiping files AND isolates errors across harnesses', (t) => {
  const tmp = makeTempDir('rl-bc5-corrupt-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  // Direct unit tests on JSON mergers rejecting corrupt / non-object / bad nested maps
  for (const bad of ['{corrupt', 'null', '[]', '"str"', '42', '']) {
    assert.throws(() => installer.mergeClaudeSettingsJson(bad));
    assert.throws(() => installer.mergeClaudeKnownMarketplacesJson(bad, '/tmp/mp'));
    assert.throws(() => installer.mergeClaudeInstalledPluginsJson(bad, '/tmp/cache', '1.0.0'));
    assert.throws(() => installer.mergeGrokInstalledRegistryJson(bad, '/tmp/dest'));
  }
  assert.throws(() => installer.mergeClaudeSettingsJson('{"enabledPlugins": []}'), /enabledPlugins/);
  assert.throws(() => installer.mergeClaudeInstalledPluginsJson('{"plugins": "bad"}', '/tmp/c', '1.0.0'), /plugins/);
  assert.throws(() => installer.mergeGrokInstalledRegistryJson('{"repos": []}', '/tmp/d'), /repos/);
  assert.throws(() => cursorSync.mergeCursorHooksJson([], 'redline', '/tmp/p'), /plain JSON object/);
  assert.throws(() => cursorSync.mergeCursorHooksJson({ hooks: 'bad' }, 'redline', '/tmp/p'), /hooks/);

  // codex-config JSON guards handle non-object/malformed JSON safely
  assert.throws(() => codexConfig.parseJsonObjectResponse('{bad', 'ctx'), /malformed JSON/);
  assert.throws(() => codexConfig.parseJsonObjectResponse('null', 'ctx'), /expected JSON object/);
  assert.throws(() => codexConfig.parseJsonObjectResponse('[]', 'ctx'), /expected JSON object/);
  assert.deepEqual(codexConfig.migrationEdits(null), []);
  assert.deepEqual(codexConfig.migrationEdits({ features: 'not-object' }), []);

  // End-to-end error isolation:
  //   - Claude has corrupt settings.json (must fail closed without wiping)
  //   - Codex has legacy multi_agent = false with no codex binary (migrateCodexConfig fails)
  //   - Grok has non-object registry.json `[]` (must fail closed without wiping)
  //   - Cursor has corrupt hooks.json (must fail closed without wiping)
  //   - Copilot & Gemini are healthy and MUST STILL SUCCEED, plus Crew registry & tooling config MUST STILL RUN!
  const { fakeHome, env } = makeIsolatedEnv(tmp);

  fs.mkdirSync(path.join(fakeHome, '.claude'), { recursive: true });
  const claudeSettingsPath = path.join(fakeHome, '.claude', 'settings.json');
  fs.writeFileSync(claudeSettingsPath, '{ broken claude json', 'utf8');

  fs.mkdirSync(path.join(fakeHome, '.codex'), { recursive: true });
  fs.writeFileSync(path.join(fakeHome, '.codex', 'config.toml'), '[features]\nmulti_agent = false\n', 'utf8');

  fs.mkdirSync(path.join(fakeHome, '.grok', 'installed-plugins'), { recursive: true });
  const grokRegPath = path.join(fakeHome, '.grok', 'installed-plugins', 'registry.json');
  fs.writeFileSync(grokRegPath, '[]', 'utf8');

  fs.mkdirSync(path.join(fakeHome, '.cursor'), { recursive: true });
  const cursorHooksPath = path.join(fakeHome, '.cursor', 'hooks.json');
  fs.writeFileSync(cursorHooksPath, 'not-json', 'utf8');

  fs.mkdirSync(path.join(fakeHome, '.copilot'), { recursive: true });
  fs.mkdirSync(path.join(fakeHome, '.gemini'), { recursive: true });

  const report = installer.syncAllHarnesses({
    repoRoot: REPO_ROOT,
    homeDir: fakeHome,
    env,
    dryRun: false,
  });

  assert.equal(report.ok, false);
  assert.equal(report.summary.errorCount, 4);

  for (const failedId of ['claude', 'codex', 'grok', 'cursor']) {
    const entry = report.harnesses.find((h) => h.id === failedId);
    assert.ok(entry, `missing entry for ${failedId}`);
    assert.equal(entry.status, 'error', `${failedId} should have status error`);
    assert.equal(entry.action, 'error', `${failedId} should have action error`);
    assert.ok(typeof entry.error === 'string' && entry.error.length > 0);
  }

  // Corrupt files MUST remain intact (never wiped)
  assert.equal(fs.readFileSync(claudeSettingsPath, 'utf8'), '{ broken claude json');
  assert.equal(fs.readFileSync(grokRegPath, 'utf8'), '[]');
  assert.equal(fs.readFileSync(cursorHooksPath, 'utf8'), 'not-json');

  // Healthy harnesses still synced!
  assert.equal(report.harnesses.find((h) => h.id === 'copilot').action, 'synced');
  assert.equal(report.harnesses.find((h) => h.id === 'gemini').action, 'synced');
  assert.equal(
    fs.existsSync(path.join(fakeHome, '.copilot', 'installed-plugins', 'redline', 'AGENTS.md')),
    true
  );
  assert.equal(
    fs.existsSync(path.join(fakeHome, '.gemini', 'extensions', 'redline', 'AGENTS.md')),
    true
  );

  // Crew registry & local tooling config STILL RAN!
  assert.equal(report.registry.action, 'registered');
  assert.equal(fs.existsSync(report.registry.descriptorPath), true);
  assert.equal(fs.existsSync(report.registry.presencePath), true);
  assert.equal(fs.existsSync(report.toolingIntegration.configPath), true);

  // Symlinked CREW_CONFIG_DIR is rejected by registerPersonaPresence
  const decoyCrew = path.join(tmp, 'decoy-crew');
  const symCrew = path.join(tmp, 'sym-crew-dir');
  fs.mkdirSync(decoyCrew, { recursive: true });
  fs.symlinkSync(decoyCrew, symCrew);
  assert.throws(
    () =>
      installer.registerPersonaPresence({
        repoRoot: REPO_ROOT,
        homeDir: fakeHome,
        env: { ...env, CREW_CONFIG_DIR: symCrew },
        dryRun: false,
      }),
    (err) => err && err.code === 'SYMLINK_REJECTED'
  );
});

// ============================================================================
// 5. autoPull Default OFF, Guarded --pull, & Cursor findCursorBinary X_OK
// ============================================================================

test('Bug Class 7: autoPull defaults OFF, --pull enforces branch/origin/clean guards and checks exit code, and findCursorBinary enforces POSIX X_OK', (t) => {
  const tmp = makeTempDir('rl-bc7-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  // 5a. CLI defaults to autoPull OFF (noPull: true), supports --pull and --no-pull
  const defaultCli = installer.parseCliArgs([]);
  assert.equal(defaultCli.autoPull, false);
  assert.equal(defaultCli.noPull, true);

  const pullCli = installer.parseCliArgs(['--pull']);
  assert.equal(pullCli.autoPull, true);
  assert.equal(pullCli.noPull, false);

  const optOutCli = installer.parseCliArgs(['--pull', '--no-pull']);
  assert.equal(optOutCli.autoPull, false);
  assert.equal(optOutCli.noPull, true);

  const helpProc = spawnSync(
    process.execPath,
    [path.join(REPO_ROOT, 'scripts', 'install-all.js'), '--help'],
    { encoding: 'utf8', shell: false, timeout: 10000 }
  );
  assert.equal(helpProc.status, 0);
  assert.match(helpProc.stdout, /--pull/);
  assert.match(helpProc.stdout, /--no-pull/);

  // 5b. Guarded attemptSafeAutoPull against real local git repos
  const gitBin = installer.findBinaryOnPath('git', process.env);
  if (gitBin) {
    const git = (cwd, args) =>
      spawnSync(gitBin, ['-c', 'commit.gpgsign=false', '-c', 'tag.gpgsign=false', ...args], {
        cwd,
        encoding: 'utf8',
        shell: false,
        env: {
          ...process.env,
          GIT_CONFIG_NOSYSTEM: '1',
          GIT_CONFIG_GLOBAL: os.devNull,
          GIT_AUTHOR_NAME: 'Test',
          GIT_AUTHOR_EMAIL: 'test@example.com',
          GIT_COMMITTER_NAME: 'Test',
          GIT_COMMITTER_EMAIL: 'test@example.com',
        },
      });

    // Create bare origin repo + local clone on main
    const bareRepo = path.join(tmp, 'origin.git');
    const workRepo = path.join(tmp, 'work');
    fs.mkdirSync(bareRepo, { recursive: true });
    fs.mkdirSync(workRepo, { recursive: true });
    assert.equal(git(bareRepo, ['init', '--bare', '-b', 'main']).status, 0);
    assert.equal(git(workRepo, ['init', '-b', 'main']).status, 0);
    fs.writeFileSync(path.join(workRepo, 'README.md'), 'v1\n');
    assert.equal(git(workRepo, ['add', 'README.md']).status, 0);
    assert.equal(git(workRepo, ['commit', '-m', 'init']).status, 0);

    // Guard 2: Missing origin remote -> skipped ('no-origin-remote')
    const noOrigin = installer.attemptSafeAutoPull(workRepo, process.env);
    assert.equal(noOrigin.status, 'skipped');
    assert.equal(noOrigin.reason, 'no-origin-remote');

    // Add origin remote and push main
    assert.equal(git(workRepo, ['remote', 'add', 'origin', bareRepo]).status, 0);
    assert.equal(git(workRepo, ['push', '-u', 'origin', 'main']).status, 0);

    // Guard 1: Non-main branch -> skipped ('non-main-branch')
    assert.equal(git(workRepo, ['checkout', '-b', 'feature/test']).status, 0);
    const nonMain = installer.attemptSafeAutoPull(workRepo, process.env);
    assert.equal(nonMain.status, 'skipped');
    assert.equal(nonMain.reason, 'non-main-branch');
    assert.equal(git(workRepo, ['checkout', 'main']).status, 0);

    // Guard 3: Dirty worktree -> skipped ('dirty-worktree')
    fs.writeFileSync(path.join(workRepo, 'dirty.txt'), 'uncommitted\n');
    const dirty = installer.attemptSafeAutoPull(workRepo, process.env);
    assert.equal(dirty.status, 'skipped');
    assert.equal(dirty.reason, 'dirty-worktree');
    fs.unlinkSync(path.join(workRepo, 'dirty.txt'));

    // Clean up-to-date pull -> 'up-to-date'
    const upToDate = installer.attemptSafeAutoPull(workRepo, process.env);
    assert.equal(upToDate.status, 'up-to-date');

    // Advance origin via second clone, then pull -> 'updated'
    const pusher = path.join(tmp, 'pusher');
    assert.equal(git(tmp, ['clone', bareRepo, pusher]).status, 0);
    fs.writeFileSync(path.join(pusher, 'README.md'), 'v2\n');
    assert.equal(git(pusher, ['add', 'README.md']).status, 0);
    assert.equal(git(pusher, ['commit', '-m', 'v2']).status, 0);
    assert.equal(git(pusher, ['push', 'origin', 'main']).status, 0);

    const updated = installer.attemptSafeAutoPull(workRepo, process.env);
    assert.equal(updated.status, 'updated');
    assert.equal(fs.readFileSync(path.join(workRepo, 'README.md'), 'utf8'), 'v2\n');

    // Broken origin URL -> pull fails with status 'failed'
    assert.equal(
      git(workRepo, ['remote', 'set-url', 'origin', path.join(tmp, 'does-not-exist.git')]).status,
      0
    );
    const failed = installer.attemptSafeAutoPull(workRepo, process.env);
    assert.equal(failed.status, 'failed');
    assert.equal(failed.reason, 'pull-failed');

    // syncAllHarnesses without autoPull: true does NOT run git pull even on a valid repo
    const { fakeHome, env: baseEnv } = makeIsolatedEnv(tmp);
    const defaultSync = installer.syncAllHarnesses({
      repoRoot: REPO_ROOT,
      homeDir: fakeHome,
      env: { ...baseEnv, PATH: process.env.PATH },
      dryRun: false,
      harnesses: ['copilot'],
    });
    assert.equal(defaultSync.pullStatus, 'skipped');
    assert.equal(defaultSync.pullReason, 'disabled');
  }

  // 5c. cursor-sync findCursorBinary enforces POSIX X_OK and supports env.Path / env.path
  if (process.platform !== 'win32') {
    const binDir = path.join(tmp, 'cursor-bin');
    fs.mkdirSync(binDir, { recursive: true });
    const nonExec = path.join(binDir, 'cursor');
    fs.writeFileSync(nonExec, '#!/bin/sh\necho hi\n', { mode: 0o644 });
    fs.chmodSync(nonExec, 0o644);

    // Non-executable file in PATH must NOT be returned
    const foundNonExec = cursorSync.findCursorBinary(
      { HOME: path.join(tmp, 'no-home'), PATH: binDir },
      'linux'
    );
    assert.notEqual(foundNonExec, nonExec, 'findCursorBinary must ignore non-executable POSIX file');

    // Executable file found via PATH and lowercase/mixed Path/path
    fs.chmodSync(nonExec, 0o755);
    assert.equal(
      cursorSync.findCursorBinary({ HOME: path.join(tmp, 'no-home'), PATH: binDir }, 'linux'),
      nonExec
    );
    assert.equal(
      cursorSync.findCursorBinary({ HOME: path.join(tmp, 'no-home'), Path: binDir }, 'linux'),
      nonExec
    );
    assert.equal(
      cursorSync.findCursorBinary({ HOME: path.join(tmp, 'no-home'), path: binDir }, 'linux'),
      nonExec
    );
  }
});
