'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const fsSafe = require('../lib/fs-safe');
const {
  DEFAULT_MAX_BYTES,
  isPlainObject,
  makeSafeError,
  assertNoSymlinkAncestors,
  assertRealOrMissingNoSymlink,
  assertNoSymlinksInTree,
  readRegularFileSafe,
  readJsonObjectSafe,
  atomicWriteFileSafe,
  appendFileSafe,
  stageAndSwapDirSafe,
} = fsSafe;

function makeTempDir(prefix = 'redline-fs-safe-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function makeRawOsTmpDir(prefix = 'redline-fs-safe-raw-') {
  // Deliberately does NOT call realpathSync so on macOS this starts with /var/folders/...
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('exports expected constants, helpers, and works via ESM named import', async () => {
  assert.equal(DEFAULT_MAX_BYTES, 1024 * 1024);

  // isPlainObject
  assert.equal(isPlainObject({}), true);
  assert.equal(isPlainObject({ a: 1 }), true);
  assert.equal(isPlainObject(Object.create(null)), true);
  assert.equal(isPlainObject(null), false);
  assert.equal(isPlainObject(undefined), false);
  assert.equal(isPlainObject([]), false);
  assert.equal(isPlainObject([1, 2]), false);
  assert.equal(isPlainObject('str'), false);
  assert.equal(isPlainObject(42), false);
  assert.equal(isPlainObject(true), false);

  // makeSafeError
  const err = makeSafeError('CUSTOM_CODE', 'custom failure');
  assert.ok(err instanceof Error);
  assert.equal(err.code, 'CUSTOM_CODE');
  assert.equal(err.message, 'custom failure');

  // Verify ESM compatibility (e.g. for scripts/build-assets.mjs)
  const mod = await import(pathToFileURL(path.resolve(__dirname, '../lib/fs-safe.js')).href);
  assert.equal(mod.DEFAULT_MAX_BYTES, DEFAULT_MAX_BYTES);
  assert.equal(typeof mod.atomicWriteFileSafe, 'function');
  assert.equal(typeof mod.readRegularFileSafe, 'function');
  assert.equal(typeof mod.stageAndSwapDirSafe, 'function');
});

test('macOS raw os.tmpdir() (/var -> /private/var) and /tmp work without false positives while rejecting non-system symlinks', () => {
  const rawDir = makeRawOsTmpDir();
  try {
    const nestedFile = path.join(rawDir, 'sub', 'data.json');
    assert.doesNotThrow(() => assertNoSymlinkAncestors(rawDir, 'raw tmpdir'));
    assert.doesNotThrow(() => assertNoSymlinkAncestors(path.dirname(nestedFile), 'missing sub under raw tmpdir'));

    atomicWriteFileSafe(nestedFile, '{"ok":true}\n');
    assert.deepEqual(readJsonObjectSafe(nestedFile), { ok: true });

    if (process.platform === 'darwin') {
      assert.doesNotThrow(() => assertNoSymlinkAncestors('/tmp', 'darwin /tmp'));
      assert.doesNotThrow(() => assertNoSymlinkAncestors('/var', 'darwin /var'));
      assert.doesNotThrow(() => assertNoSymlinkAncestors('/etc', 'darwin /etc'));
    }

    // A non-system symlink inside rawDir MUST still be rejected.
    const realTarget = path.join(rawDir, 'real-target');
    const evilLink = path.join(rawDir, 'evil-link');
    fs.mkdirSync(realTarget);
    fs.symlinkSync(realTarget, evilLink);

    assert.throws(
      () => assertNoSymlinkAncestors(path.join(evilLink, 'child', 'file.txt'), 'evil child'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );
  } finally {
    fs.rmSync(rawDir, { recursive: true, force: true });
  }
});

test('assertNoSymlinkAncestors respects stopAt boundary and rejects symlinked ancestors below stopAt', () => {
  const tmp = makeTempDir();
  try {
    const realBase = path.join(tmp, 'real-base');
    const symBase = path.join(tmp, 'sym-base');
    fs.mkdirSync(path.join(realBase, 'ok-sub'), { recursive: true });
    fs.symlinkSync(realBase, symBase);

    // Without stopAt, symBase is rejected
    assert.throws(
      () => assertNoSymlinkAncestors(path.join(symBase, 'ok-sub'), 'without stopAt'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );

    // With stopAt = symBase, stops before symBase so ok-sub passes
    assert.doesNotThrow(() =>
      assertNoSymlinkAncestors(path.join(symBase, 'ok-sub'), 'with stopAt', symBase)
    );

    // Symlink BELOW stopAt is still rejected
    const innerLink = path.join(realBase, 'ok-sub', 'inner-link');
    fs.symlinkSync(realBase, innerLink);
    assert.throws(
      () => assertNoSymlinkAncestors(path.join(symBase, 'ok-sub', 'inner-link', 'leaf'), 'below stopAt', symBase),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );

    // Symlink pointing to a regular file in ancestor chain is caught as SYMLINK_REJECTED (not ENOTDIR)
    const regFile = path.join(realBase, 'plain.txt');
    const fileLink = path.join(realBase, 'file-link');
    fs.writeFileSync(regFile, 'hello');
    fs.symlinkSync(regFile, fileLink);
    assert.throws(
      () => assertNoSymlinkAncestors(path.join(fileLink, 'impossible-child'), 'symlink-to-file ancestor'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('assertRealOrMissingNoSymlink returns null on ENOENT, Stats on real file/dir, and rejects symlinks & symlinked parents', () => {
  const tmp = makeTempDir();
  try {
    const missing = path.join(tmp, 'does-not-exist');
    assert.equal(assertRealOrMissingNoSymlink(missing), null);

    const missingNested = path.join(tmp, 'no-parent', 'child');
    assert.equal(assertRealOrMissingNoSymlink(missingNested), null);

    const realFile = path.join(tmp, 'real.txt');
    fs.writeFileSync(realFile, 'abc');
    const fileStat = assertRealOrMissingNoSymlink(realFile);
    assert.ok(fileStat && fileStat.isFile());

    const realDir = path.join(tmp, 'real-dir');
    fs.mkdirSync(realDir);
    const dirStat = assertRealOrMissingNoSymlink(realDir);
    assert.ok(dirStat && dirStat.isDirectory());

    // Direct symlink to file
    const symFile = path.join(tmp, 'sym-file');
    fs.symlinkSync(realFile, symFile);
    assert.throws(
      () => assertRealOrMissingNoSymlink(symFile, 'sym-file'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );

    // Dangling symlink
    const dangling = path.join(tmp, 'dangling');
    fs.symlinkSync(path.join(tmp, 'nope'), dangling);
    assert.throws(
      () => assertRealOrMissingNoSymlink(dangling, 'dangling'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );

    // Symlinked ancestor
    const symDir = path.join(tmp, 'sym-dir');
    fs.symlinkSync(realDir, symDir);
    assert.throws(
      () => assertRealOrMissingNoSymlink(path.join(symDir, 'new-file.txt'), 'under sym-dir'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('assertNoSymlinksInTree handles missing paths, clean files/trees, and rejects nested file or dir symlinks', () => {
  const tmp = makeTempDir();
  try {
    assert.equal(assertNoSymlinksInTree(path.join(tmp, 'missing')), null);

    const singleFile = path.join(tmp, 'single.txt');
    fs.writeFileSync(singleFile, 'ok');
    assert.ok(assertNoSymlinksInTree(singleFile).isFile());

    const tree = path.join(tmp, 'tree');
    fs.mkdirSync(path.join(tree, 'a', 'b'), { recursive: true });
    fs.writeFileSync(path.join(tree, 'a', 'b', 'leaf.txt'), 'clean');
    assert.ok(assertNoSymlinksInTree(tree).isDirectory());

    // Add nested file symlink
    const outside = path.join(tmp, 'outside.txt');
    fs.writeFileSync(outside, 'secret');
    const nestedFileLink = path.join(tree, 'a', 'b', 'escape.txt');
    fs.symlinkSync(outside, nestedFileLink);

    assert.throws(
      () => assertNoSymlinksInTree(tree, 'clean-tree'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );

    // Replace with nested directory symlink
    fs.unlinkSync(nestedFileLink);
    const outsideDir = path.join(tmp, 'outside-dir');
    fs.mkdirSync(outsideDir);
    fs.symlinkSync(outsideDir, path.join(tree, 'a', 'dir-escape'));

    assert.throws(
      () => assertNoSymlinksInTree(tree, 'dir-escape-tree'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('readRegularFileSafe reads utf8 & Buffer, handles allowMissing, and rejects symlinks, dirs, and oversized files', () => {
  const tmp = makeTempDir();
  try {
    const file = path.join(tmp, 'sample.txt');
    fs.writeFileSync(file, 'hello world');

    assert.equal(readRegularFileSafe(file), 'hello world');
    const rawBuf = readRegularFileSafe(file, { encoding: null });
    assert.ok(Buffer.isBuffer(rawBuf));
    assert.equal(rawBuf.toString('utf8'), 'hello world');

    // Empty file with maxBytes: 0
    const emptyFile = path.join(tmp, 'empty.txt');
    fs.writeFileSync(emptyFile, '');
    assert.equal(readRegularFileSafe(emptyFile, { maxBytes: 0 }), '');
    assert.deepEqual(readRegularFileSafe(emptyFile, { maxBytes: 0, encoding: null }), Buffer.alloc(0));

    // Missing file
    const missing = path.join(tmp, 'missing.txt');
    assert.equal(readRegularFileSafe(missing, { allowMissing: true }), null);
    assert.throws(() => readRegularFileSafe(missing), (err) => err.code === 'ENOENT');

    // Symlink target (O_NOFOLLOW -> ELOOP -> SYMLINK_REJECTED)
    const sym = path.join(tmp, 'sym.txt');
    fs.symlinkSync(file, sym);
    assert.throws(
      () => readRegularFileSafe(sym, { allowMissing: true }),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );

    // Dangling symlink (even with allowMissing: true, must fail closed)
    const dangling = path.join(tmp, 'dangling.txt');
    fs.symlinkSync(path.join(tmp, 'nonexistent'), dangling);
    assert.throws(
      () => readRegularFileSafe(dangling, { allowMissing: true }),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );

    // Symlinked parent directory
    const subDir = path.join(tmp, 'sub');
    fs.mkdirSync(subDir);
    fs.writeFileSync(path.join(subDir, 'inner.txt'), 'secret');
    const symDir = path.join(tmp, 'sym-sub');
    fs.symlinkSync(subDir, symDir);
    assert.throws(
      () => readRegularFileSafe(path.join(symDir, 'inner.txt')),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );

    // Directory is not a regular file
    assert.throws(
      () => readRegularFileSafe(subDir),
      (err) => err.code === 'NOT_REGULAR_FILE'
    );

    // File exceeding maxBytes (caught via fstatSync)
    assert.equal(readRegularFileSafe(file, { maxBytes: 11 }), 'hello world');
    assert.throws(
      () => readRegularFileSafe(file, { maxBytes: 10 }),
      (err) => err.code === 'FILE_TOO_LARGE'
    );

    // File growing past maxBytes during read (caught via streaming maxBytes + 1 cap)
    const origFstatSync = fs.fstatSync;
    fs.fstatSync = (fd) => {
      const real = origFstatSync(fd);
      return Object.assign(Object.create(Object.getPrototypeOf(real)), real, {
        size: 5,
        isFile: () => true,
      });
    };
    try {
      assert.throws(
        () => readRegularFileSafe(file, { maxBytes: 10 }),
        (err) => err.code === 'FILE_TOO_LARGE'
      );
    } finally {
      fs.fstatSync = origFstatSync;
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('readJsonObjectSafe parses objects, handles allowMissing, and rejects arrays, null, primitives, corrupt JSON, and oversized files', () => {
  const tmp = makeTempDir();
  try {
    const okFile = path.join(tmp, 'ok.json');
    fs.writeFileSync(okFile, '{"version":1,"nested":{"a":true}}');
    assert.deepEqual(readJsonObjectSafe(okFile), { version: 1, nested: { a: true } });

    assert.equal(readJsonObjectSafe(path.join(tmp, 'absent.json'), { allowMissing: true }), null);
    assert.throws(() => readJsonObjectSafe(path.join(tmp, 'absent.json')), (err) => err.code === 'ENOENT');

    // Corrupt / invalid JSON
    for (const [name, content] of [
      ['empty.json', ''],
      ['corrupt.json', '{"broken": '],
      ['trailing.json', '{"a":1,}'],
    ]) {
      const p = path.join(tmp, name);
      fs.writeFileSync(p, content);
      assert.throws(
        () => readJsonObjectSafe(p),
        (err) => err.code === 'INVALID_JSON',
        `expected INVALID_JSON for ${name}`
      );
    }

    // Valid JSON but NOT a plain object (array, null, string, number, boolean)
    for (const [name, content] of [
      ['array.json', '[1, 2, 3]'],
      ['null.json', 'null'],
      ['string.json', '"hello"'],
      ['number.json', '123'],
      ['boolean.json', 'true'],
    ]) {
      const p = path.join(tmp, name);
      fs.writeFileSync(p, content);
      assert.throws(
        () => readJsonObjectSafe(p),
        (err) => err.code === 'INVALID_JSON_OBJECT',
        `expected INVALID_JSON_OBJECT for ${name}`
      );
    }

    // Oversized JSON file
    const bigFile = path.join(tmp, 'big.json');
    fs.writeFileSync(bigFile, JSON.stringify({ data: 'x'.repeat(200) }));
    assert.throws(
      () => readJsonObjectSafe(bigFile, { maxBytes: 64 }),
      (err) => err.code === 'FILE_TOO_LARGE'
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('atomicWriteFileSafe writes strings & Buffers atomically, enforces mode, rejects symlinks/dirs, and cleans up .tmp on rename failure', () => {
  const tmp = makeTempDir();
  try {
    const target = path.join(tmp, 'deep', 'nested', 'config.json');
    atomicWriteFileSafe(target, '{"v":1}\n', { mode: 0o600 });
    assert.equal(fs.readFileSync(target, 'utf8'), '{"v":1}\n');
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(target).mode & 0o777, 0o600);
    }

    // Overwrite with Buffer
    const binTarget = path.join(tmp, 'bin.dat');
    const payload = Buffer.from([0x00, 0x01, 0xfe, 0xff]);
    atomicWriteFileSafe(binTarget, payload, { fsync: false });
    assert.deepEqual(fs.readFileSync(binTarget), payload);

    // Rejects existing symlink target
    const outside = path.join(tmp, 'outside.txt');
    fs.writeFileSync(outside, 'original');
    const symTarget = path.join(tmp, 'sym-target.txt');
    fs.symlinkSync(outside, symTarget);
    assert.throws(
      () => atomicWriteFileSafe(symTarget, 'pwned'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );
    assert.equal(fs.readFileSync(outside, 'utf8'), 'original');

    // Rejects symlinked parent dir
    const realParent = path.join(tmp, 'real-parent');
    fs.mkdirSync(realParent);
    const symParent = path.join(tmp, 'sym-parent');
    fs.symlinkSync(realParent, symParent);
    assert.throws(
      () => atomicWriteFileSafe(path.join(symParent, 'escape.txt'), 'pwned'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );
    assert.equal(fs.existsSync(path.join(realParent, 'escape.txt')), false);

    // Rejects overwriting an existing directory with EISDIR
    const dirTarget = path.join(tmp, 'existing-dir');
    fs.mkdirSync(dirTarget);
    assert.throws(
      () => atomicWriteFileSafe(dirTarget, 'nope'),
      (err) => err.code === 'EISDIR'
    );

    // Cleans up sibling .tmp file on rename failure
    const failDir = path.join(tmp, 'rename-fail');
    fs.mkdirSync(failDir);
    const failTarget = path.join(failDir, 'out.txt');
    const origRenameSync = fs.renameSync;
    fs.renameSync = () => {
      throw makeSafeError('EACCES', 'simulated rename failure');
    };
    try {
      assert.throws(
        () => atomicWriteFileSafe(failTarget, 'should clean up'),
        (err) => err.code === 'EACCES'
      );
    } finally {
      fs.renameSync = origRenameSync;
    }
    assert.deepEqual(fs.readdirSync(failDir), []);

    // Verify no leftover .tmp files in target's parent dir either
    const leftoverTmp = fs.readdirSync(path.dirname(target)).filter((n) => n.endsWith('.tmp'));
    assert.deepEqual(leftoverTmp, []);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('appendFileSafe creates/appends regular files safely and rejects symlinks and directories', () => {
  const tmp = makeTempDir();
  try {
    const logPath = path.join(tmp, 'logs', 'events.jsonl');
    appendFileSafe(logPath, '{"seq":1}\n');
    appendFileSafe(logPath, Buffer.from('{"seq":2}\n', 'utf8'));

    assert.equal(fs.readFileSync(logPath, 'utf8'), '{"seq":1}\n{"seq":2}\n');
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(logPath).mode & 0o777, 0o600);
    }

    // Rejects symlink target (does not write to target)
    const victim = path.join(tmp, 'victim.txt');
    fs.writeFileSync(victim, 'untouched');
    const symLog = path.join(tmp, 'sym.jsonl');
    fs.symlinkSync(victim, symLog);
    assert.throws(
      () => appendFileSafe(symLog, 'evil\n'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );
    assert.equal(fs.readFileSync(victim, 'utf8'), 'untouched');

    // Rejects dangling symlink
    const dangling = path.join(tmp, 'dangling.jsonl');
    fs.symlinkSync(path.join(tmp, 'never-create.txt'), dangling);
    assert.throws(
      () => appendFileSafe(dangling, 'evil\n'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );
    assert.equal(fs.existsSync(path.join(tmp, 'never-create.txt')), false);

    // Rejects symlinked ancestor
    const realDir = path.join(tmp, 'real-log-dir');
    fs.mkdirSync(realDir);
    const symDir = path.join(tmp, 'sym-log-dir');
    fs.symlinkSync(realDir, symDir);
    assert.throws(
      () => appendFileSafe(path.join(symDir, 'log.jsonl'), 'evil\n'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );

    // Rejects directory target
    assert.throws(
      () => appendFileSafe(realDir, 'nope\n'),
      (err) => err.code === 'NOT_REGULAR_FILE'
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('stageAndSwapDirSafe copies trees, honors skipNames/filter/executable bits, supports mergeExisting, and rejects symlinks', () => {
  const tmp = makeTempDir();
  try {
    const src = path.join(tmp, 'src');
    fs.mkdirSync(path.join(src, 'bin'), { recursive: true });
    fs.mkdirSync(path.join(src, '.git'), { recursive: true });
    fs.writeFileSync(path.join(src, 'README.md'), 'hello');
    fs.writeFileSync(path.join(src, 'ignore.tmp'), 'skip me');
    fs.writeFileSync(path.join(src, '.git', 'HEAD'), 'ref: refs/heads/main');
    const scriptPath = path.join(src, 'bin', 'run.sh');
    fs.writeFileSync(scriptPath, '#!/bin/sh\necho hi\n');
    if (process.platform !== 'win32') {
      fs.chmodSync(scriptPath, 0o755);
    }

    const dst = path.join(tmp, 'dst');
    const res1 = stageAndSwapDirSafe(src, dst, {
      skipNames: new Set(['.git']),
      filter: (_full, name) => !name.endsWith('.tmp'),
    });

    assert.deepEqual(res1.copiedFiles, ['README.md', 'bin/run.sh']);
    assert.equal(fs.readFileSync(path.join(dst, 'README.md'), 'utf8'), 'hello');
    assert.equal(fs.existsSync(path.join(dst, '.git')), false);
    assert.equal(fs.existsSync(path.join(dst, 'ignore.tmp')), false);
    if (process.platform !== 'win32') {
      assert.ok((fs.statSync(path.join(dst, 'bin', 'run.sh')).mode & 0o111) !== 0);
    }

    // mergeExisting: false replaces existing files in dst
    fs.writeFileSync(path.join(dst, 'extra.txt'), 'keep?');
    stageAndSwapDirSafe(src, dst, {
      skipNames: ['.git'],
      filter: (_full, name) => !name.endsWith('.tmp'),
      mergeExisting: false,
    });
    assert.equal(fs.existsSync(path.join(dst, 'extra.txt')), false);

    // mergeExisting: true preserves untouched existing files while updating source files
    fs.writeFileSync(path.join(dst, 'extra.txt'), 'preserved');
    fs.writeFileSync(path.join(src, 'README.md'), 'updated');
    const res2 = stageAndSwapDirSafe(src, dst, {
      skipNames: ['.git'],
      filter: (_full, name) => !name.endsWith('.tmp'),
      mergeExisting: true,
    });
    assert.deepEqual(res2.copiedFiles, ['README.md', 'bin/run.sh']);
    assert.equal(fs.readFileSync(path.join(dst, 'extra.txt'), 'utf8'), 'preserved');
    assert.equal(fs.readFileSync(path.join(dst, 'README.md'), 'utf8'), 'updated');

    // Nested destination symlink escape attack MUST be rejected before touching outside target
    const outsideTarget = path.join(tmp, 'outside-secret.txt');
    fs.writeFileSync(outsideTarget, 'do-not-clobber');
    fs.mkdirSync(path.join(dst, 'nested'), { recursive: true });
    fs.symlinkSync(outsideTarget, path.join(dst, 'nested', 'escape.txt'));

    assert.throws(
      () => stageAndSwapDirSafe(src, dst, { skipNames: ['.git'] }),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );
    assert.equal(fs.readFileSync(outsideTarget, 'utf8'), 'do-not-clobber');

    // Destination exists as regular file -> NOT_A_DIRECTORY
    const dstFile = path.join(tmp, 'dst-is-file');
    fs.writeFileSync(dstFile, 'i am a file');
    assert.throws(
      () => stageAndSwapDirSafe(src, dstFile, { skipNames: ['.git'] }),
      (err) => err.code === 'NOT_A_DIRECTORY'
    );

    // Source symlink rejected by default, skipped when rejectSourceSymlinks: false & skipSymlinks: true
    const srcWithSym = path.join(tmp, 'src-sym');
    fs.mkdirSync(srcWithSym);
    fs.writeFileSync(path.join(srcWithSym, 'ok.txt'), 'good');
    fs.symlinkSync(outsideTarget, path.join(srcWithSym, 'link.txt'));
    const dstSymTest = path.join(tmp, 'dst-sym-test');

    assert.throws(
      () => stageAndSwapDirSafe(srcWithSym, dstSymTest),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );
    assert.equal(fs.existsSync(dstSymTest), false);

    const skippedRes = stageAndSwapDirSafe(srcWithSym, dstSymTest, {
      rejectSourceSymlinks: false,
      skipSymlinks: true,
    });
    assert.deepEqual(skippedRes.copiedFiles, ['ok.txt']);
    assert.equal(fs.existsSync(path.join(dstSymTest, 'link.txt')), false);
    assert.equal(fs.readFileSync(path.join(dstSymTest, 'ok.txt'), 'utf8'), 'good');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('stageAndSwapDirSafe rolls back backupDir -> dstDir and cleans stageDir if swap rename fails', () => {
  const tmp = makeTempDir();
  try {
    const src = path.join(tmp, 'src');
    const dst = path.join(tmp, 'dst');
    fs.mkdirSync(src);
    fs.mkdirSync(dst);
    fs.writeFileSync(path.join(src, 'new.txt'), 'new-version');
    fs.writeFileSync(path.join(dst, 'old.txt'), 'old-version');

    const origRenameSync = fs.renameSync;
    let renameCalls = 0;
    fs.renameSync = (from, to) => {
      renameCalls += 1;
      // 1st rename moves dst -> backupDir; fail the 2nd rename (stageDir -> dst)
      if (renameCalls === 2) {
        throw makeSafeError('EXDEV', 'simulated stage->dst swap failure');
      }
      return origRenameSync(from, to);
    };

    try {
      assert.throws(
        () => stageAndSwapDirSafe(src, dst),
        (err) => err.code === 'EXDEV'
      );
    } finally {
      fs.renameSync = origRenameSync;
    }

    // 3rd rename restored backupDir -> dst, and stageDir was removed
    assert.equal(renameCalls, 3);
    assert.equal(fs.readFileSync(path.join(dst, 'old.txt'), 'utf8'), 'old-version');
    assert.equal(fs.existsSync(path.join(dst, 'new.txt')), false);

    const siblings = fs.readdirSync(tmp);
    assert.equal(siblings.some((n) => n.startsWith('.stage-') || n.startsWith('.backup-')), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('multi-chunk reads, O_EXCL non-unlink on openSync failure, and stageAndSwapDirSafe edge cases', () => {
  const tmp = makeTempDir();
  try {
    // Multi-chunk read (> 64 KiB) exact match & 1-byte overflow
    const bigPath = path.join(tmp, 'big.bin');
    const bigBuf = Buffer.alloc(150 * 1024, 0x5a);
    atomicWriteFileSafe(bigPath, bigBuf, { fsync: false });
    const readBack = readRegularFileSafe(bigPath, { encoding: null, maxBytes: bigBuf.length });
    assert.ok(readBack.equals(bigBuf));
    assert.throws(
      () => readRegularFileSafe(bigPath, { encoding: null, maxBytes: bigBuf.length - 1 }),
      (err) => err.code === 'FILE_TOO_LARGE'
    );

    // atomicWriteFileSafe does not unlink if openSync itself fails (created stays false)
    let unlinkCalled = false;
    const origOpenSync = fs.openSync;
    const origUnlinkSync = fs.unlinkSync;
    fs.openSync = () => {
      throw makeSafeError('EEXIST', 'simulated O_EXCL collision');
    };
    fs.unlinkSync = (...args) => {
      unlinkCalled = true;
      return origUnlinkSync(...args);
    };
    try {
      assert.throws(
        () => atomicWriteFileSafe(path.join(tmp, 'collide.txt'), 'x'),
        (err) => err.code === 'EEXIST'
      );
      assert.equal(unlinkCalled, false);
    } finally {
      fs.openSync = origOpenSync;
      fs.unlinkSync = origUnlinkSync;
    }

    // stageAndSwapDirSafe: rejects symlinked srcDir, symlinked dstDir, and dst inside src
    const realSrc = path.join(tmp, 'real-src');
    const realDst = path.join(tmp, 'real-dst');
    fs.mkdirSync(realSrc);
    fs.mkdirSync(realDst);
    fs.writeFileSync(path.join(realSrc, 'f.txt'), 'v1');

    const symSrc = path.join(tmp, 'sym-src');
    const symDst = path.join(tmp, 'sym-dst');
    fs.symlinkSync(realSrc, symSrc);
    fs.symlinkSync(realDst, symDst);

    assert.throws(
      () => stageAndSwapDirSafe(symSrc, path.join(tmp, 'out1')),
      (err) => err.code === 'SYMLINK_REJECTED'
    );
    assert.throws(
      () => stageAndSwapDirSafe(realSrc, symDst),
      (err) => err.code === 'SYMLINK_REJECTED'
    );
    assert.throws(
      () => stageAndSwapDirSafe(realSrc, path.join(realSrc, 'nested-dst')),
      (err) => err.code === 'INVALID_PATH'
    );

    // stageAndSwapDirSafe mergeExisting handles file<->dir type replacement cleanly
    const conflictSrc = path.join(tmp, 'conflict-src');
    const conflictDst = path.join(tmp, 'conflict-dst');
    fs.mkdirSync(path.join(conflictSrc, 'was-file'), { recursive: true });
    fs.writeFileSync(path.join(conflictSrc, 'was-file', 'inside.txt'), 'now-dir');
    fs.writeFileSync(path.join(conflictSrc, 'was-dir'), 'now-file');

    fs.mkdirSync(path.join(conflictDst, 'was-dir'), { recursive: true });
    fs.writeFileSync(path.join(conflictDst, 'was-dir', 'old.txt'), 'old');
    fs.writeFileSync(path.join(conflictDst, 'was-file'), 'old-file');
    fs.writeFileSync(path.join(conflictDst, 'keep.txt'), 'still-here');

    stageAndSwapDirSafe(conflictSrc, conflictDst, { mergeExisting: true });
    assert.equal(fs.readFileSync(path.join(conflictDst, 'was-file', 'inside.txt'), 'utf8'), 'now-dir');
    assert.equal(fs.readFileSync(path.join(conflictDst, 'was-dir'), 'utf8'), 'now-file');
    assert.equal(fs.readFileSync(path.join(conflictDst, 'keep.txt'), 'utf8'), 'still-here');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('atomicWriteFileSafe, appendFileSafe, and stageAndSwapDirSafe succeed directly under /tmp while rejecting symlink targets inside /tmp', {
  skip: process.platform === 'win32',
}, () => {
  const nonce = `${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  const atomicPath = `/tmp/redline-fs-safe-atomic-${nonce}.json`;
  const appendPath = `/tmp/redline-fs-safe-append-${nonce}.jsonl`;
  const srcDir = `/tmp/redline-fs-safe-src-${nonce}`;
  const dstDir = `/tmp/redline-fs-safe-dst-${nonce}`;
  const unusedDst = `/tmp/redline-fs-safe-unused-${nonce}`;
  const symFile = `/tmp/redline-fs-safe-symfile-${nonce}.json`;
  const symDir = `/tmp/redline-fs-safe-symdir-${nonce}`;
  const cleanupPaths = [atomicPath, appendPath, srcDir, dstDir, unusedDst, symFile, symDir];

  try {
    if (process.platform === 'darwin') {
      assert.equal(fs.lstatSync('/tmp').isSymbolicLink(), true);
    }

    // Immediate parent is /tmp: atomicWriteFileSafe
    atomicWriteFileSafe(atomicPath, '{"parent":"/tmp"}\n');
    assert.deepEqual(readJsonObjectSafe(atomicPath), { parent: '/tmp' });

    // Immediate parent is /tmp: appendFileSafe
    appendFileSafe(appendPath, '{"seq":1}\n');
    appendFileSafe(appendPath, '{"seq":2}\n');
    assert.equal(readRegularFileSafe(appendPath), '{"seq":1}\n{"seq":2}\n');

    // Immediate parent is /tmp: stageAndSwapDirSafe (both initial creation and existing merge swap)
    fs.mkdirSync(srcDir);
    fs.writeFileSync(path.join(srcDir, 'payload.txt'), 'v1');
    const firstSwap = stageAndSwapDirSafe(srcDir, dstDir);
    assert.deepEqual(firstSwap.copiedFiles, ['payload.txt']);
    assert.equal(readRegularFileSafe(path.join(dstDir, 'payload.txt')), 'v1');

    fs.writeFileSync(path.join(dstDir, 'keep.txt'), 'kept');
    fs.writeFileSync(path.join(srcDir, 'payload.txt'), 'v2');
    const secondSwap = stageAndSwapDirSafe(srcDir, dstDir, { mergeExisting: true });
    assert.deepEqual(secondSwap.copiedFiles, ['payload.txt']);
    assert.equal(readRegularFileSafe(path.join(dstDir, 'payload.txt')), 'v2');
    assert.equal(readRegularFileSafe(path.join(dstDir, 'keep.txt')), 'kept');

    // Symlink targets directly inside /tmp MUST still be rejected
    fs.symlinkSync(atomicPath, symFile);
    assert.throws(
      () => atomicWriteFileSafe(symFile, '{"pwned":true}\n'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );
    assert.throws(
      () => appendFileSafe(symFile, '{"pwned":true}\n'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );
    assert.throws(
      () => readRegularFileSafe(symFile),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );
    assert.deepEqual(readJsonObjectSafe(atomicPath), { parent: '/tmp' });

    fs.symlinkSync(dstDir, symDir);
    assert.throws(
      () => stageAndSwapDirSafe(srcDir, symDir),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );
    assert.throws(
      () => stageAndSwapDirSafe(symDir, unusedDst),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );
    assert.throws(
      () => atomicWriteFileSafe(path.join(symDir, 'escape.txt'), 'pwned'),
      (err) => err.code === 'SYMLINK_REJECTED' && /SYMLINK_REJECTED/.test(err.message)
    );

    if (process.platform === 'darwin') {
      // Targeting /tmp itself (rather than as a parent dir) must remain rejected
      assert.throws(
        () => atomicWriteFileSafe('/tmp', 'nope'),
        (err) => err.code === 'SYMLINK_REJECTED'
      );
      assert.throws(
        () => stageAndSwapDirSafe(srcDir, '/tmp'),
        (err) => err.code === 'SYMLINK_REJECTED'
      );

      // ensureDirSafe verifies statSync('/tmp').isDirectory() and throws NOT_A_DIRECTORY otherwise
      const origStatSync = fs.statSync;
      fs.statSync = (p, ...rest) => {
        if (p === '/tmp') {
          return { isDirectory: () => false };
        }
        return origStatSync(p, ...rest);
      };
      try {
        assert.throws(
          () => atomicWriteFileSafe(`/tmp/redline-fs-safe-notdir-${nonce}.txt`, 'nope'),
          (err) => err.code === 'NOT_A_DIRECTORY' && /NOT_A_DIRECTORY/.test(err.message)
        );
      } finally {
        fs.statSync = origStatSync;
      }
    }
  } finally {
    for (const p of cleanupPaths) {
      try {
        fs.rmSync(p, { recursive: true, force: true });
      } catch {
        // best-effort cleanup
      }
    }
  }
});
