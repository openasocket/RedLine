'use strict';

// Shared fail-closed filesystem safety primitives for RedLine scripts and hooks.
// Zero external dependencies (Node >=18 built-ins only, CommonJS + ESM named-import compatible).
// Security invariants:
//   - Fail closed on symlinks in ancestors, targets, and destination trees (O_NOFOLLOW + lstatSync).
//   - macOS system root symlinks (/var -> /private/var, /tmp -> /private/tmp, /etc -> /private/etc)
//     are allowed ONLY as exact top-level verified ancestors so os.tmpdir() works without false positives.
//   - Bounded regular-file reads (fstatSync + streaming read cap at maxBytes + 1).
//   - Exclusive atomic temp-file writes (O_CREAT | O_EXCL | O_NOFOLLOW) with fsync and cleanup.
//   - Staged sibling directory swap with rollback on swap failure.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const DEFAULT_MAX_BYTES = 1024 * 1024; // 1 MiB
const COPY_CHUNK_BYTES = 64 * 1024;
const DEFAULT_MAX_LINE_LENGTH = 4096;
const DEFAULT_SCAN_TIMEOUT_MS = 30000;
const DEFAULT_MAX_TOTAL_BYTES = 16 * 1024 * 1024; // 16 MiB cumulative scan budget
const DEFAULT_MAX_WALK_DEPTH = 64;
const DEFAULT_MAX_WALK_ENTRIES = 50000;
const DEFAULT_MAX_JSON_NODES = 50000;

const SKIPPABLE_MINIFIED_OR_LOCK_NAMES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'cargo.lock',
  'poetry.lock',
  'composer.lock',
  'gemfile.lock',
  'pipfile.lock',
  'uv.lock',
  'bun.lockb',
  'bun.lock',
  'go.sum',
]);

function dirDeviceInodeKey(st) {
  if (!st || typeof st !== 'object') return null;
  if (typeof st.dev !== 'number' || typeof st.ino !== 'number') return null;
  if (!Number.isFinite(st.dev) || !Number.isFinite(st.ino)) return null;
  if (st.dev === 0 && st.ino === 0) return null;
  return `${st.dev}:${st.ino}`;
}

function isSkippableMinifiedOrLockfileName(filename) {
  const lower = String(filename || '').toLowerCase();
  if (!lower) return false;
  if (SKIPPABLE_MINIFIED_OR_LOCK_NAMES.has(lower)) return true;
  return (
    lower.endsWith('.min.js') ||
    lower.endsWith('.min.mjs') ||
    lower.endsWith('.min.cjs') ||
    lower.endsWith('.min.css') ||
    lower.endsWith('.bundle.js') ||
    lower.endsWith('.bundle.mjs') ||
    lower.endsWith('.chunk.js') ||
    lower.endsWith('.js.map') ||
    lower.endsWith('.css.map')
  );
}

function isLikelyBinaryOrMinifiedContent(text) {
  if (typeof text !== 'string' || text.length === 0) return false;
  const sampleLen = Math.min(text.length, 8192);
  for (let i = 0; i < sampleLen; i += 1) {
    if (text.charCodeAt(i) === 0) return true;
  }
  if (text.length <= 4096) return false;
  let newlines = 0;
  let longestLine = 0;
  let curLen = 0;
  const scanLen = Math.min(text.length, 65536);
  for (let i = 0; i < scanLen; i += 1) {
    if (text.charCodeAt(i) === 10) {
      newlines += 1;
      if (curLen > longestLine) longestLine = curLen;
      curLen = 0;
    } else {
      curLen += 1;
    }
  }
  if (curLen > longestLine) longestLine = curLen;
  const avgLineLen = scanLen / (newlines + 1);
  return avgLineLen > 500 || (newlines <= 2 && longestLine > 4096);
}

function clampLineForScan(line, maxLineLength = DEFAULT_MAX_LINE_LENGTH) {
  if (typeof line !== 'string') return '';
  if (line.length <= maxLineLength) return line;
  return line.slice(0, maxLineLength);
}

function createWalkDeadline(timeoutMs = DEFAULT_SCAN_TIMEOUT_MS, existingDeadlineMs = null) {
  if (typeof existingDeadlineMs === 'number' && Number.isFinite(existingDeadlineMs)) {
    return {
      deadlineMs: existingDeadlineMs,
      isExpired: () => Date.now() >= existingDeadlineMs,
      remainingMs: () => Math.max(0, existingDeadlineMs - Date.now()),
    };
  }
  const budget =
    typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
      ? Math.floor(timeoutMs)
      : DEFAULT_SCAN_TIMEOUT_MS;
  const deadlineMs = Date.now() + budget;
  return {
    deadlineMs,
    isExpired: () => Date.now() >= deadlineMs,
    remainingMs: () => Math.max(0, deadlineMs - Date.now()),
  };
}

function binaryTrimArrayToBudget(items, testFitFn) {
  if (!Array.isArray(items)) return null;
  let lo = 0;
  let hi = items.length;
  let best = null;
  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    const fit = testFitFn(items.slice(0, mid), mid);
    if (fit !== null && fit !== false && fit !== undefined) {
      best = fit;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return best;
}

const DARWIN_SYSTEM_ROOT_SYMLINKS = Object.freeze({
  '/var': '/private/var',
  '/tmp': '/private/tmp',
  '/etc': '/private/etc',
});

const FSYNC_UNSUPPORTED_CODES = new Set(['EINVAL', 'ENOTSUP', 'EROFS']);

function isPlainObject(val) {
  return Boolean(val && typeof val === 'object' && !Array.isArray(val));
}

function makeSafeError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function assertValidPathString(targetPath, label) {
  if (typeof targetPath !== 'string' || targetPath.length === 0 || targetPath.includes('\0')) {
    throw makeSafeError('INVALID_PATH', `INVALID_PATH: invalid filesystem path for ${label || 'target'}`);
  }
}

function isAllowedSystemRootSymlink(segment) {
  if (process.platform !== 'darwin') return false;
  const expectedReal = DARWIN_SYSTEM_ROOT_SYMLINKS[segment];
  if (!expectedReal) return false;
  try {
    return fs.realpathSync(segment) === expectedReal;
  } catch {
    return false;
  }
}

function assertNoSymlinkAncestors(targetPath, label = targetPath, stopAt = null) {
  assertValidPathString(targetPath, label);
  const resolved = path.resolve(targetPath);
  const resolvedStopAt = stopAt ? path.resolve(stopAt) : null;

  const chain = [];
  let cur = resolved;
  while (true) {
    if (resolvedStopAt && cur === resolvedStopAt) break;
    chain.push(cur);
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  chain.reverse();

  for (const segment of chain) {
    let st;
    try {
      st = fs.lstatSync(segment);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        // Missing ancestor; nothing below it can exist yet.
        break;
      }
      throw err;
    }
    if (st.isSymbolicLink()) {
      if (isAllowedSystemRootSymlink(segment)) {
        continue;
      }
      throw makeSafeError(
        'SYMLINK_REJECTED',
        `SYMLINK_REJECTED: refusing symlink ancestor for ${label}: ${segment}`
      );
    }
  }
}

function assertRealOrMissingNoSymlink(targetPath, label = targetPath) {
  assertValidPathString(targetPath, label);
  const resolved = path.resolve(targetPath);
  const parent = path.dirname(resolved);
  if (parent !== resolved) {
    assertNoSymlinkAncestors(parent, label);
  }
  let st;
  try {
    st = fs.lstatSync(resolved);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw makeSafeError(
      'SYMLINK_REJECTED',
      `SYMLINK_REJECTED: refusing symlink at ${label}: ${resolved}`
    );
  }
  return st;
}

function assertNoSymlinksInTree(rootDir, label = rootDir, opts = {}) {
  assertValidPathString(rootDir, label);
  const resolved = path.resolve(rootDir);
  const rootStat = assertRealOrMissingNoSymlink(resolved, label);
  if (!rootStat) return null;
  if (!rootStat.isDirectory()) return rootStat;

  const maxDepth = Math.max(1, Number(opts && opts.maxDepth) || DEFAULT_MAX_WALK_DEPTH);
  const maxEntries = Math.max(1, Number(opts && opts.maxEntries) || DEFAULT_MAX_WALK_ENTRIES);
  const visitedDirs = new Set();
  const rootKey = dirDeviceInodeKey(rootStat);
  if (rootKey) visitedDirs.add(rootKey);

  const stack = [{ dir: resolved, depth: 0 }];
  let entriesVisited = 0;
  while (stack.length > 0) {
    const { dir, depth } = stack.pop();
    if (depth > maxDepth) {
      throw makeSafeError(
        'MAX_DEPTH_EXCEEDED',
        `MAX_DEPTH_EXCEEDED: directory depth exceeds ${maxDepth} in ${label}: ${dir}`
      );
    }
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      entriesVisited += 1;
      if (entriesVisited > maxEntries) {
        throw makeSafeError(
          'MAX_ENTRIES_EXCEEDED',
          `MAX_ENTRIES_EXCEEDED: directory tree exceeds ${maxEntries} entries in ${label}`
        );
      }
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        throw makeSafeError(
          'SYMLINK_REJECTED',
          `SYMLINK_REJECTED: refusing nested symlink in ${label}: ${full}`
        );
      }
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) {
        throw makeSafeError(
          'SYMLINK_REJECTED',
          `SYMLINK_REJECTED: refusing nested symlink in ${label}: ${full}`
        );
      }
      if (st.isDirectory()) {
        const key = dirDeviceInodeKey(st);
        if (key && visitedDirs.has(key)) continue;
        if (key) visitedDirs.add(key);
        stack.push({ dir: full, depth: depth + 1 });
      }
    }
  }
  return rootStat;
}

function ensureDirSafe(dirPath, label, dirMode) {
  const resolvedDir = path.resolve(dirPath);
  assertNoSymlinkAncestors(resolvedDir, label);
  if (isAllowedSystemRootSymlink(resolvedDir)) {
    const dirStat = fs.statSync(resolvedDir);
    if (!dirStat.isDirectory()) {
      throw makeSafeError(
        'NOT_A_DIRECTORY',
        `NOT_A_DIRECTORY: parent path is not a directory for ${label}: ${resolvedDir}`
      );
    }
    return dirStat;
  }
  const mkdirOpts = dirMode !== undefined ? { recursive: true, mode: dirMode } : { recursive: true };
  fs.mkdirSync(resolvedDir, mkdirOpts);
  const dirStat = assertRealOrMissingNoSymlink(resolvedDir, label);
  if (!dirStat || !dirStat.isDirectory()) {
    throw makeSafeError('ENOTDIR', `ENOTDIR: parent path is not a directory for ${label}: ${resolvedDir}`);
  }
  return dirStat;
}

function writeAllSync(fd, buf) {
  let offset = 0;
  while (offset < buf.length) {
    const written = fs.writeSync(fd, buf, offset, buf.length - offset);
    if (written <= 0) {
      throw makeSafeError('EIO', 'Short write: fs.writeSync wrote 0 bytes');
    }
    offset += written;
  }
}

function fsyncBestEffort(fd) {
  try {
    fs.fsyncSync(fd);
  } catch (err) {
    if (err && FSYNC_UNSUPPORTED_CODES.has(err.code)) {
      return;
    }
    throw err;
  }
}

function readRegularFileSafe(filePath, opts = {}) {
  const {
    maxBytes = DEFAULT_MAX_BYTES,
    encoding = 'utf8',
    label = filePath,
    allowMissing = false,
  } = opts || {};

  assertValidPathString(filePath, label);
  if (typeof maxBytes !== 'number' || !Number.isFinite(maxBytes) || maxBytes < 0) {
    throw makeSafeError('INVALID_OPTION', `INVALID_OPTION: maxBytes must be a non-negative finite number`);
  }

  const resolved = path.resolve(filePath);
  const parent = path.dirname(resolved);
  if (parent !== resolved) {
    assertNoSymlinkAncestors(parent, label);
  }

  const noFollowFlag = fs.constants.O_NOFOLLOW || 0;
  if (!noFollowFlag) {
    // Fallback for platforms without O_NOFOLLOW (e.g., Windows).
    const preStat = assertRealOrMissingNoSymlink(resolved, label);
    if (!preStat) {
      if (allowMissing) return null;
      throw makeSafeError('ENOENT', `ENOENT: no such file or directory, open '${resolved}'`);
    }
  }

  const flags =
    fs.constants.O_RDONLY |
    noFollowFlag |
    (fs.constants.O_NONBLOCK || 0);

  let fd;
  try {
    fd = fs.openSync(resolved, flags);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      if (allowMissing) return null;
      throw err;
    }
    if (err && (err.code === 'ELOOP' || err.code === 'EMLINK')) {
      throw makeSafeError(
        'SYMLINK_REJECTED',
        `SYMLINK_REJECTED: refusing symlink at ${label}: ${resolved}`
      );
    }
    if (err && err.code === 'EISDIR') {
      throw makeSafeError(
        'NOT_REGULAR_FILE',
        `NOT_REGULAR_FILE: expected regular file at ${label}: ${resolved}`
      );
    }
    throw err;
  }

  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw makeSafeError(
        'NOT_REGULAR_FILE',
        `NOT_REGULAR_FILE: expected regular file at ${label}: ${resolved}`
      );
    }
    if (st.size > maxBytes) {
      throw makeSafeError(
        'FILE_TOO_LARGE',
        `FILE_TOO_LARGE: ${label} (${st.size} bytes) exceeds maxBytes (${maxBytes})`
      );
    }

    const chunks = [];
    let total = 0;
    const chunkSize = Math.min(COPY_CHUNK_BYTES, Math.max(1, maxBytes + 1));
    const buf = Buffer.allocUnsafe(chunkSize);
    while (true) {
      const remaining = maxBytes + 1 - total;
      const toRead = Math.min(buf.length, remaining);
      const bytesRead = fs.readSync(fd, buf, 0, toRead, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw makeSafeError(
          'FILE_TOO_LARGE',
          `FILE_TOO_LARGE: ${label} grew past maxBytes (${maxBytes}) during read`
        );
      }
      chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    }

    const result = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, total);
    return encoding === null ? result : result.toString(encoding);
  } finally {
    fs.closeSync(fd);
  }
}

function readJsonObjectSafe(filePath, opts = {}) {
  const {
    maxBytes = DEFAULT_MAX_BYTES,
    label = filePath,
    allowMissing = false,
  } = opts || {};

  const raw = readRegularFileSafe(filePath, {
    maxBytes,
    encoding: 'utf8',
    label,
    allowMissing,
  });
  if (raw === null) return null;

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw makeSafeError(
      'INVALID_JSON',
      `INVALID_JSON: failed to parse JSON in ${label}: ${err.message}`
    );
  }
  if (!isPlainObject(parsed)) {
    throw makeSafeError(
      'INVALID_JSON_OBJECT',
      `INVALID_JSON_OBJECT: expected plain JSON object in ${label}`
    );
  }
  return parsed;
}

function atomicWriteFileSafe(filePath, content, opts = {}) {
  const {
    mode = 0o644,
    encoding = 'utf8',
    label = filePath,
    fsync = true,
    dirMode,
  } = opts || {};

  assertValidPathString(filePath, label);
  const resolved = path.resolve(filePath);
  const dir = path.dirname(resolved);

  const existingStat = assertRealOrMissingNoSymlink(resolved, label);
  if (existingStat && existingStat.isDirectory()) {
    throw makeSafeError(
      'EISDIR',
      `EISDIR: refusing to overwrite directory at ${label}: ${resolved}`
    );
  }

  ensureDirSafe(dir, label, dirMode);

  const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), encoding);
  const tmpPath = path.join(
    dir,
    `.${path.basename(resolved)}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`
  );
  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW || 0);

  let created = false;
  try {
    const fd = fs.openSync(tmpPath, openFlags, mode);
    created = true;
    try {
      writeAllSync(fd, buf);
      if (fsync) {
        fsyncBestEffort(fd);
      }
    } finally {
      fs.closeSync(fd);
    }

    fs.renameSync(tmpPath, resolved);
    created = false;
  } catch (err) {
    if (created) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // best-effort cleanup
      }
    }
    throw err;
  }
}

function appendFileSafe(filePath, content, opts = {}) {
  const {
    mode = 0o600,
    encoding = 'utf8',
    label = filePath,
    fsync = true,
    dirMode,
  } = opts || {};

  assertValidPathString(filePath, label);
  const resolved = path.resolve(filePath);
  const dir = path.dirname(resolved);

  const existingStat = assertRealOrMissingNoSymlink(resolved, label);
  if (existingStat && !existingStat.isFile()) {
    throw makeSafeError(
      'NOT_REGULAR_FILE',
      `NOT_REGULAR_FILE: expected regular file for append at ${label}: ${resolved}`
    );
  }

  ensureDirSafe(dir, label, dirMode);

  const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), encoding);
  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_APPEND |
    (fs.constants.O_NOFOLLOW || 0);

  let fd;
  try {
    fd = fs.openSync(resolved, openFlags, mode);
  } catch (err) {
    if (err && (err.code === 'ELOOP' || err.code === 'EMLINK')) {
      throw makeSafeError(
        'SYMLINK_REJECTED',
        `SYMLINK_REJECTED: refusing symlink at ${label}: ${resolved}`
      );
    }
    if (err && err.code === 'EISDIR') {
      throw makeSafeError(
        'NOT_REGULAR_FILE',
        `NOT_REGULAR_FILE: expected regular file for append at ${label}: ${resolved}`
      );
    }
    throw err;
  }

  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw makeSafeError(
        'NOT_REGULAR_FILE',
        `NOT_REGULAR_FILE: expected regular file for append at ${label}: ${resolved}`
      );
    }
    writeAllSync(fd, buf);
    if (fsync) {
      fsyncBestEffort(fd);
    }
  } finally {
    fs.closeSync(fd);
  }
}

function copySingleRegularFileSafe(srcFile, dstFile, label) {
  const noFollowFlag = fs.constants.O_NOFOLLOW || 0;
  let srcFd;
  try {
    srcFd = fs.openSync(
      srcFile,
      fs.constants.O_RDONLY | noFollowFlag | (fs.constants.O_NONBLOCK || 0)
    );
  } catch (err) {
    if (err && (err.code === 'ELOOP' || err.code === 'EMLINK')) {
      throw makeSafeError(
        'SYMLINK_REJECTED',
        `SYMLINK_REJECTED: refusing symlink in ${label}: ${srcFile}`
      );
    }
    throw err;
  }

  let dstFd = null;
  try {
    const srcStat = fs.fstatSync(srcFd);
    if (!srcStat.isFile()) {
      throw makeSafeError(
        'NOT_REGULAR_FILE',
        `NOT_REGULAR_FILE: refusing non-regular file in ${label}: ${srcFile}`
      );
    }

    // If mergeExisting already created a conflicting entry in our private stageDir, remove it.
    let existingDst = null;
    try {
      existingDst = fs.lstatSync(dstFile);
    } catch (err) {
      if (!err || err.code !== 'ENOENT') throw err;
    }
    if (existingDst) {
      if (existingDst.isDirectory()) {
        fs.rmSync(dstFile, { recursive: true, force: true });
      } else {
        fs.unlinkSync(dstFile);
      }
    }

    const fileMode = (srcStat.mode & 0o777) || 0o644;
    const dstFlags =
      fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      noFollowFlag;
    dstFd = fs.openSync(dstFile, dstFlags, fileMode);

    const buf = Buffer.allocUnsafe(COPY_CHUNK_BYTES);
    while (true) {
      const bytesRead = fs.readSync(srcFd, buf, 0, buf.length, null);
      if (bytesRead === 0) break;
      writeAllSync(dstFd, buf.subarray(0, bytesRead));
    }

    // Preserve executable/mode bits explicitly where supported.
    if (process.platform !== 'win32') {
      try {
        fs.fchmodSync(dstFd, fileMode);
      } catch {
        // ignore on filesystems without POSIX chmod
      }
    }
  } finally {
    if (dstFd !== null) {
      try {
        fs.closeSync(dstFd);
      } catch {
        // ignore
      }
    }
    fs.closeSync(srcFd);
  }
}

function copyDirContentsIntoStage(srcRoot, dstRoot, options) {
  const {
    skipSet,
    filter,
    label,
    rejectSymlinks,
    skipSymlinks,
    copiedFiles,
    excludeExactPath,
    maxDepth = DEFAULT_MAX_WALK_DEPTH,
    maxEntries = DEFAULT_MAX_WALK_ENTRIES,
  } = options;

  const visitedDirs = new Set();
  try {
    const rootKey = dirDeviceInodeKey(fs.lstatSync(srcRoot));
    if (rootKey) visitedDirs.add(rootKey);
  } catch {
    // best-effort
  }
  let entriesVisited = 0;

  function walk(curSrc, curDst, depth) {
    if (depth > maxDepth) {
      throw makeSafeError(
        'MAX_DEPTH_EXCEEDED',
        `MAX_DEPTH_EXCEEDED: directory depth exceeds ${maxDepth} in ${label}: ${curSrc}`
      );
    }
    const entries = fs.readdirSync(curSrc, { withFileTypes: true });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const entry of entries) {
      if (skipSet && skipSet.has(entry.name)) continue;
      entriesVisited += 1;
      if (entriesVisited > maxEntries) {
        throw makeSafeError(
          'MAX_ENTRIES_EXCEEDED',
          `MAX_ENTRIES_EXCEEDED: directory tree exceeds ${maxEntries} entries in ${label}`
        );
      }

      const srcEntry = path.join(curSrc, entry.name);
      if (excludeExactPath && srcEntry === excludeExactPath) continue;

      const relPath = path.relative(srcRoot, srcEntry).replace(/\\/g, '/');
      if (typeof filter === 'function' && !filter(srcEntry, entry.name, relPath)) {
        continue;
      }

      const dstEntry = path.join(curDst, entry.name);
      const st = fs.lstatSync(srcEntry);

      if (entry.isSymbolicLink() || st.isSymbolicLink()) {
        if (rejectSymlinks) {
          throw makeSafeError(
            'SYMLINK_REJECTED',
            `SYMLINK_REJECTED: refusing symlink in ${label}: ${srcEntry}`
          );
        }
        if (skipSymlinks) {
          continue;
        }
        let existingDst = null;
        try {
          existingDst = fs.lstatSync(dstEntry);
        } catch (err) {
          if (!err || err.code !== 'ENOENT') throw err;
        }
        if (existingDst) {
          fs.rmSync(dstEntry, { recursive: true, force: true });
        }
        fs.symlinkSync(fs.readlinkSync(srcEntry), dstEntry);
        continue;
      }

      if (st.isDirectory()) {
        const dirKey = dirDeviceInodeKey(st);
        if (dirKey && visitedDirs.has(dirKey)) continue;
        if (dirKey) visitedDirs.add(dirKey);

        let existingDst = null;
        try {
          existingDst = fs.lstatSync(dstEntry);
        } catch (err) {
          if (!err || err.code !== 'ENOENT') throw err;
        }
        if (existingDst && !existingDst.isDirectory()) {
          fs.unlinkSync(dstEntry);
          existingDst = null;
        }
        if (!existingDst) {
          fs.mkdirSync(dstEntry, { mode: (st.mode & 0o777) || 0o755 });
        }
        walk(srcEntry, dstEntry, depth + 1);
        continue;
      }

      if (st.isFile()) {
        copySingleRegularFileSafe(srcEntry, dstEntry, label);
        if (copiedFiles) {
          copiedFiles.push(relPath);
        }
        continue;
      }

      throw makeSafeError(
        'NOT_REGULAR_FILE',
        `NOT_REGULAR_FILE: refusing unsupported entry type in ${label}: ${srcEntry}`
      );
    }
  }

  walk(srcRoot, dstRoot, 0);
}

function stageAndSwapDirSafe(srcDir, dstDir, opts = {}) {
  const {
    skipNames = null,
    filter = null,
    label = dstDir,
    mergeExisting = false,
    rejectSourceSymlinks = true,
    skipSymlinks = false,
  } = opts || {};

  assertValidPathString(srcDir, srcDir);
  assertValidPathString(dstDir, label);

  const resolvedSrc = path.resolve(srcDir);
  const resolvedDst = path.resolve(dstDir);
  const dstParent = path.dirname(resolvedDst);

  if (dstParent === resolvedDst) {
    throw makeSafeError('INVALID_PATH', `INVALID_PATH: refusing to swap filesystem root for ${label}`);
  }
  if (resolvedDst === resolvedSrc || resolvedDst.startsWith(resolvedSrc + path.sep)) {
    throw makeSafeError(
      'INVALID_PATH',
      `INVALID_PATH: destination cannot be the same as or inside source (${resolvedDst})`
    );
  }

  const srcStat = assertRealOrMissingNoSymlink(resolvedSrc, srcDir);
  if (!srcStat) {
    throw makeSafeError('ENOENT', `ENOENT: source directory does not exist: ${resolvedSrc}`);
  }
  if (!srcStat.isDirectory()) {
    throw makeSafeError('NOT_A_DIRECTORY', `NOT_A_DIRECTORY: source is not a directory: ${resolvedSrc}`);
  }

  const dstStat = assertRealOrMissingNoSymlink(resolvedDst, label);
  if (dstStat) {
    if (!dstStat.isDirectory()) {
      throw makeSafeError(
        'NOT_A_DIRECTORY',
        `NOT_A_DIRECTORY: destination exists and is not a directory at ${label}: ${resolvedDst}`
      );
    }
    assertNoSymlinksInTree(resolvedDst, label);
  }

  ensureDirSafe(dstParent, label);

  const skipSet =
    skipNames instanceof Set
      ? skipNames
      : Array.isArray(skipNames)
        ? new Set(skipNames)
        : null;

  const nonce = `${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  const stageDir = path.join(dstParent, `.stage-${path.basename(resolvedDst)}-${nonce}`);
  const backupDir = path.join(dstParent, `.backup-${path.basename(resolvedDst)}-${nonce}`);

  let stageCreated = false;
  let movedToBackup = false;
  let stageMoved = false;

  try {
    fs.mkdirSync(stageDir, { mode: 0o755 });
    stageCreated = true;

    if (mergeExisting && dstStat) {
      copyDirContentsIntoStage(resolvedDst, stageDir, {
        skipSet: null,
        filter: null,
        label,
        rejectSymlinks: true,
        skipSymlinks: false,
        copiedFiles: null,
        excludeExactPath: stageDir,
      });
    }

    const copiedFiles = [];
    copyDirContentsIntoStage(resolvedSrc, stageDir, {
      skipSet,
      filter,
      label,
      rejectSymlinks: Boolean(rejectSourceSymlinks),
      skipSymlinks: Boolean(skipSymlinks),
      copiedFiles,
      excludeExactPath: stageDir,
    });

    // Re-check destination immediately prior to swap.
    const latestDstStat = assertRealOrMissingNoSymlink(resolvedDst, label);
    if (latestDstStat) {
      if (!latestDstStat.isDirectory()) {
        throw makeSafeError(
          'NOT_A_DIRECTORY',
          `NOT_A_DIRECTORY: destination is not a directory at ${label}: ${resolvedDst}`
        );
      }
      fs.renameSync(resolvedDst, backupDir);
      movedToBackup = true;
    }

    fs.renameSync(stageDir, resolvedDst);
    stageMoved = true;

    if (movedToBackup) {
      try {
        fs.rmSync(backupDir, { recursive: true, force: true });
      } catch {
        // best-effort cleanup after successful swap
      }
    }

    return { copiedFiles };
  } catch (err) {
    if (movedToBackup && !stageMoved) {
      try {
        fs.renameSync(backupDir, resolvedDst);
        movedToBackup = false;
      } catch (rollbackErr) {
        err.rollbackError = rollbackErr;
      }
    }
    if (stageCreated && !stageMoved) {
      try {
        fs.rmSync(stageDir, { recursive: true, force: true });
      } catch {
        // best-effort cleanup
      }
    }
    throw err;
  }
}

module.exports = {
  DEFAULT_MAX_BYTES,
  DEFAULT_MAX_LINE_LENGTH,
  DEFAULT_SCAN_TIMEOUT_MS,
  DEFAULT_MAX_TOTAL_BYTES,
  DEFAULT_MAX_WALK_DEPTH,
  DEFAULT_MAX_WALK_ENTRIES,
  DEFAULT_MAX_JSON_NODES,
  isPlainObject,
  makeSafeError,
  dirDeviceInodeKey,
  isSkippableMinifiedOrLockfileName,
  isLikelyBinaryOrMinifiedContent,
  clampLineForScan,
  createWalkDeadline,
  binaryTrimArrayToBudget,
  assertNoSymlinkAncestors,
  assertRealOrMissingNoSymlink,
  assertNoSymlinksInTree,
  readRegularFileSafe,
  readJsonObjectSafe,
  atomicWriteFileSafe,
  appendFileSafe,
  stageAndSwapDirSafe,
};
