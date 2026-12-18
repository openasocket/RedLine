#!/usr/bin/env node
'use strict';
// RedLine Cross-Platform Local CLI Tool Installer (macOS / Linux / Windows).
// Strictly user-invoked installer for SBOM, license-audit, web-scanner, and
// standalone `crew-graph` CLIs used by RedLine. Never auto-executed by hooks.
// Security invariants:
//   - shell: false everywhere (strict argv arrays, zero piped network scripts)
//   - scrubbed child environment (strips NODE_OPTIONS, LD_*, DYLD_*, BASH_ENV, ENV, PROMPT_COMMAND, GIT_*)
//   - symlink checks via lib/fs-safe.js on local shim resolution & binary install
//   - SHA-256 verification against SHA256SUMS.txt on prebuilt GitHub Release binaries
//   - CrewFlashMob ownership deferral when $CREW_CONFIG_DIR/graph-owner.json is owned by crew-flashmob
//   - compact --json output strictly capped at <= 8 KiB
//   - exit code 2 on unknown flags, categories, tools, or platforms

const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
const zlib = require('node:zlib');
const { spawnSync } = require('node:child_process');
const {
  atomicWriteFileSafe,
  assertNoSymlinkAncestors,
  assertRealOrMissingNoSymlink,
} = require('../lib/fs-safe');
const {
  CREW_GRAPH_BINARY,
  CREW_GRAPH_REPO_URL,
  FLASHMOB_OWNER,
  isTruthyFlag,
  readGraphOwner,
  resolveWindowsPathExts,
} = require('../hooks/tooling');
const { FRAMING, homeDir } = require('../hooks/lib');

const MAX_JSON_OUTPUT_BYTES = 8192;
const MAX_RELEASE_ARCHIVE_BYTES = 16 * 1024 * 1024;
const MAX_RELEASE_BINARY_BYTES = 32 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES = 64 * 1024;
const MAX_RELEASE_REDIRECTS = 5;
const DEFAULT_HTTPS_TIMEOUT_MS = 30000;
const DEFAULT_VERSION_TIMEOUT_MS = 3000;
const MIN_CREW_GRAPH_VERSION = '0.4.0';
const SEMVER_TOKEN_RE = /^v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})(?:-([0-9A-Za-z.-]{1,32}))?$/;
const CREW_GRAPH_RELEASE_BASE_URL = `${CREW_GRAPH_REPO_URL}/releases/latest/download`;
const ALLOWED_RELEASE_HOST_SET = Object.freeze(new Set([
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
  'github-releases.githubusercontent.com',
]));

const CREW_GRAPH_RELEASE_TARGETS = Object.freeze({
  'darwin:arm64': Object.freeze({
    target: 'aarch64-apple-darwin',
    assetName: 'crew-graph-aarch64-apple-darwin.tar.gz',
    archiveFormat: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'darwin:x64': Object.freeze({
    target: 'x86_64-apple-darwin',
    assetName: 'crew-graph-x86_64-apple-darwin.tar.gz',
    archiveFormat: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'linux:x64': Object.freeze({
    target: 'x86_64-unknown-linux-gnu',
    assetName: 'crew-graph-x86_64-unknown-linux-gnu.tar.gz',
    archiveFormat: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'linux:arm64': Object.freeze({
    target: 'aarch64-unknown-linux-gnu',
    assetName: 'crew-graph-aarch64-unknown-linux-gnu.tar.gz',
    archiveFormat: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'win32:x64': Object.freeze({
    target: 'x86_64-pc-windows-msvc',
    assetName: 'crew-graph-x86_64-pc-windows-msvc.zip',
    archiveFormat: 'zip',
    binaryName: 'crew-graph.exe',
  }),
});

const VALID_CATEGORIES = Object.freeze(new Set(['sbom', 'license', 'graph', 'web', 'core', 'optional', 'all']));
const CORE_CATEGORIES = Object.freeze(new Set(['sbom', 'license']));

const SCRUBBED_ENV_KEYS = Object.freeze(new Set([
  'NODE_OPTIONS',
  'NODE_PATH',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'DYLD_FRAMEWORK_PATH',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
  'IFS',
  'PYTHONSTARTUP',
  'PYTHONPATH',
  'RUBYOPT',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
  'GIT_CONFIG_PARAMETERS',
  'GIT_CONFIG_COUNT',
]));

const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);

const TOOL_CATALOG = Object.freeze({
  syft: Object.freeze({
    id: 'syft',
    category: 'sbom',
    optional: false,
    binaries: Object.freeze(['syft']),
    description: 'SBOM generator (SPDX / CycloneDX)',
  }),
  trivy: Object.freeze({
    id: 'trivy',
    category: 'sbom',
    optional: false,
    binaries: Object.freeze(['trivy']),
    description: 'SBOM, license & dependency scanner',
  }),
  'cargo-deny': Object.freeze({
    id: 'cargo-deny',
    category: 'license',
    optional: false,
    binaries: Object.freeze(['cargo-deny']),
    description: 'Rust Cargo license & policy checker',
  }),
  reuse: Object.freeze({
    id: 'reuse',
    category: 'license',
    optional: false,
    binaries: Object.freeze(['reuse']),
    description: 'FSFE REUSE SPDX header & license linter',
  }),
  'scancode-toolkit': Object.freeze({
    id: 'scancode-toolkit',
    category: 'optional',
    optional: true,
    binaries: Object.freeze(['scancode']),
    description: 'Deep source license & copyright scanner (optional)',
  }),
  'crew-graph': Object.freeze({
    id: 'crew-graph',
    category: 'graph',
    optional: true,
    binaries: Object.freeze([CREW_GRAPH_BINARY]),
    minVersion: MIN_CREW_GRAPH_VERSION,
    description: 'Standalone pure-Rust 25-language code-graph builder (AGPL-3.0-only) producing .crew/graph.json',
    homepage: CREW_GRAPH_REPO_URL,
  }),
  playwright: Object.freeze({
    id: 'playwright',
    category: 'web',
    optional: true,
    binaries: Object.freeze(['playwright']),
    description: 'Headless Chromium browser automation for live web privacy scanning (optional)',
  }),
});

// Each strategy specifies:
//   manager: key in PACKAGE_MANAGER_BINARIES
//   args: strict argv array passed with shell: false
//   needsRoot?: true when Linux system package manager requires root/sudo
//   note?: optional platform guidance
const TOOL_INSTALL_RECIPES = Object.freeze({
  syft: Object.freeze({
    homepage: 'https://github.com/anchore/syft',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'syft']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'syft']) }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'syft']), needsRoot: true }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze(['install', '--id', 'Anchore.Syft', '-e', '--accept-package-agreements', '--accept-source-agreements']),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'syft']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'syft', '-y']) }),
    ]),
  }),
  trivy: Object.freeze({
    homepage: 'https://trivy.dev/latest/getting-started/installation/',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'trivy']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'trivy']) }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'trivy']), needsRoot: true }),
      Object.freeze({ manager: 'dnf', args: Object.freeze(['install', '-y', 'trivy']), needsRoot: true }),
      Object.freeze({ manager: 'apt', args: Object.freeze(['install', '-y', 'trivy']), needsRoot: true }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze(['install', '--id', 'AquaSecurity.Trivy', '-e', '--accept-package-agreements', '--accept-source-agreements']),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'trivy']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'trivy', '-y']) }),
    ]),
  }),
  'cargo-deny': Object.freeze({
    homepage: 'https://embarkstudios.github.io/cargo-deny/',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'cargo-deny']) }),
      Object.freeze({ manager: 'cargo', args: Object.freeze(['install', '--locked', 'cargo-deny']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'cargo', args: Object.freeze(['install', '--locked', 'cargo-deny']) }),
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'cargo-deny']) }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'cargo-deny']), needsRoot: true }),
      Object.freeze({ manager: 'dnf', args: Object.freeze(['install', '-y', 'cargo-deny']), needsRoot: true }),
    ]),
    win32: Object.freeze([
      Object.freeze({ manager: 'cargo', args: Object.freeze(['install', '--locked', 'cargo-deny']) }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'cargo-deny']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'cargo-deny', '-y']) }),
    ]),
  }),
  reuse: Object.freeze({
    homepage: 'https://reuse.software/',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'reuse']) }),
      Object.freeze({ manager: 'uv', args: Object.freeze(['tool', 'install', 'reuse']) }),
      Object.freeze({ manager: 'pipx', args: Object.freeze(['install', 'reuse']) }),
      Object.freeze({ manager: 'pip', args: Object.freeze(['-m', 'pip', 'install', '--user', 'reuse']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'uv', args: Object.freeze(['tool', 'install', 'reuse']) }),
      Object.freeze({ manager: 'pipx', args: Object.freeze(['install', 'reuse']) }),
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'reuse']) }),
      Object.freeze({ manager: 'pip', args: Object.freeze(['-m', 'pip', 'install', '--user', 'reuse']) }),
      Object.freeze({ manager: 'apt', args: Object.freeze(['install', '-y', 'reuse']), needsRoot: true }),
      Object.freeze({ manager: 'dnf', args: Object.freeze(['install', '-y', 'reuse']), needsRoot: true }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'reuse']), needsRoot: true }),
    ]),
    win32: Object.freeze([
      Object.freeze({ manager: 'uv', args: Object.freeze(['tool', 'install', 'reuse']) }),
      Object.freeze({ manager: 'pipx', args: Object.freeze(['install', 'reuse']) }),
      Object.freeze({ manager: 'pip', args: Object.freeze(['-m', 'pip', 'install', '--user', 'reuse']) }),
    ]),
  }),
  'scancode-toolkit': Object.freeze({
    homepage: 'https://scancode-toolkit.readthedocs.io/',
    darwin: Object.freeze([
      Object.freeze({ manager: 'uv', args: Object.freeze(['tool', 'install', 'scancode-toolkit']) }),
      Object.freeze({ manager: 'pipx', args: Object.freeze(['install', 'scancode-toolkit']) }),
      Object.freeze({ manager: 'pip', args: Object.freeze(['-m', 'pip', 'install', '--user', 'scancode-toolkit']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'uv', args: Object.freeze(['tool', 'install', 'scancode-toolkit']) }),
      Object.freeze({ manager: 'pipx', args: Object.freeze(['install', 'scancode-toolkit']) }),
      Object.freeze({ manager: 'pip', args: Object.freeze(['-m', 'pip', 'install', '--user', 'scancode-toolkit']) }),
    ]),
    win32: Object.freeze([
      Object.freeze({ manager: 'uv', args: Object.freeze(['tool', 'install', 'scancode-toolkit']) }),
      Object.freeze({ manager: 'pipx', args: Object.freeze(['install', 'scancode-toolkit']) }),
      Object.freeze({ manager: 'pip', args: Object.freeze(['-m', 'pip', 'install', '--user', 'scancode-toolkit']) }),
    ]),
  }),
  'crew-graph': Object.freeze({
    homepage: CREW_GRAPH_REPO_URL,
    darwin: Object.freeze([
      Object.freeze({
        manager: 'cargo',
        args: Object.freeze(['install', '--git', `${CREW_GRAPH_REPO_URL}.git`, '--locked', 'crew-graph']),
        note: 'Builds crew-graph from source into ~/.cargo/bin; prebuilt SHA-256-verified binaries are also published at https://github.com/openasocket/crew-graph/releases/latest.',
      }),
    ]),
    linux: Object.freeze([
      Object.freeze({
        manager: 'cargo',
        args: Object.freeze(['install', '--git', `${CREW_GRAPH_REPO_URL}.git`, '--locked', 'crew-graph']),
        note: 'Builds crew-graph from source into ~/.cargo/bin; prebuilt SHA-256-verified binaries are also published at https://github.com/openasocket/crew-graph/releases/latest.',
      }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'cargo',
        args: Object.freeze(['install', '--git', `${CREW_GRAPH_REPO_URL}.git`, '--locked', 'crew-graph']),
        note: 'Builds crew-graph from source into %USERPROFILE%\\.cargo\\bin; prebuilt SHA-256-verified binaries are also published at https://github.com/openasocket/crew-graph/releases/latest.',
      }),
    ]),
  }),
  playwright: Object.freeze({
    homepage: 'https://playwright.dev/',
    darwin: Object.freeze([
      Object.freeze({
        manager: 'npm',
        args: Object.freeze(['install', '-g', 'playwright']),
        note: 'Run `playwright install chromium` afterward to provision the headless Chromium binary.',
      }),
    ]),
    linux: Object.freeze([
      Object.freeze({
        manager: 'npm',
        args: Object.freeze(['install', '-g', 'playwright']),
        note: 'Run `playwright install chromium` afterward to provision the headless Chromium binary.',
      }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'npm',
        args: Object.freeze(['install', '-g', 'playwright']),
        note: 'Run `playwright install chromium` afterward to provision the headless Chromium binary.',
      }),
    ]),
  }),
});

const PACKAGE_MANAGER_BINARIES = Object.freeze({
  brew: Object.freeze(['brew']),
  cargo: Object.freeze(['cargo']),
  npm: Object.freeze(['npm']),
  uv: Object.freeze(['uv']),
  pipx: Object.freeze(['pipx']),
  pip: Object.freeze(['python3', 'python', 'py']),
  apt: Object.freeze(['apt-get']),
  dnf: Object.freeze(['dnf']),
  pacman: Object.freeze(['pacman']),
  winget: Object.freeze(['winget']),
  scoop: Object.freeze(['scoop']),
  choco: Object.freeze(['choco']),
  sudo: Object.freeze(['sudo']),
});

const LINUXBREW_BIN_DIR = path.join('/', 'home', 'linuxbrew', '.linuxbrew', 'bin');

function scrubChildEnv(env = process.env) {
  const clean = {};
  for (const [k, v] of Object.entries(env || {})) {
    const upper = k.toUpperCase();
    if (
      SCRUBBED_ENV_KEYS.has(upper) ||
      upper.startsWith('BASH_FUNC_') ||
      upper.startsWith('LD_') ||
      upper.startsWith('DYLD_')
    ) {
      continue;
    }
    clean[k] = v;
  }
  return clean;
}

function findExecutable(binName, env = process.env, options = {}) {
  if (typeof binName !== 'string' || !/^[A-Za-z0-9._-]+$/.test(binName)) {
    return null;
  }
  const platform = options.platform || process.platform;
  const isWin = platform === 'win32';
  const home = homeDir(env);
  const pathSep = isWin ? ';' : ':';
  const rawPath = (env && (env.PATH || env.Path)) || '';
  const rawDirs = String(rawPath).split(pathSep).filter(Boolean);
  const extraDirs = options.includeDefaultDirs === false
    ? []
    : (isWin
      ? [
        path.join(home, 'scoop', 'shims'),
        path.join(home, '.cargo', 'bin'),
        path.join(home, '.local', 'bin'),
      ]
      : [
        '/opt/homebrew/bin',
        '/usr/local/bin',
        LINUXBREW_BIN_DIR,
        path.join(home, '.cargo', 'bin'),
        path.join(home, '.local', 'bin'),
      ]);
  const dirs = [...new Set([...rawDirs, ...extraDirs])];
  const exts = isWin ? resolveWindowsPathExts(env) : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binName}${ext}` : binName);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      } catch {
        // continue scanning candidate directories
      }
    }
  }
  return null;
}

function detectPackageManagers(env = process.env, options = {}) {
  const platform = options.platform || process.platform;
  const detected = {};
  for (const [mgr, bins] of Object.entries(PACKAGE_MANAGER_BINARIES)) {
    for (const bin of bins) {
      const found = findExecutable(bin, env, {
        platform,
        includeDefaultDirs: options.includeDefaultDirs,
      });
      if (found) {
        detected[mgr] = found;
        break;
      }
    }
  }
  return detected;
}

function detectToolBinary(toolId, env = process.env, options = {}) {
  if (!hasOwn(TOOL_CATALOG, toolId)) return null;
  const spec = TOOL_CATALOG[toolId];
  if (!spec) return null;
  for (const bin of spec.binaries) {
    const found = findExecutable(bin, env, options);
    if (found) return found;
  }
  return null;
}

function normalizePlatform(rawPlatform) {
  const p = String(rawPlatform || process.platform).trim().toLowerCase();
  if (p === 'macos' || p === 'mac' || p === 'osx' || p === 'darwin') return 'darwin';
  if (p === 'linux') return 'linux';
  if (p === 'windows' || p === 'win' || p === 'win32') return 'win32';
  throw new Error(`Unsupported platform "${rawPlatform}". Expected darwin, linux, or win32.`);
}

function resolveCrewGraphReleaseAsset(platform = process.platform, arch = process.arch) {
  const plat = normalizePlatform(platform);
  const effectiveArch = arch || (plat === 'win32' ? 'x64' : process.arch);
  const key = `${plat}:${String(effectiveArch).trim().toLowerCase()}`;
  const spec = hasOwn(CREW_GRAPH_RELEASE_TARGETS, key) ? CREW_GRAPH_RELEASE_TARGETS[key] : null;
  if (!spec) return null;
  return {
    ...spec,
    platform: plat,
    arch: String(effectiveArch).trim().toLowerCase(),
    releaseUrl: `${CREW_GRAPH_RELEASE_BASE_URL}/${spec.assetName}`,
    checksumsUrl: `${CREW_GRAPH_RELEASE_BASE_URL}/SHA256SUMS.txt`,
  };
}

function validateReleaseHttpsUrl(rawUrl, allowedHosts = ALLOWED_RELEASE_HOST_SET) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || ''));
  } catch {
    throw new Error(`Invalid release download URL: ${String(rawUrl)}`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`Refusing non-HTTPS release URL: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Refusing release URL containing embedded credentials');
  }
  const host = parsed.hostname.toLowerCase();
  if (!allowedHosts.has(host)) {
    throw new Error(`Refusing untrusted release host "${host}"`);
  }
  return parsed;
}

function isEnclaveBlocked(env = process.env, options = {}) {
  return Boolean(
    options === true ||
    (options && options.enclave === true) ||
    (env && (isTruthyFlag(env.REDLINE_ENCLAVE) || isTruthyFlag(env.CREW_ENCLAVE) || isTruthyFlag(env.CREW_NO_NETWORK)))
  );
}

function parseSemverParts(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 64) return null;
  const m = trimmed.match(SEMVER_TOKEN_RE);
  if (!m) return null;
  const major = Number.parseInt(m[1], 10);
  const minor = Number.parseInt(m[2], 10);
  const patch = Number.parseInt(m[3], 10);
  const prerelease = m[4] || '';
  return {
    major,
    minor,
    patch,
    prerelease,
    normalized: `${major}.${minor}.${patch}${prerelease ? `-${prerelease}` : ''}`,
  };
}

function parseCrewGraphVersion(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const bounded = raw.slice(0, 512);
  for (const tok of bounded.split(/[\s,();]+/)) {
    if (!tok) continue;
    const parsed = parseSemverParts(tok);
    if (parsed) return parsed.normalized;
  }
  return null;
}

function compareSemver(a, b) {
  const pa = parseSemverParts(String(a || ''));
  const pb = parseSemverParts(String(b || ''));
  if (!pa || !pb) return null;
  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;
  if (pa.prerelease === pb.prerelease) return 0;
  if (!pa.prerelease) return 1;
  if (!pb.prerelease) return -1;
  return pa.prerelease < pb.prerelease ? -1 : 1;
}

// Offline binary version probe (`crew-graph --version`, shell: false, scrubbed env).
function getCrewGraphVersion(binPath, options = {}) {
  if (typeof binPath !== 'string' || !binPath.trim()) return null;
  const env = options.env || process.env;
  const spawnFn = typeof options.spawnFn === 'function' ? options.spawnFn : spawnSync;
  const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0
    ? Math.min(options.timeoutMs, 10000)
    : DEFAULT_VERSION_TIMEOUT_MS;
  try {
    const res = spawnFn(binPath, ['--version'], {
      encoding: 'utf8',
      shell: false,
      env: scrubChildEnv(env),
      timeout: timeoutMs,
      maxBuffer: 16 * 1024,
    });
    if (!res || res.error || res.status !== 0) return null;
    return parseCrewGraphVersion(`${String(res.stdout || '')}\n${String(res.stderr || '')}`);
  } catch {
    return null;
  }
}

function fetchHttpsBufferAsync(rawUrl, options = {}) {
  if (isEnclaveBlocked(options.env || process.env, options)) {
    return Promise.reject(new Error('Refusing network release download in enclave offline mode'));
  }
  const maxBytes = Number(options.maxBytes) > 0 ? Number(options.maxBytes) : MAX_RELEASE_ARCHIVE_BYTES;
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : DEFAULT_HTTPS_TIMEOUT_MS;
  const maxRedirects = Number.isInteger(options.maxRedirects) ? options.maxRedirects : MAX_RELEASE_REDIRECTS;
  const allowedHosts = options.allowedHosts instanceof Set ? options.allowedHosts : ALLOWED_RELEASE_HOST_SET;
  const httpsGet = options.httpsGetFn || https.get;

  return new Promise((resolve, reject) => {
    const step = (targetUrl, redirectsLeft) => {
      let parsedUrl;
      try {
        parsedUrl = validateReleaseHttpsUrl(targetUrl, allowedHosts);
      } catch (err) {
        reject(err);
        return;
      }

      let settled = false;
      const doneErr = (err) => {
        if (settled) return;
        settled = true;
        reject(err);
      };
      const doneOk = (buf) => {
        if (settled) return;
        settled = true;
        resolve(buf);
      };

      const req = httpsGet(
        parsedUrl,
        {
          headers: {
            'User-Agent': 'redline-install-tools',
            Accept: 'application/octet-stream, text/plain, */*',
          },
          rejectUnauthorized: true,
          timeout: timeoutMs,
        },
        (res) => {
          const status = Number(res.statusCode || 0);
          if (status >= 300 && status < 400) {
            res.resume();
            if (redirectsLeft <= 0) {
              doneErr(new Error(`Too many redirects while downloading ${parsedUrl.hostname}`));
              return;
            }
            const loc = res.headers && res.headers.location;
            if (!loc || typeof loc !== 'string') {
              doneErr(new Error(`Redirect status ${status} missing Location header`));
              return;
            }
            let nextUrl;
            try {
              nextUrl = new URL(loc, parsedUrl).toString();
            } catch {
              doneErr(new Error(`Invalid redirect target: ${loc}`));
              return;
            }
            step(nextUrl, redirectsLeft - 1);
            return;
          }
          if (status !== 200) {
            res.resume();
            doneErr(new Error(`HTTP ${status} downloading ${parsedUrl.pathname}`));
            return;
          }
          const chunks = [];
          let total = 0;
          res.on('data', (chunk) => {
            total += chunk.length;
            if (total > maxBytes) {
              res.destroy();
              doneErr(new Error(`Release download exceeded ${maxBytes} bytes`));
              return;
            }
            chunks.push(chunk);
          });
          res.on('error', doneErr);
          res.on('end', () => doneOk(Buffer.concat(chunks, total)));
        }
      );
      req.on('timeout', () => {
        req.destroy(new Error(`HTTPS download timed out after ${timeoutMs}ms`));
      });
      req.on('error', doneErr);
    };

    step(rawUrl, maxRedirects);
  });
}

function parseSha256Sums(checksumsText, assetName) {
  if (typeof checksumsText !== 'string' || !checksumsText.trim()) return null;
  for (const rawLine of checksumsText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = line.match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/);
    if (!match) continue;
    const fileToken = path.basename(match[2].trim());
    if (fileToken === assetName) {
      return match[1].toLowerCase();
    }
  }
  return null;
}

function extractBinaryFromTarGz(archiveBuffer, binaryName, maxBinaryBytes = MAX_RELEASE_BINARY_BYTES) {
  const tarBuf = zlib.gunzipSync(archiveBuffer, { maxOutputLength: maxBinaryBytes + 65536 });
  let offset = 0;
  while (offset + 512 <= tarBuf.length) {
    const header = tarBuf.subarray(offset, offset + 512);
    let allZero = true;
    for (let i = 0; i < 512; i += 1) {
      if (header[i] !== 0) {
        allZero = false;
        break;
      }
    }
    if (allZero) break;

    const rawName = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const rawPrefix = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '');
    const entryName = rawPrefix ? `${rawPrefix}/${rawName}` : rawName;
    const sizeOctal = header.subarray(124, 136).toString('utf8').replace(/\0.*$/, '').trim();
    const typeFlag = String.fromCharCode(header[156]);
    const size = sizeOctal ? parseInt(sizeOctal, 8) : 0;
    if (!Number.isFinite(size) || size < 0 || offset + 512 + size > tarBuf.length) {
      throw new Error('Malformed tar archive header in crew-graph release asset');
    }
    const dataStart = offset + 512;
    const isRegular = typeFlag === '0' || typeFlag === '\0';
    if (isRegular && path.basename(entryName) === binaryName) {
      if (size === 0 || size > maxBinaryBytes) {
        throw new Error(`Invalid extracted crew-graph binary size (${size} bytes)`);
      }
      return Buffer.from(tarBuf.subarray(dataStart, dataStart + size));
    }
    offset = dataStart + Math.ceil(size / 512) * 512;
  }
  throw new Error(`Binary "${binaryName}" not found inside .tar.gz release archive`);
}

function extractBinaryFromZip(archiveBuffer, binaryName, maxBinaryBytes = MAX_RELEASE_BINARY_BYTES) {
  let eocdOffset = -1;
  const minOffset = Math.max(0, archiveBuffer.length - 65557);
  for (let i = archiveBuffer.length - 22; i >= minOffset; i -= 1) {
    if (archiveBuffer.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new Error('Malformed zip archive: missing End of Central Directory');
  }
  const cdCount = archiveBuffer.readUInt16LE(eocdOffset + 10);
  const cdOffset = archiveBuffer.readUInt32LE(eocdOffset + 16);
  let ptr = cdOffset;

  for (let idx = 0; idx < cdCount; idx += 1) {
    if (ptr + 46 > archiveBuffer.length || archiveBuffer.readUInt32LE(ptr) !== 0x02014b50) {
      throw new Error('Malformed zip central directory header');
    }
    const method = archiveBuffer.readUInt16LE(ptr + 10);
    const compSize = archiveBuffer.readUInt32LE(ptr + 20);
    const uncompSize = archiveBuffer.readUInt32LE(ptr + 24);
    const nameLen = archiveBuffer.readUInt16LE(ptr + 28);
    const extraLen = archiveBuffer.readUInt16LE(ptr + 30);
    const commentLen = archiveBuffer.readUInt16LE(ptr + 32);
    const localOffset = archiveBuffer.readUInt32LE(ptr + 42);
    const entryName = archiveBuffer.subarray(ptr + 46, ptr + 46 + nameLen).toString('utf8');
    ptr += 46 + nameLen + extraLen + commentLen;

    if (path.basename(entryName) !== binaryName) continue;
    if (uncompSize === 0 || uncompSize > maxBinaryBytes) {
      throw new Error(`Invalid extracted crew-graph binary size (${uncompSize} bytes)`);
    }
    if (localOffset + 30 > archiveBuffer.length || archiveBuffer.readUInt32LE(localOffset) !== 0x04034b50) {
      throw new Error('Malformed zip local file header');
    }
    const lNameLen = archiveBuffer.readUInt16LE(localOffset + 26);
    const lExtraLen = archiveBuffer.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    const compBuf = archiveBuffer.subarray(dataStart, dataStart + compSize);
    let extracted;
    if (method === 0) {
      extracted = Buffer.from(compBuf);
    } else if (method === 8) {
      extracted = zlib.inflateRawSync(compBuf, { maxOutputLength: maxBinaryBytes });
    } else {
      throw new Error(`Unsupported zip compression method ${method} for ${binaryName}`);
    }
    if (extracted.length !== uncompSize) {
      throw new Error(`Zip size mismatch for ${binaryName}: expected ${uncompSize}, got ${extracted.length}`);
    }
    return extracted;
  }
  throw new Error(`Binary "${binaryName}" not found inside .zip release archive`);
}

function extractCrewGraphBinary(archiveBuffer, releaseAsset) {
  if (!Buffer.isBuffer(archiveBuffer) || archiveBuffer.length === 0) {
    throw new Error('Empty crew-graph release archive');
  }
  if (releaseAsset.archiveFormat === 'tar.gz') {
    return extractBinaryFromTarGz(archiveBuffer, releaseAsset.binaryName);
  }
  if (releaseAsset.archiveFormat === 'zip') {
    return extractBinaryFromZip(archiveBuffer, releaseAsset.binaryName);
  }
  throw new Error(`Unsupported crew-graph archive format: ${releaseAsset.archiveFormat}`);
}

async function installCrewGraphFromRelease(options = {}) {
  const env = options.env || process.env;
  const platform = normalizePlatform(options.platform || process.platform);
  const arch = options.arch || (platform === 'win32' ? 'x64' : process.arch);
  const releaseAsset = resolveCrewGraphReleaseAsset(platform, arch);
  if (!releaseAsset) {
    throw new Error(`No prebuilt crew-graph release asset for ${platform}/${arch}`);
  }
  if (isEnclaveBlocked(env, options)) {
    throw new Error('Refusing network release download in enclave offline mode');
  }

  const installDir = path.resolve(
    options.installDir || path.join(homeDir(env), '.local', 'bin')
  );
  const destPath = path.join(installDir, releaseAsset.binaryName);
  assertNoSymlinkAncestors(installDir, 'crew-graph install dir');
  const existingDir = assertRealOrMissingNoSymlink(installDir, 'crew-graph install dir');
  if (existingDir && !existingDir.isDirectory()) {
    throw new Error(`Refusing non-directory crew-graph install path: ${installDir}`);
  }
  assertRealOrMissingNoSymlink(destPath, 'crew-graph binary');

  const fetchOpts = {
    env,
    enclave: options.enclave,
    timeoutMs: options.timeoutMs || DEFAULT_HTTPS_TIMEOUT_MS,
    httpsGetFn: options.httpsGetFn,
  };
  const checksumsBuf = await fetchHttpsBufferAsync(releaseAsset.checksumsUrl, {
    ...fetchOpts,
    maxBytes: MAX_CHECKSUMS_BYTES,
  });
  const expectedSha256 = parseSha256Sums(checksumsBuf.toString('utf8'), releaseAsset.assetName);
  if (!expectedSha256) {
    throw new Error(`Missing SHA-256 checksum entry for ${releaseAsset.assetName} in SHA256SUMS.txt`);
  }

  const archiveBuf = await fetchHttpsBufferAsync(releaseAsset.releaseUrl, {
    ...fetchOpts,
    maxBytes: MAX_RELEASE_ARCHIVE_BYTES,
  });
  const actualSha256 = crypto.createHash('sha256').update(archiveBuf).digest('hex').toLowerCase();
  if (actualSha256 !== expectedSha256) {
    throw new Error(
      `SHA-256 verification failed for ${releaseAsset.assetName}: expected ${expectedSha256}, got ${actualSha256}`
    );
  }

  const binaryBuf = extractCrewGraphBinary(archiveBuf, releaseAsset);
  atomicWriteFileSafe(destPath, binaryBuf, {
    mode: 0o755,
    dirMode: 0o755,
    label: 'crew-graph binary',
  });

  return {
    ok: true,
    installedPath: destPath,
    sha256: actualSha256,
    assetName: releaseAsset.assetName,
    releaseUrl: releaseAsset.releaseUrl,
  };
}

function selectTargetTools({ tools = [], categories = [], defaultScope = 'core' } = {}) {
  const allIds = Object.keys(TOOL_CATALOG);

  for (const cat of categories) {
    if (!VALID_CATEGORIES.has(cat)) {
      throw new Error(`Unknown category "${cat}". Valid categories: sbom, license, graph, web, core, optional, all`);
    }
  }

  if (tools.length > 0) {
    const unknown = tools.filter((id) => !hasOwn(TOOL_CATALOG, id));
    if (unknown.length > 0) {
      throw new Error(`Unknown tool ID(s): ${unknown.join(', ')}. Valid IDs: ${allIds.join(', ')}`);
    }
    return [...new Set(tools)];
  }

  if (categories.length === 0) {
    if (defaultScope === 'all') return allIds;
    return allIds.filter((id) => CORE_CATEGORIES.has(TOOL_CATALOG[id].category));
  }

  if (categories.includes('all')) {
    return allIds;
  }

  const wantedCats = new Set();
  for (const cat of categories) {
    if (cat === 'core') {
      for (const c of CORE_CATEGORIES) wantedCats.add(c);
    } else {
      wantedCats.add(cat);
    }
  }
  return allIds.filter((id) => wantedCats.has(TOOL_CATALOG[id].category));
}

function resolveInstallCommand(toolId, {
  platform = process.platform,
  arch = null,
  managers = {},
  noSudo = false,
  preferCargo = false,
  isRoot = (typeof process.getuid === 'function' ? process.getuid() === 0 : false),
} = {}) {
  const plat = normalizePlatform(platform);
  if (!hasOwn(TOOL_INSTALL_RECIPES, toolId)) return null;
  const recipe = TOOL_INSTALL_RECIPES[toolId];
  if (!recipe) return null;

  if (toolId === 'crew-graph' && !preferCargo) {
    const effectiveArch = arch || (plat === 'win32' ? 'x64' : process.arch);
    const releaseAsset = resolveCrewGraphReleaseAsset(plat, effectiveArch);
    if (releaseAsset) {
      const cargoFallback = managers.cargo
        ? {
          manager: 'cargo',
          binary: managers.cargo,
          args: ['install', '--git', `${CREW_GRAPH_REPO_URL}.git`, '--locked', 'crew-graph'],
          display: `${path.basename(managers.cargo)} install --git ${CREW_GRAPH_REPO_URL}.git --locked crew-graph`,
        }
        : null;
      return {
        manager: 'github-release',
        binary: 'github-release',
        args: [releaseAsset.releaseUrl, releaseAsset.checksumsUrl],
        needsRoot: false,
        display: `download ${releaseAsset.assetName} (SHA-256 verified from openasocket/crew-graph)`,
        note: 'Downloads SHA-256-verified prebuilt crew-graph binary into ~/.local/bin (falls back to cargo install --git https://github.com/openasocket/crew-graph.git --locked crew-graph).',
        homepage: recipe.homepage,
        releaseAsset,
        cargoFallback,
      };
    }
  }

  const strategies = recipe[plat] || [];
  let skippedRootCount = 0;

  for (const strat of strategies) {
    const mgrBin = managers[strat.manager];
    if (!mgrBin) continue;

    if (strat.needsRoot && plat === 'linux' && !isRoot) {
      if (noSudo || !managers.sudo) {
        skippedRootCount += 1;
        continue;
      }
      return {
        manager: strat.manager,
        binary: managers.sudo,
        args: ['--', mgrBin, ...strat.args],
        needsRoot: true,
        display: `sudo ${path.basename(mgrBin)} ${strat.args.join(' ')}`,
        note: strat.note || null,
        homepage: recipe.homepage,
      };
    }

    return {
      manager: strat.manager,
      binary: mgrBin,
      args: [...strat.args],
      needsRoot: Boolean(strat.needsRoot),
      display: `${path.basename(mgrBin)} ${strat.args.join(' ')}`,
      note: strat.note || null,
      homepage: recipe.homepage,
    };
  }

  const note = skippedRootCount > 0 && noSudo
    ? `Skipped root-only manager(s) due to --no-sudo for ${toolId} on ${plat}. Install via user-space manager or manually: ${recipe.homepage}`
    : `No supported package manager found on PATH for ${toolId} on ${plat}. Install manually: ${recipe.homepage}`;

  return {
    manager: null,
    binary: null,
    args: [],
    needsRoot: false,
    display: null,
    note,
    homepage: recipe.homepage,
    suggestedManagers: [...new Set(strategies.map((s) => s.manager))],
  };
}

function readGraphOwnerSafe(env = process.env, crewConfigDir = null) {
  try {
    return readGraphOwner({ env, crewConfigDir });
  } catch (err) {
    if (err && err.code === 'SYMLINK_REJECTED') {
      return {
        exists: true,
        owner: null,
        ownedByFlashmob: false,
        symlinkRejected: true,
        ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
      };
    }
    return {
      exists: false,
      owner: null,
      ownedByFlashmob: false,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
    };
  }
}

function buildInstallPlan(options = {}) {
  const env = options.env || process.env;
  const platform = normalizePlatform(options.platform || process.platform);
  const arch = options.arch || (platform === 'win32' ? 'x64' : process.arch);
  const managers = options.managers || detectPackageManagers(env, {
    platform,
    includeDefaultDirs: options.includeDefaultDirs,
  });
  const selectedIds = selectTargetTools({
    tools: options.tools || [],
    categories: options.categories || [],
    defaultScope: options.defaultScope || (options.checkOnly ? 'all' : 'core'),
  });
  const noSudo = Boolean(options.noSudo);
  const preferCargo = Boolean(options.preferCargo);
  const upgrade = Boolean(options.upgrade);
  const enclave = isEnclaveBlocked(env, { enclave: Boolean(options.enclave) });
  const isRoot = typeof options.isRoot === 'boolean'
    ? options.isRoot
    : (typeof process.getuid === 'function' ? process.getuid() === 0 : false);
  const graphOwner = readGraphOwnerSafe(env, options.crewConfigDir || null);

  const items = selectedIds.map((id) => {
    const spec = TOOL_CATALOG[id];
    const installedPath = options.skipDetectInstalled
      ? null
      : detectToolBinary(id, env, { platform, includeDefaultDirs: options.includeDefaultDirs });
    const minVersion = spec.minVersion || null;
    const installedVersion =
      installedPath && id === 'crew-graph' && !options.skipVersionProbe
        ? getCrewGraphVersion(installedPath, { env, spawnFn: options.versionSpawnFn })
        : null;
    const outdated = Boolean(
      installedVersion && minVersion && compareSemver(installedVersion, minVersion) < 0
    );

    if (id === 'crew-graph' && graphOwner.ownedByFlashmob) {
      const upgradeHint = outdated || upgrade;
      return {
        id,
        category: spec.category,
        optional: spec.optional,
        binaries: [...spec.binaries],
        installed: Boolean(installedPath),
        installedPath: installedPath || null,
        ...(minVersion ? { installedVersion, minVersion, outdated } : {}),
        action: 'delegated-to-owner',
        managedBy: FLASHMOB_OWNER,
        manager: FLASHMOB_OWNER,
        binary: null,
        args: [],
        needsRoot: false,
        command: upgradeHint ? 'crew-flashmob graph upgrade' : 'crew-flashmob graph refresh',
        note: upgradeHint
          ? `Graph tooling is owned by crew-flashmob ($CREW_CONFIG_DIR/graph-owner.json); upgrade via \`crew-flashmob graph upgrade\` (min v${minVersion}).`
          : 'Graph tooling is owned by crew-flashmob ($CREW_CONFIG_DIR/graph-owner.json); RedLine yields graph management and reads .crew/graph.json read-only.',
        homepage: CREW_GRAPH_REPO_URL,
        suggestedManagers: [],
      };
    }

    const plan = resolveInstallCommand(id, { platform, arch, managers, noSudo, preferCargo, isRoot });
    const wantsUpgrade = Boolean(installedPath && upgrade);
    const effectiveArgs = plan
      ? (wantsUpgrade && plan.manager === 'cargo' && !plan.args.includes('--force')
        ? [...plan.args.slice(0, -1), '--force', plan.args[plan.args.length - 1]]
        : [...plan.args])
      : [];
    const effectiveCommand = plan && plan.display
      ? (wantsUpgrade && plan.manager === 'cargo' && !plan.args.includes('--force')
        ? `${path.basename(plan.binary)} ${effectiveArgs.join(' ')}`
        : plan.display)
      : null;
    const effectiveCargoFallback = plan && plan.cargoFallback
      ? (wantsUpgrade && !plan.cargoFallback.args.includes('--force')
        ? {
          ...plan.cargoFallback,
          args: [...plan.cargoFallback.args.slice(0, -1), '--force', plan.cargoFallback.args[plan.cargoFallback.args.length - 1]],
          display: `${path.basename(plan.cargoFallback.binary)} ${[...plan.cargoFallback.args.slice(0, -1), '--force', plan.cargoFallback.args[plan.cargoFallback.args.length - 1]].join(' ')}`,
        }
        : plan.cargoFallback)
      : null;

    let action;
    if (installedPath && !wantsUpgrade) {
      action = 'already-installed';
    } else if (enclave) {
      action = 'blocked-enclave';
    } else if (plan && plan.binary) {
      action = wantsUpgrade ? 'upgrade' : 'install';
    } else {
      action = 'manual-required';
    }

    return {
      id,
      category: spec.category,
      optional: spec.optional,
      binaries: [...spec.binaries],
      installed: Boolean(installedPath),
      installedPath: installedPath || null,
      ...(minVersion ? { installedVersion, minVersion, outdated } : {}),
      action,
      managedBy: id === 'crew-graph' ? 'redline' : null,
      manager: plan ? plan.manager : null,
      binary: plan ? plan.binary : null,
      args: effectiveArgs,
      needsRoot: Boolean(plan && plan.needsRoot),
      command: effectiveCommand,
      note: action === 'blocked-enclave'
        ? `Remote ${wantsUpgrade ? 'upgrade' : 'install'} blocked in enclave/no-network mode.`
        : (plan ? plan.note : null),
      homepage: plan ? plan.homepage : null,
      suggestedManagers: (plan && plan.suggestedManagers) || [],
      ...(plan && plan.releaseAsset ? { releaseAsset: plan.releaseAsset } : {}),
      ...(effectiveCargoFallback ? { cargoFallback: effectiveCargoFallback } : {}),
    };
  });

  return {
    framing: FRAMING,
    platform,
    arch,
    enclave,
    upgrade,
    graphOwner: graphOwner.ownedByFlashmob ? FLASHMOB_OWNER : (graphOwner.owner || 'redline'),
    managers: Object.keys(managers).sort(),
    totalSelected: items.length,
    alreadyInstalled: items.filter((i) => i.installed && i.action === 'already-installed').length,
    outdatedCount: items.filter((i) => Boolean(i.outdated)).length,
    delegatedToOwner: items.filter((i) => i.action === 'delegated-to-owner').length,
    toInstall: items.filter((i) => i.action === 'install' || i.action === 'upgrade').length,
    blockedEnclave: items.filter((i) => i.action === 'blocked-enclave').length,
    manualRequired: items.filter((i) => i.action === 'manual-required').length,
    items,
  };
}

function resolveWindowsSafeInvocation(binary, args, env = process.env, options = {}) {
  const platform = options.platform || process.platform;
  if (platform !== 'win32' || typeof binary !== 'string') {
    return { binary, args };
  }
  const lower = binary.toLowerCase();
  if (!lower.endsWith('.cmd') && !lower.endsWith('.bat')) {
    return { binary, args };
  }
  // Fail closed on symlinked shim directories or symlinked sibling .ps1 shims (never invoke raw .cmd/.bat with shell: false)
  const siblingPs1 = binary.slice(0, -4) + '.ps1';
  assertNoSymlinkAncestors(path.dirname(siblingPs1), 'windows ps1 shim parent');
  const st = assertRealOrMissingNoSymlink(siblingPs1, 'windows ps1 shim');
  if (!st || !st.isFile()) {
    const err = new Error(
      `Refusing to invoke Windows batch shim "${path.basename(binary)}" without a verified non-symlink sibling .ps1`
    );
    err.code = 'WINDOWS_SHIM_REJECTED';
    throw err;
  }
  const pwsh = findExecutable('pwsh', env, { platform, includeDefaultDirs: options.includeDefaultDirs })
    || findExecutable('powershell', env, { platform, includeDefaultDirs: options.includeDefaultDirs });
  if (!pwsh) {
    const err = new Error(
      `Refusing to invoke Windows shim "${path.basename(binary)}": no absolute pwsh or powershell executable found on PATH`
    );
    err.code = 'WINDOWS_SHIM_REJECTED';
    throw err;
  }
  return {
    binary: pwsh,
    args: ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', siblingPs1, ...args],
  };
}

function executeInstallPlan(plan, options = {}) {
  const dryRun = Boolean(options.dryRun);
  const env = scrubChildEnv(options.env || process.env);
  const spawnFn = options.spawnFn || spawnSync;
  const failFast = Boolean(options.failFast);
  const timeoutMs = Math.max(10000, Number(options.timeoutMs) || 300000);
  const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;

  const results = [];
  for (const item of plan.items) {
    if (item.action === 'delegated-to-owner') {
      const rec = { ...item, status: 'managed-by-crew-flashmob', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (item.action === 'already-installed') {
      const rec = { ...item, status: 'skipped-installed', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (item.action === 'blocked-enclave') {
      const rec = { ...item, status: 'blocked-enclave', ok: false };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (item.action === 'manual-required' || !item.binary) {
      const rec = { ...item, status: 'manual-required', ok: false };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (dryRun) {
      const rec = { ...item, status: item.action === 'upgrade' ? 'would-upgrade' : 'would-install', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }

    if (item.manager === 'github-release') {
      if (item.cargoFallback && item.cargoFallback.binary) {
        const fbRes = spawnFn(item.cargoFallback.binary, item.cargoFallback.args, {
          env,
          encoding: 'utf8',
          timeout: timeoutMs,
          maxBuffer: 16 * 1024 * 1024,
          shell: false,
          stdio: options.inheritStdio ? 'inherit' : ['ignore', 'pipe', 'pipe'],
        });
        const fbOk = !fbRes.error && fbRes.status === 0;
        const fbRec = {
          ...item,
          manager: 'cargo',
          command: item.cargoFallback.display,
          status: fbOk ? 'installed' : 'failed',
          ok: fbOk,
          exitCode: typeof fbRes.status === 'number' ? fbRes.status : -1,
          error: fbRes.error
            ? String(fbRes.error.message).slice(0, 240)
            : (!fbOk ? String(fbRes.stderr || fbRes.stdout || '').trim().slice(0, 240) : null),
        };
        results.push(fbRec);
        if (onProgress) onProgress(fbRec);
        if (!fbOk && failFast) break;
        continue;
      }
      const rec = {
        ...item,
        status: 'manual-required',
        ok: false,
        note: `Prebuilt release download requires async CLI execution (run \`node scripts/install-tools.js --tools ${item.id}\`) or cargo on PATH.`,
      };
      results.push(rec);
      if (onProgress) onProgress(rec);
      if (failFast) break;
      continue;
    }

    let inv;
    try {
      inv = resolveWindowsSafeInvocation(item.binary, item.args, env, { platform: plan.platform });
    } catch (err) {
      const rec = {
        ...item,
        status: 'failed',
        ok: false,
        exitCode: -1,
        error: String((err && err.message) || err).slice(0, 240),
      };
      results.push(rec);
      if (onProgress) onProgress(rec);
      if (failFast) break;
      continue;
    }
    const res = spawnFn(inv.binary, inv.args, {
      env,
      encoding: 'utf8',
      timeout: timeoutMs,
      maxBuffer: 16 * 1024 * 1024,
      shell: false,
      stdio: options.inheritStdio ? 'inherit' : ['ignore', 'pipe', 'pipe'],
    });
    const ok = !res.error && res.status === 0;
    const rec = {
      ...item,
      status: ok ? 'installed' : 'failed',
      ok,
      exitCode: typeof res.status === 'number' ? res.status : -1,
      error: res.error
        ? String(res.error.message).slice(0, 240)
        : (!ok ? String(res.stderr || res.stdout || '').trim().slice(0, 240) : null),
    };
    results.push(rec);
    if (onProgress) onProgress(rec);
    if (!ok && failFast) break;
  }

  const installedCount = results.filter((r) => r.status === 'installed').length;
  const failedCount = results.filter((r) => r.status === 'failed').length;
  const manualCount = results.filter((r) => r.status === 'manual-required').length;
  const delegatedCount = results.filter((r) => r.status === 'managed-by-crew-flashmob').length;
  const blockedEnclaveCount = results.filter((r) => r.status === 'blocked-enclave').length;
  return {
    framing: FRAMING,
    platform: plan.platform,
    graphOwner: plan.graphOwner || 'redline',
    enclave: Boolean(plan.enclave),
    upgrade: Boolean(plan.upgrade),
    dryRun,
    managers: plan.managers,
    summary: {
      total: plan.totalSelected,
      alreadyInstalled: plan.alreadyInstalled,
      outdatedCount: results.filter((r) => Boolean(r.outdated)).length,
      delegatedToOwner: delegatedCount,
      installed: installedCount,
      wouldInstall: results.filter((r) => r.status === 'would-install').length,
      wouldUpgrade: results.filter((r) => r.status === 'would-upgrade').length,
      blockedEnclave: blockedEnclaveCount,
      failed: failedCount,
      manualRequired: manualCount,
    },
    results,
  };
}

async function executeInstallPlanAsync(plan, options = {}) {
  if (options.dryRun) {
    return executeInstallPlan(plan, options);
  }
  const hasReleaseItems = (plan.items || []).some(
    (item) => (item.action === 'install' || item.action === 'upgrade') && item.manager === 'github-release'
  );
  if (!hasReleaseItems) {
    return executeInstallPlan(plan, options);
  }

  const env = scrubChildEnv(options.env || process.env);
  const spawnFn = options.spawnFn || spawnSync;
  const failFast = Boolean(options.failFast);
  const timeoutMs = Math.max(10000, Number(options.timeoutMs) || 300000);
  const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;
  const results = [];

  for (const item of plan.items) {
    if ((item.action === 'install' || item.action === 'upgrade') && item.manager === 'github-release' && item.id === 'crew-graph') {
      try {
        const dl = await installCrewGraphFromRelease({
          env: options.env || process.env,
          platform: plan.platform,
          arch: plan.arch,
          installDir: options.installDir,
          enclave: Boolean(options.enclave || plan.enclave),
          timeoutMs: options.httpsTimeoutMs || DEFAULT_HTTPS_TIMEOUT_MS,
          httpsGetFn: options.httpsGetFn,
        });
        const rec = {
          ...item,
          installed: true,
          installedPath: dl.installedPath,
          sha256: dl.sha256,
          status: 'installed',
          ok: true,
          exitCode: 0,
          error: null,
        };
        results.push(rec);
        if (onProgress) onProgress(rec);
        continue;
      } catch (releaseErr) {
        if (item.cargoFallback && item.cargoFallback.binary) {
          const fbRes = spawnFn(item.cargoFallback.binary, item.cargoFallback.args, {
            env,
            encoding: 'utf8',
            timeout: timeoutMs,
            maxBuffer: 16 * 1024 * 1024,
            shell: false,
            stdio: options.inheritStdio ? 'inherit' : ['ignore', 'pipe', 'pipe'],
          });
          const fbOk = !fbRes.error && fbRes.status === 0;
          const fbRec = {
            ...item,
            manager: 'cargo',
            command: item.cargoFallback.display,
            status: fbOk ? 'installed' : 'failed',
            ok: fbOk,
            exitCode: typeof fbRes.status === 'number' ? fbRes.status : -1,
            error: fbOk
              ? null
              : String(
                (fbRes.error && fbRes.error.message) || fbRes.stderr || fbRes.stdout || releaseErr.message
              ).trim().slice(0, 240),
          };
          results.push(fbRec);
          if (onProgress) onProgress(fbRec);
          if (!fbOk && failFast) break;
          continue;
        }
        const rec = {
          ...item,
          status: 'failed',
          ok: false,
          exitCode: -1,
          error: String((releaseErr && releaseErr.message) || releaseErr).slice(0, 240),
        };
        results.push(rec);
        if (onProgress) onProgress(rec);
        if (failFast) break;
        continue;
      }
    }

    const singleReport = executeInstallPlan(
      { ...plan, items: [item], totalSelected: 1 },
      { ...options, onProgress: null }
    );
    const rec = singleReport.results[0];
    results.push(rec);
    if (onProgress) onProgress(rec);
    if (!rec.ok && failFast) break;
  }

  return {
    framing: FRAMING,
    platform: plan.platform,
    graphOwner: plan.graphOwner || 'redline',
    enclave: Boolean(plan.enclave),
    upgrade: Boolean(plan.upgrade),
    dryRun: false,
    managers: plan.managers,
    summary: {
      total: plan.totalSelected,
      alreadyInstalled: plan.alreadyInstalled,
      outdatedCount: results.filter((r) => Boolean(r.outdated)).length,
      delegatedToOwner: results.filter((r) => r.status === 'managed-by-crew-flashmob').length,
      installed: results.filter((r) => r.status === 'installed').length,
      wouldInstall: results.filter((r) => r.status === 'would-install').length,
      wouldUpgrade: results.filter((r) => r.status === 'would-upgrade').length,
      blockedEnclave: results.filter((r) => r.status === 'blocked-enclave').length,
      failed: results.filter((r) => r.status === 'failed').length,
      manualRequired: results.filter((r) => r.status === 'manual-required').length,
    },
    results,
  };
}

function formatCompactJson(report, maxBytes = MAX_JSON_OUTPUT_BYTES) {
  const pretty = JSON.stringify(report, null, 2);
  if (Buffer.byteLength(pretty, 'utf8') <= maxBytes) {
    return pretty;
  }
  const compact = JSON.stringify(report);
  if (Buffer.byteLength(compact, 'utf8') <= maxBytes) {
    return compact;
  }
  const trimmed = {
    framing: report.framing || FRAMING,
    platform: report.platform,
    dryRun: report.dryRun,
    managers: report.managers,
    summary: report.summary,
    truncated: true,
    results: (report.results || []).map((r) => ({
      id: r.id,
      category: r.category,
      optional: r.optional,
      installed: r.installed,
      status: r.status,
      manager: r.manager,
      command: r.command,
      ok: r.ok,
    })),
  };
  const trimmedJson = JSON.stringify(trimmed);
  if (Buffer.byteLength(trimmedJson, 'utf8') <= maxBytes) {
    return trimmedJson;
  }
  return JSON.stringify({
    framing: report.framing || FRAMING,
    platform: report.platform,
    dryRun: report.dryRun,
    summary: report.summary,
    truncated: true,
  });
}

function requireFlagValue(argv, index, flagName) {
  const next = argv[index + 1];
  if (next === undefined || next === '' || next.startsWith('-')) {
    throw new Error(`Missing value for ${flagName}`);
  }
  return next;
}

function parseCliArgs(argv = []) {
  const opts = {
    dryRun: false,
    checkOnly: false,
    upgrade: false,
    enclave: false,
    json: false,
    noSudo: false,
    failFast: false,
    help: false,
    platform: null,
    categories: [],
    tools: [],
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--dry-run') {
      opts.dryRun = true;
    } else if (a === '--check' || a === '--list') {
      opts.checkOnly = true;
      opts.dryRun = true;
    } else if (a === '--upgrade' || a === '--update') {
      opts.upgrade = true;
    } else if (a === '--enclave') {
      opts.enclave = true;
    } else if (a === '--json') {
      opts.json = true;
    } else if (a === '--no-sudo') {
      opts.noSudo = true;
    } else if (a === '--fail-fast') {
      opts.failFast = true;
    } else if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a === '--platform') {
      opts.platform = requireFlagValue(argv, i, '--platform');
      i += 1;
    } else if (a.startsWith('--platform=')) {
      const val = a.slice('--platform='.length).trim();
      if (!val) throw new Error('Missing value for --platform');
      opts.platform = val;
    } else if (a === '--category' || a === '--categories') {
      const val = requireFlagValue(argv, i, a);
      i += 1;
      const parts = val.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (parts.length === 0) throw new Error(`Missing value for ${a}`);
      opts.categories.push(...parts);
    } else if (a.startsWith('--category=') || a.startsWith('--categories=')) {
      const val = a.slice(a.indexOf('=') + 1);
      const parts = val.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (parts.length === 0) throw new Error('Missing value for --category');
      opts.categories.push(...parts);
    } else if (a === '--tool' || a === '--tools') {
      const val = requireFlagValue(argv, i, a);
      i += 1;
      const parts = val.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (parts.length === 0) throw new Error(`Missing value for ${a}`);
      opts.tools.push(...parts);
    } else if (a.startsWith('--tool=') || a.startsWith('--tools=')) {
      const val = a.slice(a.indexOf('=') + 1);
      const parts = val.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (parts.length === 0) throw new Error('Missing value for --tools');
      opts.tools.push(...parts);
    } else {
      throw new Error(`Unknown option: ${a}`);
    }
  }
  return opts;
}

function printUsage() {
  console.log([
    'RedLine Cross-Platform Local CLI Tool Installer (macOS / Linux / Windows)',
    '',
    'Usage: node scripts/install-tools.js [options]  (or: npm run install:tools -- [options])',
    '',
    'Options:',
    '  --check, --list                 Show installed vs. missing status for all RedLine CLIs',
    '  --dry-run                       Preview exact install plan without installing anything',
    '  --upgrade, --update             Upgrade already-installed tools (e.g., crew-graph via release / cargo --force)',
    '  --enclave                       Hard-block remote downloads/installs (local check only)',
    '  --category <list>               Filter: sbom, license, graph, web, core (default for install), optional, all',
    '  --tools <id[,id...]>            Select specific tool IDs only (comma-separated)',
    '  --platform <darwin|linux|win32> Override OS target for --dry-run / --check inspection',
    '  --no-sudo                       Skip Linux root package managers (use user-space managers only)',
    '  --fail-fast                     Stop on first install failure (default: continue remaining tools)',
    '  --json                          Output compact machine-readable JSON (<= 8 KiB)',
    '  -h, --help                      Show this help text',
    '',
    'Supported tools:',
    '  sbom:     syft, trivy',
    '  license:  cargo-deny, reuse',
    '  graph:    crew-graph (optional; standalone openasocket/crew-graph, yields to crew-flashmob when installed)',
    '  web:      playwright (optional; headless Chromium for engine/web-scanner.js)',
    '  optional: scancode-toolkit (binary: scancode)',
    '',
    'Note: RedLine NEVER silently installs tools during hooks or audits; this CLI is strictly opt-in.',
  ].join('\n'));
}

async function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    console.error(`[redline-install-tools] ${err.message}`);
    process.exit(2);
  }
  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  let plan;
  try {
    if (opts.platform && !opts.dryRun) {
      const requestedPlat = normalizePlatform(opts.platform);
      const hostPlat = normalizePlatform(process.platform);
      if (requestedPlat !== hostPlat) {
        throw new Error(`--platform "${opts.platform}" override is only supported with --dry-run or --check`);
      }
    }
    plan = buildInstallPlan({
      platform: opts.platform || process.platform,
      categories: opts.categories,
      tools: opts.tools,
      noSudo: opts.noSudo,
      checkOnly: opts.checkOnly,
      upgrade: opts.upgrade,
      enclave: opts.enclave,
    });
  } catch (err) {
    console.error(`[redline-install-tools] ${err.message}`);
    process.exit(2);
  }

  if (!opts.json) {
    console.log(`RedLine Tool Installer (${plan.platform}) — detected package managers: ${plan.managers.join(', ') || 'none'}`);
  }

  const report = await executeInstallPlanAsync(plan, {
    dryRun: opts.dryRun,
    enclave: opts.enclave,
    failFast: opts.failFast,
    inheritStdio: !opts.json && !opts.dryRun,
    onProgress: (rec) => {
      if (opts.json) return;
      if (rec.status === 'managed-by-crew-flashmob') {
        const verSuffix = rec.installedVersion
          ? ` (v${rec.installedVersion}${rec.outdated ? `, OUTDATED < v${rec.minVersion}; run \`crew-flashmob graph upgrade\`` : ''})`
          : '';
        console.log(`  [owner]   ${rec.id.padEnd(17)} (${rec.category.padEnd(8)}) managed by crew-flashmob ($CREW_CONFIG_DIR/graph-owner.json)${verSuffix}`);
      } else if (rec.status === 'skipped-installed') {
        const verSuffix = rec.installedVersion
          ? ` (v${rec.installedVersion}${rec.outdated ? `, OUTDATED < v${rec.minVersion}; run \`node scripts/install-tools.js --tools crew-graph --upgrade\` or \`crew-flashmob graph upgrade\`` : ''})`
          : '';
        console.log(`  [ok]      ${rec.id.padEnd(17)} (${rec.category.padEnd(8)}) already installed at ${rec.installedPath}${verSuffix}`);
      } else if (rec.status === 'would-install' || rec.status === 'would-upgrade') {
        console.log(`  [plan]    ${rec.id.padEnd(17)} (${rec.category.padEnd(8)}) -> ${rec.command}`);
      } else if (rec.status === 'blocked-enclave') {
        console.log(`  [enclave] ${rec.id.padEnd(17)} (${rec.category.padEnd(8)}) ${rec.note}`);
      } else if (rec.status === 'installed') {
        console.log(`  [added]   ${rec.id.padEnd(17)} (${rec.category.padEnd(8)}) installed via ${rec.manager}`);
      } else if (rec.status === 'manual-required') {
        console.log(`  [manual]  ${rec.id.padEnd(17)} (${rec.category.padEnd(8)}) ${rec.note}`);
      } else {
        console.log(`  [failed]  ${rec.id.padEnd(17)} (${rec.category.padEnd(8)}) ${rec.command} -> ${rec.error || `exit ${rec.exitCode}`}`);
      }
    },
  });

  if (opts.json) {
    // Reserve 1 byte for console.log's trailing newline so total stdout stays <= MAX_JSON_OUTPUT_BYTES.
    console.log(formatCompactJson(report, MAX_JSON_OUTPUT_BYTES - 1));
  } else {
    const s = report.summary;
    console.log('');
    console.log(
      `Summary: total=${s.total} installed=${s.alreadyInstalled + s.installed} `
      + (s.delegatedToOwner > 0 ? `managedByOwner=${s.delegatedToOwner} ` : '')
      + (opts.dryRun ? `wouldInstall=${s.wouldInstall} ` : `newlyInstalled=${s.installed} failed=${s.failed} `)
      + `manualRequired=${s.manualRequired}`
    );
    if (!opts.dryRun && s.installed > 0) {
      const hint = plan.platform === 'win32'
        ? 'Ensure %USERPROFILE%\\.cargo\\bin, %USERPROFILE%\\.local\\bin, and %USERPROFILE%\\scoop\\shims are on PATH.'
        : 'Ensure ~/.cargo/bin and ~/.local/bin are on PATH, then run `npm run check:tools` to verify.';
      console.log(`Tip: ${hint}`);
    }
  }

  if (!opts.dryRun && (report.summary.failed > 0 || report.summary.blockedEnclave > 0)) {
    process.exit(1);
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`[redline-install-tools] ${(err && err.message) || err}`);
    process.exit(1);
  });
}

module.exports = {
  MAX_JSON_OUTPUT_BYTES,
  MIN_CREW_GRAPH_VERSION,
  VALID_CATEGORIES,
  CORE_CATEGORIES,
  SCRUBBED_ENV_KEYS,
  CREW_GRAPH_RELEASE_TARGETS,
  CREW_GRAPH_RELEASE_BASE_URL,
  TOOL_CATALOG,
  TOOL_INSTALL_RECIPES,
  PACKAGE_MANAGER_BINARIES,
  scrubChildEnv,
  findExecutable,
  detectPackageManagers,
  detectToolBinary,
  normalizePlatform,
  isEnclaveBlocked,
  parseSemverParts,
  parseCrewGraphVersion,
  compareSemver,
  getCrewGraphVersion,
  resolveCrewGraphReleaseAsset,
  validateReleaseHttpsUrl,
  parseSha256Sums,
  extractBinaryFromTarGz,
  extractBinaryFromZip,
  extractCrewGraphBinary,
  installCrewGraphFromRelease,
  selectTargetTools,
  resolveInstallCommand,
  resolveWindowsSafeInvocation,
  buildInstallPlan,
  executeInstallPlan,
  executeInstallPlanAsync,
  formatCompactJson,
  parseCliArgs,
};
