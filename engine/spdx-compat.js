#!/usr/bin/env node
'use strict';
// Deterministic Transitive OSS License Extractor & Compatibility Evaluator (`engine/spdx-compat.js`).
//
// Combines:
//   1. Multi-source SBOM & lockfile extraction:
//      - `hooks/scanner.js` (`scanLicenses`, `evaluateSpdxExpression`) — always active zero-binary baseline
//      - `syft scan dir:<target> -o spdx-json` — transitive multi-ecosystem SBOM when installed
//      - `cargo-deny --format json [--offline] --manifest-path <Cargo.toml> check licenses` — Rust crates when Cargo.toml + cargo-deny exist
//      - `reuse lint --json` — FSFE REUSE SPDX header & attribution check when installed
//      - `trivy fs --scanners license --format json` — supplementary license scan when installed
//   2. Target-license compatibility solving:
//      - Crew Foundry WASM solver (`crew tool run spdx_compat_solver --input-json <payload>`) when `crew` is on PATH
//      - Graceful fallback to `engine/datasets.js` (`spdx-osadl-licenses` OSADL matrix + SPDX list)
//        composed with `hooks/scanner.js` (`evaluateSpdxExpression`) for AND/OR/WITH resolution
//
// Security & context-budget invariants:
//   - Zero external npm dependencies (Node >=18 built-ins only).
//   - `shell: false` everywhere with strict argv arrays, Windows `.cmd`/`.bat` rejection,
//     scrubbed child env (via `scripts/install-tools.js` + `engine/datasets.js`), and bounded stdout/timeout.
//   - `--enclave` / `CREW_ENCLAVE=1` enforces offline flags & zero outbound network lookups.
//   - Fail-closed dataset verification & `lib/fs-safe.js` (`O_NOFOLLOW`, atomic writes, symlink rejection).
//   - Default compact JSON output strictly capped at `<= 8192` UTF-8 bytes; raw SBOMs offloaded only
//     to `.local/redline-audit/` or explicit `--out` path.
//   - Framing invariant: always carries `framing: "pre-flight-risk-readiness-not-legal-counsel"`.

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
  isPlainObject,
  makeSafeError,
  assertNoSymlinkAncestors,
  assertRealOrMissingNoSymlink,
  atomicWriteFileSafe,
} = require('../lib/fs-safe');
const { findExecutableOnPath } = require('../hooks/tooling');
const {
  DEFAULT_LICENSE_POLICY,
  REQUIRED_FRAMING,
  readLedger,
} = require('../hooks/ledger');
const {
  scanLicenses,
  evaluateSpdxExpression,
} = require('../hooks/scanner');
const {
  MAX_QUERY_OUTPUT_BYTES,
  isEnclaveMode,
  buildEnclaveChildEnv,
  scrubString,
  scrubValue,
  loadDataset,
} = require('./datasets');
const { scrubChildEnv } = require('../scripts/install-tools');
const {
  capToonPayload,
  parseOutputFormatFlag,
} = require('./toon-format');

const MAX_OUTPUT_BYTES = MAX_QUERY_OUTPUT_BYTES; // 8192 UTF-8 bytes
const SBOM_TOOL_TIMEOUT_MS = 20000;
const FOUNDRY_TIMEOUT_MS = 5000;
const MAX_SBOM_STDOUT_BYTES = 16 * 1024 * 1024;
const MAX_SMALL_TOOL_STDOUT_BYTES = 4 * 1024 * 1024;
const MAX_JSON_DEPTH = 24;
const MAX_FOUNDRY_BATCH_ITEMS = 50;
const MAX_FOUNDRY_PAYLOAD_BYTES = 24 * 1024;
const MAX_FOUNDRY_BATCHES = 8;

const CONTROL_CHAR_RE = /[\0\r\n]/;
const WINDOWS_BATCH_EXT_RE = /\.(cmd|bat)$/i;
const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);

// Exhaustive permissive list matching `hooks/scanner.js` BUILTIN_PERMISSIVE_RE so a single
// `scanLicenses()` pass harvests 100% of lockfile/manifest/model entries without duplicating parsers.
const HARVEST_PERMISSIVE_SPDX = Object.freeze([
  'MIT',
  'MIT-0',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'BSD-2-Clause-Patent',
  'ISC',
  '0BSD',
  'CC0-1.0',
  'Unlicense',
  'WTFPL',
  'BlueOak-1.0.0',
  'Zlib',
  'Python-2.0',
  'PSF-2.0',
  'Artistic-2.0',
  'CC-BY-4.0',
  'BSL-1.0',
]);

const HARVEST_SCAN_POLICY = Object.freeze({
  allowedSpdx: Object.freeze([]),
  reviewRequiredSpdx: HARVEST_PERMISSIVE_SPDX,
  blockedSpdx: Object.freeze([]),
});

const EXTRA_SCRUBBED_ENV_SET = Object.freeze(new Set([
  'NODE_PATH',
  'NODE_EXTRA_CA_CERTS',
  'NODE_TLS_REJECT_UNAUTHORIZED',
  'ELECTRON_RUN_AS_NODE',
  'LD_AUDIT',
  'DYLD_FRAMEWORK_PATH',
  'CDPATH',
  'ZDOTDIR',
  'GIT_CONFIG_PARAMETERS',
  'GIT_CONFIG_COUNT',
  'TRIVY_CONFIG',
  'SYFT_CONFIG',
]));

const ENCLAVE_PROXY_ENV_SET = Object.freeze(new Set([
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'NO_PROXY',
]));

const NON_CONCRETE_LICENSE_SET = Object.freeze(new Set([
  '',
  'noassertion',
  'none',
  'unknown',
  '(missing)',
  '(empty)',
]));

const STATUS_RANK = Object.freeze({
  allowed: 0,
  reviewRequired: 1,
  unknown: 2,
  blocked: 3,
});

const STATUS_TO_VERDICT = Object.freeze({
  allowed: 'ALLOW',
  reviewRequired: 'REVIEW',
  unknown: 'UNKNOWN',
  blocked: 'BLOCK',
});

// ---------------------------------------------------------------------------
// Security & Environment Helpers
// ---------------------------------------------------------------------------

function assertJsonDepth(value, maxDepth = MAX_JSON_DEPTH) {
  const stack = [{ node: value, depth: 0 }];
  while (stack.length > 0) {
    const { node, depth } = stack.pop();
    if (depth > maxDepth) {
      throw makeSafeError('SPDX_PARSE_ERROR', `JSON nesting exceeds maximum depth (${maxDepth})`);
    }
    if (!node || typeof node !== 'object') continue;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        if (node[i] && typeof node[i] === 'object') {
          stack.push({ node: node[i], depth: depth + 1 });
        }
      }
    } else {
      for (const val of Object.values(node)) {
        if (val && typeof val === 'object') {
          stack.push({ node: val, depth: depth + 1 });
        }
      }
    }
  }
}

function safeJsonParse(rawText) {
  if (typeof rawText !== 'string' || !rawText.trim()) return null;
  try {
    const parsed = JSON.parse(rawText);
    assertJsonDepth(parsed, MAX_JSON_DEPTH);
    return parsed;
  } catch {
    return null;
  }
}

function buildToolChildEnv(env = process.env, { enclave = false } = {}) {
  const clean = enclave ? buildEnclaveChildEnv(env || {}) : scrubChildEnv(env || {});
  for (const key of Object.keys(clean)) {
    const upper = key.toUpperCase();
    if (
      EXTRA_SCRUBBED_ENV_SET.has(upper) ||
      upper.startsWith('LD_') ||
      upper.startsWith('DYLD_') ||
      (enclave && ENCLAVE_PROXY_ENV_SET.has(upper))
    ) {
      delete clean[key];
    }
  }
  clean.GIT_CONFIG_NOSYSTEM = '1';
  clean.SYFT_CHECK_FOR_APP_UPDATE = 'false';
  if (enclave) {
    clean.CREW_ENCLAVE = '1';
    clean.CREW_OFFLINE = '1';
    clean.NO_NETWORK = '1';
    clean.SYFT_JAVA_USE_NETWORK = 'false';
    clean.SYFT_GOLANG_SEARCH_REMOTE_LICENSES = 'false';
    clean.SYFT_JAVASCRIPT_SEARCH_REMOTE_LICENSES = 'false';
    clean.TRIVY_OFFLINE_SCAN = 'true';
    clean.TRIVY_SKIP_DB_UPDATE = 'true';
    clean.TRIVY_SKIP_JAVA_DB_UPDATE = 'true';
    clean.TRIVY_DISABLE_TELEMETRY = 'true';
    clean.TRIVY_SKIP_VERSION_CHECK = 'true';
    clean.TRIVY_SKIP_VEX_REPO_UPDATE = 'true';
    clean.CARGO_NET_OFFLINE = 'true';
  }
  return clean;
}

function resolveToolBinary(toolName, options = {}) {
  const env = options.env || process.env;
  const platform = options.platform || process.platform;
  const toolBins = isPlainObject(options.toolBins) ? options.toolBins : null;

  let candidate = null;
  if (toolBins && hasOwn(toolBins, toolName)) {
    const override = toolBins[toolName];
    if (override === null || override === false || override === '') return null;
    if (typeof override === 'string') candidate = override;
  } else if (typeof options.findExecutable === 'function') {
    candidate = options.findExecutable(toolName, env, platform);
  } else {
    candidate = findExecutableOnPath(toolName, env, platform);
  }

  if (typeof candidate !== 'string' || !candidate.trim() || CONTROL_CHAR_RE.test(candidate)) {
    return null;
  }
  // Never spawn Windows .cmd/.bat shims with shell: false; require a real executable.
  if (platform === 'win32' && WINDOWS_BATCH_EXT_RE.test(candidate)) {
    return null;
  }
  return candidate;
}

function runExternalTool(binPath, args, options = {}) {
  const platform = options.platform || process.platform;
  if (
    typeof binPath !== 'string' ||
    !binPath.trim() ||
    CONTROL_CHAR_RE.test(binPath) ||
    (platform === 'win32' && WINDOWS_BATCH_EXT_RE.test(binPath))
  ) {
    return null;
  }
  if (!Array.isArray(args)) return null;
  for (const arg of args) {
    if (typeof arg !== 'string' || CONTROL_CHAR_RE.test(arg)) {
      return null;
    }
  }

  const spawnFn = typeof options.spawnFn === 'function' ? options.spawnFn : spawnSync;
  const env = buildToolChildEnv(options.env || process.env, { enclave: Boolean(options.enclave) });
  const spawnOpts = {
    env,
    encoding: 'utf8',
    shell: false,
    timeout: Math.max(500, Number(options.timeoutMs) || SBOM_TOOL_TIMEOUT_MS),
    maxBuffer: Math.max(64 * 1024, Number(options.maxBuffer) || MAX_SMALL_TOOL_STDOUT_BYTES),
    stdio: ['ignore', 'pipe', 'pipe'],
  };
  if (options.cwd) {
    spawnOpts.cwd = options.cwd;
  }

  let res;
  try {
    res = spawnFn(binPath, args, spawnOpts);
  } catch {
    return null;
  }
  if (!res || res.error) return null;
  return res;
}

// ---------------------------------------------------------------------------
// License Normalization Helpers
// ---------------------------------------------------------------------------

function isConcreteLicense(raw) {
  const s = String(raw || '').trim();
  if (!s) return false;
  if (NON_CONCRETE_LICENSE_SET.has(s.toLowerCase())) return false;
  if (/^see\s+license\s+in\b/i.test(s)) return false;
  return true;
}

function pickSpdxExpression(concluded, declared) {
  if (isConcreteLicense(concluded)) return String(concluded).trim();
  if (isConcreteLicense(declared)) return String(declared).trim();
  if (typeof concluded === 'string' && concluded.trim()) return concluded.trim();
  if (typeof declared === 'string' && declared.trim()) return declared.trim();
  return '(missing)';
}

function normalizeTargetLicense(rawTarget) {
  const s = typeof rawTarget === 'string' ? rawTarget.trim() : '';
  if (!s || NON_CONCRETE_LICENSE_SET.has(s.toLowerCase())) return '';
  if (/^proprietary$/i.test(s)) return 'proprietary';
  return scrubString(s, 96);
}

function normalizeVerdictToken(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return null;
  if (s === 'allow' || s === 'allowed' || s === 'yes' || s === 'compatible' || s === 'pass' || s === 'ok') {
    return 'allowed';
  }
  if (
    s === 'block' ||
    s === 'blocked' ||
    s === 'no' ||
    s === 'incompatible' ||
    s === 'deny' ||
    s === 'denied' ||
    s === 'fail' ||
    s === 'rejected'
  ) {
    return 'blocked';
  }
  if (
    s === 'review' ||
    s === 'reviewrequired' ||
    s === 'review-required' ||
    s === 'review_required' ||
    s === 'check' ||
    s === 'check dependency' ||
    s === 'conditional' ||
    s === 'warn' ||
    s === 'warning'
  ) {
    return 'reviewRequired';
  }
  if (s === 'unknown' || s === 'unmapped' || s === 'unlicensed-unknown') {
    return 'unknown';
  }
  return null;
}

// ---------------------------------------------------------------------------
// SBOM & Lockfile Extractors
// ---------------------------------------------------------------------------

function extractFromBuiltinScanner(absRoot) {
  // Single pass using HARVEST_SCAN_POLICY guarantees 100% of lockfile/manifest/model entries
  // are surfaced (none dropped into unreturned `allowed`), with zero duplicated lockfile parsing.
  const scan = scanLicenses(absRoot, HARVEST_SCAN_POLICY);
  const allEntries = [
    ...(Array.isArray(scan.blocked) ? scan.blocked : []),
    ...(Array.isArray(scan.reviewRequired) ? scan.reviewRequired : []),
    ...(Array.isArray(scan.unknown) ? scan.unknown : []),
  ];

  const deps = [];
  let rootManifestLicense = '';

  for (const item of allEntries) {
    const isRootManifest =
      item.source === 'package.json' ||
      item.source === 'Cargo.toml' ||
      item.source === 'pyproject.toml';
    if (isRootManifest && !rootManifestLicense && isConcreteLicense(item.expression)) {
      rootManifestLicense = item.expression;
    }
    deps.push({
      name: scrubString(item.name || 'unknown', 96),
      version: scrubString(item.version || '', 32),
      expression: scrubString(item.expression || '(missing)', 160),
      source: scrubString(item.source || 'builtin-scanner', 64),
      extractor: 'builtin-scanner',
      isRoot: isRootManifest,
    });
  }

  return {
    dependencies: deps,
    manifestsScanned: Array.isArray(scan.manifestsScanned) ? scan.manifestsScanned : [],
    attribution: scan.attribution || {
      hasLicense: false,
      hasNotice: false,
      hasThirdPartyLicenses: false,
      requiresNotice: false,
      missingAttribution: false,
      message: 'Attribution status unavailable',
    },
    rootManifestLicense,
  };
}

function parseSyftSpdxJson(parsed, absRoot) {
  if (!isPlainObject(parsed) || !Array.isArray(parsed.packages)) return [];
  const rootBase = path.basename(absRoot);
  const deps = [];

  for (const pkg of parsed.packages) {
    if (!isPlainObject(pkg)) continue;
    const rawName = typeof pkg.name === 'string' ? pkg.name.trim() : '';
    if (!rawName) continue;
    // Skip synthetic SPDX document root entries that point to the directory itself.
    if (
      (pkg.SPDXID === 'SPDXRef-DOCUMENT' || rawName === absRoot || rawName === '.') &&
      !pkg.versionInfo
    ) {
      continue;
    }
    const version = typeof pkg.versionInfo === 'string'
      ? pkg.versionInfo.trim()
      : (typeof pkg.version === 'string' ? pkg.version.trim() : '');
    const expression = pickSpdxExpression(pkg.licenseConcluded, pkg.licenseDeclared);

    let purl = null;
    if (Array.isArray(pkg.externalRefs)) {
      for (const ref of pkg.externalRefs) {
        if (isPlainObject(ref) && ref.referenceType === 'purl' && typeof ref.referenceLocator === 'string') {
          purl = scrubString(ref.referenceLocator, 128);
          break;
        }
      }
    }

    const isRoot = rawName === rootBase && !version && !purl;
    deps.push({
      name: scrubString(rawName, 96),
      version: scrubString(version, 32),
      expression: scrubString(expression, 160),
      source: 'syft:spdx-json',
      extractor: 'syft',
      ...(purl ? { purl } : {}),
      isRoot,
    });
  }
  return deps;
}

function extractFromSyft(absRoot, options = {}) {
  const syftBin = resolveToolBinary('syft', options);
  if (!syftBin) return null;

  const res = runExternalTool(
    syftBin,
    ['scan', `dir:${absRoot}`, '-o', 'spdx-json', '-q'],
    {
      cwd: path.resolve(__dirname, '..'),
      env: options.env,
      platform: options.platform,
      enclave: options.enclave,
      spawnFn: options.spawnFn,
      timeoutMs: options.sbomTimeoutMs || SBOM_TOOL_TIMEOUT_MS,
      maxBuffer: MAX_SBOM_STDOUT_BYTES,
    }
  );
  if (!res || res.status !== 0 || typeof res.stdout !== 'string' || !res.stdout.trim()) {
    return null;
  }

  const parsed = safeJsonParse(res.stdout);
  if (!isPlainObject(parsed) || !Array.isArray(parsed.packages)) {
    return null;
  }

  return {
    extractor: 'syft',
    dependencies: parseSyftSpdxJson(parsed, absRoot),
    rawSbom: parsed,
  };
}

function extractLicenseFromCargoDenyDiagnostic(fields) {
  if (!isPlainObject(fields)) return '(missing)';
  if (typeof fields.license === 'string' && fields.license.trim()) {
    return fields.license.trim();
  }
  if (typeof fields.spdx === 'string' && fields.spdx.trim()) {
    return fields.spdx.trim();
  }
  if (Array.isArray(fields.labels)) {
    for (const lbl of fields.labels) {
      if (!isPlainObject(lbl)) continue;
      if (typeof lbl.span === 'string' && lbl.span.trim()) {
        return lbl.span.trim();
      }
      if (typeof lbl.message === 'string') {
        const m = /license\s+(?:expression\s+)?['"`]?([A-Za-z0-9.+_-]+(?:\s+(?:AND|OR|WITH)\s+[A-Za-z0-9.+_-]+)*)['"`]?/i.exec(lbl.message);
        if (m) return m[1].trim();
      }
    }
  }
  if (typeof fields.message === 'string') {
    const m = /license\s+(?:expression\s+)?['"`]?([A-Za-z0-9.+_-]+(?:\s+(?:AND|OR|WITH)\s+[A-Za-z0-9.+_-]+)*)['"`]?/i.exec(fields.message);
    if (m) return m[1].trim();
    if (/unlicensed/i.test(fields.message) || String(fields.code || '').toLowerCase() === 'unlicensed') {
      return 'UNLICENSED';
    }
  }
  if (String(fields.code || '').toLowerCase() === 'unlicensed') return 'UNLICENSED';
  return '(missing)';
}

function extractCrateFromCargoDenyDiagnostic(fields) {
  if (!isPlainObject(fields)) return null;
  if (typeof fields.crate === 'string' && fields.crate.trim()) {
    return { name: fields.crate.trim(), version: String(fields.version || '').trim() };
  }
  if (isPlainObject(fields.crate) && typeof fields.crate.name === 'string') {
    return { name: fields.crate.name.trim(), version: String(fields.crate.version || '').trim() };
  }
  if (Array.isArray(fields.graphs)) {
    for (const g of fields.graphs) {
      if (!isPlainObject(g)) continue;
      const krate = g.Krate || g.krate || g;
      if (isPlainObject(krate) && typeof krate.name === 'string' && krate.name.trim()) {
        return { name: krate.name.trim(), version: String(krate.version || '').trim() };
      }
    }
  }
  if (typeof fields.message === 'string') {
    const m = /crate\s+['"`]?([A-Za-z0-9_.-]+)(?:@|\s+v?)([0-9][A-Za-z0-9.+_-]*)?['"`]?/i.exec(fields.message);
    if (m) return { name: m[1], version: m[2] || '' };
  }
  return null;
}

function parseCargoDenyOutput(rawStdout) {
  const deps = [];
  let parsedAny = false;

  const ingestObject = (obj) => {
    if (!isPlainObject(obj)) return;
    parsedAny = true;

    // 1. Real cargo-deny NDJSON diagnostic record: { type: "diagnostic", fields: { ... } }
    if (obj.type === 'diagnostic' && isPlainObject(obj.fields)) {
      const crate = extractCrateFromCargoDenyDiagnostic(obj.fields);
      if (crate) {
        const expr = extractLicenseFromCargoDenyDiagnostic(obj.fields);
        deps.push({
          name: scrubString(crate.name, 96),
          version: scrubString(crate.version, 32),
          expression: scrubString(expr, 160),
          source: 'cargo-deny:licenses',
          extractor: 'cargo-deny',
          isRoot: false,
        });
      }
      return;
    }

    // 2. Structured arrays: { diagnostics: [...], packages: [...], crates: [...] }
    const diagList = Array.isArray(obj.diagnostics) ? obj.diagnostics : [];
    for (const item of diagList) {
      if (!isPlainObject(item)) continue;
      const fields = isPlainObject(item.fields) ? item.fields : item;
      const crate = extractCrateFromCargoDenyDiagnostic(fields);
      if (crate) {
        deps.push({
          name: scrubString(crate.name, 96),
          version: scrubString(crate.version, 32),
          expression: scrubString(extractLicenseFromCargoDenyDiagnostic(fields), 160),
          source: 'cargo-deny:licenses',
          extractor: 'cargo-deny',
          isRoot: false,
        });
      }
    }

    const pkgList = Array.isArray(obj.packages)
      ? obj.packages
      : (Array.isArray(obj.crates) ? obj.crates : []);
    for (const item of pkgList) {
      if (!isPlainObject(item) || typeof item.name !== 'string' || !item.name.trim()) continue;
      deps.push({
        name: scrubString(item.name.trim(), 96),
        version: scrubString(String(item.version || '').trim(), 32),
        expression: scrubString(String(item.license || item.spdx || item.expression || '(missing)').trim(), 160),
        source: 'cargo-deny:licenses',
        extractor: 'cargo-deny',
        isRoot: false,
      });
    }

    // 3. `cargo-deny list --format json` map shape: { licenses: { "MIT": ["serde 1.0.0"] } }
    if (isPlainObject(obj.licenses)) {
      for (const [licExpr, crates] of Object.entries(obj.licenses)) {
        if (!Array.isArray(crates)) continue;
        for (const c of crates) {
          if (typeof c === 'string' && c.trim()) {
            const parts = c.trim().split(/\s+/);
            deps.push({
              name: scrubString(parts[0], 96),
              version: scrubString(parts[1] || '', 32),
              expression: scrubString(licExpr, 160),
              source: 'cargo-deny:licenses',
              extractor: 'cargo-deny',
              isRoot: false,
            });
          } else if (isPlainObject(c) && typeof c.name === 'string') {
            deps.push({
              name: scrubString(c.name, 96),
              version: scrubString(String(c.version || ''), 32),
              expression: scrubString(licExpr, 160),
              source: 'cargo-deny:licenses',
              extractor: 'cargo-deny',
              isRoot: false,
            });
          }
        }
      }
    }
  };

  // First try parsing as a single JSON payload (object or array).
  const whole = safeJsonParse(rawStdout);
  if (Array.isArray(whole)) {
    parsedAny = true;
    for (const item of whole) ingestObject(item);
    return { parsedAny, dependencies: deps };
  }
  if (isPlainObject(whole)) {
    ingestObject(whole);
    return { parsedAny, dependencies: deps };
  }

  // Otherwise parse NDJSON line by line (real cargo-deny output).
  const lines = String(rawStdout || '').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const obj = safeJsonParse(trimmed);
    if (isPlainObject(obj)) ingestObject(obj);
  }
  return { parsedAny, dependencies: deps };
}

function extractFromCargoDeny(absRoot, options = {}) {
  const cargoTomlPath = path.join(absRoot, 'Cargo.toml');
  let cargoStat = null;
  try {
    cargoStat = assertRealOrMissingNoSymlink(cargoTomlPath, 'Cargo.toml');
  } catch {
    return null;
  }
  if (!cargoStat || !cargoStat.isFile()) return null;

  const cargoDenyBin = resolveToolBinary('cargo-deny', options);
  if (!cargoDenyBin) return null;

  // Note: `cargo-deny` expects global flags (`--format`, `--offline`, `--manifest-path`) before `check`.
  const args = ['--format', 'json'];
  if (options.enclave) args.push('--offline');
  args.push('--manifest-path', cargoTomlPath, 'check', 'licenses');

  const res = runExternalTool(cargoDenyBin, args, {
    cwd: absRoot,
    env: options.env,
    enclave: options.enclave,
    spawnFn: options.spawnFn,
    timeoutMs: options.sbomTimeoutMs || SBOM_TOOL_TIMEOUT_MS,
    maxBuffer: MAX_SMALL_TOOL_STDOUT_BYTES,
  });
  // `cargo-deny check licenses` exits 1 when license violations are detected while still emitting JSON.
  if (!res || (res.status !== 0 && res.status !== 1)) return null;

  const combined = typeof res.stdout === 'string' && res.stdout.trim()
    ? res.stdout
    : (typeof res.stderr === 'string' ? res.stderr : '');
  const parsed = parseCargoDenyOutput(combined);
  if (!parsed.parsedAny && res.status !== 0) return null;

  return {
    extractor: 'cargo-deny',
    dependencies: parsed.dependencies,
  };
}

function extractFromReuse(absRoot, options = {}) {
  const reuseBin = resolveToolBinary('reuse', options);
  if (!reuseBin) return null;

  const res = runExternalTool(reuseBin, ['lint', '--json'], {
    cwd: absRoot,
    env: options.env,
    enclave: options.enclave,
    spawnFn: options.spawnFn,
    timeoutMs: options.sbomTimeoutMs || SBOM_TOOL_TIMEOUT_MS,
    maxBuffer: MAX_SMALL_TOOL_STDOUT_BYTES,
  });
  // `reuse lint --json` exits 1 when non-compliant while emitting structured JSON.
  if (!res || (res.status !== 0 && res.status !== 1) || typeof res.stdout !== 'string' || !res.stdout.trim()) {
    return null;
  }

  const parsed = safeJsonParse(res.stdout);
  if (!isPlainObject(parsed)) return null;

  const summary = isPlainObject(parsed.summary) ? parsed.summary : {};
  const nonCompliant = isPlainObject(parsed.non_compliant) ? parsed.non_compliant : {};
  const missingLicenses = Array.isArray(nonCompliant.missing_licenses)
    ? nonCompliant.missing_licenses.map((x) => scrubString(x, 64)).filter(Boolean)
    : [];
  const usedLicenses = Array.isArray(summary.used_licenses)
    ? summary.used_licenses.map((x) => scrubString(x, 64)).filter(Boolean)
    : [];

  return {
    extractor: 'reuse',
    compliant: typeof summary.compliant === 'boolean' ? summary.compliant : (res.status === 0),
    usedLicenses,
    missingLicenses,
  };
}

function extractFromTrivy(absRoot, options = {}) {
  const trivyBin = resolveToolBinary('trivy', options);
  if (!trivyBin) return null;

  const args = ['fs', '--scanners', 'license', '--format', 'json', '--quiet'];
  if (options.enclave) {
    args.push('--offline-scan', '--skip-db-update', '--skip-java-db-update');
  }
  args.push('--', absRoot);

  const res = runExternalTool(trivyBin, args, {
    cwd: path.resolve(__dirname, '..'),
    env: options.env,
    platform: options.platform,
    enclave: options.enclave,
    spawnFn: options.spawnFn,
    timeoutMs: options.sbomTimeoutMs || SBOM_TOOL_TIMEOUT_MS,
    maxBuffer: MAX_SBOM_STDOUT_BYTES,
  });
  if (!res || res.status !== 0 || typeof res.stdout !== 'string' || !res.stdout.trim()) {
    return null;
  }

  const parsed = safeJsonParse(res.stdout);
  if (
    !isPlainObject(parsed) ||
    (!Array.isArray(parsed.Results) && typeof parsed.SchemaVersion !== 'number' && !isPlainObject(parsed.Trivy))
  ) {
    return null;
  }

  const deps = [];
  const results = Array.isArray(parsed.Results) ? parsed.Results : [];
  for (const result of results) {
    if (!isPlainObject(result)) continue;
    const target = scrubString(result.Target || 'trivy', 64);

    if (Array.isArray(result.Licenses)) {
      for (const lic of result.Licenses) {
        if (!isPlainObject(lic)) continue;
        const pkgName = typeof lic.PkgName === 'string' && lic.PkgName.trim()
          ? lic.PkgName.trim()
          : (typeof lic.FilePath === 'string' && lic.FilePath.trim() ? lic.FilePath.trim() : '');
        const licName = typeof lic.Name === 'string' ? lic.Name.trim() : '';
        if (!pkgName || !licName) continue;
        deps.push({
          name: scrubString(pkgName, 96),
          version: '',
          expression: scrubString(licName, 160),
          source: `trivy:${target}`,
          extractor: 'trivy',
          isRoot: false,
        });
      }
    }

    if (Array.isArray(result.Packages)) {
      for (const pkg of result.Packages) {
        if (!isPlainObject(pkg) || typeof pkg.Name !== 'string' || !pkg.Name.trim()) continue;
        const lics = Array.isArray(pkg.Licenses)
          ? pkg.Licenses.filter((x) => typeof x === 'string' && x.trim())
          : [];
        const expr = lics.length > 1 ? `(${lics.join(' AND ')})` : (lics[0] || '(missing)');
        deps.push({
          name: scrubString(pkg.Name.trim(), 96),
          version: scrubString(String(pkg.Version || '').trim(), 32),
          expression: scrubString(expr, 160),
          source: `trivy:${target}`,
          extractor: 'trivy',
          isRoot: false,
        });
      }
    }
  }

  return {
    extractor: 'trivy',
    dependencies: deps,
  };
}

// ---------------------------------------------------------------------------
// Dependency Merge & Deduplication
// ---------------------------------------------------------------------------

function mergeExtractedDependencies(rawDeps) {
  const byKey = new Map();

  for (const item of rawDeps) {
    if (!item || !item.name) continue;
    const nameKey = item.name.toLowerCase();
    const verKey = (item.version || '').toLowerCase();
    const key = `${nameKey}@${verKey}`;
    const existing = byKey.get(key);

    if (!existing) {
      byKey.set(key, {
        name: item.name,
        version: item.version || '',
        expression: item.expression || '(missing)',
        sources: item.source ? [item.source] : [],
        extractors: item.extractor ? [item.extractor] : [],
        ...(item.purl ? { purl: item.purl } : {}),
        isRoot: Boolean(item.isRoot),
      });
      continue;
    }

    if (item.source && !existing.sources.includes(item.source)) {
      existing.sources.push(item.source);
    }
    if (item.extractor && !existing.extractors.includes(item.extractor)) {
      existing.extractors.push(item.extractor);
    }
    if (item.purl && !existing.purl) {
      existing.purl = item.purl;
    }
    if (item.isRoot) {
      existing.isRoot = true;
    }
    // Prefer a concrete SPDX expression over NOASSERTION / (missing).
    if (!isConcreteLicense(existing.expression) && isConcreteLicense(item.expression)) {
      existing.expression = item.expression;
    }
  }

  const merged = [...byKey.values()];
  merged.sort((a, b) =>
    a.name.localeCompare(b.name) ||
    a.version.localeCompare(b.version) ||
    a.expression.localeCompare(b.expression)
  );
  return merged;
}

// ---------------------------------------------------------------------------
// Local OSADL + `hooks/scanner.js` Target-Aware Compatibility Evaluator
// ---------------------------------------------------------------------------

function isPermissiveOrProprietaryTarget(targetLicense, osadlIndex) {
  const tLow = String(targetLicense || 'proprietary').trim().toLowerCase();
  if (!tLow || tLow === 'proprietary' || tLow === 'unlicensed') return true;
  if (osadlIndex && osadlIndex.licenses && osadlIndex.licenses.has(tLow)) {
    const rec = osadlIndex.licenses.get(tLow);
    return rec.category === 'permissive' || rec.category === 'public-domain' || rec.category === 'proprietary';
  }
  const ev = evaluateSpdxExpression(targetLicense, DEFAULT_LICENSE_POLICY);
  return ev.status === 'allowed';
}

function classifyAtomAgainstTarget(atomId, targetLicense, osadlIndex, effectivePolicy) {
  const atom = String(atomId || '').trim();
  if (!isConcreteLicense(atom)) return { status: 'unknown', reason: 'Missing or unverified SPDX identifier' };

  const atomLow = atom.toLowerCase();
  const targetNorm = targetLicense || 'proprietary';
  const targetLow = targetNorm.toLowerCase();

  // 1. Explicit policy sets from .redline.json / caller licensePolicy.
  const blockedSet = new Set((effectivePolicy.blockedSpdx || []).map((s) => String(s).toLowerCase()));
  const reviewSet = new Set((effectivePolicy.reviewRequiredSpdx || []).map((s) => String(s).toLowerCase()));
  const allowedSet = new Set((effectivePolicy.allowedSpdx || []).map((s) => String(s).toLowerCase()));

  // Fail-closed: explicit policy blocks ALWAYS take precedence over OSADL/dataset defaults.
  if (blockedSet.has(atomLow)) {
    return { status: 'blocked', reason: `Blocked by license policy (${atom})`, ruleSource: 'policy' };
  }

  // Special OSADL incompatibility: Apache-2.0 inbound into GPL-2.0-only outbound.
  if (atomLow === 'apache-2.0' && targetLow === 'gpl-2.0-only') {
    return {
      status: 'blocked',
      reason: 'Apache-2.0 patent/indemnification clause is incompatible with GPL-2.0-only',
      ruleSource: 'osadl-rule',
    };
  }

  // 2. Exact OSADL compatibility matrix lookup (`inbound->outbound`).
  // Hard incompatibilities (`blocked`) apply immediately; compatible (`allowed`) hits
  // still yield to explicit policy `reviewRequiredSpdx` below.
  let exactOsadl = null;
  if (osadlIndex && osadlIndex.compatMap && osadlIndex.compatMap.size > 0) {
    const exact = osadlIndex.compatMap.get(`${atomLow}->${targetLow}`);
    if (exact) {
      const mapped = normalizeVerdictToken(exact.verdict);
      if (mapped) {
        exactOsadl = {
          status: mapped,
          reason: exact.note || `OSADL matrix ${exact.pair}: ${exact.verdict}`,
          ruleSource: exact.source || 'osadl',
        };
        if (mapped === 'blocked') {
          return exactOsadl;
        }
      }
    }
  }

  // Explicit `reviewRequiredSpdx` overrides permissive/allowed defaults so policy cannot be weakened.
  if (reviewSet.has(atomLow)) {
    return { status: 'reviewRequired', reason: `Review required by license policy (${atom})`, ruleSource: 'policy' };
  }

  if (exactOsadl) {
    return exactOsadl;
  }

  // 3. Consult `spdx-osadl-licenses` dataset record when present.
  const rec = osadlIndex && osadlIndex.licenses ? osadlIndex.licenses.get(atomLow) : null;
  const restrictiveTarget = isPermissiveOrProprietaryTarget(targetNorm, osadlIndex);

  if (rec) {
    if (rec.category === 'permissive' || rec.category === 'public-domain') {
      return { status: 'allowed', reason: `${rec.spdxId} (${rec.category}) compatible with ${targetNorm}`, ruleSource: 'osadl-category' };
    }
    if (rec.category === 'weak-copyleft') {
      if (atomLow === targetLow) {
        return { status: 'allowed', reason: `Matching weak-copyleft license (${rec.spdxId})`, ruleSource: 'osadl-category' };
      }
      return {
        status: 'reviewRequired',
        reason: `${rec.spdxId} (${rec.category}) requires dynamic-linking / file-level boundary review for ${targetNorm}`,
        ruleSource: 'osadl-category',
      };
    }
    if (
      rec.category === 'strong-copyleft' ||
      rec.category === 'network-copyleft' ||
      rec.category === 'source-available' ||
      rec.category === 'proprietary'
    ) {
      if (
        !restrictiveTarget &&
        atomLow === targetLow &&
        rec.category === 'strong-copyleft'
      ) {
        return { status: 'allowed', reason: `Matching copyleft target (${rec.spdxId})`, ruleSource: 'osadl-category' };
      }
      return {
        status: 'blocked',
        reason: `${rec.spdxId} (${rec.category}) incompatible with ${targetNorm} outbound target`,
        ruleSource: 'osadl-category',
      };
    }
  }

  if (allowedSet.has(atomLow)) {
    return { status: 'allowed', reason: `Allowed by license policy (${atom})`, ruleSource: 'policy' };
  }

  // 4. Delegate residual classification to `hooks/scanner.js` (`evaluateSpdxExpression`).
  const baseEval = evaluateSpdxExpression(atom, effectivePolicy);
  return {
    status: baseEval.status,
    reason: baseEval.status === 'blocked'
      ? `Blocked license ${atom} incompatible with ${targetNorm}`
      : baseEval.status === 'reviewRequired'
        ? `Weak-copyleft / review-required license ${atom}`
        : baseEval.status === 'allowed'
          ? `Permissive license ${atom} compatible with ${targetNorm}`
          : `Unrecognized SPDX identifier ${atom}`,
    ruleSource: 'builtin-scanner',
  };
}

function evaluateExpressionLocally(expression, targetLicense, osadlIndex, effectivePolicy) {
  const raw = String(expression || '').trim();
  if (!isConcreteLicense(raw)) {
    return {
      expression: raw || '(missing)',
      status: 'unknown',
      verdict: 'UNKNOWN',
      licenses: raw ? [raw] : [],
      elected: null,
      blockedLicenses: [],
      reviewLicenses: [],
      unknownLicenses: raw ? [raw] : ['(missing)'],
      reason: 'Missing or unverified SPDX license expression',
    };
  }

  // First extract leaf tokens via `hooks/scanner.js` without duplicating SPDX tokenization/parsing.
  const probe = evaluateSpdxExpression(raw, effectivePolicy);
  const allowedSpdx = [];
  const reviewRequiredSpdx = [];
  const blockedSpdx = [];
  const reasons = [];

  for (const leaf of probe.licenses) {
    // Strip trailing ` WITH <exception>` to classify the base license atom; `evaluateSpdxExpression`
    // enforces `WITH Commons-Clause` / `WITH NonCommercial` blocking automatically.
    const baseAtom = String(leaf).split(/\s+WITH\s+/i)[0].trim();
    if (!baseAtom) continue;
    const atomResult = classifyAtomAgainstTarget(baseAtom, targetLicense, osadlIndex, effectivePolicy);
    if (atomResult.status === 'allowed') {
      allowedSpdx.push(baseAtom);
    } else if (atomResult.status === 'reviewRequired') {
      reviewRequiredSpdx.push(baseAtom);
      if (atomResult.reason) reasons.push(atomResult.reason);
    } else if (atomResult.status === 'blocked') {
      blockedSpdx.push(baseAtom);
      if (atomResult.reason) reasons.push(atomResult.reason);
    }
  }

  const derivedPolicy = {
    allowedSpdx,
    reviewRequiredSpdx,
    blockedSpdx,
  };
  const evaluated = evaluateSpdxExpression(raw, derivedPolicy);
  const verdict = STATUS_TO_VERDICT[evaluated.status] || 'UNKNOWN';
  const reason = evaluated.status === 'allowed'
    ? (evaluated.elected && evaluated.elected !== raw
      ? `Elected permissive branch ${evaluated.elected} for target ${targetLicense}`
      : `Compatible with target ${targetLicense}`)
    : (reasons[0] || `${verdict} against target ${targetLicense}`);

  return {
    expression: evaluated.expression,
    status: evaluated.status,
    verdict,
    licenses: evaluated.licenses,
    elected: evaluated.elected,
    blockedLicenses: evaluated.blockedLicenses,
    reviewLicenses: evaluated.reviewLicenses,
    unknownLicenses: evaluated.unknownLicenses,
    reason: scrubString(reason, 180),
  };
}

// ---------------------------------------------------------------------------
// Crew Foundry WASM Compatibility Solver (`crew tool run spdx_compat_solver`)
// ---------------------------------------------------------------------------

function buildFoundryBatches(targetLicense, uniqueExpressions) {
  const batches = [];
  let current = [];
  let currentBytes = 0;

  for (const expr of uniqueExpressions) {
    const pairObj = { inbound: expr, outbound: targetLicense, expression: expr };
    const pairBytes = Buffer.byteLength(JSON.stringify(pairObj), 'utf8') + 2;
    if (
      current.length > 0 &&
      (current.length >= MAX_FOUNDRY_BATCH_ITEMS || currentBytes + pairBytes > MAX_FOUNDRY_PAYLOAD_BYTES)
    ) {
      batches.push(current);
      current = [];
      currentBytes = 0;
    }
    current.push(pairObj);
    currentBytes += pairBytes;
  }
  if (current.length > 0) batches.push(current);
  return batches;
}

function parseFoundryResponse(parsed) {
  if (!isPlainObject(parsed)) return null;
  if (parsed.ok === false || parsed.status === 'error') return null;

  const container = isPlainObject(parsed.output) ? parsed.output : parsed;
  const rows = Array.isArray(container.results)
    ? container.results
    : (Array.isArray(container.evaluations)
      ? container.evaluations
      : (Array.isArray(container.pairs)
        ? container.pairs
        : (Array.isArray(container.dependencies) ? container.dependencies : null)));

  const resolved = new Map();
  if (rows) {
    for (const row of rows) {
      if (!isPlainObject(row)) continue;
      const expr = typeof row.expression === 'string' && row.expression.trim()
        ? row.expression.trim()
        : (typeof row.inbound === 'string' && row.inbound.trim()
          ? row.inbound.trim()
          : (typeof row.license === 'string' && row.license.trim() ? row.license.trim() : ''));
      if (!expr) continue;

      const status = normalizeVerdictToken(
        row.verdict !== undefined
          ? row.verdict
          : (row.status !== undefined
            ? row.status
            : (row.compatibility !== undefined ? row.compatibility : row.compatible))
      );
      if (!status) continue;

      resolved.set(expr, {
        expression: expr,
        status,
        verdict: STATUS_TO_VERDICT[status] || 'UNKNOWN',
        elected: typeof row.elected === 'string' && row.elected.trim()
          ? scrubString(row.elected.trim(), 96)
          : (status === 'allowed' ? scrubString(expr, 96) : null),
        blockedLicenses: Array.isArray(row.blockedLicenses)
          ? row.blockedLicenses.map((x) => scrubString(x, 64)).filter(Boolean)
          : (status === 'blocked' ? [scrubString(expr, 64)] : []),
        reviewLicenses: Array.isArray(row.reviewLicenses)
          ? row.reviewLicenses.map((x) => scrubString(x, 64)).filter(Boolean)
          : (status === 'reviewRequired' ? [scrubString(expr, 64)] : []),
        unknownLicenses: Array.isArray(row.unknownLicenses)
          ? row.unknownLicenses.map((x) => scrubString(x, 64)).filter(Boolean)
          : (status === 'unknown' ? [scrubString(expr, 64)] : []),
        reason: scrubString(row.reason || row.note || `Foundry spdx_compat_solver: ${STATUS_TO_VERDICT[status]}`, 180),
      });
    }
  } else if (isPlainObject(container.verdicts)) {
    for (const [expr, rawVerdict] of Object.entries(container.verdicts)) {
      const status = normalizeVerdictToken(isPlainObject(rawVerdict) ? rawVerdict.verdict || rawVerdict.status : rawVerdict);
      if (!status) continue;
      resolved.set(expr, {
        expression: expr,
        status,
        verdict: STATUS_TO_VERDICT[status] || 'UNKNOWN',
        elected: status === 'allowed' ? scrubString(expr, 96) : null,
        blockedLicenses: status === 'blocked' ? [scrubString(expr, 64)] : [],
        reviewLicenses: status === 'reviewRequired' ? [scrubString(expr, 64)] : [],
        unknownLicenses: status === 'unknown' ? [scrubString(expr, 64)] : [],
        reason: scrubString(
          (isPlainObject(rawVerdict) && (rawVerdict.reason || rawVerdict.note)) || `Foundry spdx_compat_solver: ${STATUS_TO_VERDICT[status]}`,
          180
        ),
      });
    }
  } else {
    return null;
  }

  return resolved;
}

function evaluateWithFoundryWasm(targetLicense, uniqueExpressions, options = {}) {
  if (options.useFoundry === false) return null;
  const crewBin = resolveToolBinary('crew', options);
  if (!crewBin) return null;

  const concreteExprs = uniqueExpressions.filter((expr) => isConcreteLicense(expr));
  if (concreteExprs.length === 0) return null;

  const batches = buildFoundryBatches(targetLicense, concreteExprs).slice(0, MAX_FOUNDRY_BATCHES);
  const allResolved = new Map();

  for (const batch of batches) {
    const payloadStr = JSON.stringify({
      target_license: targetLicense,
      targetLicense,
      pairs: batch,
    });
    if (CONTROL_CHAR_RE.test(payloadStr)) continue;

    const res = runExternalTool(
      crewBin,
      ['tool', 'run', 'spdx_compat_solver', '--input-json', payloadStr],
      {
        env: options.env,
        enclave: true, // Foundry WASM runs strictly local/offline
        spawnFn: options.spawnFn,
        timeoutMs: options.foundryTimeoutMs || FOUNDRY_TIMEOUT_MS,
        maxBuffer: MAX_SMALL_TOOL_STDOUT_BYTES,
      }
    );
    if (!res || res.status !== 0 || typeof res.stdout !== 'string' || !res.stdout.trim()) {
      return null;
    }

    const parsed = safeJsonParse(res.stdout);
    const batchMap = parseFoundryResponse(parsed);
    if (!batchMap) return null;
    for (const [k, v] of batchMap.entries()) {
      allResolved.set(k, v);
    }
  }

  return allResolved.size > 0 ? allResolved : null;
}

// ---------------------------------------------------------------------------
// Raw SBOM Offloading (`.local/redline-audit/` or explicit `--out` via fs-safe)
// ---------------------------------------------------------------------------

function writeRawSbomArtifact(absRoot, rawSbom, deps, options = {}) {
  const explicitOut = typeof options.rawSbomOutPath === 'string' && options.rawSbomOutPath.trim()
    ? options.rawSbomOutPath.trim()
    : null;
  const shouldSave = Boolean(options.saveArtifact || explicitOut);
  if (!shouldSave) return null;

  let targetPath;
  if (explicitOut) {
    if (CONTROL_CHAR_RE.test(explicitOut)) {
      throw makeSafeError('INVALID_PATH', 'Refusing control characters in raw SBOM output path');
    }
    targetPath = path.isAbsolute(explicitOut) ? path.resolve(explicitOut) : path.resolve(absRoot, explicitOut);
  } else {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    targetPath = path.join(absRoot, '.local', 'redline-audit', `sbom-${stamp}.spdx.json`);
  }

  assertNoSymlinkAncestors(path.dirname(targetPath), 'raw SBOM output directory');
  const existing = assertRealOrMissingNoSymlink(targetPath, 'raw SBOM output file');
  if (existing && existing.isDirectory()) {
    throw makeSafeError('EISDIR', 'Raw SBOM output path points to an existing directory');
  }

  const payload = rawSbom || {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: path.basename(absRoot),
    packages: deps.map((d, idx) => ({
      SPDXID: `SPDXRef-Package-${idx + 1}`,
      name: d.name,
      versionInfo: d.version || 'unknown',
      licenseConcluded: d.expression,
      licenseDeclared: d.expression,
    })),
  };

  const scrubbedPayload = scrubValue(payload);

  atomicWriteFileSafe(targetPath, JSON.stringify(scrubbedPayload, null, 2) + '\n', {
    encoding: 'utf8',
    mode: 0o600,
    dirMode: 0o700,
    label: 'raw SBOM artifact',
  });

  const rel = path.relative(absRoot, targetPath).replace(/\\/g, '/');
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return rel;
  }
  return path.basename(targetPath);
}

// ---------------------------------------------------------------------------
// Strict <= 8 KiB Compact Report Budgeting
// ---------------------------------------------------------------------------

function clampUtf8(str, maxBytes) {
  if (typeof str !== 'string') return '';
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) return str;
  let out = '';
  let used = 0;
  for (const ch of str) {
    const b = Buffer.byteLength(ch, 'utf8');
    if (used + b > maxBytes) break;
    out += ch;
    used += b;
  }
  return out;
}

function compactDepEntry(dep) {
  return {
    name: scrubString(dep.name, 72),
    ...(dep.version ? { version: scrubString(dep.version, 24) } : {}),
    expression: scrubString(dep.expression, 96),
    verdict: dep.verdict,
    status: dep.status,
    ...(dep.elected ? { elected: scrubString(dep.elected, 64) } : {}),
    ...(Array.isArray(dep.sources) && dep.sources.length > 0
      ? { source: scrubString(dep.sources[0], 48) }
      : {}),
  };
}

function formatCompactSpdxReport(report, maxBytes = MAX_OUTPUT_BYTES) {
  const budget = Math.max(512, Number(maxBytes) || MAX_OUTPUT_BYTES);
  const scrubbed = scrubValue(report);
  scrubbed.framing = REQUIRED_FRAMING;

  let json = JSON.stringify(scrubbed);
  if (Buffer.byteLength(json, 'utf8') <= budget) {
    return { payload: scrubbed, json, bytes: Buffer.byteLength(json, 'utf8') };
  }

  // Progressive trimming priority: drop bulky `dependencies` first, then `unknown`, then `reviewRequired`,
  // keeping `blocked` (P0-MUST-FIX), `summary`, `attributions`, and `rawSbomPath` intact as long as possible.
  const base = {
    ...scrubbed,
    truncated: true,
    dependencies: Array.isArray(scrubbed.dependencies) ? scrubbed.dependencies.map(compactDepEntry) : [],
    blocked: Array.isArray(scrubbed.blocked) ? scrubbed.blocked.map(compactDepEntry) : [],
    reviewRequired: Array.isArray(scrubbed.reviewRequired) ? scrubbed.reviewRequired.map(compactDepEntry) : [],
    unknown: Array.isArray(scrubbed.unknown) ? scrubbed.unknown.map(compactDepEntry) : [],
  };

  const tryFit = (obj) => {
    const s = JSON.stringify(obj);
    const b = Buffer.byteLength(s, 'utf8');
    return b <= budget ? { payload: obj, json: s, bytes: b } : null;
  };

  let fitted = tryFit(base);
  if (fitted) return fitted;

  const trimArrayField = (targetObj, fieldName) => {
    const arr = Array.isArray(targetObj[fieldName]) ? targetObj[fieldName] : [];
    let lo = 0;
    let hi = arr.length;
    let best = null;
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      const candidate = { ...targetObj, [fieldName]: arr.slice(0, mid), truncated: true };
      const res = tryFit(candidate);
      if (res) {
        best = res;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return best;
  };

  // Step 1: trim `dependencies`
  fitted = trimArrayField(base, 'dependencies');
  if (fitted) return fitted;
  base.dependencies = [];

  // Step 2: trim `unknown`
  fitted = trimArrayField(base, 'unknown');
  if (fitted) return fitted;
  base.unknown = [];

  // Step 3: trim `reviewRequired`
  fitted = trimArrayField(base, 'reviewRequired');
  if (fitted) return fitted;
  base.reviewRequired = [];

  // Step 4: trim `blocked`
  fitted = trimArrayField(base, 'blocked');
  if (fitted) return fitted;

  // Step 5: guaranteed minimal under-budget fallback envelope
  const isFailure = scrubbed.ok === false;
  const minimal = {
    ok: !isFailure,
    framing: REQUIRED_FRAMING,
    evaluator: clampUtf8(String(scrubbed.evaluator || (isFailure ? 'failed-closed' : 'builtin-core')), 24),
    targetLicense: clampUtf8(String(scrubbed.targetLicense || 'proprietary'), 32),
    gate: clampUtf8(String(scrubbed.gate || (isFailure ? 'FAIL' : 'WARN')), 16),
    extractorsUsed: Array.isArray(scrubbed.extractorsUsed) ? scrubbed.extractorsUsed.slice(0, 6) : [],
    ...(isFailure && typeof scrubbed.errorCode === 'string'
      ? { errorCode: clampUtf8(scrubbed.errorCode, 40) }
      : {}),
    ...(isFailure && typeof scrubbed.error === 'string'
      ? { error: clampUtf8(scrubbed.error, 120) }
      : {}),
    summary: isPlainObject(scrubbed.summary)
      ? {
          totalDependencies: Number(scrubbed.summary.totalDependencies) || 0,
          allowed: Number(scrubbed.summary.allowed) || 0,
          reviewRequired: Number(scrubbed.summary.reviewRequired) || 0,
          blocked: Number(scrubbed.summary.blocked) || 0,
          unknown: Number(scrubbed.summary.unknown) || 0,
        }
      : {},
    blocked: [],
    reviewRequired: [],
    unknown: [],
    dependencies: [],
    rawSbomPath: typeof scrubbed.rawSbomPath === 'string' ? clampUtf8(scrubbed.rawSbomPath, 96) : null,
    truncated: true,
  };
  let minJson = JSON.stringify(minimal);
  if (Buffer.byteLength(minJson, 'utf8') <= budget) {
    return { payload: minimal, json: minJson, bytes: Buffer.byteLength(minJson, 'utf8') };
  }

  const bare = {
    ok: !isFailure,
    framing: REQUIRED_FRAMING,
    evaluator: minimal.evaluator,
    gate: minimal.gate,
    ...(isFailure && minimal.errorCode ? { errorCode: minimal.errorCode } : {}),
    truncated: true,
  };
  const bareJson = JSON.stringify(bare);
  return { payload: bare, json: bareJson, bytes: Buffer.byteLength(bareJson, 'utf8') };
}

function toonDepEntry(dep) {
  return {
    name: scrubString((dep && dep.name) || '', 72),
    version: scrubString((dep && dep.version) || '', 24),
    expression: scrubString((dep && dep.expression) || '', 96),
    verdict: String((dep && dep.verdict) || ''),
    status: String((dep && dep.status) || ''),
    elected: scrubString((dep && dep.elected) || '', 64),
    source: Array.isArray(dep && dep.sources) && dep.sources.length > 0
      ? scrubString(dep.sources[0], 48)
      : scrubString((dep && dep.source) || '', 48),
  };
}

function buildToonSpdxPayload(report) {
  const scrubbed = scrubValue(report || {});
  scrubbed.framing = REQUIRED_FRAMING;
  return {
    ...scrubbed,
    dependencies: Array.isArray(scrubbed.dependencies) ? scrubbed.dependencies.map(toonDepEntry) : [],
    blocked: Array.isArray(scrubbed.blocked) ? scrubbed.blocked.map(toonDepEntry) : [],
    reviewRequired: Array.isArray(scrubbed.reviewRequired) ? scrubbed.reviewRequired.map(toonDepEntry) : [],
    unknown: Array.isArray(scrubbed.unknown) ? scrubbed.unknown.map(toonDepEntry) : [],
  };
}

function formatToonSpdxReport(report, maxBytes = MAX_OUTPUT_BYTES - 1) {
  const budget = Math.max(64, Number(maxBytes) || (MAX_OUTPUT_BYTES - 1));
  const payload = buildToonSpdxPayload(report);
  const toon = capToonPayload(payload, budget);
  return { payload, toon, bytes: Buffer.byteLength(toon, 'utf8') };
}

// ---------------------------------------------------------------------------
// Primary Public API: `evaluateSpdxCompatibility`
// ---------------------------------------------------------------------------

function evaluateSpdxCompatibility(options = {}) {
  const env = options.env || process.env;
  const homeDir = options.homeDir || null;
  const platform = options.platform || process.platform;
  const enclave = isEnclaveMode(env, options);
  const absRoot = path.resolve(options.root || process.cwd());

  const rootStat = assertRealOrMissingNoSymlink(absRoot, 'scan root');
  if (!rootStat || !rootStat.isDirectory()) {
    throw makeSafeError('INVALID_ROOT', 'Scan root does not exist or is not a directory');
  }

  const ledger = !options.licensePolicy ? readLedger(absRoot, env) : null;
  const effectivePolicy = options.licensePolicy || (ledger && ledger.licensePolicy) || DEFAULT_LICENSE_POLICY;

  // Fail-closed load of `spdx-osadl-licenses` dataset (tamper/symlink throws immediately).
  const osadlIndex = loadDataset('spdx-osadl-licenses', { env, homeDir });

  // 1. Extraction phase: always run `hooks/scanner.js` baseline, then optional external extractors.
  const extractorsUsed = ['builtin-scanner'];
  const builtin = extractFromBuiltinScanner(absRoot);
  const allRawDeps = [...builtin.dependencies];
  let rawSbom = null;
  let reuseResult = null;

  const toolOpts = {
    env,
    platform,
    enclave,
    spawnFn: options.spawnFn,
    findExecutable: options.findExecutable,
    toolBins: options.toolBins,
    sbomTimeoutMs: options.sbomTimeoutMs,
    foundryTimeoutMs: options.foundryTimeoutMs,
  };

  if (options.disableExternalTools !== true) {
    const syftRes = extractFromSyft(absRoot, toolOpts);
    if (syftRes) {
      extractorsUsed.push('syft');
      allRawDeps.push(...syftRes.dependencies);
      rawSbom = syftRes.rawSbom;
    }

    const cargoRes = extractFromCargoDeny(absRoot, toolOpts);
    if (cargoRes) {
      extractorsUsed.push('cargo-deny');
      allRawDeps.push(...cargoRes.dependencies);
    }

    if (options.enableOptionalExtractors !== false) {
      const trivyRes = extractFromTrivy(absRoot, toolOpts);
      if (trivyRes) {
        extractorsUsed.push('trivy');
        allRawDeps.push(...trivyRes.dependencies);
      }

      const reuseRes = extractFromReuse(absRoot, toolOpts);
      if (reuseRes) {
        extractorsUsed.push('reuse');
        reuseResult = reuseRes;
      }
    }
  }

  const mergedDeps = mergeExtractedDependencies(allRawDeps);

  // 2. Resolve target license (explicit > root manifest > conservative 'proprietary').
  const targetLicense =
    normalizeTargetLicense(options.targetLicense) ||
    normalizeTargetLicense(builtin.rootManifestLicense) ||
    'proprietary';

  // 3. Evaluate compatibility: Foundry WASM (`crew tool run spdx_compat_solver`) -> OSADL local -> builtin-core.
  const uniqueExprs = [...new Set(mergedDeps.map((d) => d.expression).filter(Boolean))];
  const foundryResults = options.disableExternalTools === true
    ? null
    : evaluateWithFoundryWasm(targetLicense, uniqueExprs, {
        ...toolOpts,
        useFoundry: options.useFoundry,
      });

  const evaluator = foundryResults
    ? 'foundry-wasm'
    : (osadlIndex.source === 'local-verified' ? 'osadl-local' : 'builtin-core');

  const evaluatedDeps = mergedDeps.map((dep) => {
    const fromFoundry = foundryResults && foundryResults.has(dep.expression)
      ? foundryResults.get(dep.expression)
      : null;
    const localEval = evaluateExpressionLocally(dep.expression, targetLicense, osadlIndex, effectivePolicy);
    // Fail-closed reconciliation: never let Foundry downgrade an explicit policy/local `blocked` verdict.
    const ev = fromFoundry
      ? (localEval.status === 'blocked' && fromFoundry.status !== 'blocked' ? localEval : fromFoundry)
      : localEval;
    const parsedLicenses = Array.isArray(ev.licenses) && ev.licenses.length > 0
      ? ev.licenses
      : (isConcreteLicense(dep.expression)
        ? evaluateSpdxExpression(dep.expression, effectivePolicy).licenses
        : [ev.expression]);

    return {
      name: dep.name,
      version: dep.version,
      expression: ev.expression,
      verdict: ev.verdict,
      status: ev.status,
      elected: ev.elected,
      licenses: parsedLicenses,
      blockedLicenses: ev.blockedLicenses || [],
      reviewLicenses: ev.reviewLicenses || [],
      unknownLicenses: ev.unknownLicenses || [],
      reason: ev.reason,
      sources: dep.sources,
      extractors: dep.extractors,
      ...(dep.purl ? { purl: dep.purl } : {}),
      isRoot: dep.isRoot,
    };
  });

  // Sort findings deterministically: highest risk rank first, then name@version.
  evaluatedDeps.sort((a, b) =>
    (STATUS_RANK[b.status] - STATUS_RANK[a.status]) ||
    a.name.localeCompare(b.name) ||
    a.version.localeCompare(b.version)
  );

  const blocked = evaluatedDeps.filter((d) => d.status === 'blocked');
  const reviewRequired = evaluatedDeps.filter((d) => d.status === 'reviewRequired');
  const unknown = evaluatedDeps.filter((d) => d.status === 'unknown');
  const allowed = evaluatedDeps.filter((d) => d.status === 'allowed');

  // 4. Attribution hygiene across all discovered non-root dependencies + REUSE lint if present.
  const nonRootDeps = evaluatedDeps.filter((d) => !d.isRoot);
  const requiresNotice =
    Boolean(builtin.attribution.requiresNotice) ||
    nonRootDeps.some((d) =>
      (d.licenses || []).some((id) => /^(?:apache-2\.0|bsd-[234]-clause)/i.test(id))
    );
  const hasLicense = Boolean(builtin.attribution.hasLicense);
  const hasNotice = Boolean(builtin.attribution.hasNotice);
  const hasThirdPartyLicenses = Boolean(builtin.attribution.hasThirdPartyLicenses);
  const missingAttribution = requiresNotice && !hasNotice && !hasThirdPartyLicenses;

  const attributions = {
    hasLicense,
    hasNotice,
    hasThirdPartyLicenses,
    requiresNotice,
    missingAttribution,
    reuseCompliant: reuseResult ? reuseResult.compliant : null,
    missingReuseLicenses: reuseResult ? reuseResult.missingLicenses : [],
    message: missingAttribution
      ? 'Apache-2.0 or BSD-* dependencies detected without root NOTICE or THIRD_PARTY_LICENSES'
      : (reuseResult && reuseResult.compliant === false
        ? 'FSFE REUSE lint reported missing license or copyright headers'
        : 'Attribution hygiene satisfied'),
  };

  // 5. Optional raw SBOM artifact offloading (`.local/redline-audit/` or explicit `--out`).
  const rawSbomPath = writeRawSbomArtifact(absRoot, rawSbom, evaluatedDeps, {
    saveArtifact: options.saveArtifact,
    rawSbomOutPath: options.rawSbomOutPath,
  });

  const gate = blocked.length > 0
    ? 'FAIL'
    : (reviewRequired.length > 0 || unknown.length > 0 || missingAttribution || (reuseResult && reuseResult.compliant === false) ? 'WARN' : 'PASS');

  return {
    ok: true,
    framing: REQUIRED_FRAMING,
    evaluator,
    datasetSource: osadlIndex.source,
    targetLicense,
    enclave,
    gate,
    extractorsUsed,
    summary: {
      totalDependencies: evaluatedDeps.length,
      allowed: allowed.length,
      reviewRequired: reviewRequired.length,
      blocked: blocked.length,
      unknown: unknown.length,
      manifestsScanned: builtin.manifestsScanned,
      missingAttribution,
    },
    dependencies: evaluatedDeps,
    blocked,
    reviewRequired,
    unknown,
    attributions,
    rawSbomPath,
    truncated: false,
  };
}

// ---------------------------------------------------------------------------
// CLI Entrypoint
// ---------------------------------------------------------------------------

function requireFlagValue(argv, index, flagName) {
  const next = argv[index + 1];
  if (next === undefined || next === '' || next.startsWith('-')) {
    throw makeSafeError('CLI_INVALID_ARGS', `Missing value for ${flagName}`);
  }
  return next;
}

function parseCliArgs(argv = []) {
  const opts = {
    root: process.cwd(),
    targetLicense: null,
    enclave: false,
    useFoundry: true,
    disableExternalTools: false,
    saveArtifact: false,
    rawSbomOutPath: null,
    json: false,
    format: null,
    help: false,
  };

  let explicitFormat = null;
  let sawJsonFlag = false;
  let sawToonFlag = false;

  const setFormat = (rawVal) => {
    let fmt;
    try {
      fmt = parseOutputFormatFlag(rawVal);
    } catch {
      throw makeSafeError(
        'CLI_INVALID_ARGS',
        `Invalid --format "${scrubString(String(rawVal || ''), 32)}". Expected: json, toon`
      );
    }
    if (
      (explicitFormat && explicitFormat !== fmt) ||
      (sawJsonFlag && fmt !== 'json') ||
      (sawToonFlag && fmt !== 'toon')
    ) {
      throw makeSafeError('CLI_INVALID_ARGS', 'Conflicting output format flags: cannot mix json and toon');
    }
    explicitFormat = fmt;
    opts.format = fmt;
    opts.json = fmt === 'json';
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a === '--json') {
      if (sawToonFlag || (explicitFormat && explicitFormat !== 'json')) {
        throw makeSafeError('CLI_INVALID_ARGS', 'Conflicting output format flags: cannot combine --json with --toon or --format toon');
      }
      sawJsonFlag = true;
      opts.format = 'json';
      opts.json = true;
    } else if (a === '--toon') {
      if (sawJsonFlag || (explicitFormat && explicitFormat !== 'toon')) {
        throw makeSafeError('CLI_INVALID_ARGS', 'Conflicting output format flags: cannot combine --toon with --json or --format json');
      }
      sawToonFlag = true;
      opts.format = 'toon';
      opts.json = false;
    } else if (a === '--format') {
      setFormat(requireFlagValue(argv, i, '--format'));
      i += 1;
    } else if (a.startsWith('--format=')) {
      setFormat(a.slice('--format='.length));
    } else if (a === '--enclave') {
      opts.enclave = true;
    } else if (a === '--no-foundry') {
      opts.useFoundry = false;
    } else if (a === '--no-external') {
      opts.disableExternalTools = true;
    } else if (a === '--save-artifact') {
      opts.saveArtifact = true;
    } else if (a === '--root') {
      opts.root = requireFlagValue(argv, i, '--root');
      i += 1;
    } else if (a.startsWith('--root=')) {
      const val = a.slice('--root='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --root');
      opts.root = val;
    } else if (a === '--target-license') {
      opts.targetLicense = requireFlagValue(argv, i, '--target-license');
      i += 1;
    } else if (a.startsWith('--target-license=')) {
      const val = a.slice('--target-license='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --target-license');
      opts.targetLicense = val;
    } else if (a === '--out') {
      opts.rawSbomOutPath = requireFlagValue(argv, i, '--out');
      i += 1;
    } else if (a.startsWith('--out=')) {
      const val = a.slice('--out='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --out');
      opts.rawSbomOutPath = val;
    } else {
      throw makeSafeError('CLI_INVALID_ARGS', `Unknown option: ${scrubString(a, 64)}`);
    }
  }

  return opts;
}

function printUsage() {
  console.log([
    'RedLine Transitive SPDX License & Compatibility Evaluator',
    `Framing: ${REQUIRED_FRAMING} (pre-flight risk readiness only — not formal legal counsel).`,
    '',
    'Usage: node engine/spdx-compat.js [options]',
    '',
    'Options:',
    '  --root <dir>                 Target repository root (default: cwd)',
    '  --target-license <spdx>      Outbound project license (e.g. MIT, Apache-2.0, proprietary)',
    '  --enclave                    Enforce zero-network offline mode for all extractors',
    '  --no-foundry                 Skip optional Crew Foundry spdx_compat_solver WASM CLI',
    '  --no-external                Use only built-in lockfile scanner (skip syft/cargo-deny/reuse/trivy)',
    '  --save-artifact              Write raw SBOM JSON to .local/redline-audit/',
    '  --out <path>                 Write raw SBOM JSON to an explicit path (symlink-safe)',
    '  --json                       Emit compact JSON strictly capped <= 8 KiB',
    '  --format <json|toon>         Emit structured stdout receipt (json or TOON, strictly capped <= 8 KiB)',
    '  --toon                       Shorthand for --format toon',
    '  -h, --help                   Show this help text',
  ].join('\n'));
}

function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    console.error(`[redline-spdx-compat] ${err.message}`);
    process.exit(2);
  }

  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  // Reserve 1 byte for console.log trailing newline so stdout stays strictly <= 8192 bytes.
  const cliMaxBytes = (opts.format === 'json' || opts.format === 'toon') ? MAX_OUTPUT_BYTES - 1 : MAX_OUTPUT_BYTES;

  try {
    const report = evaluateSpdxCompatibility({
      root: opts.root,
      targetLicense: opts.targetLicense,
      enclave: opts.enclave || isEnclaveMode(process.env),
      useFoundry: opts.useFoundry,
      disableExternalTools: opts.disableExternalTools,
      saveArtifact: opts.saveArtifact,
      rawSbomOutPath: opts.rawSbomOutPath,
    });

    if (opts.format === 'toon') {
      const toonOut = formatToonSpdxReport(report, cliMaxBytes);
      console.log(toonOut.toon);
    } else if (opts.json || opts.format === 'json') {
      const compact = formatCompactSpdxReport(report, cliMaxBytes);
      console.log(compact.json);
    } else {
      const s = report.summary;
      const lines = [
        `RedLine SPDX Compat [${report.gate}] evaluator=${report.evaluator} target=${scrubString(report.targetLicense, 64)} ` +
          `deps=${s.totalDependencies} (allow=${s.allowed} review=${s.reviewRequired} block=${s.blocked} unknown=${s.unknown}) ` +
          `extractors=${report.extractorsUsed.join(',')}`,
        `Framing: ${REQUIRED_FRAMING}`,
      ];
      for (const b of report.blocked.slice(0, 10)) {
        lines.push(scrubString(`  [BLOCK]  ${b.name}${b.version ? '@' + b.version : ''}: ${b.expression} — ${b.reason}`, 240));
      }
      for (const r of report.reviewRequired.slice(0, 10)) {
        lines.push(scrubString(`  [REVIEW] ${r.name}${r.version ? '@' + r.version : ''}: ${r.expression} — ${r.reason}`, 240));
      }
      console.log(clampUtf8(lines.join('\n'), MAX_OUTPUT_BYTES - 1));
    }
  } catch (err) {
    const code = (err && err.code) || 'SPDX_COMPAT_ERROR';
    const cleanMsg = scrubString((err && err.message) || String(err), 200);
    const errPayload = {
      ok: false,
      framing: REQUIRED_FRAMING,
      evaluator: 'failed-closed',
      gate: 'FAIL',
      errorCode: code,
      error: cleanMsg,
    };
    if (opts.format === 'toon') {
      const errOut = formatToonSpdxReport(errPayload, cliMaxBytes);
      console.log(errOut.toon);
    } else if (opts.json || opts.format === 'json') {
      const errOut = formatCompactSpdxReport(errPayload, cliMaxBytes);
      console.log(errOut.json);
    } else {
      console.error(`[redline-spdx-compat] ${code}: ${cleanMsg}`);
    }
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  MAX_OUTPUT_BYTES,
  HARVEST_PERMISSIVE_SPDX,
  buildToolChildEnv,
  resolveToolBinary,
  runExternalTool,
  isConcreteLicense,
  pickSpdxExpression,
  normalizeVerdictToken,
  parseSyftSpdxJson,
  parseCargoDenyOutput,
  mergeExtractedDependencies,
  classifyAtomAgainstTarget,
  evaluateExpressionLocally,
  parseFoundryResponse,
  evaluateWithFoundryWasm,
  writeRawSbomArtifact,
  formatCompactSpdxReport,
  buildToonSpdxPayload,
  formatToonSpdxReport,
  evaluateSpdxCompatibility,
  parseCliArgs,
};
