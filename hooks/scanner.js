'use strict';
// Deterministic zero-dependency compliance scanners & Zero-Noise CLI (`hooks/scanner.js`).
// Implements:
//   1. Compound SPDX expression parser & evaluator (parenthesized AND vs OR + WITH semantics)
//   2. OSS license & attribution scanner (npm, yarn, pnpm, Cargo, Python, Go, ML models, NOTICE)
//   3. Policy-to-Code parity scanner (telemetry/analytics/crash/AI/payment SDKs vs policy docs)
//   4. Regulatory & platform pre-flight scanner (GDPR/CCPA, COPPA, App Store, Google Play, Stripe, AI)
//   5. Zero-Noise CLI digest (<= 2400 chars / <= 800 tokens, "status": "no_change" when clean)
//      and canonical [REDLINE-REVIEW] (+ [CREW-PUSHBACK] on BLOCK) builder.

const fs = require('fs');
const path = require('path');
const {
  DEFAULT_LICENSE_POLICY,
  REQUIRED_FRAMING,
  sanitizeText,
  readLedger,
  formatCrewPushback,
} = require('./ledger');
const {
  DEFAULT_MAX_BYTES,
  isPlainObject,
  readRegularFileSafe,
} = require('../lib/fs-safe');

const MAX_DIGEST_CHARS = 2400; // <= 800 tokens (~4 chars/token)
const MAX_SCAN_FILES = 2000;
const MAX_FILE_BYTES = 512 * 1024;
const MAX_LOCKFILE_BYTES = 8 * 1024 * 1024;

const ALWAYS_SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'coverage',
  'out',
  'vendor',
  '.ai-audit',
  '.maestro',
  'assets',
  '.venv',
  'venv',
  '__pycache__',
  'target',
  '.crew',
  '.sloptimize',
  '.propellerhead-graph',
  'rustygraphify-out',
]);

const TEST_DIR_NAMES = new Set(['test', 'tests', '__tests__', 'spec', 'specs', '__mocks__', 'fixtures']);
const CODE_EXTENSIONS = new Set([
  '.js',
  '.cjs',
  '.mjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.py',
  '.go',
  '.rs',
  '.rb',
  '.swift',
  '.kt',
  '.java',
  '.php',
  '.html',
  '.vue',
  '.svelte',
]);

const STATUS_RANK = {
  allowed: 0,
  reviewRequired: 1,
  unknown: 2,
  blocked: 3,
};

const BUILTIN_BLOCKED_RE =
  /^(?:a?gpl(?:[-_v]?\d(?:\.\d)?)?(?:-(?:only|or-later)|\+)?|sspl(?:-[\d.]+)?|busl(?:-[\d.]+)?|commons[-_ ]?clause|cc-by-nc(?:-[a-z0-9.-]+)?|.*non[-_ ]?commercial.*|unlicensed|rail-?m(?:-[a-z0-9.-]+)?|llama.*community)$/i;
const BUILTIN_REVIEW_RE =
  /^(?:lgpl(?:[-_v]?\d(?:\.\d)?)?(?:-(?:only|or-later)|\+)?|mpl(?:-[\d.]+)?|epl(?:-[\d.]+)?|cddl(?:-[\d.]+)?|cpl(?:-[\d.]+)?|eupl(?:-[\d.]+)?|osl(?:-[\d.]+)?)$/i;
const BUILTIN_PERMISSIVE_RE =
  /^(?:mit|mit-0|apache-2\.0|bsd-2-clause|bsd-3-clause|bsd-2-clause-patent|isc|0bsd|cc0-1\.0|unlicense|wtfpl|blueoak-1\.0\.0|zlib|python-2\.0|psf-2\.0|artistic-2\.0|cc-by-4\.0)$/i;

function normalizePolicySets(licensePolicy) {
  const lp = licensePolicy && typeof licensePolicy === 'object' ? licensePolicy : DEFAULT_LICENSE_POLICY;
  const toSet = (arr, fallback) =>
    new Set((Array.isArray(arr) ? arr : fallback).map((s) => String(s || '').trim().toLowerCase()).filter(Boolean));
  return {
    allowed: toSet(lp.allowedSpdx, DEFAULT_LICENSE_POLICY.allowedSpdx),
    reviewRequired: toSet(lp.reviewRequiredSpdx, DEFAULT_LICENSE_POLICY.reviewRequiredSpdx),
    blocked: toSet(lp.blockedSpdx, DEFAULT_LICENSE_POLICY.blockedSpdx),
  };
}

function classifySpdxAtom(rawAtom, policySets) {
  const atom = String(rawAtom || '').trim();
  if (!atom) return { id: '', status: 'unknown' };
  const lower = atom.toLowerCase();

  if (
    lower === 'unknown' ||
    lower === 'custom' ||
    lower === 'proprietary' ||
    lower === 'none' ||
    lower.startsWith('see license in')
  ) {
    return { id: atom, status: 'unknown' };
  }

  // Handle MIT/X11 or BSD legacy shorthands
  const normalizedAlias =
    lower === 'mit/x11'
      ? 'mit'
      : lower === 'apache2' || lower === 'apache 2.0'
        ? 'apache-2.0'
        : lower === 'bsd'
          ? 'bsd-3-clause'
          : lower;

  if (policySets.blocked.has(lower) || policySets.blocked.has(normalizedAlias)) {
    return { id: atom, status: 'blocked' };
  }
  if (policySets.allowed.has(lower) || policySets.allowed.has(normalizedAlias)) {
    return { id: atom, status: 'allowed' };
  }
  if (policySets.reviewRequired.has(lower) || policySets.reviewRequired.has(normalizedAlias)) {
    return { id: atom, status: 'reviewRequired' };
  }
  if (BUILTIN_BLOCKED_RE.test(lower) || BUILTIN_BLOCKED_RE.test(normalizedAlias)) {
    return { id: atom, status: 'blocked' };
  }
  if (BUILTIN_REVIEW_RE.test(lower) || BUILTIN_REVIEW_RE.test(normalizedAlias)) {
    return { id: atom, status: 'reviewRequired' };
  }
  if (BUILTIN_PERMISSIVE_RE.test(lower) || BUILTIN_PERMISSIVE_RE.test(normalizedAlias)) {
    return { id: atom, status: 'allowed' };
  }
  return { id: atom, status: 'unknown' };
}

function tokenizeSpdx(expr) {
  const tokens = [];
  const s = String(expr || '').trim();
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === '(' || ch === ')') {
      tokens.push({ type: ch, value: ch });
      i += 1;
      continue;
    }
    // Read contiguous identifier or operator
    let start = i;
    while (i < s.length && !/[\s()]/.test(s[i])) i += 1;
    const word = s.slice(start, i);
    const upper = word.toUpperCase();
    if (upper === 'AND' || upper === 'OR' || upper === 'WITH') {
      tokens.push({ type: upper, value: upper });
    } else if (word === '/' && tokens.length > 0) {
      tokens.push({ type: 'OR', value: 'OR' });
    } else {
      tokens.push({ type: 'ID', value: word });
    }
  }
  return tokens;
}

const MAX_SPDX_EXPR_LENGTH = 512;
const MAX_SPDX_TOKENS = 128;
const MAX_SPDX_PAREN_DEPTH = 16;

// Recursive-descent SPDX expression evaluator supporting (), AND, OR, WITH.
//   - OR  picks the BEST (lowest risk rank) branch (recipient may elect the permissive option).
//   - AND picks the WORST (highest risk rank) branch (all obligations attach simultaneously).
// Fail-closed on oversized/malformed expressions, deep recursion, or unconsumed trailing tokens.
function evaluateSpdxExpression(expr, licensePolicy) {
  const raw = String(expr || '').trim();
  if (!raw || /^see\s+license\s+in\b/i.test(raw)) {
    return {
      expression: raw || '(missing)',
      status: 'unknown',
      licenses: raw ? [raw] : [],
      elected: null,
      blockedLicenses: [],
      reviewLicenses: [],
      unknownLicenses: raw ? [raw] : ['(missing)'],
    };
  }

  if (raw.length > MAX_SPDX_EXPR_LENGTH) {
    return {
      expression: raw.slice(0, MAX_SPDX_EXPR_LENGTH),
      status: 'unknown',
      licenses: [],
      elected: null,
      blockedLicenses: [],
      reviewLicenses: [],
      unknownLicenses: ['(oversized-spdx-expression)'],
    };
  }

  const policySets = normalizePolicySets(licensePolicy);
  const tokens = tokenizeSpdx(raw);
  if (tokens.length === 0 || tokens.length > MAX_SPDX_TOKENS) {
    return {
      expression: raw,
      status: 'unknown',
      licenses: [],
      elected: null,
      blockedLicenses: [],
      reviewLicenses: [],
      unknownLicenses: [tokens.length === 0 ? '(missing)' : '(oversized-spdx-expression)'],
    };
  }

  let pos = 0;
  let malformed = false;
  const peek = () => tokens[pos] || null;
  const consume = () => tokens[pos++] || null;

  function makeLeaf(id, status) {
    return {
      status,
      licenses: [id],
      elected: status === 'allowed' ? id : null,
      blockedLicenses: status === 'blocked' ? [id] : [],
      reviewLicenses: status === 'reviewRequired' ? [id] : [],
      unknownLicenses: status === 'unknown' ? [id] : [],
    };
  }

  function combineAnd(a, b) {
    const worst = STATUS_RANK[a.status] >= STATUS_RANK[b.status] ? a.status : b.status;
    return {
      status: worst,
      licenses: [...new Set([...a.licenses, ...b.licenses])],
      elected: worst === 'allowed' ? [a.elected, b.elected].filter(Boolean).join(' AND ') : null,
      blockedLicenses: [...new Set([...a.blockedLicenses, ...b.blockedLicenses])],
      reviewLicenses: [...new Set([...a.reviewLicenses, ...b.reviewLicenses])],
      unknownLicenses: [...new Set([...a.unknownLicenses, ...b.unknownLicenses])],
    };
  }

  function combineOr(a, b) {
    // Pick the branch with lower risk rank (e.g. MIT OR GPL-3.0-only -> MIT / allowed).
    const chosen = STATUS_RANK[a.status] <= STATUS_RANK[b.status] ? a : b;
    return {
      status: chosen.status,
      licenses: [...new Set([...a.licenses, ...b.licenses])],
      elected: chosen.elected,
      blockedLicenses: [...chosen.blockedLicenses],
      reviewLicenses: [...chosen.reviewLicenses],
      unknownLicenses: [...chosen.unknownLicenses],
    };
  }

  function parsePrimary(depth) {
    if (depth > MAX_SPDX_PAREN_DEPTH) {
      malformed = true;
      pos = tokens.length;
      return makeLeaf('(max-depth-exceeded)', 'unknown');
    }
    const tok = peek();
    if (!tok) {
      malformed = true;
      return makeLeaf('(empty)', 'unknown');
    }
    if (tok.type === '(') {
      consume();
      const inner = parseOr(depth + 1);
      if (peek() && peek().type === ')') {
        consume();
      } else {
        malformed = true;
      }
      return inner;
    }
    if (tok.type === 'ID') {
      consume();
      let baseId = tok.value;
      const base = classifySpdxAtom(baseId, policySets);
      if (peek() && peek().type === 'WITH') {
        consume();
        const excTok = consume();
        const excId = excTok ? excTok.value : '';
        const fullId = excId ? `${baseId} WITH ${excId}` : baseId;
        // Commons-Clause or NonCommercial exceptions override a permissive base license to blocked.
        if (excId && /commons[-_ ]?clause|non[-_ ]?commercial/i.test(excId)) {
          return makeLeaf(fullId, 'blocked');
        }
        return makeLeaf(fullId, base.status);
      }
      return makeLeaf(baseId, base.status);
    }
    malformed = true;
    consume();
    return makeLeaf(tok.value, 'unknown');
  }

  function parseAnd(depth) {
    let left = parsePrimary(depth);
    while (peek() && peek().type === 'AND') {
      consume();
      const right = parsePrimary(depth);
      left = combineAnd(left, right);
    }
    return left;
  }

  function parseOr(depth) {
    let left = parseAnd(depth);
    while (peek() && peek().type === 'OR') {
      consume();
      const right = parseAnd(depth);
      left = combineOr(left, right);
    }
    return left;
  }

  let result = parseOr(0);

  // Fail closed when trailing tokens remain or syntax was malformed (prevents e.g.
  // "MIT ) AND GPL-3.0-only" or "MIT GPL-3.0-only" from passing as allowed).
  if (pos < tokens.length || malformed) {
    const trailingLeaves = [];
    while (pos < tokens.length) {
      const rem = consume();
      if (rem && rem.type === 'ID') {
        const cls = classifySpdxAtom(rem.value, policySets);
        trailingLeaves.push(makeLeaf(rem.value, cls.status));
      }
    }
    for (const leaf of trailingLeaves) {
      result = combineAnd(result, leaf);
    }
    if (result.status === 'allowed') {
      result = {
        ...result,
        status: 'unknown',
        elected: null,
        unknownLicenses: [...new Set([...result.unknownLicenses, raw])],
      };
    }
  }

  return {
    expression: raw,
    ...result,
  };
}

function normalizePkgLicenseField(raw) {
  if (!raw) return '';
  if (typeof raw === 'string') return raw.trim();
  if (Array.isArray(raw)) {
    const parts = raw
      .map((item) => (typeof item === 'string' ? item : item && (item.type || item.name)))
      .filter(Boolean);
    return parts.length > 1 ? `(${parts.join(' OR ')})` : parts[0] || '';
  }
  if (typeof raw === 'object') {
    return String(raw.type || raw.text || raw.name || '').trim();
  }
  return '';
}

function extractNodeModuleName(pkgKey) {
  const cleaned = String(pkgKey || '').replace(/\\/g, '/');
  const idx = cleaned.lastIndexOf('node_modules/');
  if (idx >= 0) return cleaned.slice(idx + 'node_modules/'.length);
  return cleaned || '(root)';
}

function parseTomlBlocks(content, headerPattern) {
  const blocks = [];
  const lines = String(content || '').replace(/\r\n/g, '\n').split('\n');
  let cur = null;
  for (const line of lines) {
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    if (headerPattern.test(t)) {
      if (cur) blocks.push(cur);
      cur = {};
      continue;
    }
    if (cur && t.startsWith('[')) {
      blocks.push(cur);
      cur = null;
      continue;
    }
    if (cur) {
      const m = /^([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/.exec(t);
      if (m) cur[m[1]] = m[2] !== undefined ? m[2] : m[3];
    }
  }
  if (cur) blocks.push(cur);
  return blocks;
}

function checkRootAttribution(absRoot) {
  let entries = [];
  try {
    entries = fs.readdirSync(absRoot).filter((e) => {
      try {
        const st = fs.lstatSync(path.join(absRoot, e));
        return !st.isSymbolicLink() && st.isFile();
      } catch {
        return false;
      }
    });
  } catch { /* ignore */ }
  const lowerSet = new Set(entries.map((e) => e.toLowerCase()));
  const hasLicense = entries.some((e) => /^license(?:\.[a-z0-9]+)?$/i.test(e));
  const hasNotice = entries.some((e) => /^notice(?:\.[a-z0-9]+)?$/i.test(e));
  const hasThirdPartyLicenses =
    lowerSet.has('third_party_licenses') ||
    entries.some((e) => /^third[_-]?party[_-]?(?:licenses|notices)(?:\.[a-z0-9]+)?$/i.test(e));
  return { hasLicense, hasNotice, hasThirdPartyLicenses };
}

function scanLicenses(root = process.cwd(), licensePolicy) {
  const absRoot = path.resolve(root);
  const ledger = !licensePolicy ? readLedger(absRoot) : null;
  const effectivePolicy = licensePolicy || (ledger && ledger.licensePolicy) || DEFAULT_LICENSE_POLICY;

  const entries = [];
  const manifestsScanned = [];
  const seenKey = new Set();

  const addEntry = (pkgName, version, licenseExpr, source) => {
    const cleanName = sanitizeText(String(pkgName || 'unknown'), 96);
    const cleanVer = sanitizeText(String(version || ''), 32);
    const dedupe = `${source}::${cleanName}@${cleanVer}::${licenseExpr}`;
    if (seenKey.has(dedupe)) return;
    seenKey.add(dedupe);
    let evaluation;
    try {
      evaluation = evaluateSpdxExpression(licenseExpr, effectivePolicy);
    } catch {
      evaluation = {
        expression: sanitizeText(String(licenseExpr || '(malformed)'), 96),
        status: 'unknown',
        licenses: [],
        elected: null,
        blockedLicenses: [],
        reviewLicenses: [],
        unknownLicenses: ['(malformed-spdx-expression)'],
      };
    }
    entries.push({
      name: cleanName,
      version: cleanVer,
      source,
      expression: evaluation.expression,
      status: evaluation.status,
      licenses: evaluation.licenses,
      elected: evaluation.elected,
      blockedLicenses: evaluation.blockedLicenses,
      reviewLicenses: evaluation.reviewLicenses,
      unknownLicenses: evaluation.unknownLicenses,
    });
  };

  // 1. package.json
  const pkgJsonPath = path.join(absRoot, 'package.json');
  try {
    const rawPkg = readRegularFileSafe(pkgJsonPath, {
      maxBytes: DEFAULT_MAX_BYTES,
      encoding: 'utf8',
      label: pkgJsonPath,
      allowMissing: true,
    });
    if (rawPkg !== null) {
      const pkg = JSON.parse(rawPkg);
      if (isPlainObject(pkg)) {
        manifestsScanned.push('package.json');
        const rootLic = normalizePkgLicenseField(pkg.license || pkg.licenses);
        if (rootLic) addEntry(pkg.name || '(root)', pkg.version || '0.0.0', rootLic, 'package.json');
      }
    }
  } catch { /* ignore malformed, symlinked, or oversized */ }

  // 2. package-lock.json (v2/v3 packages + v1 dependencies)
  const pkgLockPath = path.join(absRoot, 'package-lock.json');
  try {
    const rawLock = readRegularFileSafe(pkgLockPath, {
      maxBytes: MAX_LOCKFILE_BYTES,
      encoding: 'utf8',
      label: pkgLockPath,
      allowMissing: true,
    });
    if (rawLock !== null) {
      const lock = JSON.parse(rawLock);
      if (isPlainObject(lock)) {
        manifestsScanned.push('package-lock.json');
        if (isPlainObject(lock.packages)) {
          for (const [pkgPath, meta] of Object.entries(lock.packages)) {
            if (!isPlainObject(meta)) continue;
            const lic = normalizePkgLicenseField(meta.license || meta.licenses);
            if (!pkgPath && !lic) continue;
            const name = pkgPath ? extractNodeModuleName(pkgPath) : meta.name || '(root)';
            if (lic || pkgPath) {
              addEntry(name, meta.version || '', lic, 'package-lock.json');
            }
          }
        } else if (isPlainObject(lock.dependencies)) {
          const walkV1 = (deps) => {
            for (const [name, meta] of Object.entries(deps)) {
              if (!isPlainObject(meta)) continue;
              const lic = normalizePkgLicenseField(meta.license || meta.licenses);
              if (lic) addEntry(name, meta.version || '', lic, 'package-lock.json');
              if (isPlainObject(meta.dependencies)) walkV1(meta.dependencies);
            }
          };
          walkV1(lock.dependencies);
        }
      }
    }
  } catch { /* ignore malformed, symlinked, or oversized */ }

  // 3. yarn.lock / pnpm-lock.yaml cues
  for (const lockName of ['yarn.lock', 'pnpm-lock.yaml']) {
    const lp = path.join(absRoot, lockName);
    try {
      const raw = readRegularFileSafe(lp, {
        maxBytes: MAX_LOCKFILE_BYTES,
        encoding: 'utf8',
        label: lp,
        allowMissing: true,
      });
      if (raw === null) continue;
      manifestsScanned.push(lockName);
      const lines = raw.replace(/\r\n/g, '\n').split('\n');
      let currentPkg = '';
      let currentVer = '';
      for (const line of lines) {
        const pkgMatch =
          lockName === 'yarn.lock'
            ? /^"?([@a-zA-Z0-9._/-]+)@[^":]+/.exec(line)
            : /^\s{2,4}['"]?\/?([@a-zA-Z0-9._/-]+)@([0-9][^:'"\s(]*)/.exec(line);
        if (pkgMatch) {
          currentPkg = pkgMatch[1];
          currentVer = lockName === 'pnpm-lock.yaml' ? (pkgMatch[2] || '').replace(/['":]+$/, '').trim() : '';
          continue;
        }
        if (lockName === 'yarn.lock' && currentPkg && !currentVer) {
          const verMatch = /^\s+version(?::\s*|\s+)["']?([^"'\n#\s]+)/i.exec(line);
          if (verMatch) {
            currentVer = verMatch[1].replace(/["']\s*$/, '').trim();
            continue;
          }
        }
        const licMatch = /^\s+license(?::\s*|\s+)["']?([^"'\n#]+)/i.exec(line);
        if (licMatch && currentPkg) {
          addEntry(currentPkg, currentVer, licMatch[1].replace(/["']\s*$/, '').trim(), lockName);
        }
      }
    } catch { /* ignore */ }
  }

  // 4. Cargo.toml & Cargo.lock
  const cargoTomlPath = path.join(absRoot, 'Cargo.toml');
  try {
    const raw = readRegularFileSafe(cargoTomlPath, {
      maxBytes: DEFAULT_MAX_BYTES,
      encoding: 'utf8',
      label: cargoTomlPath,
      allowMissing: true,
    });
    if (raw !== null) {
      manifestsScanned.push('Cargo.toml');
      const pkgBlocks = parseTomlBlocks(raw, /^\[package\]$/);
      for (const blk of pkgBlocks) {
        if (blk.license) addEntry(blk.name || '(crate)', blk.version || '', blk.license, 'Cargo.toml');
      }
    }
  } catch { /* ignore */ }
  const cargoLockPath = path.join(absRoot, 'Cargo.lock');
  try {
    const raw = readRegularFileSafe(cargoLockPath, {
      maxBytes: MAX_LOCKFILE_BYTES,
      encoding: 'utf8',
      label: cargoLockPath,
      allowMissing: true,
    });
    if (raw !== null) {
      manifestsScanned.push('Cargo.lock');
      const blocks = parseTomlBlocks(raw, /^\[\[package\]\]$/);
      for (const blk of blocks) {
        if (blk.name && blk.license) addEntry(blk.name, blk.version || '', blk.license, 'Cargo.lock');
      }
    }
  } catch { /* ignore */ }

  // 5. pyproject.toml & poetry.lock
  const pyprojPath = path.join(absRoot, 'pyproject.toml');
  try {
    const raw = readRegularFileSafe(pyprojPath, {
      maxBytes: DEFAULT_MAX_BYTES,
      encoding: 'utf8',
      label: pyprojPath,
      allowMissing: true,
    });
    if (raw !== null) {
      manifestsScanned.push('pyproject.toml');
      const nameM = /^\s*name\s*=\s*["']([^"']+)["']/m.exec(raw);
      const licM = /^\s*license\s*=\s*(?:\{\s*text\s*=\s*["']([^"']+)["']\s*\}|["']([^"']+)["'])/m.exec(raw);
      const licVal = licM ? licM[1] || licM[2] : '';
      if (licVal) addEntry((nameM && nameM[1]) || '(python-pkg)', '', licVal, 'pyproject.toml');
    }
  } catch { /* ignore */ }
  const poetryLockPath = path.join(absRoot, 'poetry.lock');
  try {
    const raw = readRegularFileSafe(poetryLockPath, {
      maxBytes: MAX_LOCKFILE_BYTES,
      encoding: 'utf8',
      label: poetryLockPath,
      allowMissing: true,
    });
    if (raw !== null) {
      manifestsScanned.push('poetry.lock');
      const blocks = parseTomlBlocks(raw, /^\[\[package\]\]$/);
      for (const blk of blocks) {
        if (blk.name && blk.license) addEntry(blk.name, blk.version || '', blk.license, 'poetry.lock');
      }
    }
  } catch { /* ignore */ }

  // 6. go.mod / go.sum
  const goModPath = path.join(absRoot, 'go.mod');
  if (fs.existsSync(goModPath)) {
    manifestsScanned.push('go.mod');
  }
  const goSumPath = path.join(absRoot, 'go.sum');
  if (fs.existsSync(goSumPath)) {
    manifestsScanned.push('go.sum');
  }

  // 7. models/ model-card license cues
  const modelsDir = path.join(absRoot, 'models');
  let modelsStat = null;
  try {
    modelsStat = fs.lstatSync(modelsDir);
  } catch {
    modelsStat = null;
  }
  if (modelsStat && !modelsStat.isSymbolicLink() && modelsStat.isDirectory()) {
    const walkModels = (dir, depth = 0) => {
      if (depth > 4) return;
      let items = [];
      try {
        items = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const ent of items) {
        if (ent.isSymbolicLink()) continue;
        const full = path.join(dir, ent.name);
        if (ent.isDirectory()) {
          walkModels(full, depth + 1);
          continue;
        }
        if (!/\.(?:md|txt|json|ya?ml)$/i.test(ent.name) && !/^license$/i.test(ent.name)) continue;
        try {
          const text = readRegularFileSafe(full, {
            maxBytes: MAX_FILE_BYTES,
            encoding: 'utf8',
            label: full,
          });
          const rel = path.relative(absRoot, full).replace(/\\/g, '/');
          manifestsScanned.push(rel);
          const fmMatch = /^\s*license\s*:\s*["']?([^\n"'#]+)/im.exec(text);
          if (fmMatch) {
            addEntry(path.basename(path.dirname(full)) || ent.name, 'model', fmMatch[1].replace(/["']\s*$/, '').trim(), rel);
            continue;
          }
          const cueRe = /\b(NonCommercial|CC-BY-NC(?:-[A-Z0-9.-]+)?|RAIL-M|OpenRAIL|Llama[- ]Community|UNLICENSED|AGPL-3\.0(?:-only|-or-later)?|GPL-3\.0(?:-only|-or-later)?|SSPL-1\.0|BUSL-1\.1)\b/i;
          const cue = cueRe.exec(text);
          if (cue) {
            addEntry(path.basename(path.dirname(full)) || ent.name, 'model', cue[1], rel);
          }
        } catch { /* ignore */ }
      }
    };
    walkModels(modelsDir);
  }

  const blocked = entries.filter((e) => e.status === 'blocked');
  const reviewRequired = entries.filter((e) => e.status === 'reviewRequired');
  const unknown = entries.filter((e) => e.status === 'unknown');
  const allowed = entries.filter((e) => e.status === 'allowed');

  // Attribution hygiene: check Apache-2.0 or BSD-* dependency presence against NOTICE / THIRD_PARTY_LICENSES.
  const depEntries = entries.filter((e) => e.source !== 'package.json');
  const requiresNotice = depEntries.some((e) =>
    e.licenses.some((id) => /^(?:apache-2\.0|bsd-[234]-clause)/i.test(id))
  );
  const rootAttr = checkRootAttribution(absRoot);
  const missingAttribution = requiresNotice && !rootAttr.hasNotice && !rootAttr.hasThirdPartyLicenses;

  const findings = [];
  for (const item of blocked) {
    findings.push({
      severity: 'BLOCK',
      kind: 'license-trap',
      package: item.name,
      version: item.version,
      expression: item.expression,
      source: item.source,
      message: `Blocked license "${item.expression}" in ${item.name}${item.version ? '@' + item.version : ''} (${item.source})`,
    });
  }
  for (const item of reviewRequired) {
    findings.push({
      severity: 'WARN',
      kind: 'license-review-required',
      package: item.name,
      version: item.version,
      expression: item.expression,
      source: item.source,
      message: `Weak-copyleft / review-required license "${item.expression}" in ${item.name} (${item.source})`,
    });
  }
  for (const item of unknown) {
    findings.push({
      severity: 'WARN',
      kind: 'license-unknown',
      package: item.name,
      version: item.version,
      expression: item.expression,
      source: item.source,
      message: `Unverified or missing SPDX license "${item.expression}" in ${item.name} (${item.source})`,
    });
  }
  if (missingAttribution) {
    findings.push({
      severity: 'WARN',
      kind: 'missing-attribution',
      source: 'root',
      message: 'Apache-2.0 or BSD-* dependencies detected without root NOTICE or THIRD_PARTY_LICENSES attribution file',
    });
  }

  const gate = blocked.length > 0 ? 'FAIL' : findings.length > 0 ? 'WARN' : 'PASS';

  return {
    gate,
    totalScanned: entries.length,
    counts: {
      allowed: allowed.length,
      reviewRequired: reviewRequired.length,
      blocked: blocked.length,
      unknown: unknown.length,
    },
    blocked,
    reviewRequired,
    unknown,
    attribution: {
      requiresNotice,
      hasLicense: rootAttr.hasLicense,
      hasNotice: rootAttr.hasNotice,
      hasThirdPartyLicenses: rootAttr.hasThirdPartyLicenses,
      missingAttribution,
      message: missingAttribution
        ? 'Missing NOTICE or THIRD_PARTY_LICENSES for Apache-2.0/BSD dependencies'
        : 'Attribution hygiene satisfied',
    },
    manifestsScanned: [...new Set(manifestsScanned)],
    findings,
  };
}

function isTestFilePath(relPosix) {
  const parts = relPosix.split('/');
  if (parts.some((p) => TEST_DIR_NAMES.has(p.toLowerCase()))) return true;
  const base = parts[parts.length - 1] || '';
  return (
    /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(base) ||
    /_test\.go$/i.test(base) ||
    /^test_.*\.py$/i.test(base)
  );
}

function collectSourceFiles(absRoot, opts = {}) {
  const includeTests = Boolean(opts.includeTests);
  const files = [];

  const walk = (dir) => {
    if (files.length >= MAX_SCAN_FILES) return;
    let items = [];
    try {
      items = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of items) {
      if (files.length >= MAX_SCAN_FILES) break;
      const full = path.join(dir, ent.name);
      if (ent.isSymbolicLink()) continue;
      if (ent.isDirectory()) {
        const lower = ent.name.toLowerCase();
        if (ALWAYS_SKIP_DIRS.has(lower)) continue;
        if (!includeTests && TEST_DIR_NAMES.has(lower)) continue;
        walk(full);
        continue;
      }
      const ext = path.extname(ent.name).toLowerCase();
      if (!CODE_EXTENSIONS.has(ext)) continue;
      const rel = path.relative(absRoot, full).replace(/\\/g, '/');
      if (!includeTests && isTestFilePath(rel)) continue;
      try {
        const st = fs.lstatSync(full);
        if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_FILE_BYTES) continue;
        files.push({ full, rel });
      } catch { /* ignore */ }
    }
  };

  walk(absRoot);
  return files;
}

// Syntactic detectors for third-party telemetry, analytics, crash, AI, payment, and tracking APIs.
// Built dynamically where helpful so this scanner source file does not false-trigger on itself.
const SDK_DETECTORS = [
  {
    id: 'posthog',
    category: 'analytics',
    external: true,
    policyTerms: ['posthog'],
    regex: new RegExp("(?:from\\s+['\"]posthog|require\\(\\s*['\"]posthog|import\\s+posthog\\b|\\bposthog\\.(?:init|capture|identify)\\s*\\()", 'i'),
  },
  {
    id: 'segment',
    category: 'analytics',
    external: true,
    policyTerms: ['segment'],
    regex: new RegExp("(?:from\\s+['\"]@segment/|require\\(\\s*['\"]@segment/|require\\(\\s*['\"]analytics-node['\"]|from\\s+['\"]analytics-node['\"]|\\banalytics\\.(?:track|identify|page)\\s*\\()", 'i'),
  },
  {
    id: 'mixpanel',
    category: 'analytics',
    external: true,
    policyTerms: ['mixpanel'],
    regex: new RegExp("(?:from\\s+['\"]mixpanel|require\\(\\s*['\"]mixpanel|import\\s+mixpanel\\b|\\bmixpanel\\.(?:init|track|identify)\\s*\\()", 'i'),
  },
  {
    id: 'sentry',
    category: 'crash-telemetry',
    external: true,
    policyTerms: ['sentry'],
    regex: new RegExp("(?:from\\s+['\"]@sentry/|require\\(\\s*['\"]@sentry/|import\\s+sentry_sdk\\b|\\bSentry\\.(?:init|captureException)\\s*\\()", 'i'),
  },
  {
    id: 'amplitude',
    category: 'analytics',
    external: true,
    policyTerms: ['amplitude'],
    regex: new RegExp("(?:from\\s+['\"]@amplitude/|require\\(\\s*['\"]@amplitude/|\\bamplitude\\.(?:init|track|identify)\\s*\\()", 'i'),
  },
  {
    id: 'google-analytics',
    category: 'analytics',
    external: true,
    policyTerms: ['google analytics', 'google-analytics', 'gtag', 'googletagmanager'],
    regex: new RegExp("(?:\\bgtag\\s*\\(\\s*['\"](?:config|event|js)['\"]|googletagmanager\\.com|google-analytics\\.com|\\bga\\s*\\(\\s*['\"]send['\"])", 'i'),
  },
  {
    id: 'meta-pixel',
    category: 'advertising-tracking',
    external: true,
    policyTerms: ['meta pixel', 'facebook pixel', 'meta', 'fbq'],
    regex: new RegExp("\\bfbq\\s*\\(\\s*['\"](?:init|track|trackCustom)['\"]", 'i'),
  },
  {
    id: 'datadog',
    category: 'observability-telemetry',
    external: true,
    policyTerms: ['datadog'],
    regex: new RegExp("(?:from\\s+['\"]@datadog/|require\\(\\s*['\"]@datadog/|require\\(\\s*['\"]dd-trace['\"]|\\bdatadogRum\\.init\\s*\\()", 'i'),
  },
  {
    id: 'openai',
    category: 'ai-subprocessor',
    external: true,
    policyTerms: ['openai'],
    regex: new RegExp("(?:from\\s+['\"]openai['\"/]|require\\(\\s*['\"]openai['\"/]|import\\s+openai\\b|\\bnew\\s+OpenAI\\s*\\()", 'i'),
  },
  {
    id: 'anthropic',
    category: 'ai-subprocessor',
    external: true,
    policyTerms: ['anthropic', 'claude'],
    regex: new RegExp("(?:from\\s+['\"]@anthropic-ai/|require\\(\\s*['\"]@anthropic-ai/|import\\s+anthropic\\b|\\bnew\\s+Anthropic\\s*\\()", 'i'),
  },
  {
    id: 'google-genai',
    category: 'ai-subprocessor',
    external: true,
    policyTerms: ['google', 'gemini', 'vertex ai', 'genai'],
    regex: new RegExp("(?:from\\s+['\"]@google/(?:genai|generative-ai)['\"]|require\\(\\s*['\"]@google/(?:genai|generative-ai)['\"]|import\\s+google\\.generativeai\\b)", 'i'),
  },
  {
    id: 'stripe',
    category: 'payment-processor',
    external: true,
    policyTerms: ['stripe'],
    regex: new RegExp("(?:from\\s+['\"](?:@stripe/)?stripe|require\\(\\s*['\"](?:@stripe/)?stripe|import\\s+stripe\\b|\\bloadStripe\\s*\\()", 'i'),
  },
  {
    id: 'cookies',
    category: 'cookies',
    external: false,
    policyTerms: ['cookie', 'cookies'],
    regex: new RegExp("(?:\\bdocument\\.cookie\\s*=|\\bsetHeader\\s*\\(\\s*['\"]set-cookie['\"]|\\bres\\.cookie\\s*\\()", 'i'),
  },
  {
    id: 'geolocation',
    category: 'location-pii',
    external: false,
    policyTerms: ['geolocation', 'location data', 'precise location', 'gps'],
    regex: new RegExp("\\bnavigator\\.geolocation\\.(?:getCurrentPosition|watchPosition)\\s*\\(", 'i'),
  },
  {
    id: 'ip-header',
    category: 'ip-metadata',
    external: false,
    policyTerms: ['ip address', 'ip addresses', 'x-forwarded-for', 'network identifier'],
    regex: new RegExp("(?:headers\\s*\\[\\s*['\"]x-forwarded-for['\"]\\s*\\]|headers\\.get\\s*\\(\\s*['\"]x-forwarded-for['\"]\\s*\\))", 'i'),
  },
];

function discoverPolicyDocs(absRoot) {
  const found = [];
  const candidateNames = new Set([
    'privacy.md',
    'privacy_policy.md',
    'privacy-policy.md',
    'terms.md',
    'terms_of_service.md',
    'terms-of-service.md',
    'tos.md',
    'data_safety.md',
    'data-safety.md',
    'subprocessors.md',
    'subprocessor.md',
    'cookie_policy.md',
    'cookie-policy.md',
    'retention_policy.md',
    'retention-policy.md',
    'privacyinfo.xcprivacy',
  ]);

  const checkDir = (dir, prefix = '') => {
    try {
      const dirSt = fs.lstatSync(dir);
      if (dirSt.isSymbolicLink() || !dirSt.isDirectory()) return;
    } catch {
      return;
    }
    let items = [];
    try {
      items = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of items) {
      if (ent.isSymbolicLink() || !ent.isFile()) continue;
      const lower = ent.name.toLowerCase();
      if (
        candidateNames.has(lower) ||
        (prefix && /^(?:privacy|terms|tos|data[_-]?safety|subprocessors?|cookie[_-]?policy|retention[_-]?policy).*\.(?:md|txt|xcprivacy)$/i.test(lower))
      ) {
        const full = path.join(dir, ent.name);
        try {
          const text = readRegularFileSafe(full, {
            maxBytes: DEFAULT_MAX_BYTES,
            encoding: 'utf8',
            label: full,
          });
          found.push({
            rel: prefix ? `${prefix}/${ent.name}` : ent.name,
            text,
          });
        } catch { /* ignore */ }
      }
    }
  };

  checkDir(absRoot, '');
  const docsDir = path.join(absRoot, 'docs');
  if (fs.existsSync(docsDir)) checkDir(docsDir, 'docs');
  const legalDir = path.join(absRoot, 'legal');
  if (fs.existsSync(legalDir)) checkDir(legalDir, 'legal');
  const privacyDir = path.join(absRoot, 'privacy');
  if (fs.existsSync(privacyDir)) checkDir(privacyDir, 'privacy');

  return found;
}

function scanPolicyCodeParity(root = process.cwd(), opts = {}) {
  const absRoot = path.resolve(root);
  const policyDocs = discoverPolicyDocs(absRoot);
  const combinedPolicyLower = policyDocs.map((d) => d.text.toLowerCase()).join('\n');
  const files = collectSourceFiles(absRoot, opts);

  const detectedById = new Map();

  for (const file of files) {
    let text = '';
    try {
      text = readRegularFileSafe(file.full, {
        maxBytes: MAX_FILE_BYTES,
        encoding: 'utf8',
        label: file.full,
      });
    } catch {
      continue;
    }
    const lines = text.replace(/\r\n/g, '\n').split('\n');
    let inBlockComment = false;
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      const trimmed = line.trim();
      if (!trimmed) continue;
      if (inBlockComment) {
        if (trimmed.includes('*/')) inBlockComment = false;
        continue;
      }
      if (trimmed.startsWith('/*')) {
        if (!trimmed.includes('*/')) inBlockComment = true;
        continue;
      }
      if (trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('* ')) continue;
      for (const det of SDK_DETECTORS) {
        if (det.regex.test(line)) {
          if (!detectedById.has(det.id)) {
            detectedById.set(det.id, {
              id: det.id,
              category: det.category,
              external: det.external,
              policyTerms: det.policyTerms,
              locations: [],
            });
          }
          const rec = detectedById.get(det.id);
          const loc = `${file.rel}:${idx + 1}`;
          if (!rec.locations.includes(loc) && rec.locations.length < 8) {
            rec.locations.push(loc);
          }
        }
      }
    }
  }

  const detectedSignals = [];
  const disclosedSignals = [];
  const undisclosedSignals = [];
  const contradictions = [];
  const findings = [];

  const claimsNoTracking =
    /(?:zero\s+(?:behavioral\s+)?tracking|no\s+(?:third[- ]party\s+)?analytics|do\s+not\s+collect\s+any\s+personal\s+data|zero\s+telemetry)/i.test(
      combinedPolicyLower
    );
  const claimsNoCookies = /(?:do\s+not\s+use\s+cookies|zero\s+cookies|no\s+cookies\s+are\s+set)/i.test(
    combinedPolicyLower
  );

  for (const sig of detectedById.values()) {
    const disclosed =
      policyDocs.length > 0 &&
      sig.policyTerms.some((term) => combinedPolicyLower.includes(term.toLowerCase()));
    const entry = {
      id: sig.id,
      category: sig.category,
      external: sig.external,
      disclosed,
      locations: sig.locations,
    };
    detectedSignals.push(entry);

    if (claimsNoTracking && (sig.category === 'analytics' || sig.category === 'advertising-tracking')) {
      const c = {
        severity: 'BLOCK',
        kind: 'policy-breach',
        signal: sig.id,
        locations: sig.locations,
        message: `Privacy policy claims zero tracking/analytics, but code uses ${sig.id} at ${sig.locations[0]}`,
      };
      contradictions.push(c);
      findings.push(c);
      continue;
    }

    if (claimsNoCookies && sig.id === 'cookies') {
      const c = {
        severity: 'BLOCK',
        kind: 'policy-breach',
        signal: sig.id,
        locations: sig.locations,
        message: `Privacy policy claims zero cookies, but code writes cookies at ${sig.locations[0]}`,
      };
      contradictions.push(c);
      findings.push(c);
      continue;
    }

    if (disclosed) {
      disclosedSignals.push(entry);
    } else {
      undisclosedSignals.push(entry);
      const severity = sig.external ? 'FAIL' : 'WARN';
      findings.push({
        severity,
        kind: 'policy-breach',
        signal: sig.id,
        category: sig.category,
        locations: sig.locations,
        message:
          policyDocs.length === 0
            ? `Undisclosed ${sig.category} (${sig.id}) at ${sig.locations[0]} with no PRIVACY.md / policy document present`
            : `Undisclosed ${sig.category} (${sig.id}) at ${sig.locations[0]} missing from policy docs (${policyDocs.map((d) => d.rel).join(', ')})`,
      });
    }
  }

  const hasFail = findings.some((f) => f.severity === 'BLOCK' || f.severity === 'FAIL');
  const hasWarn = findings.some((f) => f.severity === 'WARN');
  const gate = hasFail ? 'FAIL' : hasWarn ? 'WARN' : 'PASS';

  return {
    gate,
    policyDocsFound: policyDocs.map((d) => d.rel),
    detectedSignals,
    disclosedSignals,
    undisclosedSignals,
    contradictions,
    findings,
  };
}

function scanRegulatoryAndPlatform(root = process.cwd(), opts = {}) {
  const absRoot = path.resolve(root);
  const files = collectSourceFiles(absRoot, opts);

  const findings = [];
  const addFinding = (item) => {
    const key = `${item.kind}::${item.location || ''}`;
    if (!findings.some((f) => `${f.kind}::${f.location || ''}` === key)) {
      findings.push(item);
    }
  };

  let hasUserAccountModel = false;
  let hasDeletionRoute = false;
  let hasExportRoute = false;
  let hasHardDeleteOrAnonymize = false;
  let hasRetentionTtl = false;
  let hasAgeGate = false;
  let hasMinorsCue = false;
  let minorsLocation = '';
  let hasSubscriptionCreate = false;
  let subscriptionLocation = '';
  let hasSubscriptionCancel = false;
  let hasAiGenerationCall = false;
  let aiCallLocation = '';
  let hasAiDisclosure = false;
  const softDeleteSites = [];

  const isMobileApp =
    fs.existsSync(path.join(absRoot, 'Info.plist')) ||
    fs.existsSync(path.join(absRoot, 'PrivacyInfo.xcprivacy')) ||
    fs.existsSync(path.join(absRoot, 'app.json')) ||
    fs.existsSync(path.join(absRoot, 'ios'));

  const analyticsInitRe = new RegExp(
    "\\b(?:posthog|mixpanel|amplitude|datadogRum)\\.init\\s*\\(|\\bgtag\\s*\\(\\s*['\"]config['\"]|\\bfbq\\s*\\(\\s*['\"]init['\"]",
    'i'
  );
  const consentCueRe =
    /\b(?:hasConsent|cookieConsent|consentGranted|trackingConsent|optIn|opt_in|userConsent|requestTrackingAuthorization|gdprConsent|isConsentGiven)\b/i;
  const rawPanLogRe = new RegExp(
    "(?:console\\.(?:log|info|warn|error|debug)|logger\\.(?:info|warn|error|debug))\\s*\\([^\\n]*\\b(?:cardNumber|card_number|creditCard|pan|cvv|cvc|securityCode)\\b",
    'i'
  );
  const softDeleteRe = new RegExp(
    "(?:SET\\s+deleted_at\\s*=|deleted_at\\s*[:=]\\s*(?:new\\s+Date|NOW\\(|Date\\.now)|deletedAt\\s*[:=]\\s*(?:new\\s+Date|Date\\.now)|\\bsoftDelete\\s*\\(|is_deleted\\s*[:=]\\s*true)",
    'i'
  );
  const hardDeleteRe = new RegExp(
    "(?:DELETE\\s+FROM\\s+users|\\bhardDelete\\b|\\banonymizeUser\\b|\\bpurgeUser\\b|\\beraseUser\\b|ON\\s+DELETE\\s+CASCADE|destroy\\s*\\(\\s*\\{\\s*force\\s*:\\s*true)",
    'i'
  );

  for (const file of files) {
    let text = '';
    try {
      text = readRegularFileSafe(file.full, {
        maxBytes: MAX_FILE_BYTES,
        encoding: 'utf8',
        label: file.full,
      });
    } catch {
      continue;
    }
    const lines = text.replace(/\r\n/g, '\n').split('\n');

    if (/\b(?:createUser|registerUser|signUp|auth\.signUp|UserModel|CREATE\s+TABLE\s+users)\b/i.test(text) || /['"]\/(?:signup|register|auth\/register)['"]/i.test(text)) {
      hasUserAccountModel = true;
    }
    if (/\b(?:deleteAccount|deleteUser|removeAccount|eraseAccount)\b/i.test(text) || /['"]\/(?:account\/delete|users\/me\/delete|delete-account)['"]/i.test(text)) {
      hasDeletionRoute = true;
    }
    if (/\b(?:exportUserData|exportAccountData|dsarExport|dataExport)\b/i.test(text) || /['"]\/(?:account\/export|data-export|gdpr\/export)['"]/i.test(text)) {
      hasExportRoute = true;
    }
    if (hardDeleteRe.test(text)) {
      hasHardDeleteOrAnonymize = true;
    }
    if (/\b(?:retentionDays|retentionPolicy|expiresAt|expires_at|purgeExpired|ttlSeconds|cleanupExpired)\b/i.test(text)) {
      hasRetentionTtl = true;
    }
    if (/\b(?:ageGate|verifyAge|parentalConsent|isMinor|minimumAge|minAge)\b/i.test(text)) {
      hasAgeGate = true;
    }
    if (/\b(?:coppa|under[-_ ]?13|childAccount|kidsMode)\b/i.test(text)) {
      hasMinorsCue = true;
      if (!minorsLocation) minorsLocation = file.rel;
    }

    // Stripe webhook handler missing constructEvent signature verification
    const mentionsStripe = new RegExp("(?:from\\s+['\"]stripe['\"]|require\\(\\s*['\"]stripe['\"]|stripe-signature|checkout\\.session\\.completed|invoice\\.paid)", 'i').test(text);
    const mentionsWebhook = /\bwebhook\b|stripe-signature/i.test(text);
    if (mentionsStripe && mentionsWebhook && !/\bconstructEvent(?:Async)?\s*\(/.test(text)) {
      addFinding({
        severity: 'FAIL',
        kind: 'stripe-webhook-unverified',
        domain: 'stripe',
        location: file.rel,
        message: `Stripe webhook handler in ${file.rel} does not call stripe.webhooks.constructEvent() signature verification`,
      });
    }

    // Stripe subscription creation vs cancellation parity
    if (/\bsubscriptions\.create\s*\(|mode\s*:\s*['"]subscription['"]/i.test(text)) {
      hasSubscriptionCreate = true;
      if (!subscriptionLocation) subscriptionLocation = file.rel;
    }
    if (/\b(?:subscriptions\.(?:cancel|del)|billingPortal|cancel_at_period_end|cancelSubscription)\b/i.test(text)) {
      hasSubscriptionCancel = true;
    }

    // AI generation vs disclosure
    if (/\b(?:chat\.completions\.create|messages\.create|generateContent)\s*\(/.test(text)) {
      hasAiGenerationCall = true;
      if (!aiCallLocation) aiCallLocation = file.rel;
    }
    if (/(?:ai[- ]generated|generated\s+by\s+ai|ai\s+disclaimer|ai\s+disclosure|synthetic\s+content)/i.test(text)) {
      hasAiDisclosure = true;
    }

    // Per-line checks
    const fileHasConsent = consentCueRe.test(text);
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      if (rawPanLogRe.test(line)) {
        addFinding({
          severity: 'BLOCK',
          kind: 'stripe-raw-pan-cvv-logging',
          domain: 'stripe-pci',
          location: `${file.rel}:${idx + 1}`,
          message: `Possible raw payment card PAN/CVV logged at ${file.rel}:${idx + 1} (Stripe/PCI Domain Floor violation)`,
        });
      }
      if (analyticsInitRe.test(line) && !fileHasConsent) {
        addFinding({
          severity: 'FAIL',
          kind: 'missing-opt-in-consent',
          domain: 'gdpr-ccpa',
          location: `${file.rel}:${idx + 1}`,
          message: `Non-essential analytics initialized at ${file.rel}:${idx + 1} without an opt-in consent gate`,
        });
      }
      if (softDeleteRe.test(line)) {
        softDeleteSites.push(`${file.rel}:${idx + 1}`);
      }
    }
  }

  // Evaluate codebase-wide invariants
  if (softDeleteSites.length > 0 && !hasHardDeleteOrAnonymize) {
    addFinding({
      severity: 'FAIL',
      kind: 'soft-delete-only',
      domain: 'gdpr-ccpa',
      location: softDeleteSites[0],
      message: `Soft-delete marker (${softDeleteSites[0]}) detected without a real hard-delete or anonymization cascade`,
    });
  }

  if (hasUserAccountModel && !hasDeletionRoute) {
    addFinding({
      severity: isMobileApp ? 'FAIL' : 'WARN',
      kind: isMobileApp ? 'app-store-account-deletion' : 'missing-deletion-route',
      domain: isMobileApp ? 'apple-app-store' : 'gdpr-ccpa',
      location: 'codebase',
      message: isMobileApp
        ? 'Account creation detected in mobile app without in-app account deletion path (Apple App Store Guideline 5.1.1(v))'
        : 'User account model detected without an account deletion endpoint/handler (GDPR Art. 17 / CCPA right to delete)',
    });
  }

  if (hasUserAccountModel && !hasExportRoute) {
    addFinding({
      severity: 'WARN',
      kind: 'missing-export-route',
      domain: 'gdpr-ccpa',
      location: 'codebase',
      message: 'User account model detected without a data-subject export path (GDPR Art. 20 / CCPA access)',
    });
  }

  if (hasUserAccountModel && !hasRetentionTtl) {
    addFinding({
      severity: 'WARN',
      kind: 'retention-ttl-missing',
      domain: 'gdpr-ccpa',
      location: 'codebase',
      message: 'User account model detected without explicit retention TTL / expiry purge cues',
    });
  }

  if (hasMinorsCue && !hasAgeGate) {
    addFinding({
      severity: 'WARN',
      kind: 'coppa-age-gate',
      domain: 'coppa-minors',
      location: minorsLocation,
      message: `Minors/COPPA cues in ${minorsLocation} without age-gate or parental-consent enforcement`,
    });
  }

  if (hasSubscriptionCreate && !hasSubscriptionCancel) {
    addFinding({
      severity: 'WARN',
      kind: 'subscription-cancel-parity',
      domain: 'stripe-billing',
      location: subscriptionLocation,
      message: `Recurring subscription creation in ${subscriptionLocation} without corresponding cancellation / billing-portal flow`,
    });
  }

  if (hasAiGenerationCall && !hasAiDisclosure) {
    addFinding({
      severity: 'WARN',
      kind: 'ai-disclosure-cue',
      domain: 'ai-transparency',
      location: aiCallLocation,
      message: `Generative AI API call in ${aiCallLocation} without visible AI-generated content disclosure cues`,
    });
  }

  const blockCount = findings.filter((f) => f.severity === 'BLOCK').length;
  const failCount = findings.filter((f) => f.severity === 'FAIL').length;
  const warnCount = findings.filter((f) => f.severity === 'WARN').length;
  const gate = blockCount > 0 || failCount > 0 ? 'FAIL' : warnCount > 0 ? 'WARN' : 'PASS';

  return {
    gate,
    counts: {
      block: blockCount,
      fail: failCount,
      warn: warnCount,
    },
    findings,
  };
}

// Zero-Noise CLI Law: summary counts + anomalies/failures only, "status": "no_change" when clean,
// strictly capped <= 2400 chars (<= 800 tokens). Zero passing-row dumps.
function formatScanDigest(scanResults = {}, opts = {}) {
  const maxChars = Math.min(Math.max(300, Number(opts.maxChars || MAX_DIGEST_CHARS) || MAX_DIGEST_CHARS), MAX_DIGEST_CHARS);
  const license = scanResults.license || scanResults.licenseReport || null;
  const policy = scanResults.policy || scanResults.policyReport || null;
  const regulatory = scanResults.regulatory || scanResults.regulatoryReport || null;

  const gates = {};
  const counts = {};
  const anomalies = [];

  if (license) {
    gates.license = license.gate || 'PASS';
    counts.license = {
      scanned: license.totalScanned || 0,
      blocked: (license.counts && license.counts.blocked) || 0,
      reviewRequired: (license.counts && license.counts.reviewRequired) || 0,
      unknown: (license.counts && license.counts.unknown) || 0,
      missingAttribution: Boolean(license.attribution && license.attribution.missingAttribution),
    };
    for (const f of license.findings || []) {
      anomalies.push({
        gate: 'license',
        severity: f.severity,
        kind: f.kind,
        msg: sanitizeText(f.message, 140),
      });
    }
  }

  if (policy) {
    gates.policy = policy.gate || 'PASS';
    counts.policy = {
      policyDocs: (policy.policyDocsFound || []).length,
      detected: (policy.detectedSignals || []).length,
      undisclosed: (policy.undisclosedSignals || []).length,
      contradictions: (policy.contradictions || []).length,
    };
    for (const f of policy.findings || []) {
      anomalies.push({
        gate: 'policy',
        severity: f.severity,
        kind: f.kind,
        msg: sanitizeText(f.message, 140),
      });
    }
  }

  if (regulatory) {
    gates.regulatory = regulatory.gate || 'PASS';
    counts.regulatory = {
      block: (regulatory.counts && regulatory.counts.block) || 0,
      fail: (regulatory.counts && regulatory.counts.fail) || 0,
      warn: (regulatory.counts && regulatory.counts.warn) || 0,
    };
    for (const f of regulatory.findings || []) {
      anomalies.push({
        gate: 'regulatory',
        severity: f.severity,
        kind: f.kind,
        msg: sanitizeText(f.message, 140),
      });
    }
  }

  const allPass =
    anomalies.length === 0 &&
    Object.values(gates).every((g) => g === 'PASS');

  const payload = {
    status: allPass ? 'no_change' : 'findings',
    framing: REQUIRED_FRAMING,
    gates,
    counts,
    ...(anomalies.length > 0 ? { anomalies } : {}),
  };

  let serialized = JSON.stringify(payload, null, 2);
  if (serialized.length <= maxChars) return serialized;

  // Compact JSON fallback before trimming anomaly tail
  serialized = JSON.stringify(payload);
  if (serialized.length <= maxChars) return serialized;

  const trimmed = { ...payload, anomalies: [...anomalies], truncated: 0 };
  while (trimmed.anomalies.length > 0 && JSON.stringify(trimmed).length > maxChars) {
    trimmed.anomalies.pop();
    trimmed.truncated += 1;
  }
  const out = JSON.stringify(trimmed);
  return out.length <= maxChars ? out : out.slice(0, maxChars);
}

// Emits canonical [REDLINE-REVIEW ... framing=pre-flight-not-legal-counsel],
// optional [CREW-PUSHBACK id=... from=redline severity=hard-block] on BLOCK,
// and the mandatory 3-line Juris Jules footer.
function buildRedlineReview({
  id = 'RL-01',
  scope = 'workspace-preflight',
  licenseReport = null,
  policyReport = null,
  regulatoryReport = null,
  counselEscalations = [],
  inboxEscalated = false,
  askChallenged = '',
} = {}) {
  const pGate = (policyReport && policyReport.gate) || 'PASS';
  const lGate = (licenseReport && licenseReport.gate) || 'PASS';
  const rGate = (regulatoryReport && regulatoryReport.gate) || 'PASS';

  const allFindings = [
    ...((policyReport && policyReport.findings) || []),
    ...((licenseReport && licenseReport.findings) || []),
    ...((regulatoryReport && regulatoryReport.findings) || []),
  ];

  const hasBlockSeverity =
    allFindings.some((f) => f.severity === 'BLOCK') ||
    lGate === 'FAIL' ||
    ((policyReport && policyReport.contradictions && policyReport.contradictions.length > 0) || false);
  const hasFailGate = pGate === 'FAIL' || lGate === 'FAIL' || rGate === 'FAIL';
  const hasWarnGate = pGate === 'WARN' || lGate === 'WARN' || rGate === 'WARN';

  const verdict = hasBlockSeverity ? 'BLOCK' : hasFailGate || hasWarnGate ? 'HOLD' : 'CLEAR';
  const risk = hasBlockSeverity ? 'CRITICAL' : hasFailGate ? 'HIGH' : hasWarnGate ? 'MED' : 'LOW';

  const cleanId = sanitizeText(String(id || 'RL-01'), 32) || 'RL-01';
  const cleanScope = sanitizeText(String(scope || 'workspace-preflight'), 160);

  const summarizeGate = (gate, report, okMsg) => {
    if (!report || !report.findings || report.findings.length === 0) return `${gate} — ${okMsg}`;
    const top = report.findings
      .slice(0, 3)
      .map((f) => sanitizeText(f.message, 120))
      .join('; ');
    return `${gate} — ${top}`;
  };

  const policyLine = summarizeGate(
    pGate,
    policyReport,
    `${(policyReport && policyReport.detectedSignals && policyReport.detectedSignals.length) || 0} signal(s) aligned with policy docs`
  );
  const licenseLine = summarizeGate(
    lGate,
    licenseReport,
    `${(licenseReport && licenseReport.totalScanned) || 0} package(s) verified license-clean`
  );
  const regLine = summarizeGate(
    rGate,
    regulatoryReport,
    'No GDPR/CCPA, App Store, Google Play, or Stripe pre-flight gaps detected'
  );

  const remediationSteps = [];
  if (lGate !== 'PASS') {
    remediationSteps.push('Replace blocked copyleft/restricted dependencies with permissive SPDX equivalents and preserve NOTICE/THIRD_PARTY_LICENSES.');
  }
  if (pGate !== 'PASS') {
    remediationSteps.push('Remove unnecessary collection or sync PRIVACY.md/TERMS.md/Data Safety docs with all active SDKs in the same PR.');
  }
  if (rGate !== 'PASS') {
    remediationSteps.push('Wire deterministic opt-in consent, cascading hard-delete/anonymization, Stripe constructEvent verification, and remove any raw PAN/CVV logging.');
  }
  const remediation = remediationSteps.length
    ? remediationSteps.join(' ')
    : 'No compliance remediations required for this pre-flight scope.';

  const policyDeltaCount = (policyReport && policyReport.findings && policyReport.findings.length) || 0;
  const licenseDeltaCount = (licenseReport && licenseReport.findings && licenseReport.findings.length) || 0;
  const regDeltaCount = (regulatoryReport && regulatoryReport.findings && regulatoryReport.findings.length) || 0;

  const escalations = Array.isArray(counselEscalations)
    ? counselEscalations.map((c) => sanitizeText(String(c || ''), 180)).filter(Boolean)
    : [];
  if (escalations.length === 0) {
    if (verdict === 'BLOCK') {
      escalations.push(
        'Escalate unresolved Domain Floor blockers (viral copyleft waivers, privacy contradictions, or PCI/statutory gaps) to qualified legal counsel before release.'
      );
    } else if (verdict === 'HOLD') {
      escalations.push(
        'Have qualified legal counsel review updated Privacy/Terms wording, DPA/subprocessor disclosures, and jurisdiction-specific consent notices prior to launch.'
      );
    } else {
      escalations.push(
        'None blocking; consult qualified legal counsel for final binding Terms/Privacy sign-off prior to commercial launch.'
      );
    }
  }

  const lines = [
    `[REDLINE-REVIEW id=${cleanId} verdict=${verdict} risk=${risk} gates=policy:${pGate},license:${lGate},regulatory:${rGate} framing=pre-flight-not-legal-counsel]`,
    `Scope: ${cleanScope}`,
    `Policy-Matches-Code: ${policyLine}`,
    `License-Clean: ${licenseLine}`,
    `Regulatory-Ready: ${regLine}`,
    `Remediation: ${remediation}`,
    `Inbox Escalation: ${inboxEscalated ? 'Appended P0-MUST-FIX finding(s) to .rainmaker-inbox.jsonl.' : verdict === 'BLOCK' ? 'Required — append Domain Floor finding(s) to .rainmaker-inbox.jsonl.' : 'None required.'}`,
  ];

  if (verdict === 'BLOCK') {
    const pushback = formatCrewPushback({
      id: `PB-${cleanId}`,
      severity: 'hard-block',
      askChallenged: askChallenged || `Ship "${cleanScope}" with active RedLine Domain Floor blocker(s)`,
      reason: allFindings
        .filter((f) => f.severity === 'BLOCK' || f.severity === 'FAIL')
        .slice(0, 3)
        .map((f) => f.message)
        .join('; '),
      recommendation: remediation,
      impactDelta: `Resolves ${policyDeltaCount} policy, ${licenseDeltaCount} license, and ${regDeltaCount} regulatory delta(s) prior to launch.`,
    });
    lines.push('', pushback);
  }

  lines.push(
    '',
    `Verdict: ${verdict} (${risk} pre-flight compliance risk; pre-flight compliance & risk readiness check only—not formal legal counsel).`,
    `Policy/license/regulatory deltas: ${policyDeltaCount} policy delta(s); ${licenseDeltaCount} license delta(s); ${regDeltaCount} regulatory/platform delta(s).`,
    `Counsel escalations: ${escalations.join(' | ')}`
  );

  return {
    id: cleanId,
    verdict,
    risk,
    gates: {
      policyMatchesCode: pGate,
      licenseClean: lGate,
      regulatoryReady: rGate,
    },
    counselEscalations: escalations,
    text: lines.join('\n'),
  };
}

function runFullScan(root = process.cwd(), opts = {}) {
  const absRoot = path.resolve(root);
  const ledger = readLedger(absRoot);
  const license = scanLicenses(absRoot, opts.licensePolicy || (ledger && ledger.licensePolicy));
  const policy = scanPolicyCodeParity(absRoot, opts);
  const regulatory = scanRegulatoryAndPlatform(absRoot, opts);
  return { license, policy, regulatory };
}

function parseCliArgs(argv) {
  const args = { format: 'digest', root: process.cwd(), includeTests: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--format' && argv[i + 1]) {
      args.format = String(argv[++i]).toLowerCase();
    } else if (a.startsWith('--format=')) {
      args.format = a.slice('--format='.length).toLowerCase();
    } else if (a === '--root' && argv[i + 1]) {
      args.root = argv[++i];
    } else if (a.startsWith('--root=')) {
      args.root = a.slice('--root='.length);
    } else if (a === '--include-tests') {
      args.includeTests = true;
    }
  }
  return args;
}

if (require.main === module) {
  const cli = parseCliArgs(process.argv.slice(2));
  const results = runFullScan(cli.root, { includeTests: cli.includeTests });
  if (cli.format === 'json') {
    process.stdout.write(JSON.stringify({ framing: REQUIRED_FRAMING, ...results }, null, 2) + '\n');
  } else if (cli.format === 'review') {
    const review = buildRedlineReview({
      scope: path.basename(path.resolve(cli.root)),
      licenseReport: results.license,
      policyReport: results.policy,
      regulatoryReport: results.regulatory,
    });
    process.stdout.write(review.text + '\n');
  } else {
    process.stdout.write(formatScanDigest(results) + '\n');
  }
}

module.exports = {
  MAX_DIGEST_CHARS,
  MAX_FILE_BYTES,
  MAX_LOCKFILE_BYTES,
  evaluateSpdxExpression,
  scanLicenses,
  scanPolicyCodeParity,
  scanRegulatoryAndPlatform,
  formatScanDigest,
  buildRedlineReview,
  runFullScan,
};
